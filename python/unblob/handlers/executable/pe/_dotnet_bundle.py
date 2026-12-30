import io
import zlib
from collections.abc import Iterator
from pathlib import Path

import attrs
from structlog import get_logger

from unblob.file_utils import (
    Endian,
    File,
    FileSystem,
    InvalidInputFormat,
    SeekError,
    StructParser,
    iterate_file,
)
from unblob.models import Extractor, ExtractResult
from unblob.report import ExtractionProblem

from ._headers import PEHeaders
from ._payload import PEPayload

# The bundle manifest follows Manifest.cs and FileEntry.cs of .NET 8.0.0:
#   https://github.com/dotnet/runtime/blob/v8.0.0/src/installer/managed/Microsoft.NET.HostModel/Bundle/Manifest.cs
#   https://github.com/dotnet/runtime/blob/v8.0.0/src/installer/managed/Microsoft.NET.HostModel/Bundle/FileEntry.cs
C_DEFINITIONS = r"""
    // counts, offsets and sizes are signed in the sources, read as unsigned as they are
    // never negative: a negative value becomes huge and fails the bounds checks
    typedef struct bundle_header {
        uint32  major_version;
        uint32  minor_version;
        uint32  file_count;
        uleb128 bundle_id_length;   // 7-bit encoded integer, a ULEB128
        char    bundle_id[bundle_id_length];
    } bundle_header_t;

    // major version 2 and above
    typedef struct bundle_header_locations {
        uint64 deps_json_offset;
        uint64 deps_json_size;
        uint64 runtimeconfig_json_offset;
        uint64 runtimeconfig_json_size;
        uint64 flags;
    } bundle_header_locations_t;

    typedef struct bundle_file_entry {
        uint64  offset;
        uint64  uncompressed_size;
        uint8   file_type;
        uleb128 path_length;
        char    path[path_length];
    } bundle_file_entry_t;

    // bundle_file_entry with compression, from major version 6
    typedef struct bundle_compressed_file_entry {
        uint64  offset;
        uint64  uncompressed_size;
        uint64  compressed_size;    // 0 for files stored uncompressed
        uint8   file_type;
        uleb128 path_length;
        char    path[path_length];
    } bundle_compressed_file_entry_t;
"""

# The apphost template holds 8 zero bytes followed by a 32 byte marker (signature). The
# bundler patches the offset of the bundle header over the zeros (HostWriter.SetAsBundle):
#   https://github.com/dotnet/runtime/blob/v8.0.0/src/installer/managed/Microsoft.NET.HostModel/AppHost/HostWriter.cs
BUNDLE_MARKER = bytes.fromhex(
    "8b 12 02 b9 6a 61 20 38 72 7b 93 02 14 d7 a0 32"
    "13 f5 b9 e6 ef ae 33 18 ee 3b 2d ce 24 b3 6a ae"
)
HEADER_OFFSET_SIZE = 8

# written for .NET Core 3.x (TargetInfo.cs)
MIN_MAJOR_VERSION = 1
# written for .NET 5
MAJOR_VERSION_WITH_LOCATIONS = 2
# written for .NET 6 and later
MAJOR_VERSION_WITH_COMPRESSION = 6

_parser = StructParser(C_DEFINITIONS)

logger = get_logger()


@attrs.frozen
class BundledFile:
    offset: int
    size: int
    is_compressed: bool
    path: Path


@attrs.frozen
class BundleManifest:
    """The bundle header and file entries, offsets relative to the PE start."""

    files: list[BundledFile]
    end: int

    @classmethod
    def find(
        cls, file: File, headers: PEHeaders, image_end: int
    ) -> "BundleManifest | None":
        search_start = headers.start_offset
        search_end = headers.start_offset + image_end
        # try every marker, a decoy earlier in the image must not hide the real one
        while (
            marker_offset := file.find(BUNDLE_MARKER, search_start, search_end)
        ) != -1:
            search_start = marker_offset + 1
            try:
                file.seek(marker_offset - HEADER_OFFSET_SIZE, io.SEEK_SET)
                header_offset = _parser.parse("int64", file, Endian.LITTLE)
                # an unpatched apphost holds 0, the bundle follows the image
                if header_offset < image_end:
                    continue
                return cls._parse(file, headers.start_offset, image_end, header_offset)
            except InvalidInputFormat as exc:
                logger.debug("Invalid .NET bundle candidate", exc_info=exc)
            except (EOFError, SeekError):
                # the offset points past the end of the file
                continue
        return None

    @classmethod
    def _parse(
        cls, file: File, start_offset: int, image_end: int, header_offset: int
    ) -> "BundleManifest":
        file.seek(start_offset + header_offset, io.SEEK_SET)
        header = _parser.parse("bundle_header_t", file, Endian.LITTLE)
        if header.major_version < MIN_MAJOR_VERSION:
            raise InvalidInputFormat(
                f"Unsupported bundle version: {header.major_version}"
            )
        if header.file_count == 0:
            raise InvalidInputFormat(f"Invalid file count: {header.file_count}")

        if header.major_version >= MAJOR_VERSION_WITH_LOCATIONS:
            file.seek(_parser.cparser_le.bundle_header_locations_t.size, io.SEEK_CUR)

        has_compression = header.major_version >= MAJOR_VERSION_WITH_COMPRESSION
        entry_struct = (
            "bundle_compressed_file_entry_t"
            if has_compression
            else "bundle_file_entry_t"
        )
        files = []
        for _ in range(header.file_count):
            entry = _parser.parse(entry_struct, file, Endian.LITTLE)
            is_compressed = has_compression and entry.compressed_size != 0
            size = entry.compressed_size if is_compressed else entry.uncompressed_size
            if entry.offset < image_end or entry.offset + size > header_offset:
                raise InvalidInputFormat(f"Invalid bundled file: {entry.path!r}")
            files.append(
                BundledFile(
                    offset=entry.offset,
                    size=size,
                    is_compressed=is_compressed,
                    path=Path(entry.path.decode("utf-8", errors="surrogateescape")),
                )
            )
        return cls(files=files, end=file.tell() - start_offset)


class DotNetBundleExtractor(Extractor):
    def extract(self, inpath: Path, outdir: Path) -> ExtractResult | None:
        fs = FileSystem(outdir)
        with File.from_path(inpath) as file:
            headers = PEHeaders.parse(file, 0)
            image_end = headers.get_image_end(file)
            manifest = BundleManifest.find(file, headers, image_end)
            if manifest is None:
                raise InvalidInputFormat(".NET bundle not found in the chunk")
            for bundled_file in manifest.files:
                self._extract_file(fs, file, bundled_file)
        return ExtractResult(reports=fs.problems)

    def _extract_file(self, fs: FileSystem, file: File, bundled_file: BundledFile):
        if not bundled_file.is_compressed:
            fs.carve(bundled_file.path, file, bundled_file.offset, bundled_file.size)
            return
        try:
            fs.write_chunks(bundled_file.path, self._decompress(file, bundled_file))
        except zlib.error as exc:
            fs.unlink(bundled_file.path)
            fs.record_problem(
                ExtractionProblem(
                    path=str(bundled_file.path),
                    problem=f"Invalid deflate stream: {exc}",
                    resolution="Skipped the file.",
                )
            )

    @staticmethod
    def _decompress(file: File, bundled_file: BundledFile) -> Iterator[bytes]:
        decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
        for chunk in iterate_file(file, bundled_file.offset, bundled_file.size):
            yield decompressor.decompress(chunk)


class DotNetBundlePayload(PEPayload):
    """Files bundled by ``dotnet publish -p:PublishSingleFile=true`` after the apphost."""

    extractor = DotNetBundleExtractor()

    def get_end(self, file: File, headers: PEHeaders, image_end: int) -> int | None:
        manifest = BundleManifest.find(file, headers, image_end)
        return None if manifest is None else manifest.end
