import io
import struct

from structlog import get_logger

from unblob.report import EncryptionMetadataReport

from ...extractors import Command
from ...file_utils import InvalidInputFormat, iterate_patterns
from ...models import (
    File,
    HandlerDoc,
    HandlerType,
    HexString,
    Reference,
    StructHandler,
    ValidChunk,
)

logger = get_logger()


class ZIPHandler(StructHandler):
    NAME = "zip"

    PATTERNS = [HexString("50 4B 03 04 // Local file header only")]
    C_DEFINITIONS = r"""

        typedef struct cd_file_header {
            uint32 magic;
            uint16 version_made_by;
            uint16 version_needed;
            uint16 flags;
            uint16 compression_method;
            uint16 dostime;
            uint16 dosdate;
            uint32 crc32_cs;
            uint32 compress_size;
            uint32 file_size;
            uint16 file_name_length;
            uint16 extra_field_length;
            uint16 file_comment_length;
            uint16 disk_number_start;
            uint16 internal_file_attr;
            uint32 external_file_attr;
            uint32 relative_offset_local_header;
            // char file_name[file_name_length];
            // char extra_field[extra_field_length];
        } partial_cd_file_header_t;

        typedef struct end_of_central_directory
        {
            uint32 end_of_central_signature;
            uint16 disk_number;
            uint16 disk_number_with_cd;
            uint16 disk_entries;
            uint16 total_entries;
            uint32 central_directory_size;
            uint32 offset_of_cd;
            uint16 comment_len;
            char zip_file_comment[comment_len];
        } end_of_central_directory_t;

        typedef struct zip64_end_of_central_directory_locator
        {
            uint32 signature;
            uint32 disk_number;
            uint64 offset_of_zip64_eocd;
            uint32 total_disk;
        } zip64_end_of_central_directory_locator_t;

        typedef struct zip64_end_of_central_directory
        {
            uint32 signature;
            uint64 size_of_eocd_record;
            uint16 version_made_by;
            uint16 version_needed;
            uint32 disk_number;
            uint32 disk_number_with_cd;
            uint64 total_entries_disk;
            uint64 total_entries;
            uint64 size_of_cd;
            uint64 offset_of_cd;
        } zip64_end_of_central_directory_t;

    """
    HEADER_STRUCT = "end_of_central_directory_t"

    # empty password with -p will make sure the command will not hang
    EXTRACTOR = Command("7z", "x", "-p", "-y", "{inpath}", "-o{outdir}")

    DOC = HandlerDoc(
        name="ZIP",
        description="ZIP is a widely used archive file format that supports multiple compression methods, file spanning, and optional encryption. It includes metadata such as file names, sizes, and timestamps, and supports both standard and ZIP64 extensions for large files.",
        handler_type=HandlerType.ARCHIVE,
        vendor=None,
        references=[
            Reference(
                title="ZIP File Format Specification",
                url="https://pkware.com/documents/casestudies/APPNOTE.TXT",
            ),
            Reference(
                title="ZIP64 Format Specification",
                url="https://pkware.cachefly.net/webdocs/APPNOTE/APPNOTE-6.3.1.TXT",
            ),
        ],
        limitations=["Does not support encrypted ZIP files."],
    )

    ENCRYPTED_FLAG = 0b0001
    CD_FILE_HEADER = 0x02014B50
    EOCD_RECORD_HEADER = 0x6054B50
    ZIP64_EOCD_SIGNATURE = 0x06064B50
    ZIP64_EOCD_LOCATOR_HEADER = 0x07064B50

    def has_encrypted_files(
        self,
        file: File,
        start_offset: int,
        end_of_central_directory,
    ) -> bool:
        file.seek(start_offset + end_of_central_directory.offset_of_cd, io.SEEK_SET)
        for _ in range(end_of_central_directory.total_entries):
            file_header = self.cparser_le.partial_cd_file_header_t(file)
            if file_header.magic != self.CD_FILE_HEADER:
                raise InvalidInputFormat(
                    "Invalid central directory file header in ZIP chunk."
                )
            # see https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT section 4.3.12
            # the fixed part is followed by the file name, the extra field and the file comment
            file.seek(
                file_header.file_name_length
                + file_header.extra_field_length
                + file_header.file_comment_length,
                io.SEEK_CUR,
            )
            if file_header.flags & self.ENCRYPTED_FLAG:
                return True
        return False

    def get_zip64_eocd(self, file: File, start_offset: int, offset: int):
        # The ZIP64 locator immediately precedes the ordinary EOCD even when
        # all values fit in the ordinary fields (APPNOTE 6.3.10, 4.3.14-15).
        locator_type = self.cparser_le.zip64_end_of_central_directory_locator_t
        locator_offset = offset - locator_type.size
        if locator_offset < start_offset:
            return None
        file.seek(locator_offset, io.SEEK_SET)
        locator = locator_type(file)
        if locator.signature != self.ZIP64_EOCD_LOCATOR_HEADER:
            return None
        logger.debug("eocd_locator", eocd_locator=locator, _verbosity=3)

        record_type = self.cparser_le.zip64_end_of_central_directory_t
        zip64_offset = start_offset + locator.offset_of_zip64_eocd
        if zip64_offset + record_type.size > locator_offset:
            return None
        file.seek(zip64_offset, io.SEEK_SET)
        zip64_eocd = record_type(file)
        logger.debug("zip64_eocd", zip64_eocd=zip64_eocd, _verbosity=3)
        if zip64_eocd.signature != self.ZIP64_EOCD_SIGNATURE:
            return None
        # The record size excludes the signature and size field (12 bytes).
        if zip64_offset + 12 + zip64_eocd.size_of_eocd_record != locator_offset:
            return None
        cd_end = zip64_eocd.offset_of_cd + zip64_eocd.size_of_cd
        if cd_end != locator.offset_of_zip64_eocd:
            return None
        header_size = self.cparser_le.partial_cd_file_header_t.size
        if zip64_eocd.total_entries * header_size > zip64_eocd.size_of_cd:
            return None
        return zip64_eocd

    def calculate_chunk(self, file: File, start_offset: int) -> ValidChunk | None:
        file.seek(start_offset, io.SEEK_SET)
        for offset in iterate_patterns(
            file, struct.pack("<I", self.EOCD_RECORD_HEADER)
        ):
            file.seek(offset, io.SEEK_SET)
            eocd = self.parse_header(file)
            end_offset = file.tell()
            if start_offset + eocd.offset_of_cd + eocd.central_directory_size == offset:
                break

            zip64_eocd = self.get_zip64_eocd(file, start_offset, offset)
            if zip64_eocd is not None:
                eocd = zip64_eocd
                break
        else:
            raise InvalidInputFormat("Missing EOCD record header in ZIP chunk.")

        has_encrypted_files = self.has_encrypted_files(file, start_offset, eocd)
        return ValidChunk(
            start_offset=start_offset,
            end_offset=end_offset,
            metadata_reports=[
                EncryptionMetadataReport(is_encrypted=has_encrypted_files)
            ],
        )
