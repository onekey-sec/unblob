import io
import itertools
from collections import defaultdict
from collections.abc import Iterable, Iterator
from enum import Enum, IntEnum, auto
from operator import attrgetter
from pathlib import Path
from typing import Self

import attrs
from structlog import get_logger
from treelib.tree import Tree

from unblob.file_utils import (
    Endian,
    File,
    FileSystem,
    InvalidInputFormat,
    StructParser,
    convert_int32,
    get_endian_multi,
    snull,
)
from unblob.models import (
    Extractor,
    ExtractResult,
    Handler,
    HandlerDoc,
    HandlerType,
    HexString,
    Reference,
    ValidChunk,
)
from unblob.report import ExtractionProblem

logger = get_logger()

# YAFFS_OBJECT_TYPE_DIRECTORY, YAFFS_OBJECT_TYPE_FILE
BIG_ENDIAN_MAGICS = [0x00_00_00_01, 0x00_00_00_03]

VALID_PAGE_SIZES = [512, 1024, 2048, 4096, 8192, 16384, 2032]
# YAFFS Direct can export just the 16-byte packed tags and 12 bytes of ECC.
VALID_SPARE_SIZES = [16, 28, 32, 64, 128, 256, 512]
GEOMETRY_PROBE_PAGES = 16

# https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_guts.h#L58-L62
YAFFS1_PAGE_SIZE = 512
YAFFS1_SPARE_SIZE = 16
YAFFS1_PAGES_PER_BLOCK = 32

# A retired block has 'Y' in block_status and otherwise erased bytes.
# https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_tagscompat.c#L338-L352
YAFFS1_RETIRED_SPARE = bytes.fromhex("ffffffff ff59 ffff ffffff ffff ffffff")

# NAND bad-block markers can be a zero byte in an otherwise erased page.
# https://github.com/torvalds/linux/blob/v6.12/include/linux/mtd/rawnand.h#L220-L222
# https://github.com/torvalds/linux/blob/v6.12/drivers/mtd/nand/raw/nand_base.c#L502-L531
YAFFS1_BAD_BLOCK_SPARE = bytes.fromhex("ffffffff ff00 ffff ffffff ffff ffffff")

# https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_guts.h#L43-L78
YAFFS2_MAX_OBJECT_ID = 0x3FFFF
YAFFS2_MAX_CHUNK_ID = 0x0FFFFFFF

# https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_guts.h#L99-L124
YAFFS2_SUMMARY_OBJECT = 0x10
YAFFS2_CHECKPOINT_SEQUENCE = 0x21
YAFFS2_MIN_SEQUENCE = 0x1000
YAFFS2_SEQUENCE_LIMIT = 0xEFFFFF00

# https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_packedtags2.c#L29-L38
EXTRA_HEADER_INFO_FLAG = 0x80000000
EXTRA_SHRINK_FLAG = 0x40000000
EXTRA_OBJECT_TYPE_MASK = 0xF0000000

C_DEFINITIONS = """
    struct yaffs1_obj_hdr {
        uint32 type;                   /* enum yaffs_obj_type  */
        uint32 parent_obj_id;
        uint16 sum_no_longer_used;
        char name[256];
        char padding[2];
        uint32 st_mode; // protection
        uint32 st_uid; // user ID of owner
        uint32 st_gid; // group ID of owner
        uint32 st_atime; // time of last access
        uint32 st_mtime; // time of last modification
        uint32 st_ctime; // time of last change
        uint32 file_size; // File size applies to files only
        uint32 equivalent_object_id; // Equivalent object id applies to hard links only.
        char alias[160]; // alias only applies to symlinks
    } yaffs1_obj_hdr_t;

    // https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_guts.h#L152-L159
    struct yaffs1_packed_tags {
        uint32 chunk_id:20;
        uint32 serial:2;
        uint32 byte_count:10;
        uint32 object_id:18;
        uint32 ecc:12;
        uint32 byte_count_msb:2;
    } yaffs1_packed_tags_t;

    // https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_guts.h#L225-L238
    typedef struct yaffs_spare
    {
        char tag_start[4];
        uint8 page_status; 	// set to 0 to delete the chunk
        uint8 block_status;
        char tag_middle[2];
        char ecc_0[3];
        char tag_end[2];
        char ecc_1[3];
    } yaffs_spare_t;

    // https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_guts.h#L330-L379
    typedef struct yaffs2_obj_hdr {
        uint32 type;                   /* enum yaffs_obj_type  */
        /* Apply to everything  */
        uint32 parent_obj_id;
        uint16 sum_no_longer_used;	    /* checksum of name. No longer used */
        char name[256];
        uint16 chksum;
        /* The following apply to all object types except for hard links */
        uint32 st_mode;		        /* protection */
        uint32 st_uid;
        uint32 st_gid;
        uint32 st_atime;
        uint32 st_mtime;
        uint32 st_ctime;
        uint32 file_size_low;          /* File size  applies to files only */
        int equiv_id;               /* Equivalent object id applies to hard links only. */
        char alias[160];    /* Alias is for symlinks only. */
        uint32 st_rdev;	            /* stuff for block and char devices (major/min) */
        uint32 win_ctime[2];
        uint32 win_atime[2];
        uint32 win_mtime[2];
        uint32 inband_shadowed_obj_id;
        uint32 inband_is_shrink;
        uint32 file_size_high;
        uint32 reserved[1];
        int shadows_obj;	    /* This object header shadows the specified object if > 0 */
        /* is_shrink applies to object headers written when we make a hole. */
        uint32 is_shrink;
    } yaffs2_obj_hdr_t;

    // https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_packedtags2.h#L23-L33
    typedef struct yaffs2_packed_tags {
        uint32 seq_number;
        uint32 object_id;
        uint32 chunk_id;
        uint32 byte_count;
    } yaffs2_packed_tags_t;

    // https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_ecc.h#L28-L32
    typedef struct yaffs2_tag_ecc {
        uint8 col_parity;
        char padding[3];
        uint32 line_parity;
        uint32 line_parity_prime;
    } yaffs2_tag_ecc_t;

    // https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_summary.c#L46-L51
    typedef struct yaffs2_summary_header {
        uint32 version;
        uint32 block;
        uint32 seq_number;
        uint32 checksum;
    } yaffs2_summary_header_t;
"""

_STRUCT_PARSER = StructParser(C_DEFINITIONS)


class YaffsObjectType(IntEnum):
    UNKNOWN = 0
    FILE = 1
    SYMLINK = 2
    DIRECTORY = 3
    HARDLINK = 4
    SPECIAL = 5


class _PageKind(Enum):
    METADATA = auto()
    UNCONFIRMED = auto()


@attrs.define
class YAFFSChunk:
    chunk_id: int
    offset: int
    byte_count: int
    object_id: int
    header: "YAFFSEntry | None" = attrs.field(default=None, init=False)

    def newer_than(self, other: Self) -> bool:
        raise NotImplementedError

    def file_offset(self, page_size: int) -> int:
        return (self.chunk_id - 1) * page_size

    def fits_file(self, file_size: int, page_size: int) -> bool:
        """Check the logical range of a one-based chunk, excluding spare bytes."""
        return (
            self.file_offset(page_size) + min(self.byte_count, page_size) <= file_size
        )


@attrs.define
class YAFFS1Chunk(YAFFSChunk):
    serial: int
    ecc: int
    page_status: int
    block_status: int

    @property
    def is_initial_root(self) -> bool:
        return self.chunk_id == 0 and self.serial == 0 and self.object_id == 1

    def newer_than(self, other: YAFFSChunk) -> bool:
        # Duplicate headers and data chunks use the same two-bit serial rule.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_guts.c#L1216-L1239
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_yaffs1.c#L236-L259
        return isinstance(other, YAFFS1Chunk) and self.serial == (other.serial + 1) % 4

    @staticmethod
    def unpack_spare(data: bytes, endian: Endian):
        spare = _STRUCT_PARSER.parse("yaffs_spare_t", data, endian)
        tags = _STRUCT_PARSER.parse(
            "yaffs1_packed_tags_t",
            spare.tag_start + spare.tag_middle + spare.tag_end,
            endian,
        )
        return spare, tags

    @classmethod
    def from_spare(cls, data: bytes, offset: int, endian: Endian) -> Self | _PageKind:
        spare, tags = cls.unpack_spare(data, endian)
        # Check each block status independently, allowing one cleared bit.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_tagscompat.c#L371-L378
        if spare.block_status.bit_count() < 7:
            raise InvalidInputFormat("Invalid YAFFS1 block status.")
        # 512-byte pages leave the upper count bits erased. mkyaffsimage
        # passes 0xffff as the byte count for object headers.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_tagscompat.c#L261-L274
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/utils/mkyaffsimage.c#L353
        if tags.byte_count_msb != 3:
            raise InvalidInputFormat("Invalid YAFFS1 spare.")
        # A deleted page can retain its data. Tolerate one bit set in a
        # cleared page status only when the rest of the spare is erased.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_tagscompat.c#L312-L314
        status_bits = spare.page_status.bit_count()
        if status_bits == 0:
            return _PageKind.METADATA
        if status_bits == 1 and data.count(0xFF) == YAFFS1_SPARE_SIZE - 1:
            return _PageKind.UNCONFIRMED
        if status_bits < 7:
            raise InvalidInputFormat("Invalid YAFFS1 page status.")
        if tags.object_id == 0:
            raise InvalidInputFormat("Invalid YAFFS1 object ID.")
        if tags.chunk_id != 0 and tags.byte_count > YAFFS1_PAGE_SIZE:
            raise InvalidInputFormat("Invalid YAFFS1 data byte count.")
        return cls(
            offset=offset,
            chunk_id=tags.chunk_id,
            serial=tags.serial,
            byte_count=tags.byte_count,
            object_id=tags.object_id,
            ecc=tags.ecc,
            page_status=spare.page_status,
            block_status=spare.block_status,
        )


@attrs.define
class YAFFS2Chunk(YAFFSChunk):
    seq_number: int
    extra_is_shrink: bool = False

    @property
    def revision(self) -> tuple[int, int]:
        # Sequence numbers order blocks. Within a block the later page wins.
        return self.seq_number, self.offset

    def newer_than(self, other: YAFFSChunk) -> bool:
        return isinstance(other, YAFFS2Chunk) and self.revision > other.revision

    @property
    def is_shrink(self) -> bool:
        return self.extra_is_shrink or (
            isinstance(self.header, YAFFS2Entry) and self.header.is_shrink == 1
        )


@attrs.define
class YAFFSConfig:
    endianness: Endian
    page_size: int
    spare_size: int
    ecc: bool


@attrs.define
class YAFFSEntry:
    object_type: YaffsObjectType
    object_id: int
    parent_obj_id: int
    sum_no_longer_used: int = attrs.field(default=0)
    name: str = attrs.field(default="")
    alias: str = attrs.field(default="")
    equiv_id: int = attrs.field(default=0)
    file_size: int = attrs.field(default=0)
    st_mode: int = attrs.field(default=0)
    st_uid: int = attrs.field(default=0)
    st_gid: int = attrs.field(default=0)
    st_atime: int = attrs.field(default=0)
    st_mtime: int = attrs.field(default=0)
    st_ctime: int = attrs.field(default=0)

    def __str__(self):
        return f"{self.object_id}: {self.name}"

    @property
    def data_size(self) -> int:
        return self.file_size if self.object_type == YaffsObjectType.FILE else 0


@attrs.define(kw_only=True)
class YAFFS2Entry(YAFFSEntry):
    chksum: int = attrs.field(default=0)
    st_rdev: int = attrs.field(default=0)
    win_ctime: list[int] = attrs.field(default=[])
    win_mtime: list[int] = attrs.field(default=[])
    inband_shadowed_obj_id: int = attrs.field(default=0)
    inband_is_shrink: int = attrs.field(default=0)
    reserved: list[int] = attrs.field(default=[])
    shadows_obj: int = attrs.field(default=0)
    is_shrink: int = attrs.field(default=0)


def _image_endian(file: File, start_offset: int) -> Endian:
    file.seek(start_offset, io.SEEK_SET)
    return get_endian_multi(file, BIG_ENDIAN_MAGICS)


def iterate_over_file(
    file: File, config: YAFFSConfig
) -> Iterable[tuple[int, bytes, bytes]]:
    if config.page_size <= 0 or config.spare_size < min(VALID_SPARE_SIZES):
        raise InvalidInputFormat("Invalid YAFFS page or spare size.")
    offset = file.tell()
    while True:
        spare_offset = offset + config.page_size
        end = spare_offset + config.spare_size
        spare = file[spare_offset:end]
        if len(spare) != config.spare_size:
            return
        yield offset, file[offset:spare_offset], spare
        offset = end


def is_erased_page(page: bytes, spare: bytes) -> bool:
    return spare == b"\xff" * len(spare) and page == b"\xff" * len(page)


def decode_file_size(high: int, low: int) -> int:
    """File size can be encoded as 64 bits or 32 bits values.

    If upper 32 bits are set, it's a 64 bits integer value.
    Otherwise it's a 32 bits value. 0xFFFFFFFF means zero.
    """
    if high != 0xFFFFFFFF:
        return (high << 32) | (low & 0xFFFFFFFF)
    if low != 0xFFFFFFFF:
        return low
    return 0


def decode_name(name: bytes) -> str:
    # Both versions store up to 255 bytes. At that limit mkyaffsimage
    # leaves the last byte of the 256-byte field erased.
    # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_guts.h#L83-L89
    # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/utils/mkyaffsimage.c#L310-L318
    return name[:255].partition(b"\x00")[0].decode("utf-8")


class YAFFSParser:
    HEADER_STRUCT: str

    def __init__(
        self, file: File, config: YAFFSConfig | None = None, start_offset: int = 0
    ):
        self.file_entries = Tree()
        self.data_chunks = defaultdict(list)
        self.file = file
        self.start_offset = start_offset
        self.end_offset = -1
        self.config = config if config is not None else self.auto_detect()
        if config is None:
            logger.debug("auto-detected config", config=self.config)

    def auto_detect(self) -> YAFFSConfig:
        """Require a unique layout, using the same page reader as extraction."""
        matches = list(YAFFS2Parser.matching_configs(self.file, self.start_offset))
        if len(matches) != 1:
            raise InvalidInputFormat(
                f"Cannot detect YAFFS configuration: {len(matches)} layouts match."
            )
        return matches[0]

    def _page_chunk(
        self, page: bytes, spare: bytes, offset: int, /
    ) -> YAFFSChunk | _PageKind:
        raise NotImplementedError

    def _pages(self) -> Iterable[tuple[int, YAFFSChunk | _PageKind]]:
        """Yield one result per physical page, including markers and erased pages."""
        self.file.seek(self.start_offset, io.SEEK_SET)
        for offset, page, spare in iterate_over_file(self.file, self.config):
            if is_erased_page(page, spare):
                yield offset, _PageKind.METADATA
                continue
            try:
                chunk = self._page_chunk(page, spare, offset)
                if isinstance(chunk, YAFFSChunk):
                    if chunk.chunk_id == 0:
                        header = _STRUCT_PARSER.parse(
                            self.HEADER_STRUCT, page, self.config.endianness
                        )
                        # A later self-parented root starts another YAFFS1 image.
                        # Direct's root has parent 0 even when its serial wraps.
                        starts_new_image = (
                            offset != self.start_offset
                            and isinstance(chunk, YAFFS1Chunk)
                            and chunk.is_initial_root
                            and header.parent_obj_id == 1
                        )
                        if (
                            starts_new_image
                            or header.type > 5
                            or header.sum_no_longer_used != 0xFFFF
                        ):
                            return
                        chunk.header = self.build_entry(header, chunk)
                    elif chunk.byte_count == 0:
                        return
                yield offset, chunk
            except (EOFError, InvalidInputFormat, UnicodeDecodeError):
                return

    def build_entry(self, header, chunk: YAFFSChunk) -> YAFFSEntry:
        raise NotImplementedError

    def build_chunk(self, spare: bytes, offset: int) -> YAFFSChunk | _PageKind:
        raise NotImplementedError

    @staticmethod
    def _record_header(
        chunk: YAFFSChunk, headers: dict[int, YAFFSChunk], sizes: dict[int, int]
    ):
        # Superseded file contents still belong to the image. Only the latest
        # header supplies the file's name, parent and size for extraction.
        key = chunk.object_id
        if key not in headers or chunk.newer_than(headers[key]):
            headers[key] = chunk
        if (
            chunk.header is not None
            and chunk.header.object_type == YaffsObjectType.FILE
        ):
            sizes[key] = max(sizes.get(key, 0), chunk.header.file_size)

    def matches_geometry(self) -> bool:
        # Three tagged pages confirm the stride twice. The limit counts all
        # physical pages, including erased pages and checkpoints.
        page_size = self.config.page_size
        headers: dict[int, YAFFSChunk] = {}
        sizes: dict[int, int] = {}
        data: list[YAFFSChunk] = []
        pages = (chunk for _, chunk in self._pages())
        probe = itertools.islice(pages, GEOMETRY_PROBE_PAGES)
        live = (chunk for chunk in probe if isinstance(chunk, YAFFSChunk))
        for tagged, chunk in enumerate(live, start=1):
            if chunk.header is not None:
                record = chunk.header
                is_root = (
                    record.object_id == 1
                    and record.object_type == YaffsObjectType.DIRECTORY
                )
                if (
                    record.object_type == YaffsObjectType.UNKNOWN
                    or record.parent_obj_id == 0xFFFFFFFF
                    or (record.parent_obj_id == 0 and not is_root)
                ):
                    return False
                parent = headers.get(record.parent_obj_id)
                # A directory and its child can establish a two-page image.
                if (
                    parent is not None
                    and parent.header is not None
                    and parent.object_id != record.object_id
                    and parent.header.object_type == YaffsObjectType.DIRECTORY
                ):
                    return True
                self._record_header(chunk, headers, sizes)
            elif chunk.byte_count > page_size:
                return False
            elif chunk.chunk_id == 1 and chunk.byte_count == min(
                sizes.get(chunk.object_id, 0), page_size
            ):
                # A file header and its first page also establish a stride
                # when the tag agrees with the declared length.
                return True
            else:
                data.append(chunk)

            if tagged >= 3 and all(
                page.fits_file(sizes.get(page.object_id, 0), page_size) for page in data
            ):
                return True

        return isinstance(self, YAFFS1Parser) and self._matches_rename(
            data, headers, pages
        )

    def _can_extend(self, chunk: YAFFSChunk, header: YAFFSChunk, size: int, /) -> bool:
        raise NotImplementedError

    def _confirms_gap(
        self, chunk: YAFFSChunk, header: YAFFSChunk, spare: bytes, /
    ) -> bool:
        raise NotImplementedError

    def _file_extent(
        self, chunk: YAFFSChunk, header: YAFFSChunk, size: int
    ) -> int | None:
        """Return the confirmed size including this page, or None if unconfirmed."""
        page_size = self.config.page_size
        if chunk.fits_file(size, page_size):
            return size
        if chunk.byte_count > page_size or not self._can_extend(chunk, header, size):
            return None
        start = chunk.file_offset(page_size)
        if start > size:
            # fdatasync can persist a sparse write before its new size reaches
            # the header. A matching object ID alone can also occur in a trailer.
            offset = chunk.offset + page_size
            spare = self.file[offset : offset + self.config.spare_size]
            if not self._confirms_gap(chunk, header, spare):
                return None
        return start + chunk.byte_count

    def _confirm_data(
        self, chunk: YAFFSChunk, headers: dict[int, YAFFSChunk], sizes: dict[int, int]
    ) -> bool:
        owner = chunk.object_id
        if owner not in sizes:
            return False
        extent = self._file_extent(chunk, headers[owner], sizes[owner])
        if extent is None:
            return False
        sizes[owner] = extent
        return True

    def _confirm_page(
        self,
        chunk: YAFFSChunk,
        headers: dict[int, YAFFSChunk],
        sizes: dict[int, int],
        pending: dict[tuple[int, int], YAFFSChunk],
    ) -> bool:
        page_size = self.config.page_size
        owner = chunk.object_id
        if chunk.header is not None:
            self._record_header(chunk, headers, sizes)
        elif not self._confirm_data(chunk, headers, sizes):
            # Only a full page can bridge a gap to the next logical page.
            if chunk.byte_count == page_size:
                key = owner, chunk.chunk_id
                if key not in pending or chunk.newer_than(pending[key]):
                    pending[key] = chunk
            return False

        # A header or the missing piece of an append may follow higher
        # numbered pages on disk. Revisit each pending page at most once.
        while pending and owner in sizes:
            key = owner, sizes[owner] // page_size + 1
            page = pending.pop(key, None)
            if page is None or not self._confirm_data(page, headers, sizes):
                break
        return True

    def _scan(self, headers: dict[int, YAFFSChunk]) -> Iterable[YAFFSChunk]:
        """Yield provisional pages but advance the end only on confirmation."""
        sizes: dict[int, int] = {}
        pending: dict[tuple[int, int], YAFFSChunk] = {}
        for offset, chunk in self._pages():
            if isinstance(chunk, _PageKind):
                # Only a later confirmed chunk can take the carve past a
                # tentative marker, even across a run of erased pages.
                if chunk is _PageKind.UNCONFIRMED or offset != self.end_offset:
                    continue
            else:
                yield chunk
                if not self._confirm_page(chunk, headers, sizes, pending):
                    # A later header may confirm a normal page, but an oversized
                    # count is only recoverable within an already known file.
                    if chunk.byte_count > self.config.page_size:
                        break
                    continue
            self.end_offset = offset + self.config.page_size + self.config.spare_size
        if not headers:
            raise InvalidInputFormat("YAFFS filesystem with no entries.")

    def _live_chunks(
        self, entry: YAFFSEntry, pages: Iterable[YAFFSChunk], /
    ) -> Iterable[YAFFSChunk]:
        raise NotImplementedError

    def _live_headers(self, headers: dict[int, YAFFSChunk]) -> Iterable[YAFFSChunk]:
        return headers.values()

    def _restore_file(self, header_chunk: YAFFSChunk, pages: list[YAFFSChunk]):
        entry = header_chunk.header
        assert entry is not None
        confirmed = (chunk for chunk in pages if chunk.offset < self.end_offset)
        live = self._live_chunks(entry, confirmed)

        # An earlier write can establish a hole even if a later write
        # replaces its bytes. Check the revisions of each page oldest first.
        latest: dict[int, YAFFSChunk] = {}
        for chunk in sorted(live, key=attrgetter("chunk_id")):
            extent = self._file_extent(chunk, header_chunk, entry.file_size)
            if extent is not None:
                entry.file_size = extent
                latest[chunk.chunk_id] = chunk
        self.data_chunks[entry.object_id] = list(latest.values())

    def parse(self, store: bool = False):  # noqa: FBT001,FBT002
        headers: dict[int, YAFFSChunk] = {}
        pages = defaultdict(list)
        for chunk in self._scan(headers):
            if store:
                pages[chunk.object_id].append(chunk)
        if not store:
            return

        entries = []
        for chunk in self._live_headers(headers):
            entry = chunk.header
            assert entry is not None
            entries.append(entry)
            if entry.object_type == YaffsObjectType.FILE:
                self._restore_file(chunk, pages[entry.object_id])
        self._build_tree(entries)

    def _build_tree(self, entries: list[YAFFSEntry]):
        # YAFFS2 normally omits the root header.
        root = YAFFS2Entry(
            object_type=YaffsObjectType.DIRECTORY, object_id=1, parent_obj_id=1
        )
        children = defaultdict(list)
        for entry in entries:
            if entry.object_id == 1:
                root = entry
            else:
                children[entry.parent_obj_id].append(entry)
        self.file_entries.create_node("1", "1", data=root)

        # A rename can move a file into a directory created after its first
        # header. Walk the final parent links starting at the root.
        pending = [1]
        while pending:
            parent = pending.pop()
            for entry in children.pop(parent, []):
                key = str(entry.object_id)
                self.file_entries.create_node(key, key, data=entry, parent=str(parent))
                if entry.object_type == YaffsObjectType.DIRECTORY:
                    pending.append(entry.object_id)
        for orphan in itertools.chain.from_iterable(children.values()):
            logger.warning("Skipping entry without a parent directory.", entry=orphan)

    def get_entry(self, object_id: int | str) -> YAFFSEntry | None:
        node = self.file_entries.get_node(str(object_id))
        return node.data if node is not None else None

    def resolve_path(self, entry: YAFFSEntry) -> Path:
        resolved_path = Path(entry.name)
        if self.file_entries.parent(str(entry.object_id)) is not None:
            parent_entry = self.file_entries[str(entry.parent_obj_id)].data
            return self.resolve_path(parent_entry).joinpath(resolved_path)
        return resolved_path

    def _write_file(self, entry: YAFFSEntry, output: io.BufferedRandom):
        page_size = self.config.page_size
        last_page_end = 0
        for chunk in self.data_chunks[entry.object_id]:
            start = chunk.file_offset(page_size)
            byte_count = min(chunk.byte_count, page_size)
            output.seek(start, io.SEEK_SET)
            output.write(self.file[chunk.offset : chunk.offset + byte_count])
            last_page_end = start + page_size

        # Regrowth after a shrink can leave a zero tail. A header alone
        # cannot justify extending the file beyond the last confirmed page.
        output.truncate(min(entry.file_size, last_page_end))

    def extract(self, fs: FileSystem):
        # A rename may put the target in a directory visited after its links.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_yaffs2.c#L1469-L1475
        hardlinks = []
        for object_id in self.file_entries.expand_tree(mode=Tree.DEPTH):
            entry = self.get_entry(object_id)
            if entry is None:
                continue
            if entry.object_type == YaffsObjectType.HARDLINK:
                hardlinks.append(entry)
            else:
                self.extract_entry(entry, fs)
        for entry in hardlinks:
            out_path = self.resolve_path(entry)
            dst_entry = self.get_entry(entry.equiv_id)
            if dst_entry is None:
                fs.record_problem(
                    ExtractionProblem(
                        path=str(out_path),
                        problem=f"Hard link target object {entry.equiv_id} is missing.",
                        resolution="Skipped.",
                    )
                )
                continue
            dst_path = self.resolve_path(dst_entry)
            fs.create_hardlink(src=dst_path, dst=out_path)

    def extract_entry(self, entry: YAFFSEntry, fs: FileSystem):
        if entry.object_type == YaffsObjectType.UNKNOWN:
            logger.warning("unknown entry type", entry=entry)
            return

        out_path = self.resolve_path(entry)

        if entry.object_type == YaffsObjectType.SPECIAL:
            if not isinstance(entry, YAFFS2Entry):
                logger.warning("non YAFFS2 special object", entry=entry)
                return

            fs.mknod(out_path, entry.st_mode, entry.st_rdev)
        elif entry.object_type == YaffsObjectType.DIRECTORY:
            fs.mkdir(out_path, exist_ok=True)
        elif entry.object_type == YaffsObjectType.FILE:
            with fs.open(out_path) as output:
                self._write_file(entry, output)
        elif entry.object_type == YaffsObjectType.SYMLINK:
            fs.create_symlink(src=Path(entry.alias), dst=out_path)


class YAFFS2Parser(YAFFSParser):
    HEADER_STRUCT = "yaffs2_obj_hdr_t"

    @staticmethod
    def _is_block_sequence(sequence: int) -> bool:
        return YAFFS2_MIN_SEQUENCE <= sequence < YAFFS2_SEQUENCE_LIMIT

    @classmethod
    def matching_configs(cls, file: File, start_offset: int) -> Iterable[YAFFSConfig]:
        endian = _image_endian(file, start_offset)
        for page_size in VALID_PAGE_SIZES:
            offset = start_offset + page_size
            prefix = file[offset : offset + 6]
            if len(prefix) < 6:
                continue
            # Two erased bytes can prefix non-ECC tags or be part of the
            # sequence itself. Check the sequence once per possible offset.
            modes = (True, False) if prefix.startswith(b"\xff\xff") else (True,)
            for ecc in modes:
                sequence = convert_int32(prefix[:4] if ecc else prefix[2:], endian)
                if not cls._is_block_sequence(sequence):
                    continue
                for spare_size in VALID_SPARE_SIZES:
                    config = YAFFSConfig(endian, page_size, spare_size, ecc=ecc)
                    if cls(file, config, start_offset).matches_geometry():
                        yield config

    def _page_chunk(
        self, page: bytes, spare: bytes, offset: int, /
    ) -> YAFFS2Chunk | _PageKind:
        # Check the physical spare before removing any prefix from the tags.
        if spare[0] == 0 and is_erased_page(page, spare[1:]):
            return _PageKind.UNCONFIRMED
        chunk = self.build_chunk(spare, offset)
        if chunk.seq_number == YAFFS2_CHECKPOINT_SEQUENCE:
            return _PageKind.METADATA
        # A block summary can span several pages, each with its own header.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_summary.c#L132-L166
        if (
            chunk.object_id == YAFFS2_SUMMARY_OBJECT
            and chunk.chunk_id != 0
            and 16 < chunk.byte_count <= self.config.page_size
        ):
            summary = _STRUCT_PARSER.parse(
                "yaffs2_summary_header_t", page, self.config.endianness
            )
            if summary.version == 1 and summary.seq_number == chunk.seq_number:
                return _PageKind.METADATA
        return chunk

    def _can_extend(self, chunk: YAFFSChunk, header: YAFFSChunk, size: int) -> bool:
        # An older page can still provide the prefix retained by a shrink.
        return chunk.newer_than(header) or (
            isinstance(header, YAFFS2Chunk)
            and header.is_shrink
            and chunk.file_offset(self.config.page_size) < size
        )

    def _confirms_gap(
        self, chunk: YAFFSChunk, header: YAFFSChunk, spare: bytes
    ) -> bool:
        if not self.config.ecc:
            return False
        if len(spare) == 16:
            # Tags alone have no ECC. Direct marks the start of a large hole
            # with a shrink header. Require the very next page in that block
            # and zero padding after any partial write.
            # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_yaffs2.c#L1078-L1084
            page_size = self.config.page_size
            return (
                isinstance(header, YAFFS2Chunk)
                and header.extra_is_shrink
                and isinstance(chunk, YAFFS2Chunk)
                and chunk.seq_number == header.seq_number
                and chunk.offset == header.offset + page_size + len(spare)
                and not any(
                    self.file[
                        chunk.offset + chunk.byte_count : chunk.offset + page_size
                    ]
                )
            )
        return len(spare) >= 28 and self._valid_tag_ecc(spare)

    @staticmethod
    def _valid_tag_ecc(spare: bytes) -> bool:
        # The ECC covers the 16 packed tag bytes in storage order. XOR the
        # indices of bytes with odd parity and their 32-bit complements.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_packedtags2.c#L117-L127
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_ecc.c#L204-L228
        columns = line = line_prime = 0
        for index, byte in enumerate(spare[:16]):
            columns ^= byte
            if byte.bit_count() & 1:
                line ^= index
                line_prime ^= index ^ 0xFFFFFFFF

        # Each mask pair partitions the columns by one bit of the column index.
        masks = (0x55, 0xAA, 0x33, 0xCC, 0x0F, 0xF0)
        col = sum(
            ((columns & mask).bit_count() & 1) << i for i, mask in enumerate(masks)
        )
        expected = col, line, line_prime
        # Direct writes the ECC in host byte order even for byte-swapped tags.
        for endian in Endian:
            ecc = _STRUCT_PARSER.parse("yaffs2_tag_ecc_t", spare[16:], endian)
            if (ecc.col_parity, ecc.line_parity, ecc.line_parity_prime) == expected:
                return True
        return False

    def build_chunk(self, spare: bytes, offset: int) -> YAFFS2Chunk:
        config = self.config
        if not config.ecc:
            spare = spare[2:]
            # Only a 16-byte little-endian layout omits the two high count
            # bytes. Let the struct parser reject other short reads.
            if config.spare_size == 16 and config.endianness is Endian.LITTLE:
                spare += b"\x00\x00"
        tags = _STRUCT_PARSER.parse("yaffs2_packed_tags_t", spare, config.endianness)
        if tags.chunk_id == 0xFFFFFFFF:
            raise InvalidInputFormat("Invalid YAFFS2 page tags.")

        # Packed headers store the parent in the chunk ID and the object type
        # in the top four bits of the object ID. Read both from the header.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_packedtags2.c#L152-L167
        extra_is_shrink = False
        if tags.chunk_id & EXTRA_HEADER_INFO_FLAG:
            extra_is_shrink = bool(tags.chunk_id & EXTRA_SHRINK_FLAG)
            tags.object_id &= ~EXTRA_OBJECT_TYPE_MASK
            tags.chunk_id = 0

        if (
            not 1 <= tags.object_id <= YAFFS2_MAX_OBJECT_ID
            or tags.chunk_id > YAFFS2_MAX_CHUNK_ID
        ):
            raise InvalidInputFormat("Invalid YAFFS2 object or chunk ID.")

        # Checkpoints use full pages numbered from one. Their object ID
        # is a hint for the next block, so it cannot identify a file.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_checkptrw.c#L290-L294
        is_checkpoint = (
            tags.seq_number == YAFFS2_CHECKPOINT_SEQUENCE
            and tags.chunk_id != 0
            and tags.byte_count == config.page_size
        )
        if not is_checkpoint and not self._is_block_sequence(tags.seq_number):
            raise InvalidInputFormat("Invalid YAFFS2 sequence number.")
        return YAFFS2Chunk(
            offset=offset,
            chunk_id=tags.chunk_id,
            seq_number=tags.seq_number,
            extra_is_shrink=extra_is_shrink,
            byte_count=tags.byte_count,
            object_id=tags.object_id,
        )

    def build_entry(self, header, chunk: YAFFSChunk) -> YAFFSEntry:
        return YAFFS2Entry(
            object_id=chunk.object_id,
            object_type=header.type,
            parent_obj_id=header.parent_obj_id,
            sum_no_longer_used=header.sum_no_longer_used,
            name=decode_name(header.name),
            chksum=header.chksum,
            st_mode=header.st_mode,
            st_uid=header.st_uid,
            st_gid=header.st_gid,
            st_atime=header.st_atime,
            st_mtime=header.st_mtime,
            st_ctime=header.st_ctime,
            equiv_id=header.equiv_id,
            alias=snull(header.alias.replace(b"\xff", b"")).decode("utf-8"),
            st_rdev=header.st_rdev,
            win_ctime=header.win_ctime,
            win_mtime=header.win_mtime,
            inband_shadowed_obj_id=header.inband_shadowed_obj_id,
            inband_is_shrink=header.inband_is_shrink,
            reserved=header.reserved,
            shadows_obj=header.shadows_obj,
            is_shrink=header.is_shrink,
            file_size=decode_file_size(header.file_size_high, header.file_size_low),
        )

    def _live_headers(self, headers: dict[int, YAFFSChunk]) -> Iterable[YAFFSChunk]:
        # During a rename the new header shadows the old destination until
        # its deletion is written. A newer use of the same ID must survive.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_yaffs2.c#L1402-L1413
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_guts.c#L3997-L4023
        shadowed: set[int] = set()
        for chunk in sorted(headers.values(), key=attrgetter("revision"), reverse=True):
            if chunk.object_id in shadowed:
                continue
            entry = chunk.header
            assert isinstance(entry, YAFFS2Entry)
            if entry.shadows_obj > 0:
                shadowed.add(entry.shadows_obj)
            yield chunk

    def _live_chunks(
        self, entry: YAFFSEntry, pages: Iterable[YAFFSChunk]
    ) -> Iterable[YAFFSChunk]:
        # Scan newest first. Data written after the last header may extend the
        # file. A header limits only older data, as does each earlier shrink.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_yaffs2.c#L1232-L1255
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_yaffs2.c#L1330-L1367
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_yaffs2.c#L1481-L1495
        live = []
        limit = None
        for chunk in sorted(pages, key=attrgetter("revision"), reverse=True):
            if chunk.header is not None:
                if chunk.header is entry or (
                    isinstance(chunk, YAFFS2Chunk) and chunk.is_shrink
                ):
                    size = chunk.header.data_size
                    limit = size if limit is None else min(limit, size)
                continue
            if limit is not None:
                start = chunk.file_offset(self.config.page_size)
                if start >= entry.file_size:
                    continue
                chunk.byte_count = min(chunk.byte_count, max(0, limit - start))
            live.append(chunk)
        return reversed(live)


class YAFFS1Parser(YAFFSParser):
    HEADER_STRUCT = "yaffs1_obj_hdr_t"

    def __init__(
        self, file: File, config: YAFFSConfig | None = None, start_offset: int = 0
    ):
        config = YAFFSConfig(
            page_size=YAFFS1_PAGE_SIZE,
            spare_size=YAFFS1_SPARE_SIZE,
            endianness=_image_endian(file, start_offset),
            ecc=False,
        )
        super().__init__(file, config, start_offset)

    @staticmethod
    def _matches_rename(
        data: list[YAFFSChunk],
        headers: dict[int, YAFFSChunk],
        pages: Iterator[YAFFSChunk | _PageKind],
    ) -> bool:
        # A YAFFS1 rename can leave data in the first block and replacement
        # headers in the next. Only a file matching an early first page can
        # confirm a deleted start beyond the normal probe.
        first_pages = {
            (page.object_id, page.byte_count) for page in data if page.chunk_id == 1
        }
        if not first_pages:
            return False
        remaining = 2 * YAFFS1_PAGES_PER_BLOCK - GEOMETRY_PROBE_PAGES
        later = itertools.islice(pages, remaining)
        for chunk in itertools.chain(headers.values(), later):
            if not isinstance(chunk, YAFFS1Chunk) or chunk.header is None:
                continue
            record = chunk.header
            if record.parent_obj_id in (0, 0xFFFFFFFF):
                continue
            size = min(record.data_size, YAFFS1_PAGE_SIZE)
            if (record.object_id, size) in first_pages:
                return True
        return False

    def _page_chunk(
        self, page: bytes, spare: bytes, offset: int
    ) -> YAFFS1Chunk | _PageKind:
        if (
            spare in (YAFFS1_RETIRED_SPARE, YAFFS1_BAD_BLOCK_SPARE)
            and page == b"\xff" * YAFFS1_PAGE_SIZE
        ):
            if spare == YAFFS1_BAD_BLOCK_SPARE:
                return _PageKind.UNCONFIRMED
            return _PageKind.METADATA
        return self.build_chunk(spare, offset)

    def build_chunk(self, spare: bytes, offset: int) -> YAFFS1Chunk | _PageKind:
        return YAFFS1Chunk.from_spare(spare, offset, self.config.endianness)

    def build_entry(self, header, chunk: YAFFSChunk) -> YAFFSEntry:
        return YAFFSEntry(
            object_type=header.type,
            object_id=chunk.object_id,
            parent_obj_id=header.parent_obj_id,
            sum_no_longer_used=header.sum_no_longer_used,
            name=decode_name(header.name),
            alias=snull(header.alias.replace(b"\xff", b"")).decode("utf-8"),
            file_size=header.file_size,
            equiv_id=header.equivalent_object_id,
        )

    def _confirms_gap(
        self, _chunk: YAFFSChunk, _header: YAFFSChunk, spare: bytes
    ) -> bool:
        # YAFFS1 XORs the one-based positions of all set bits outside the ECC.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_tagscompat.c#L28-L46
        _, tags = YAFFS1Chunk.unpack_spare(spare, self.config.endianness)
        expected = tags.ecc
        tags.ecc = 0
        bits = int.from_bytes(bytes(tags), "little")
        ecc = 0
        for i in range(64):
            if bits & (1 << i):
                ecc ^= i + 1
        return ecc == expected

    def _can_extend(self, chunk: YAFFSChunk, _header: YAFFSChunk, size: int) -> bool:
        if size or chunk.byte_count == YAFFS1_PAGE_SIZE:
            return True
        # YAFFS1 serials only order revisions of the same chunk. For a
        # partial first write to an empty file, require padding after the
        # declared data. A following archive can otherwise look like a write.
        tail = self.file[
            chunk.offset + chunk.byte_count : chunk.offset + YAFFS1_PAGE_SIZE
        ]
        return tail in (bytes(len(tail)), b"\xff" * len(tail))

    def _live_chunks(
        self, _entry: YAFFSEntry, pages: Iterable[YAFFSChunk]
    ) -> Iterable[YAFFSChunk]:
        # YAFFS1 can derive file size from all live data pages.
        # https://github.com/Aleph-One-Ltd/yaffs2/blob/7834341542148d27f5e413e0cda48f6adf980821/core/yaffs_yaffs1.c#L162-L180
        latest: dict[int, YAFFSChunk] = {}
        for chunk in pages:
            if chunk.header is not None:
                continue
            previous = latest.get(chunk.chunk_id)
            if previous is None or chunk.newer_than(previous):
                latest[chunk.chunk_id] = chunk
        return latest.values()


def is_yaffs_v1(file: File, start_offset: int) -> bool:
    endian = _image_endian(file, start_offset)
    offset = start_offset + YAFFS1_PAGE_SIZE
    try:
        chunk = YAFFS1Chunk.from_spare(
            file[offset : offset + YAFFS1_SPARE_SIZE], start_offset, endian
        )
    except (EOFError, InvalidInputFormat):
        return False
    if isinstance(chunk, _PageKind):
        # A deletion can erase the root's tags. Require live pages at
        # the fixed YAFFS1 stride before trusting a deleted first page.
        return YAFFS1Parser(file, start_offset=start_offset).matches_geometry()
    return chunk.is_initial_root


def instantiate_parser(file: File, start_offset: int = 0) -> YAFFSParser:
    if is_yaffs_v1(file, start_offset):
        return YAFFS1Parser(file, start_offset=start_offset)
    return YAFFS2Parser(file, start_offset=start_offset)


class YAFFSExtractor(Extractor):
    def extract(self, inpath: Path, outdir: Path):
        infile = File.from_path(inpath)
        parser = instantiate_parser(infile)
        parser.parse(store=True)
        fs = FileSystem(outdir)
        parser.extract(fs)
        return ExtractResult(reports=fs.problems)


class YAFFSHandler(Handler):
    NAME = "yaffs"

    PATTERNS = [
        HexString(
            "03 00 00 00 (00 | 01) 00 00 00 ff ff // YAFFS_OBJECT_TYPE_DIRECTORY in little endian"
        ),
        HexString(
            "01 00 00 00 01 00 00 00 ff ff // YAFFS_OBJECT_TYPE_FILE in little endian"
        ),
        HexString(
            "00 00 00 03 00 00 00 (00 | 01) ff ff // YAFFS_OBJECT_TYPE_DIRECTORY in big endian"
        ),
        HexString(
            "00 00 00 01 00 00 00 01 ff ff // YAFFS_OBJECT_TYPE_FILE in big endian"
        ),
    ]

    EXTRACTOR = YAFFSExtractor()

    DOC = HandlerDoc(
        name="YAFFS",
        description="YAFFS (Yet Another Flash File System) is a log-structured file system designed for NAND flash memory, storing data in fixed-size chunks with associated metadata. It supports features like wear leveling, error correction, and efficient handling of power loss scenarios.",
        handler_type=HandlerType.FILESYSTEM,
        vendor=None,
        references=[
            Reference(
                title="YAFFS Documentation",
                url="https://yaffs.net/",
            ),
            Reference(
                title="YAFFS Wikipedia",
                url="https://en.wikipedia.org/wiki/YAFFS",
            ),
        ],
        limitations=[
            "After a sparse write beyond a partially filled page, unblob fills "
            "the unused tail of that page with zeros. YAFFS Direct may return "
            "erased bytes (`0xff`) there instead.",
            "unblob may merge adjacent YAFFS2 images with the same layout, or "
            "adjacent YAFFS1 images when the second starts with a deleted page. "
            "Files from either image may be missing from the output.",
        ],
    )

    def calculate_chunk(self, file: File, start_offset: int) -> ValidChunk | None:
        parser = instantiate_parser(file, start_offset)
        parser.parse()
        # Complete erased pages are already counted. Only include a partial
        # final page if it is entirely erased: another file can start with 0xff.
        end = parser.end_offset
        tail = file[end : end + parser.config.page_size + parser.config.spare_size]
        if tail == b"\xff" * len(tail):
            end += len(tail)
        return ValidChunk(start_offset=start_offset, end_offset=end)
