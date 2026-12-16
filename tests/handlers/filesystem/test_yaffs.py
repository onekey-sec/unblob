import gzip
import io
import struct
import tarfile
from itertools import permutations

import pytest

from unblob.file_utils import Endian, File, FileSystem, InvalidInputFormat, StructParser
from unblob.finder import search_chunks
from unblob.handlers.archive.tar import TarUstarHandler
from unblob.handlers.compression.gzip import GZIPHandler
from unblob.handlers.filesystem.yaffs import (
    C_DEFINITIONS,
    VALID_PAGE_SIZES,
    VALID_SPARE_SIZES,
    YAFFS1Parser,
    YAFFS2Parser,
    YAFFSConfig,
    YAFFSExtractor,
    YAFFSHandler,
    YaffsObjectType,
    YAFFSParser,
    instantiate_parser,
    iterate_over_file,
)
from unblob.report import ExtractionProblem
from unblob.testing import find_chunks

STRUCTS = StructParser(C_DEFINITIONS)
DEFAULT_CONFIG = YAFFSConfig(Endian.LITTLE, page_size=2048, spare_size=64, ecc=False)
# Check the shared name and file size offsets independently of the C definitions.
RAW_FILE_HEADER = (bytes.fromhex("01000000 01000000 ffff") + b"file").ljust(
    292, b"\0"
) + struct.pack("<I", 5)
# In UTF-32, each station name plus its newline resembles a 16-byte YAFFS2 tag.
STATIONS = "東京駅\n大阪駅\n" * 128


def tagged_page(
    data: bytes,
    object_id: int,
    config: YAFFSConfig = DEFAULT_CONFIG,
    *,
    chunk_id: int = 0,
    seq: int = 0x1000,
    byte_count: int | None = None,
) -> bytes:
    tags = struct.pack(
        config.endianness.value + "IIII",
        seq,
        object_id,
        chunk_id,
        len(data) if byte_count is None else byte_count,
    )
    if not config.ecc:
        tags = b"\xff\xff" + tags
    spare = tags[: config.spare_size].ljust(config.spare_size, b"\xff")
    return data.ljust(config.page_size, b"\x00") + spare


def header_page(
    object_id: int,
    name: bytes,
    config: YAFFSConfig = DEFAULT_CONFIG,
    *,
    parent: int = 1,
    kind: int = YaffsObjectType.FILE,
    size: int = 0,
    equiv_id: int = 0,
    shadows: int = 0,
    packed: bool = False,
    seq: int = 0x1000,
    shrink: bool = False,
) -> bytes:
    cs = (
        STRUCTS.cparser_le if config.endianness is Endian.LITTLE else STRUCTS.cparser_be
    )
    header = cs.yaffs2_obj_hdr_t(
        type=kind,
        parent_obj_id=parent,
        sum_no_longer_used=0xFFFF,
        name=name,
        file_size_low=size & 0xFFFFFFFF,
        file_size_high=size >> 32,
        equiv_id=equiv_id,
        shadows_obj=shadows,
        # Exercise the packed shrink flag independently of the header field.
        is_shrink=shrink and not packed,
    )
    if packed:
        return tagged_page(
            bytes(header),
            (kind << 28) | object_id,
            config,
            chunk_id=0x80000000 | (shrink << 30) | ((shadows > 0) << 29) | parent,
            byte_count=size,
            seq=seq,
        )
    return tagged_page(bytes(header), object_id, config, byte_count=0xFFFFFFFF, seq=seq)


@pytest.mark.parametrize(
    "page_size, spare_size",
    [(2048, 0), (0, 16), (2048, -1), (-1, 16), (2048, 14), (2048, 15)],
)
def test_invalid_explicit_geometry(page_size, spare_size):
    config = YAFFSConfig(Endian.LITTLE, page_size, spare_size, ecc=False)
    with File.from_bytes(b"\xff" * 2064) as file, pytest.raises(InvalidInputFormat):
        # Inspect only the first iteration. A zero-byte spare used to match
        # indefinitely, even beyond the end of the input.
        next(iter(iterate_over_file(file, config)))


@pytest.mark.parametrize("length", [14, 15])
def test_yaffs2_truncated_spare_does_not_zero_fill_the_count(length):
    config = YAFFSConfig(Endian.LITTLE, 512, 16, ecc=False)
    parser = YAFFS2Parser(File.from_bytes(b"\xff" * config.page_size), config)
    spare = b"\xff\xff" + struct.pack("<IIII", 0x1000, 5, 1, config.page_size)
    with pytest.raises(EOFError):
        parser.build_chunk(spare[:length], 0)


@pytest.mark.parametrize("byte_count", [511, 512, 513])
def test_file_chunk_byte_count_bounded_to_page_size(byte_count, tmp_path):
    config = YAFFSConfig(Endian.LITTLE, 512, 16, ecc=False)
    page = b"A" * config.page_size
    image = header_page(5, b"f", config, size=min(byte_count, len(page)))
    image += tagged_page(page, 5, config, chunk_id=1, byte_count=byte_count)
    with File.from_bytes(image) as file:
        parser = YAFFS2Parser(file, config)
        parser.parse(store=True)
        parser.extract(FileSystem(tmp_path))
    assert (tmp_path / "f").read_bytes() == page[:byte_count]


def test_first_chunk_data_offset_not_negative(tmp_path):
    # A data page at offset zero must never read from the end of the image.
    payload = b"A" * 16
    image = tagged_page(payload, 5, chunk_id=1) + header_page(
        5, b"f", size=len(payload)
    )
    parser = YAFFS2Parser(File.from_bytes(image), DEFAULT_CONFIG)
    parser.parse(store=True)

    assert parser.data_chunks[5][0].offset == 0
    parser.extract(FileSystem(tmp_path))
    assert (tmp_path / "f").read_bytes() == payload


def yaffs2_image() -> bytes:
    """Build a two chunk YAFFS2 image with an auto-detectable 2048/64 layout."""
    page_size = 2048
    spare_size = 64

    def page(object_type: YaffsObjectType, parent: int, name: bytes) -> bytes:
        data = bytearray(page_size)
        struct.pack_into("<I", data, 0, int(object_type))  # type
        struct.pack_into("<I", data, 4, parent)  # parent_obj_id
        struct.pack_into("<H", data, 8, 0xFFFF)  # sum_no_longer_used
        data[10 : 10 + len(name)] = name  # name[256]
        return bytes(data)

    def spare(object_id: int) -> bytes:
        data = bytearray(spare_size)
        data[0:2] = b"\xff\xff"  # non-ecc layout prefix
        struct.pack_into("<IIII", data, 2, 0x1000, object_id, 0, 0)
        return bytes(data)

    return (
        page(YaffsObjectType.DIRECTORY, parent=1, name=b"dir")
        + spare(object_id=2)
        + page(YaffsObjectType.FILE, parent=2, name=b"f")
        + spare(object_id=3)
    )


def yaffs1_image() -> bytes:
    """Build a single chunk little-endian YAFFS1 image (512 byte page, 16 byte spare)."""
    page = bytearray(512)
    struct.pack_into("<I", page, 0, int(YaffsObjectType.DIRECTORY))  # type
    struct.pack_into("<I", page, 4, 1)  # parent_obj_id
    struct.pack_into("<H", page, 8, 0xFFFF)  # sum_no_longer_used
    page[10:13] = b"dir"  # name[258]

    spare = bytearray(b"\xff" * 16)
    spare[0:4] = b"\x00" * 4  # tag_b0..tag_b3: chunk_id 0, serial 0
    spare[6:8] = b"\x01\x00"  # tag_b4, tag_b5: object_id 1
    # On 512-byte pages the two upper byte-count bits stay erased.
    spare[11:13] = b"\x00\xc0"  # tag_b6, tag_b7

    return bytes(page) + bytes(spare)


@pytest.mark.parametrize(
    "image",
    [
        pytest.param(yaffs1_image(), id="yaffs1"),
        pytest.param(yaffs2_image(), id="yaffs2"),
    ],
)
@pytest.mark.parametrize("prefix_len", [0, 1024])
def test_chunk_found_at_non_zero_offset(image: bytes, prefix_len: int):
    # The parser used to read the object type and the spare area signature from
    # absolute file offsets, so an image that does not start at offset 0 was
    # either misdetected or rejected outright.
    with File.from_bytes(b"\x00" * prefix_len + image) as file:
        chunk = YAFFSHandler().calculate_chunk(file, prefix_len)

    assert chunk is not None
    assert chunk.start_offset == prefix_len
    assert chunk.end_offset == prefix_len + len(image)


@pytest.mark.parametrize(
    "parser_type, image",
    [
        pytest.param(YAFFS1Parser, yaffs1_image(), id="yaffs1"),
        pytest.param(YAFFS2Parser, yaffs2_image(), id="yaffs2"),
    ],
)
def test_parser_uses_start_offset_after_seek(parser_type, image):
    # The prefix encodes a directory in the opposite byte order.
    prefix = b"\x00\x00\x00\x03"
    with File.from_bytes(prefix + image) as file:
        parser = parser_type(file, start_offset=len(prefix))
        file.seek(0, io.SEEK_SET)
        parser.parse()
        assert parser.end_offset == len(prefix) + len(image)


def extract_image(image: bytes, tmp_path):
    source = tmp_path / "image"
    source.write_bytes(image)
    result = YAFFSExtractor().extract(source, tmp_path)
    assert not result.reports


def tar_archive(*contents: bytes) -> bytes:
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for i, data in enumerate(contents):
            entry = tarfile.TarInfo(f"apple{i}.txt")
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    return archive.getvalue()


def check_following_archive(
    task_result, image, handler, archive, *, prefix=b"prefix", trailer=b""
):
    data = prefix + image + trailer + archive
    with File.from_bytes(data) as file:
        chunks = search_chunks(file, len(data), (YAFFSHandler, handler), task_result)

    end = len(prefix) + len(image)
    assert [(c.handler.NAME, c.start_offset, c.end_offset) for c in chunks] == [
        ("yaffs", len(prefix), end),
        (handler.NAME, end + len(trailer), len(data)),
    ]
    assert not task_result.reports
    return data[chunks[0].start_offset : chunks[0].end_offset]


def yaffs1_header(
    name: bytes, size: int, *, serial: int = 0, owner: int = 2, parent: int = 1
) -> bytes:
    header = STRUCTS.cparser_le.yaffs1_obj_hdr_t(
        type=YaffsObjectType.FILE,
        parent_obj_id=parent,
        sum_no_longer_used=0xFFFF,
        name=name,
        file_size=size,
    )
    tags = struct.pack("<I", 0xFFC00000 | (serial << 20))
    return (
        bytes(header).ljust(512, b"\0")
        + tags
        + struct.pack("<HH", 0xFFFF, owner)
        + bytes.fromhex("ffffff 00c0 ffffff")
    )


def yaffs1_data_spare(
    size: int, *, owner: int = 2, serial: int = 0, chunk_id: int = 1
) -> bytes:
    # Little-endian chunk, followed by status, object ID and ECC fields.
    return struct.pack(
        "<IHH", chunk_id | (serial << 20) | (size << 22), 0xFFFF, owner
    ) + bytes.fromhex("ffffff 00c0 ffffff")


YAFFS1_ROOT = struct.pack("<IIH", YaffsObjectType.DIRECTORY, 1, 0xFFFF).ljust(
    512, b"\x00"
) + bytes.fromhex("0000c0ff ffff 0100 ffffff 00c0 ffffff")
YAFFS1_DELETED_ROOT = YAFFS1_ROOT[:512] + bytes.fromhex(
    "ffffffff 00ff ffff ffffff ffff ffffff"
)


@pytest.mark.parametrize(
    "endian, prefix, spare",
    [
        (Endian.LITTLE, b"\x00\x00\x00\x03", "0000c0ff ffff 0100 ffffff 00c0 ffffff"),
        (Endian.BIG, b"\x03\x00\x00\x00", "000003ff ffff 0000 ffffff 403f ffffff"),
    ],
    ids=["little-endian", "big-endian"],
)
@pytest.mark.parametrize(
    "handler, archive",
    [
        pytest.param(TarUstarHandler, tar_archive(b"", b""), id="tar-headers"),
        pytest.param(
            TarUstarHandler, tar_archive(b"\xff\xff\x00\x00" * 512), id="tar-zero-id"
        ),
        # The first member falls at the spare offset. These texts have plausible
        # count fields in little and big endian respectively.
        pytest.param(
            TarUstarHandler, tar_archive("English: café".encode()), id="tar-utf8"
        ),
        pytest.param(
            TarUstarHandler,
            tar_archive(b"The quick brown fox jumps over the lazy dog."),
            id="tar-ascii",
        ),
        pytest.param(
            GZIPHandler,
            gzip.compress(b"hello" * 1000, compresslevel=0, mtime=0),
            id="gzip",
        ),
        pytest.param(
            GZIPHandler,
            gzip.compress(bytes(1024), compresslevel=0, mtime=0),
            id="zero-spare",
        ),
        pytest.param(
            GZIPHandler,
            gzip.compress(b"\xff" * 1024, compresslevel=0, mtime=0),
            id="erased-spare",
        ),
    ],
)
def test_embedded_yaffs1_preserves_next_archive(
    endian, prefix, spare, handler, archive, task_result
):
    # The prefix encodes a directory in the opposite byte order. The spare
    # identifies the root object (object 1, chunk 0, serial 0).
    root = struct.pack(endian.value + "IIH", YaffsObjectType.DIRECTORY, 1, 0xFFFF)
    image = root.ljust(512, b"\x00") + bytes.fromhex(spare)
    check_following_archive(task_result, image, handler, archive, prefix=prefix)


@pytest.mark.parametrize("status", [0, 0x01, 0x80])
def test_yaffs1_deleted_start_needs_live_pages(status, task_result, tmp_path):
    # A deletion clears page_status and can leave every other spare byte erased.
    deleted = YAFFS1_ROOT[:512] + b"\xff" * 4 + bytes([status]) + b"\xff" * 11
    header = RAW_FILE_HEADER.ljust(512, b"\0") + bytes.fromhex(
        "0000c0ff ffff 0200 ffffff 00c0 ffffff"
    )
    data = b"hello".ljust(512, b"\x00") + yaffs1_data_spare(5)
    assert find_chunks(YAFFSHandler, deleted + header) == []
    image = deleted * 2 + header + data
    carved = check_following_archive(
        task_result, image, GZIPHandler, gzip.compress(b"archive")
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / "file").read_bytes() == b"hello"


@pytest.mark.parametrize(
    "reverse", [False, True], ids=["old-data-first", "live-data-first"]
)
@pytest.mark.parametrize("block", [False, True], ids=["same-block", "next-block"])
def test_yaffs1_rename_preserves_early_data(block, reverse, task_result, tmp_path):
    # Renaming over another file can leave both data pages in the first
    # block, with the deletion and replacement headers in the next block.
    old = b"old".ljust(512, b"\0") + yaffs1_data_spare(3, owner=257)
    live = b"hello".ljust(512, b"\0") + yaffs1_data_spare(5, owner=259)
    image = YAFFS1_DELETED_ROOT + (live + old if reverse else old + live)
    if block:
        image = image.ljust(32 * 528, b"\xff")
    image += yaffs1_header(b"deleted", 0, owner=257, parent=4)
    image += yaffs1_header(b"beta", 5, owner=259)
    carved = check_following_archive(
        task_result, image, GZIPHandler, gzip.compress(b"next")
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / "beta").read_bytes() == b"hello"
    assert not (tmp_path / "deleted").exists()


@pytest.mark.parametrize(
    "index, owner, size, parent, chunk_id",
    [
        pytest.param(32, 258, 5, 1, 1, id="wrong-owner"),
        pytest.param(32, 257, 6, 1, 1, id="wrong-length"),
        pytest.param(32, 257, 5, 0, 1, id="invalid-parent"),
        pytest.param(32, 257, 5, 1, 2, id="not-first-data-page"),
        pytest.param(64, 257, 5, 1, 1, id="outside-probe"),
    ],
)
def test_yaffs1_deleted_start_rejects_unconfirmed_late_header(
    index, owner, size, parent, chunk_id
):
    data = b"hello".ljust(512, b"\0") + yaffs1_data_spare(
        5, owner=257, chunk_id=chunk_id
    )
    image = (YAFFS1_DELETED_ROOT + data).ljust(index * 528, b"\xff")
    image += yaffs1_header(b"beta", size, owner=owner, parent=parent)
    assert find_chunks(YAFFSHandler, image) == []


@pytest.mark.parametrize(
    "pages, matching_data",
    [
        pytest.param(1, False, id="deleted-page"),
        pytest.param(3, True, id="stale-data"),
        pytest.param(14, True, id="root-and-child-in-probe"),
        pytest.param(15, True, id="root-at-end-of-probe"),
        pytest.param(16, True, id="root-after-probe"),
        pytest.param(32, False, id="erased-block"),
        pytest.param(32, True, id="same-id-next-block"),
    ],
)
def test_yaffs1_deleted_start_does_not_absorb_later_image(
    pages, matching_data, task_result, tmp_path
):
    prefix = YAFFS1_DELETED_ROOT
    if matching_data:
        # The first revision would win if both images were scanned together.
        prefix += b"stale".ljust(512, b"\0") + yaffs1_data_spare(5)
    prefix = prefix.ljust(pages * 528, b"\xff")
    image = YAFFS1_ROOT + yaffs1_header(b"other", 5)
    image += b"hello".ljust(512, b"\0") + yaffs1_data_spare(5)
    carved = check_following_archive(
        task_result, image, GZIPHandler, gzip.compress(b"next"), prefix=prefix
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / "other").read_bytes() == b"hello"


@pytest.mark.parametrize(
    "root, padded_size",
    [
        pytest.param(YAFFS1_ROOT, 0, id="back-to-back"),
        pytest.param(YAFFS1_DELETED_ROOT, 32 * 528, id="deleted-start-erased-tail"),
    ],
)
def test_adjacent_yaffs1_images_keep_separate_files(root, padded_size, tmp_path):
    # Both images reuse the same object and chunk IDs. A merged scan loses
    # the second file even though each image is complete on its own.
    first = root + yaffs1_header(b"first", 3)
    first += b"one".ljust(512, b"\0") + yaffs1_data_spare(3)
    first = first.ljust(padded_size, b"\xff")
    second = YAFFS1_ROOT + yaffs1_header(b"second", 3)
    second += b"two".ljust(512, b"\0") + yaffs1_data_spare(3)

    prefix = b"prefix"
    data = prefix + first + second
    boundary = len(prefix) + len(first)
    chunks = find_chunks(YAFFSHandler, data)
    assert chunks == [(len(prefix), boundary), (boundary, len(data))]
    for (start, end), name, contents in (
        (chunks[0], "first", b"one"),
        (chunks[1], "second", b"two"),
    ):
        out = tmp_path / name
        out.mkdir()
        extract_image(data[start:end], out)
        assert (out / name).read_bytes() == contents


@pytest.mark.parametrize(
    "index, header_first",
    [
        pytest.param(8, True, id="root-after-rename"),
        pytest.param(8, False, id="root-before-rename"),
        pytest.param(32, False, id="root-in-next-block"),
    ],
)
def test_yaffs1_root_serial_wrap_preserves_early_data(
    index, header_first, task_result, tmp_path
):
    # Direct can write a parentless root with serial zero after three renames.
    # Its file data still belongs to the same image.
    root = struct.pack("<IIH", YaffsObjectType.DIRECTORY, 0, 0xFFFF).ljust(
        512, b"\0"
    ) + bytes.fromhex("00000000 ffff 0100 ffffff 78c1 ffffff")
    header = yaffs1_header(b"f3", 6, owner=257, serial=1)
    image = YAFFS1_DELETED_ROOT + b"first\n".ljust(512, b"\0")
    image += yaffs1_data_spare(6, owner=257, serial=1)
    image = image.ljust(index * 528, b"\xff")
    image += header + root if header_first else root + header
    carved = check_following_archive(
        task_result, image, GZIPHandler, gzip.compress(b"next")
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / "f3").read_bytes() == b"first\n"


@pytest.mark.parametrize("status", [0x01, 0x80])
def test_yaffs1_damaged_deletion_needs_later_data(status, task_result, tmp_path):
    # One set bit remains in a cleared status byte. The obsolete header
    # survives in the data area, but must not appear in the extracted tree.
    spare = b"\xff" * 4 + bytes([status]) + b"\xff" * 11
    deleted = yaffs1_header(b"obsolete", 0)[:512] + spare
    image = (
        YAFFS1_ROOT
        + deleted
        + yaffs1_header(b"live", 5, owner=3)
        + b"hello".ljust(512, b"\x00")
        + yaffs1_data_spare(5, owner=3)
    )
    carved = check_following_archive(
        task_result,
        image,
        TarUstarHandler,
        tar_archive(b"next"),
        trailer=deleted + b"\xff" * 528,
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / "live").read_bytes() == b"hello"
    assert not (tmp_path / "obsolete").exists()


@pytest.mark.parametrize(
    "spare",
    [
        pytest.param("ffffffff 03ff ffff ffffff ffff ffffff", id="two-bits"),
        pytest.param("ffffffff 01ff ffff ffffff ffff fffffe", id="non-erased-spare"),
        pytest.param("ffffffff ff00 ffff ffffff ffff ffffff", id="marker-with-data"),
    ],
)
def test_yaffs1_invalid_marker_stops_before_later_data(spare):
    image = YAFFS1_ROOT + yaffs1_header(b"file", 5)
    invalid = YAFFS1_ROOT[:512] + bytes.fromhex(spare)
    data = b"hello".ljust(512, b"\x00") + yaffs1_data_spare(5)
    assert find_chunks(YAFFSHandler, image + invalid + data) == [(0, len(image))]


@pytest.mark.parametrize("version", [1, 2])
@pytest.mark.parametrize(
    "name",
    ["p" * 150, "p" * 127 + "éabc", "p" * 251 + "é"],
    ids=["long", "utf8-across-128", "utf8-across-252"],
)
def test_yaffs_long_name_preserves_following_file(version, name, tmp_path, task_result):
    if version == 1:
        image = YAFFS1_ROOT + yaffs1_header(name.encode(), 0)
        image += yaffs1_header(b"last", 0, owner=3)
    else:
        image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        image += header_page(258, name.encode()) + header_page(259, b"last")
    carved = check_following_archive(
        task_result, image, GZIPHandler, gzip.compress(b"archive")
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / name).is_file()
    assert (tmp_path / "last").is_file()


@pytest.mark.parametrize(
    "invalid_spare",
    [
        pytest.param("02004080 ffff 0200 ffffff 00c0 ffffff", id="oversized"),
        pytest.param("02000080 71ff 0200 ffffff 00c0 ffffff", id="page-status"),
        pytest.param("02000080 ff75 0200 ffffff 00c0 ffffff", id="block-status"),
        pytest.param("0000c0ff ffff 0000 ffffff 00c0 ffffff", id="zero-id"),
        pytest.param("ffffffff ff59 ffff ffffff ffff ffffff", id="marker-with-data"),
    ],
)
def test_yaffs1_counts_full_deleted_and_erased_pages(invalid_spare):
    # Live status markers tolerate one cleared bit.
    full = bytes(512) + bytes.fromhex("01000080 fefd 0200 ffffff 00c0 ffffff")
    # Deleted pages need neither a live object ID nor a usable byte count.
    deleted = bytes(512) + bytes.fromhex("ffffffff 00ff 0000 ffffff 00ff ffffff")
    image = YAFFS1_ROOT + yaffs1_header(b"full", 1024) + full + deleted + b"\xff" * 528
    # A valid header body leaves only the spare to disqualify the page.
    trailer = YAFFS1_ROOT[:512] + bytes.fromhex(invalid_spare)
    assert find_chunks(YAFFSHandler, image + trailer) == [(0, len(image))]


def test_yaffs1_retired_block_preserves_later_files(tmp_path):
    # The first two pages in a retired block have block_status 'Y'.
    marker = b"\xff" * 512 + bytes.fromhex("ffffffff ff59 ffff ffffff ffff ffffff")
    block_size = 32 * 528
    data = b"hello".ljust(512, b"\x00") + yaffs1_data_spare(5)
    image = (
        YAFFS1_ROOT.ljust(block_size, b"\xff")
        + (marker * 2).ljust(block_size, b"\xff")
        + yaffs1_header(b"later", 5)
        + data
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "later").read_bytes() == b"hello"


@pytest.mark.parametrize(
    "config",
    [
        pytest.param(YAFFSConfig(Endian.LITTLE, 512, 16, ecc=False), id="yaffs1"),
        pytest.param(YAFFSConfig(Endian.LITTLE, 2048, 64, ecc=True), id="yaffs2"),
        pytest.param(DEFAULT_CONFIG, id="yaffs2-shifted-tags"),
    ],
)
@pytest.mark.parametrize(
    "marked", [(0,), (1,), (0, 1)], ids=["first", "second", "both"]
)
def test_bad_block_marker_between_file_pages(config, marked, task_result, tmp_path):
    first = b"A" * config.page_size
    contents = first + b"end"
    stride = config.page_size + config.spare_size
    if config.page_size == 512:
        block_size = 32 * stride
        marker_offset = 5
        image = YAFFS1_ROOT + yaffs1_header(b"file", len(contents))
        image += first + yaffs1_data_spare(len(first))
        last = b"end".ljust(512, b"\x00") + yaffs1_data_spare(3, chunk_id=2)
    else:
        block_size = 64 * stride
        marker_offset = 0
        image = header_page(257, b"file", config, size=len(contents))
        image += tagged_page(first, 257, config, chunk_id=1)
        last = tagged_page(b"end", 257, config, chunk_id=2)

    block = bytearray(b"\xff" * block_size)
    for index in marked:
        block[index * stride + config.page_size + marker_offset] = 0
    image = image.ljust(block_size, b"\xff") + block + last
    # A marker at the end, followed only by erased pages, proves nothing.
    carved = check_following_archive(
        task_result,
        image,
        GZIPHandler,
        gzip.compress(b"next"),
        trailer=bytes(block[marked[0] * stride :]),
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / "file").read_bytes() == contents


@pytest.mark.parametrize("owner", [2, 3], ids=["empty-file", "unknown-file"])
def test_yaffs1_data_needs_a_file_extent(owner, task_result):
    image = YAFFS1_ROOT + yaffs1_header(b"empty", 0)
    # The first TAR member starts exactly where a YAFFS1 spare would be.
    archive = tar_archive(yaffs1_data_spare(5, owner=owner))
    check_following_archive(task_result, image, TarUstarHandler, archive)


@pytest.mark.parametrize("serial", range(4))
@pytest.mark.parametrize("reverse", [True, False])
def test_yaffs1_rewritten_chunk_uses_successor(serial, reverse, tmp_path):
    first = b"first".ljust(512, b"\x00") + yaffs1_data_spare(5, serial=serial)
    last = b"later".ljust(512, b"\x00") + yaffs1_data_spare(5, serial=(serial + 1) % 4)
    image = (
        YAFFS1_ROOT
        + yaffs1_header(b"file", 5)
        + (last + first if reverse else first + last)
    )
    extract_image(image, tmp_path)
    assert (tmp_path / "file").read_bytes() == b"later"


@pytest.mark.parametrize(
    "size, contents",
    [
        (0, b"hello"),
        (3, b"hello"),
        (0, b"a" * 512),
        (0, b"a" * 512 + b"hello"),
        (512, b"a" * 512 + b"hello"),
    ],
    ids=["first-partial", "rewrite", "first-full", "two-pages", "append"],
)
@pytest.mark.parametrize("following_header", [True, False])
def test_yaffs1_live_data_extends_stale_header(
    size, contents, following_header, tmp_path
):
    image = YAFFS1_ROOT + yaffs1_header(b"file", size)
    for start in range(0, len(contents), 512):
        page = contents[start : start + 512]
        # A rewritten page can contain old bytes after its live data.
        image += page.ljust(512, b"x" if size else b"\x00")
        image += yaffs1_data_spare(len(page), chunk_id=start // 512 + 1)
    if following_header:
        image += yaffs1_header(b"other", 0, owner=3)
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "file").read_bytes() == contents


@pytest.mark.parametrize("serial", range(4))
@pytest.mark.parametrize("reverse", [True, False])
def test_yaffs1_rewritten_header_uses_successor(serial, reverse, tmp_path):
    old = yaffs1_header(b"old", 0, serial=serial)
    new = yaffs1_header(b"file", 5, serial=(serial + 1) % 4)
    data = b"hello".ljust(512, b"\x00") + yaffs1_data_spare(5)
    image = YAFFS1_ROOT + (new + old if reverse else old + new) + data
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "file").read_bytes() == b"hello"
    assert not (tmp_path / "old").exists()


def test_yaffs2_page_with_partial_yaffs1_signature():
    config = YAFFSConfig(Endian.LITTLE, 2048, 16, ecc=True)
    image = bytearray(header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY))
    # Object 1, chunk 0, serial 0, but the upper count bits are not erased.
    image[512:528] = bytes.fromhex("0000c0ff ffff 0100 ffffff 0000 ffffff")
    image += header_page(258, b"child", config, parent=257)
    assert find_chunks(YAFFSHandler, bytes(image)) == [(0, len(image))]


@pytest.mark.parametrize("endian", list(Endian))
def test_yaffs2_root_without_parent_at_image_start(endian, task_result):
    config = YAFFSConfig(endian, 2048, 28, ecc=True)
    image = header_page(
        1,
        b"",
        config,
        parent=0,
        kind=YaffsObjectType.DIRECTORY,
        packed=True,
        seq=0x1001,
    ) + header_page(258, b"empty", config, packed=True, seq=0x1001)
    check_following_archive(
        task_result, image, GZIPHandler, gzip.compress(b"archive", mtime=0)
    )


def test_yaffs2_sequence_can_start_with_erased_bytes():
    # The first two bytes of a little-endian sequence can look like
    # the two-byte prefix of a non-ECC spare.
    config = YAFFSConfig(Endian.LITTLE, 2048, 28, ecc=True)
    image = header_page(
        257, b"dir", config, kind=YaffsObjectType.DIRECTORY, seq=0x1FFFF
    )
    image += header_page(258, b"empty", config, parent=257, seq=0x1FFFF)
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]


def test_yaffs2_single_file_confirms_layout(task_result, tmp_path):
    image = tagged_page(RAW_FILE_HEADER, 257, byte_count=0xFFFFFFFF)
    image += tagged_page(b"hello", 257, chunk_id=1)
    carved = check_following_archive(
        task_result, image, GZIPHandler, gzip.compress(b"archive")
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / "file").read_bytes() == b"hello"


@pytest.mark.parametrize(
    "size, data",
    [
        pytest.param(0, b"", id="header-only"),
        pytest.param(5, tagged_page(b"hello", 258, chunk_id=1), id="different-owner"),
        pytest.param(6, tagged_page(b"short", 257, chunk_id=1), id="short-first-page"),
        pytest.param(
            4096, tagged_page(bytes(2048), 257, chunk_id=2), id="missing-first-page"
        ),
    ],
)
def test_yaffs2_single_file_needs_matching_first_page(size, data):
    image = header_page(257, b"file", size=size) + data
    assert find_chunks(YAFFSHandler, image) == []


@pytest.mark.parametrize("later_file", [False, True], ids=["last", "followed"])
@pytest.mark.parametrize(
    "version, corrupt_byte",
    [
        pytest.param(1, None, id="yaffs1"),
        pytest.param(1, 11, id="yaffs1-bad-ecc"),
        pytest.param(2, None, id="yaffs2"),
        pytest.param(2, 16, id="yaffs2-bad-column"),
        pytest.param(2, 20, id="yaffs2-bad-line"),
        pytest.param(2, 24, id="yaffs2-bad-line-complement"),
    ],
)
def test_sparse_write_before_close(
    version, later_file, corrupt_byte, task_result, tmp_path
):
    # YAFFS Direct spares after truncating to five bytes, writing "end" at
    # 8 * page_size + 3 and calling fdatasync without closing the file.
    if version == 1:
        page_size = 512
        image = (
            YAFFS1_ROOT
            + yaffs1_header(b"file", 5, owner=259)
            + b"aaaaa".ljust(page_size, b"\0")
            + yaffs1_data_spare(5, owner=259)
        )
        spare = bytes.fromhex("09009001 ffff 0301 ffffff 10c1 ffffff")
        later = yaffs1_header(b"other", 0, owner=260)
    else:
        config = YAFFSConfig(Endian.LITTLE, 2048, 64, ecc=True)
        page_size = config.page_size
        image = (
            header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY)
            + header_page(259, b"file", config, size=5, packed=True, shrink=True)
            + tagged_page(b"aaaaa", 259, config, chunk_id=1)
        )
        spare = bytes.fromhex(
            "01100000 03010000 09000000 06000000 26000000 04000000 fbffffff"
        ).ljust(config.spare_size, b"\xff")
        later = header_page(260, b"other", config)

    if corrupt_byte is not None:
        spare = bytearray(spare)
        spare[corrupt_byte] ^= 4
    write = b"\0\0\0end".ljust(page_size, b"\0") + spare
    trailer = b""
    if later_file:
        image += write + later
    elif corrupt_byte is None:
        image += write
    else:
        trailer = write
    carved = check_following_archive(
        task_result, image, GZIPHandler, gzip.compress(b"next"), trailer=trailer
    )
    extract_image(carved, tmp_path)
    expected = b"aaaaa"
    if corrupt_byte is None:
        expected = expected.ljust(8 * page_size + 3, b"\0") + b"end"
    assert (tmp_path / "file").read_bytes() == expected
    if later_file:
        assert (tmp_path / "other").is_file()


@pytest.mark.parametrize(
    "case", ["hole", "no-marker", "other-block", "interleaved", "tar"]
)
def test_yaffs2_sparse_write_without_tag_ecc(case, tmp_path, task_result):
    # With only the packed tags, Direct's hole marker immediately precedes
    # the write in the same block. A matching object ID alone is insufficient.
    config = YAFFSConfig(Endian.LITTLE, 2048, 16, ecc=True)
    image = (
        header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY)
        + header_page(259, b"file", config, parent=257, size=5)
        + tagged_page(b"abcda", 259, config, chunk_id=1)
        + header_page(
            259,
            b"file",
            config,
            parent=257,
            size=5,
            packed=True,
            shrink=case != "no-marker",
        )
    )
    if case == "interleaved":
        image += header_page(260, b"other", config)
    write = tagged_page(
        b"\0\0\0end",
        259,
        config,
        chunk_id=9,
        seq=0x1001 if case == "other-block" else 0x1000,
    )
    expected = b"abcda"
    if case == "hole":
        image += write
        expected = expected.ljust(8 * config.page_size + 3, b"\0") + b"end"
    # The TAR member places the same tag at the next spare offset.
    archive = tar_archive(bytes(1536) + write[-16:] if case == "tar" else b"next")
    carved = check_following_archive(
        task_result,
        image,
        TarUstarHandler,
        archive,
        trailer=b"" if case in ("hole", "tar") else write,
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == expected


@pytest.mark.parametrize("latest", [b"XYZ", b"endXYZ"], ids=["rewrite", "append"])
def test_yaffs2_sparse_write_keeps_extent_after_second_sync(latest, tmp_path):
    # Only the first write follows the hole marker. The second supplies the
    # live bytes, even though it cannot establish the hole on its own.
    config = YAFFSConfig(Endian.LITTLE, 2048, 16, ecc=True)
    image = (
        header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY)
        + header_page(259, b"file", config, parent=257, packed=True, shrink=True)
        + tagged_page(b"\0\0\0end", 259, config, chunk_id=9)
        + tagged_page(b"\0\0\0" + latest, 259, config, chunk_id=9)
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == bytes(
        8 * config.page_size + 3
    ) + latest


@pytest.mark.parametrize(
    "header_sequence", [0x1000, 0x1002], ids=["new-data", "stale-data"]
)
def test_yaffs2_sparse_write_respects_header_revision(header_sequence, tmp_path):
    config = YAFFSConfig(Endian.BIG, 2048, 28, ecc=True)
    # YAFFS Direct stores tag ECC in host order even for a big-endian image.
    spare = bytes.fromhex(
        "00001001 00000103 00000009 00000006 26000000 07000000 f8ffffff"
    )
    image = header_page(
        257, b"dir", config, kind=YaffsObjectType.DIRECTORY
    ) + header_page(259, b"file", config, parent=257, seq=header_sequence, shrink=True)
    write = b"\0\0\0end".ljust(config.page_size, b"\0") + spare
    data = image + write
    newer = header_sequence < 0x1001
    end = len(data) if newer else len(image)
    assert find_chunks(YAFFSHandler, data) == [(0, end)]
    extract_image(data[:end], tmp_path)
    expected = bytes(8 * config.page_size + 3) + b"end" if newer else b""
    assert (tmp_path / "dir/file").read_bytes() == expected


def test_yaffs2_sparse_file_keeps_logical_offsets(tmp_path):
    page_size = DEFAULT_CONFIG.page_size
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, size=3 * page_size + 6)
        + tagged_page(b"end", 258, chunk_id=4)
    )
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == bytes(3 * page_size) + b"end\0\0\0"


@pytest.mark.parametrize("version", [1, 2])
def test_sparse_file_excludes_untagged_page_tail(version, tmp_path):
    # A later sparse write does not make the erased tail of page one live.
    if version == 1:
        image = YAFFS1_ROOT + yaffs1_header(b"file", 1027)
        image += b"start".ljust(512, b"\xff") + yaffs1_data_spare(5)
        image += b"end".ljust(512, b"\x00") + yaffs1_data_spare(3, chunk_id=3)
        page_size = 512
    else:
        page_size = DEFAULT_CONFIG.page_size
        image = header_page(257, b"file", size=2 * page_size + 3)
        image += tagged_page(
            b"start".ljust(page_size, b"\xff"), 257, chunk_id=1, byte_count=5
        )
        image += tagged_page(b"end", 257, chunk_id=3)
        image += header_page(258, b"other")
    extract_image(image, tmp_path)
    assert (tmp_path / "file").read_bytes() == b"start".ljust(
        2 * page_size, b"\0"
    ) + b"end"


def test_yaffs2_unconfirmed_size_does_not_extend_past_last_page(tmp_path):
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, size=1 << 40)
        + tagged_page(b"hello", 258, chunk_id=1)
    )
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").stat().st_size == DEFAULT_CONFIG.page_size


def test_yaffs2_filenames_do_not_establish_a_second_layout():
    # With a 32-byte spare the next two tags would fall inside object headers.
    config = YAFFSConfig(Endian.LITTLE, 2048, 16, ecc=True)
    image = (
        header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"empty", config, parent=257)
        + header_page(259, b"log", config, parent=257)
        + header_page(260, b"something-extra.txt", config, parent=257)
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]


@pytest.mark.parametrize("parent", [1, 257])
def test_yaffs2_file_header_is_not_a_data_tag(parent):
    # At a 32-byte spare, the type of "x" looks like sequence number 1 and
    # the next candidate tag falls 16 bytes into an ELF header.
    config = YAFFSConfig(Endian.LITTLE, 2048, 16, ecc=True)
    payload = bytes.fromhex(
        "7f454c4602010100 0000000000000000 03003e0001000000 6056000000000000"
    )
    image = (
        header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"empty", config, parent=257)
        + header_page(259, b"x", config, parent=parent, size=len(payload))
        + tagged_page(payload, 259, config, chunk_id=1)
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]


@pytest.mark.parametrize(
    "endian, encoding", [(Endian.LITTLE, "utf-32-le"), (Endian.BIG, "utf-32-be")]
)
def test_yaffs2_text_resembling_data_tags(endian, encoding, tmp_path):
    # Groups of four code points look like tags with a valid sequence, chunk
    # and byte count, but their object IDs do not name files in this image.
    text = STATIONS.encode(encoding)
    config = YAFFSConfig(endian, 2048, 64, ecc=True)
    directory = header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY)
    image = (
        directory
        + header_page(258, b"file", config, parent=257, size=len(text))
        + tagged_page(text[:2048], 258, config, chunk_id=1)
        + tagged_page(text[2048:], 258, config, chunk_id=2)
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == text


@pytest.mark.parametrize("order", ["".join(p) for p in permutations("12Hb")])
@pytest.mark.parametrize(
    "config", [DEFAULT_CONFIG, YAFFSConfig(Endian.BIG, 2048, 16, ecc=True)]
)
def test_yaffs2_page_order_preserves_files(order, config, tmp_path):
    # All interleavings of two data chunks and a second file's header and
    # data must produce the same tree, even when the header arrives last.
    first = b"a" * config.page_size
    pages = {
        "1": tagged_page(first, 257, config, chunk_id=1),
        "2": tagged_page(b"end", 257, config, chunk_id=2),
        "H": header_page(258, b"second", config, size=1),
        "b": tagged_page(b"b", 258, config, chunk_id=1),
    }
    image = header_page(257, b"first", config, size=len(first) + 3)
    image += b"".join(pages[key] for key in order)
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "first").read_bytes() == first + b"end"
    assert (tmp_path / "second").read_bytes() == b"b"


@pytest.mark.parametrize("owner", [258, 259])
@pytest.mark.parametrize("seq", [0x1000, 0x1001], ids=["before-header", "after-header"])
def test_yaffs2_extension_respects_header_order(tmp_path, owner, seq):
    # A later write can extend an empty file. An older write needs a matching
    # header to confirm its size, even when a different file was updated.
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, seq=0x1001)
        + tagged_page(b"hello", 258, chunk_id=1, seq=seq)
        + header_page(
            owner, b"file" if owner == 258 else b"other", parent=257, size=5, seq=0x1002
        )
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    expected = b"hello" if owner == 258 or seq == 0x1001 else b""
    assert (tmp_path / "dir/file").read_bytes() == expected


@pytest.mark.parametrize(
    "seq1, seq2", [(0x1000, 0x1001), (0x1001, 0x1000), (0x1000, 0x1000)]
)
def test_yaffs2_rewritten_chunk_uses_latest_page(seq1, seq2, tmp_path):
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, size=5)
        + tagged_page(b"first", 258, chunk_id=1, seq=seq1)
        + tagged_page(b"later", 258, chunk_id=1, seq=seq2)
    )
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == (
        b"first" if seq1 > seq2 else b"later"
    )


@pytest.mark.parametrize("order", ["".join(p) for p in permutations("OND")])
def test_yaffs2_rewritten_header_uses_latest_block(order, tmp_path):
    # Reordering erase blocks must preserve the name, contents and carve.
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
    image += header_page(260, b"empty", parent=257)
    pages = {
        "O": header_page(258, b"old", parent=257, seq=0x1001),
        "N": header_page(258, b"file", parent=257, size=5, seq=0x1003),
        "D": tagged_page(b"hello", 258, chunk_id=1, seq=0x1002),
    }
    image += b"".join(pages[key] for key in order)
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == b"hello"
    assert not (tmp_path / "dir/old").exists()


def test_yaffs2_latest_parent_can_follow_first_header(tmp_path):
    image = (
        header_page(257, b"old", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, size=5)
        + tagged_page(b"hello", 258, chunk_id=1)
        + header_page(259, b"new", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=259, size=5)
    )
    extract_image(image, tmp_path)
    assert (tmp_path / "new/file").read_bytes() == b"hello"
    assert not (tmp_path / "old/file").exists()


@pytest.mark.parametrize("packed", [False, True])
@pytest.mark.parametrize(
    "reverse", [False, True], ids=["chronological", "reordered-blocks"]
)
def test_yaffs2_interrupted_rename_replaces_target(
    packed, reverse, task_result, tmp_path
):
    # Direct writes a shadow header before deleting the old destination.
    # Simulate a snapshot taken between those writes.
    image = (
        header_page(257, b"beta", size=3)
        + tagged_page(b"new", 257, chunk_id=1)
        + header_page(258, b"sub", kind=YaffsObjectType.DIRECTORY)
    )
    old = header_page(259, b"alpha", parent=258, size=5) + tagged_page(
        b"stale", 259, chunk_id=1
    )
    moved = header_page(
        257, b"alpha", parent=258, size=3, shadows=259, packed=packed, seq=0x1001
    )
    image += moved + old if reverse else old + moved
    carved = check_following_archive(
        task_result, image, TarUstarHandler, tar_archive(b"next")
    )
    extract_image(carved, tmp_path)
    assert (tmp_path / "sub/alpha").read_bytes() == b"new"
    assert not (tmp_path / "beta").exists()


@pytest.mark.parametrize(
    "newer_target", [True, False], ids=["reused-id", "superseded-shadow"]
)
def test_yaffs2_stale_shadow_keeps_live_target(newer_target, tmp_path):
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
    image += header_page(258, b"moved", parent=257, shadows=259, seq=0x1001)
    image += header_page(
        259, b"other", parent=257, size=4, seq=0x1002 if newer_target else 0x1000
    )
    image += tagged_page(b"keep", 259, chunk_id=1)
    if not newer_target:
        image += header_page(258, b"final", parent=257, seq=0x1002)
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/other").read_bytes() == b"keep"


def test_yaffs2_interrupted_rename_reports_shadowed_hardlink_target(tmp_path):
    image = (
        header_page(257, b"file", size=3)
        + tagged_page(b"old", 257, chunk_id=1)
        + header_page(258, b"link", kind=YaffsObjectType.HARDLINK, equiv_id=257)
        + header_page(259, b"file", size=3, shadows=257)
        + tagged_page(b"new", 259, chunk_id=1)
        + header_page(260, b"live", kind=YaffsObjectType.HARDLINK, equiv_id=259)
    )
    source = tmp_path / "image"
    source.write_bytes(image)
    result = YAFFSExtractor().extract(source, tmp_path)
    assert (tmp_path / "file").read_bytes() == b"new"
    assert not (tmp_path / "link").exists()
    assert (tmp_path / "live").samefile(tmp_path / "file")
    (problem,) = result.reports
    assert isinstance(problem, ExtractionProblem)
    assert problem.path == "link"
    assert "257" in problem.problem


def test_yaffs2_hardlink_survives_target_move(tmp_path):
    # The link is visited before the target's new parent in the final tree.
    image = (
        header_page(257, b"old", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, size=5)
        + tagged_page(b"hello", 258, chunk_id=1)
        + header_page(259, b"link", kind=YaffsObjectType.HARDLINK, equiv_id=258)
        + header_page(260, b"new", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"moved", parent=260, size=5)
    )
    extract_image(image, tmp_path)
    assert (tmp_path / "new/moved").read_bytes() == b"hello"
    assert (tmp_path / "link").samefile(tmp_path / "new/moved")
    assert not (tmp_path / "old/file").exists()


def test_yaffs2_appended_page_confirms_stride_after_full_page(tmp_path):
    first = b"a" * DEFAULT_CONFIG.page_size
    image = (
        header_page(257, b"file", size=len(first))
        + tagged_page(first, 257, chunk_id=1)
        + tagged_page(b"final", 257, chunk_id=2, seq=0x1001)
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "file").read_bytes() == first + b"final"


@pytest.mark.parametrize("order", ["".join(p) for p in permutations("H123")])
def test_yaffs2_append_across_reordered_blocks(order, tmp_path):
    first = b"a" * DEFAULT_CONFIG.page_size
    second = b"b" * DEFAULT_CONFIG.page_size
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
    image += header_page(260, b"empty", parent=257)
    pages = {
        "H": header_page(258, b"file", parent=257, seq=0x1001),
        "1": tagged_page(first, 258, chunk_id=1, seq=0x1002),
        "2": tagged_page(second, 258, chunk_id=2, seq=0x1003),
        "3": tagged_page(b"end", 258, chunk_id=3, seq=0x1004),
    }
    image += b"".join(pages[key] for key in order)
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == first + second + b"end"


@pytest.mark.parametrize("seq", [0x1000, 0x1001])
@pytest.mark.parametrize("following_header", [True, False])
def test_yaffs2_append_after_last_header(seq, following_header, tmp_path, task_result):
    first = b"a" * DEFAULT_CONFIG.page_size
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, size=len(first))
        + tagged_page(first, 258, chunk_id=1)
        + tagged_page(b"final", 258, chunk_id=2, seq=seq)
    )
    if following_header:
        image += header_page(259, b"other", parent=257, seq=seq)
    archive = gzip.compress(b"archive", mtime=0)
    carved = check_following_archive(task_result, image, GZIPHandler, archive)
    extract_image(carved, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == first + b"final"


@pytest.mark.parametrize("original", [b"", b"hello"])
@pytest.mark.parametrize("seq", [0x1000, 0x1001])
def test_yaffs2_append_in_last_page(original, seq, tmp_path):
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
    image += header_page(258, b"file", parent=257, size=len(original))
    if original:
        image += tagged_page(original, 258, chunk_id=1)
    image += tagged_page(original + b"!", 258, chunk_id=1, seq=seq)
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == original + b"!"


@pytest.mark.parametrize("size", [0, 5])
@pytest.mark.parametrize("reverse", [False, True])
def test_yaffs2_truncation_limits_older_data(size, reverse, tmp_path):
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
    image += header_page(260, b"empty", parent=257)
    old = header_page(258, b"file", parent=257, size=8, seq=0x1001)
    old += tagged_page(b"helloold", 258, chunk_id=1, seq=0x1001)
    new = header_page(258, b"file", parent=257, size=size, seq=0x1002)
    image += new + old if reverse else old + new
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == b"hello"[:size]


@pytest.mark.parametrize("packed", [False, True])
def test_yaffs2_shrink_preserves_overlap_without_previous_header(packed, tmp_path):
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(
            258, b"file", parent=257, size=5, seq=0x1002, shrink=True, packed=packed
        )
        + tagged_page(b"helloold", 258, chunk_id=1, seq=0x1001)
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == b"hello"


@pytest.mark.parametrize("packed", [False, True])
@pytest.mark.parametrize("size", [0, 5])
def test_yaffs2_growth_does_not_restore_data_before_shrink(packed, size, tmp_path):
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, size=8)
        + tagged_page(b"helloold", 258, chunk_id=1)
        + header_page(258, b"file", parent=257, size=size, shrink=True, packed=packed)
        + header_page(258, b"file", parent=257, size=8)
    )
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == b"hello"[:size].ljust(8, b"\x00")


def test_yaffs2_checkpoint_preserves_file_data(tmp_path):
    # The checkpoint's next-block hint can coincide with a file ID.
    payload = b"x" * 2048
    checkpoint = tagged_page(
        struct.pack("<IIII", 8, 0, 0, 0), 258, chunk_id=1, seq=0x21, byte_count=2048
    )
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, size=len(payload) + 5)
        + tagged_page(payload, 258, chunk_id=1)
        + checkpoint
        + b"\xff" * len(checkpoint)
        + tagged_page(b"final", 258, chunk_id=2, seq=0x1001)
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == payload + b"final"


@pytest.mark.parametrize("erased_blocks", [0, 1])
def test_yaffs2_block_summary_is_part_of_image(erased_blocks, tmp_path):
    config = YAFFSConfig(Endian.LITTLE, 2048, 64, ecc=True)
    payload = b"a" * config.page_size
    pages = [
        header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY),
        header_page(258, b"file", config, parent=257, size=61 * len(payload)),
        *(tagged_page(payload, 258, config, chunk_id=i) for i in range(1, 62)),
    ]
    # A summary stores all the packed tags except their common sequence.
    tags = b"".join(page[2052:2064] for page in pages)
    summary = struct.pack("<IIII", 1, 0, 0x1000, sum(tags)) + tags
    block = b"".join(pages) + tagged_page(summary, 0x10, config, chunk_id=1)
    image = block + b"\xff" * (erased_blocks * len(block))
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == payload * 61


@pytest.mark.parametrize(
    "version, seq, count", [(2, 0x1000, 28), (1, 0x1001, 28), (1, 0x1000, 16)]
)
def test_yaffs2_invalid_summary_does_not_extend_image(version, seq, count):
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
    image += header_page(258, b"file", parent=257)
    summary = struct.pack("<IIII", version, 0, seq, 0) + bytes(12)
    candidate = tagged_page(summary, 0x10, chunk_id=1, byte_count=count)
    assert find_chunks(YAFFSHandler, image + candidate) == [(0, len(image))]


@pytest.mark.parametrize("padding", [0, 17, 14 * 2112])
def test_yaffs2_two_related_headers(padding):
    directory = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
    child = header_page(258, b"empty", parent=257)
    image = directory + child + b"\xff" * padding
    chunk = YAFFSHandler().calculate_chunk(File.from_bytes(image), 0)
    assert chunk is not None
    assert chunk.end_offset == len(image)


def test_yaffs2_excludes_trailing_newline():
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY) + header_page(
        258, b"empty", parent=257
    )
    assert find_chunks(YAFFSHandler, image + b"\n") == [(0, len(image))]


@pytest.mark.parametrize(
    "trailer",
    [
        b"",
        b"z" * 4096,
        b"\x00" * 2112,
        b"\xff\xd8\xff\xe0",
        tagged_page(b"x", 259, chunk_id=1, byte_count=2049),
        tagged_page(b"x", 258, chunk_id=1, seq=0x21),
        tagged_page(b"x", 258, chunk_id=0, seq=0x21, byte_count=2048),
    ],
    ids=[
        "immediate",
        "invalid-data",
        "invalid-header",
        "leading-ff",
        "unrelated-data",
        "short-checkpoint",
        "invalid-checkpoint-id",
    ],
)
def test_embedded_yaffs2_preserves_next_archive(trailer, task_result):
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY) + header_page(
        258, b"empty", parent=257
    )
    archive = gzip.compress(b"archive", mtime=0)
    check_following_archive(task_result, image, GZIPHandler, archive, trailer=trailer)


@pytest.mark.parametrize(
    "endian, archive",
    [
        # The fifth header, or integer 384 in the first member, falls at the
        # next spare offset. Neither should be accepted as a data tag.
        pytest.param(Endian.LITTLE, tar_archive(b"", b"", b"", b"", b""), id="headers"),
        pytest.param(
            Endian.LITTLE,
            tar_archive(struct.pack("<512I", *range(512))),
            id="little-endian",
        ),
        pytest.param(
            Endian.BIG, tar_archive(struct.pack(">512I", *range(512))), id="big-endian"
        ),
        # The text ends after the first apparent spare. The next page is
        # entirely erased and cannot confirm that the text belongs to YAFFS.
        pytest.param(
            Endian.LITTLE,
            tar_archive(STATIONS[:388].encode("utf-32-le") + b"\xff" * 4096),
            id="erased-after-text",
        ),
    ],
)
def test_embedded_yaffs2_preserves_following_tar(endian, archive, task_result):
    config = YAFFSConfig(endian, 2048, 16, ecc=True)
    image = header_page(
        257, b"dir", config, kind=YaffsObjectType.DIRECTORY
    ) + header_page(258, b"empty", config, parent=257)
    check_following_archive(task_result, image, TarUstarHandler, archive)


@pytest.mark.parametrize(
    "endian, encoding", [(Endian.LITTLE, "utf-32-le"), (Endian.BIG, "utf-32-be")]
)
@pytest.mark.parametrize("object_id", [258, ord("京"), 0x3FFFF])
@pytest.mark.parametrize("payload", [b"", b"hello"], ids=["empty", "nonempty"])
@pytest.mark.parametrize(
    "prefix", [b"", b"prefix", b"\xff" * 35], ids=["bare", "embedded", "unaligned"]
)
def test_yaffs2_embedding_and_renumbering_preserve_contents(
    endian, encoding, object_id, payload, prefix, task_result, tmp_path
):
    # At a 2048-byte page boundary, 東京駅\n encodes a plausible tag for
    # object 20140 (京), chunk 39365 (駅), byte count 10. Vary only the file
    # ID and embedding offset. The TAR and the file must remain independent.
    config = YAFFSConfig(endian, 2048, 16, ecc=True)
    image = header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY)
    image += header_page(object_id, b"file", config, parent=257, size=len(payload))
    if payload:
        image += tagged_page(payload, object_id, config, chunk_id=1)
    archive = tar_archive(STATIONS.encode(encoding))
    carved = check_following_archive(
        task_result, image, TarUstarHandler, archive, prefix=prefix
    )
    assert carved == image
    with File.from_bytes(carved) as file:
        parser = instantiate_parser(file)
        assert parser.config == config
        parser.parse()
        assert parser.end_offset == len(carved)
    extract_image(carved, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == payload


@pytest.mark.parametrize(
    "chunk_id, count, seq",
    [
        (1, 0, 0x1001),
        (1, 6, 0x1000),
        (1, 2049, 0x1001),
        (2, 1, 0x1001),
        (0x0FFFFFFF, 5, 0x1001),
    ],
)
def test_yaffs2_unconfirmed_pages_do_not_reach_extraction(
    chunk_id, count, seq, tmp_path
):
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
    image += header_page(258, b"file", parent=257, size=5, seq=0x1001)
    image += tagged_page(b"hello", 258, chunk_id=1, seq=0x1001)
    extra = tagged_page(b"foreign", 258, chunk_id=chunk_id, byte_count=count, seq=seq)
    with File.from_bytes(image + extra + b"\xff" * len(extra)) as file:
        parser = instantiate_parser(file)
        parser.parse(store=True)
        assert parser.end_offset == len(image)
        parser.extract(FileSystem(tmp_path))
        assert (tmp_path / "dir/file").read_bytes() == b"hello"


def test_yaffs2_unrelated_header_does_not_confirm_a_gap(tmp_path):
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"file", parent=257, size=5)
        + tagged_page(b"hello", 258, chunk_id=1)
        + tagged_page(b"foreign", 258, chunk_id=3)
        + header_page(259, b"other", parent=257)
    )
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == b"hello"


def test_yaffs2_oversized_count_preserves_later_files(tmp_path):
    payload = b"A" * DEFAULT_CONFIG.page_size
    image = (
        header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY)
        + header_page(258, b"first", parent=257, size=len(payload))
        + tagged_page(payload, 258, chunk_id=1, byte_count=len(payload) + 1)
        + header_page(259, b"next", parent=257, size=5)
        + tagged_page(b"hello", 259, chunk_id=1)
    )
    with File.from_bytes(image) as file:
        chunk = YAFFSHandler().calculate_chunk(file, 0)
        assert chunk is not None
        assert chunk.end_offset == len(image)

    extract_image(image, tmp_path)
    assert (tmp_path / "dir/first").read_bytes() == payload
    assert (tmp_path / "dir/next").read_bytes() == b"hello"


@pytest.mark.parametrize("page_size", VALID_PAGE_SIZES)
@pytest.mark.parametrize("spare_size", VALID_SPARE_SIZES)
@pytest.mark.parametrize("endian", list(Endian))
@pytest.mark.parametrize("ecc", [True, False], ids=["ecc", "no-ecc"])
def test_yaffs2_siblings_and_file_data(page_size, spare_size, endian, ecc, tmp_path):
    config = YAFFSConfig(endian, page_size, spare_size, ecc=ecc)
    # At a stride of 2048, the payload looks like a spare area at offset 4096.
    payload = struct.pack(config.endianness.value + "I", 0x1000) + b"contents"
    image = (
        header_page(257, b"empty", config)
        + header_page(258, b"file", config, size=len(payload))
        + tagged_page(payload, 258, config, chunk_id=1)
    )
    with File.from_bytes(image) as file:
        if endian is Endian.BIG and not ecc and spare_size == 16:
            # This layout loses the low two bytes of the data length.
            with pytest.raises(InvalidInputFormat, match="YAFFS configuration"):
                YAFFSHandler().calculate_chunk(file, 0)
            return
        assert YAFFS2Parser(file).config == config
        chunk = YAFFSHandler().calculate_chunk(file, 0)
        assert chunk is not None
        assert (chunk.start_offset, chunk.end_offset) == (0, len(image))

    extract_image(image, tmp_path)
    assert (tmp_path / "empty").read_bytes() == b""
    assert (tmp_path / "file").read_bytes() == payload


def test_yaffs_parser_keeps_instance_detection_api():
    image = header_page(257, b"dir", kind=YaffsObjectType.DIRECTORY) + header_page(
        258, b"child", parent=257
    )
    with File.from_bytes(image) as file:
        parser = YAFFSParser(file)
        assert parser.config == DEFAULT_CONFIG
        assert parser.auto_detect() == DEFAULT_CONFIG
        assert YAFFSParser(file, DEFAULT_CONFIG).config == DEFAULT_CONFIG
        assert YAFFS2Parser(file).config == DEFAULT_CONFIG
        assert YAFFS2Parser(file, DEFAULT_CONFIG).config == DEFAULT_CONFIG


@pytest.mark.parametrize(
    "invalid_page",
    [
        pytest.param(
            b"z" * (DEFAULT_CONFIG.page_size + DEFAULT_CONFIG.spare_size),
            id="invalid-tags",
        ),
        pytest.param(
            tagged_page(b"x", 500, chunk_id=1, byte_count=2049), id="unowned-oversize"
        ),
        pytest.param(tagged_page(b"", 500, chunk_id=1), id="zero-count"),
        pytest.param(bytes(2048) + b"\x00" + b"\xff" * 63, id="marker-with-data"),
        pytest.param(
            b"\xff" * 2048 + b"\x00" + b"\xff" * 62 + b"\xfe", id="non-erased-spare"
        ),
    ],
)
def test_yaffs2_invalid_page_separates_filesystems(invalid_page):
    first = header_page(257, b"first", kind=YaffsObjectType.DIRECTORY) + header_page(
        258, b"child", parent=257
    )
    second = header_page(259, b"second", kind=YaffsObjectType.DIRECTORY) + header_page(
        260, b"child", parent=259
    )
    image = first + invalid_page + second
    assert find_chunks(YAFFSHandler, image) == [
        (0, len(first)),
        (len(first) + len(invalid_page), len(image)),
    ]


@pytest.mark.parametrize("marked", [False, True], ids=["erased", "bad-block"])
@pytest.mark.parametrize("erased_pages, detected", [(1, True), (13, True), (14, False)])
def test_yaffs2_probe_counts_erased_pages(erased_pages, detected, marked):
    # The third tagged page must be within the first 16 physical pages.
    first = header_page(257, b"first")
    erased = bytearray(b"\xff" * (len(first) * erased_pages))
    if marked:
        erased[DEFAULT_CONFIG.page_size] = 0
    image = first + erased + header_page(258, b"b") + header_page(259, b"c")
    assert find_chunks(YAFFSHandler, image) == ([(0, len(image))] if detected else [])


def test_yaffs2_accepts_maximum_ids():
    image = (
        header_page(257, b"empty")
        + header_page(0x3FFFF, b"file", size=(0x0FFFFFFF - 1) * 2048 + 1)
        + tagged_page(b"x", 0x3FFFF, chunk_id=0x0FFFFFFF, seq=0xEFFFFEFF)
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]


@pytest.mark.parametrize("endian", [Endian.LITTLE, Endian.BIG])
def test_yaffs2_packed_header_ids(endian, tmp_path):
    config = YAFFSConfig(endian, 2048, 16, ecc=True)
    image = (
        header_page(257, b"dir", config, kind=YaffsObjectType.DIRECTORY, packed=True)
        + header_page(258, b"file", config, parent=257, size=5, packed=True)
        + tagged_page(b"hello", 258, config, chunk_id=1)
    )
    assert find_chunks(YAFFSHandler, image) == [(0, len(image))]
    extract_image(image, tmp_path)
    assert (tmp_path / "dir/file").read_bytes() == b"hello"


@pytest.mark.parametrize(
    "last_page",
    [
        pytest.param(b"", id="unrelated-pair"),
        pytest.param(header_page(259, b"c")[:-1], id="truncated-spare"),
        pytest.param(header_page(259, b"\x80"), id="invalid-name"),
        pytest.param(header_page(259, b"c", kind=6), id="invalid-type"),
        pytest.param(header_page(0, b"c"), id="zero-id"),
        pytest.param(header_page(0xFFFFFFFF, b"c"), id="erased-id"),
        pytest.param(header_page(0x40000, b"c"), id="object-id-too-large"),
        pytest.param(header_page(0x40000, b"c", packed=True), id="packed-id-too-large"),
        pytest.param(
            tagged_page(b"x", 258, chunk_id=0x10000000), id="chunk-id-too-large"
        ),
        pytest.param(header_page(1, b"c", parent=0), id="file-as-root"),
        pytest.param(
            header_page(259, b"dir", parent=0, kind=YaffsObjectType.DIRECTORY),
            id="non-root-directory",
        ),
        pytest.param(header_page(259, b"c", parent=0), id="zero-parent"),
        pytest.param(header_page(259, b"c", parent=0xFFFFFFFF), id="erased-parent"),
        pytest.param(
            header_page(259, b"c", kind=YaffsObjectType.UNKNOWN), id="unknown-type"
        ),
        pytest.param(
            tagged_page(header_page(259, b"c")[:512], 259, chunk_id=0xFFFFFFFF),
            id="erased-chunk",
        ),
        pytest.param(tagged_page(b"x", 258, chunk_id=1, seq=0), id="zero-sequence"),
        pytest.param(tagged_page(b"x", 258, chunk_id=3), id="beyond-file"),
        pytest.param(tagged_page(b"xx", 258, chunk_id=2), id="overruns-file"),
        pytest.param(tagged_page(b"", 258, chunk_id=1), id="zero-count"),
        pytest.param(
            tagged_page(b"x", 258, chunk_id=1, seq=0x21, byte_count=2048),
            id="checkpoint-is-not-file-data",
        ),
        pytest.param(tagged_page(b"x", 258, chunk_id=1, seq=0xFFF), id="low-sequence"),
        pytest.param(
            tagged_page(b"x", 258, chunk_id=1, seq=0xEFFFFF00), id="high-sequence"
        ),
        pytest.param(
            tagged_page(b"x", 258, chunk_id=1, seq=0xFFFFFFFF), id="erased-sequence"
        ),
        pytest.param(
            tagged_page(b"x", 258, chunk_id=1, byte_count=2049), id="oversize-data"
        ),
    ],
)
def test_yaffs2_rejects_incomplete_or_invalid_pages(last_page):
    # The file spans a full page and one byte. This isolates the tag checks
    # from the logical range check on the final page.
    image = header_page(257, b"a") + header_page(258, b"b", size=2049) + last_page
    with pytest.raises(InvalidInputFormat, match="YAFFS configuration"):
        YAFFS2Parser(File.from_bytes(image))


@pytest.mark.parametrize(
    "config",
    [
        DEFAULT_CONFIG,
        YAFFSConfig(Endian.LITTLE, 2048, 16, ecc=False),
        YAFFSConfig(Endian.BIG, 2048, 64, ecc=True),
    ],
)
@pytest.mark.parametrize("object_id", [258, 259], ids=["directory", "missing"])
def test_yaffs2_probe_requires_matching_file_header(config, object_id):
    image = (
        header_page(257, b"a", config)
        + header_page(258, b"b", config, kind=YaffsObjectType.DIRECTORY, size=1)
        + tagged_page(b"x", object_id, config, chunk_id=1)
    )
    with pytest.raises(InvalidInputFormat, match="YAFFS configuration"):
        YAFFS2Parser(File.from_bytes(image))


@pytest.mark.parametrize("second_page_size", [2048, 4096])
def test_auto_detect_yaffs2_rejects_ambiguous_geometry(second_page_size):
    content = bytearray(3 * (second_page_size + 512))
    for page_size, spare_size in ((2048, 16), (second_page_size, 512)):
        for page_index, object_id in enumerate((257, 258, 259)):
            offset = page_index * (page_size + spare_size)
            struct.pack_into("<IIH", content, offset, YaffsObjectType.FILE, 1, 0xFFFF)
            content[offset + 10 : offset + 12] = b"f\x00"
            spare_offset = offset + page_size
            content[spare_offset : spare_offset + 2] = b"\xff\xff"
            struct.pack_into("<III", content, spare_offset + 2, 0x1000, object_id, 0)

    with pytest.raises(InvalidInputFormat, match="2 layouts match"):
        YAFFS2Parser(File.from_bytes(content))
