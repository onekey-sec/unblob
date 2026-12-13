import io
import struct
import zipfile
from unittest.mock import patch

import pytest

from unblob.file_utils import File, InvalidInputFormat
from unblob.handlers.archive.zip import ZIPHandler
from unblob.testing import find_chunks

EOCD_SIGNATURE = b"PK\x05\x06"
CD_FILE_HEADER_SIZE = 46
CD_FLAGS_OFFSET = 8

handler = ZIPHandler()


def build_zip(comment: bytes, entries: int = 3) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for index in range(entries):
            info = zipfile.ZipInfo(f"file{index}.txt")
            info.comment = comment
            archive.writestr(info, b"content %d\n" % index)
    return buffer.getvalue()


def central_directory_offset(content: bytes) -> int:
    eocd_offset = content.rfind(EOCD_SIGNATURE)
    (offset_of_cd,) = struct.unpack_from("<I", content, eocd_offset + 16)
    return offset_of_cd


def set_entry_flags(content: bytes, entry_offset: int, flags: int) -> bytes:
    patched = bytearray(content)
    struct.pack_into("<H", patched, entry_offset + CD_FLAGS_OFFSET, flags)
    return bytes(patched)


@pytest.mark.parametrize(
    "comment",
    [
        pytest.param(b"", id="no-comment"),
        pytest.param(b"a file comment", id="text-comment"),
        # the comment bytes land where the next header's flags would be read
        pytest.param(b"\x00" * 8 + b"\x01\x00" + b"\x00" * 20, id="flags-in-comment"),
        # long enough to push a mis-parsed walk past the end of the file
        pytest.param(b"\xff" * 64, id="long-comment"),
    ],
)
def test_entry_comments_do_not_mark_archive_encrypted(comment: bytes):
    content = build_zip(comment)
    chunk = handler.calculate_chunk(File.from_bytes(content), 0)

    assert chunk is not None
    assert chunk.start_offset == 0
    assert chunk.end_offset == len(content)
    assert not chunk.is_encrypted


def test_encrypted_entry_after_commented_entry_is_detected():
    content = build_zip(b"a file comment", entries=2)
    first_entry = central_directory_offset(content)
    second_entry = (
        first_entry + CD_FILE_HEADER_SIZE + len("file0.txt") + len(b"a file comment")
    )
    content = set_entry_flags(content, second_entry, handler.ENCRYPTED_FLAG)

    chunk = handler.calculate_chunk(File.from_bytes(content), 0)

    assert chunk is not None
    assert chunk.is_encrypted


def test_invalid_central_directory_header_is_rejected():
    content = build_zip(b"", entries=1)
    cd_offset = central_directory_offset(content)
    content = content[:cd_offset] + b"PK\x07\x08" + content[cd_offset + 4 :]

    with pytest.raises(InvalidInputFormat, match="central directory"):
        handler.calculate_chunk(File.from_bytes(content), 0)


# Emit ZIP64 records even though every value fits in the ordinary EOCD.
@patch.object(zipfile, "ZIP_FILECOUNT_LIMIT", 0)
def build_zip64(payload: bytes = b"content") -> bytearray:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.comment = b"archive comment"
        archive.writestr(zipfile.ZipInfo("file0.txt"), payload)
    return bytearray(buffer.getvalue())


@pytest.mark.parametrize(
    "payload, sentinels",
    [
        pytest.param(b"content", False, id="no-sentinels"),
        pytest.param(b"content", True, id="sentinels"),
        pytest.param(build_zip(b"", entries=1), False, id="nested-zip"),
        pytest.param(
            struct.pack("<IIQI", handler.ZIP64_EOCD_LOCATOR_HEADER, 0, 0xFFFF, 1)
            + EOCD_SIGNATURE
            + bytes(18),
            False,
            id="out-of-bounds-locator",
        ),
    ],
)
def test_embedded_zip64(payload: bytes, sentinels: bool):
    zip64 = build_zip64(payload)
    if sentinels:
        eocd = zip64.rindex(EOCD_SIGNATURE)
        struct.pack_into(
            "<HHII", zip64, eocd + 8, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF
        )

    prefix = b"prefix"
    assert find_chunks(ZIPHandler, prefix + zip64 + b"suffix") == [
        (len(prefix), len(prefix) + len(zip64))
    ]


def test_eocd_too_early_for_zip64_locator():
    content = b"PK\x03\x04" + EOCD_SIGNATURE + bytes(18)
    with pytest.raises(InvalidInputFormat):
        handler.calculate_chunk(File.from_bytes(content), 0)


@pytest.mark.parametrize(
    "signature, field_offset, value",
    [
        pytest.param(b"PK\x06\x07", 0, 0, id="locator-signature"),
        pytest.param(b"PK\x06\x06", 0, 0, id="record-signature"),
        pytest.param(b"PK\x06\x06", 4, 43, id="record-size"),
        pytest.param(b"PK\x06\x06", 40, 54, id="directory-gap"),
        pytest.param(b"PK\x06\x06", 40, 56, id="directory-overlap"),
    ],
)
def test_invalid_zip64_record(signature: bytes, field_offset: int, value: int):
    zip64 = build_zip64()
    zip64[zip64.index(signature) + field_offset] = value
    assert find_chunks(ZIPHandler, bytes(zip64)) == []


def test_zip64_checks_entry_count_before_encryption_scan():
    # The encryption scan stops after the first entry, before the missing second one.
    zip64 = build_zip64()
    first = central_directory_offset(bytes(zip64))
    zip64[first + CD_FLAGS_OFFSET] = handler.ENCRYPTED_FLAG
    zip64[zip64.index(b"PK\x06\x06") + 32] = 2
    assert find_chunks(ZIPHandler, bytes(zip64)) == []


def test_zip64_extensible_data():
    zip64 = build_zip64()
    extra = struct.pack("<HI", 0x1234, 1) + b"x"
    locator = zip64.index(b"PK\x06\x07")
    zip64[zip64.index(b"PK\x06\x06") + 4] += len(extra)
    zip64[locator:locator] = extra
    assert find_chunks(ZIPHandler, bytes(zip64)) == [(0, len(zip64))]

    del zip64[locator + len(extra) - 1]
    assert find_chunks(ZIPHandler, bytes(zip64)) == []
