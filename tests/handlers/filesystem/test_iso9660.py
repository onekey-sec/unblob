import struct

import pytest

from unblob.file_utils import File, InvalidInputFormat
from unblob.handlers.filesystem.iso9660 import (
    SYSTEM_AREA_SIZE,
    ISO9660FSHandler,
    from_723,
    from_733,
)

LOGICAL_BLOCK_SIZE = 2048


def _both_endian32(value: int) -> bytes:
    return struct.pack("<I", value) + struct.pack(">I", value)


def _both_endian16(value: int) -> bytes:
    return struct.pack("<H", value) + struct.pack(">H", value)


def _image(
    volume_space_size: int,
    logical_block_size: int = LOGICAL_BLOCK_SIZE,
    prefix: int = 0,
) -> bytes:
    """Build an image with a primary volume descriptor after the system area."""
    descriptor = bytearray(LOGICAL_BLOCK_SIZE)
    descriptor[0:7] = b"\x01CD001\x01"
    descriptor[80:88] = _both_endian32(volume_space_size)
    descriptor[128:132] = _both_endian16(logical_block_size)
    image = bytes(prefix + SYSTEM_AREA_SIZE) + bytes(descriptor)
    volume_size = volume_space_size * logical_block_size
    return image.ljust(prefix + max(volume_size, len(image) - prefix), b"\x00")


def _calculate_chunk(image: bytes, prefix: int = 0):
    with File.from_bytes(image) as file:
        descriptor_offset = prefix + SYSTEM_AREA_SIZE
        file.seek(descriptor_offset)
        return ISO9660FSHandler().calculate_chunk(file, descriptor_offset)


@pytest.mark.parametrize("prefix", [0, LOGICAL_BLOCK_SIZE])
def test_calculate_chunk_spans_the_volume(prefix: int):
    volume_space_size = 20

    chunk = _calculate_chunk(_image(volume_space_size, prefix=prefix), prefix=prefix)

    assert chunk is not None
    assert chunk.start_offset == prefix
    assert chunk.end_offset == prefix + volume_space_size * LOGICAL_BLOCK_SIZE


@pytest.mark.parametrize(
    "volume_space_size, logical_block_size",
    [
        pytest.param(0, LOGICAL_BLOCK_SIZE, id="empty volume"),
        pytest.param(1, LOGICAL_BLOCK_SIZE, id="volume shorter than the system area"),
        pytest.param(16, LOGICAL_BLOCK_SIZE, id="volume ending at the descriptor"),
        pytest.param(65, 512, id="volume ending inside the descriptor"),
        pytest.param(17, 0, id="zero block size"),
    ],
)
def test_calculate_chunk_rejects_volume_without_its_descriptor(
    volume_space_size: int, logical_block_size: int
):
    with pytest.raises(InvalidInputFormat, match="volume space"):
        _calculate_chunk(_image(volume_space_size, logical_block_size))


@pytest.mark.parametrize(
    "value, expected",
    [
        (b"\x00\x00\x00\x00", 0),
        ([176, 0, 0, 0], 176),
        ([0, 8, 8, 0], 0x80800),
        ([0xFF, 0xFF, 0xFF, 0xFF], 0xFF_FF_FF_FF),
        (b"\xff\xff\xff\xff", 0xFF_FF_FF_FF),
    ],
)
def test_from_733(value, expected):
    assert from_733(value) == expected


@pytest.mark.parametrize(
    "value, expected",
    [
        (b"\x00\x00\x00\x00", 0),
        (b"\x00\x00", 0),
        ([176, 0, 0, 0, 0, 0, 0, 176], 176),
        ([176, 0, 0, 0], 176),
        ([0, 8, 8, 0], 2048),
        ([0, 8], 2048),
        ([0xFF, 0xFF, 0xFF, 0xFF], 0xFFFF),
        ([0xFF, 0xFF], 0xFFFF),
        (b"\xff\xff\xff\xff", 0xFFFF),
    ],
)
def test_from_723(value, expected):
    assert from_723(value) == expected
