from types import SimpleNamespace

import pytest

from unblob.handlers.filesystem.apfs import APFSHandler


@pytest.mark.parametrize(
    "block_size, block_count, expected",
    [
        (512, 2, False),
        (4096, 255, False),
        (65537, 16, False),
        (4096, 256, True),
        (65536, 16, True),
    ],
)
def test_container_geometry(block_size: int, block_count: int, *, expected: bool):
    header = SimpleNamespace(
        nx_block_size=block_size,
        nx_block_count=block_count,
    )

    assert APFSHandler().is_valid_header(header) is expected
