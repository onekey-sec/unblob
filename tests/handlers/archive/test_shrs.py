import hashlib
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from unblob.file_utils import InvalidInputFormat
from unblob.handlers.archive.dlink.shrs import KEY, SHRSExtractor, SHRSHandler
from unblob.testing import calculate_chunk

HEADER_SIZE = 4 + 4 + 4 + 16 + 3 * 64 + 3 * 512


def build_image(
    plaintext_size: int, payload: bytes, ciphertext_size: int | None = None
) -> bytes:
    header = b"".join(
        [
            b"SHRS",
            struct.pack(">I", plaintext_size),
            struct.pack(
                ">I",
                ciphertext_size if ciphertext_size is not None else len(payload),
            ),  # ciphertext_size
            b"\x01" * 16,  # iv
            b"\x00" * 64,  # decrypted_key_digest
            b"\x00" * 64,  # decrypted_digest
            hashlib.sha512(payload).digest(),  # encrypted_digest
            b"\x00" * 512,  # unused
            b"\x00" * 512,  # signature_1
            b"\x00" * 512,  # signature_2
        ]
    )
    assert len(header) == HEADER_SIZE
    return header + payload


# 2048 is a multiple of the 1 KiB decryption buffer, 2064 is not
@pytest.mark.parametrize("plaintext_size", [2048, 2064])
@pytest.mark.parametrize("prefix", [b"", b"P" * 7])
@pytest.mark.parametrize("suffix", [b"", b"S" * 2000])
def test_chunk_calculation(plaintext_size: int, prefix: bytes, suffix: bytes):
    image = build_image(plaintext_size, b"\xaa" * plaintext_size)

    chunk = calculate_chunk(SHRSHandler, prefix + image + suffix, len(prefix))

    assert chunk is not None
    assert chunk.start_offset == len(prefix)
    assert chunk.end_offset == len(prefix) + len(image)


def test_truncated_image():
    # only half of the declared ciphertext is present: the digest check reads
    # the declared number of ciphertext bytes (ciphertext_size), so the
    # truncated image is rejected as an invalid header
    image = build_image(4096, b"\xaa" * 4096)

    with pytest.raises(InvalidInputFormat, match="Invalid SHRS header"):
        calculate_chunk(SHRSHandler, image[: HEADER_SIZE + 2048])


@pytest.mark.parametrize(
    "image",
    [
        pytest.param(
            build_image(HEADER_SIZE - 1, b"\xaa" * 2048), id="plaintext_size_below_header"
        ),
        pytest.param(
            build_image(2048, b"\xaa" * 2050, ciphertext_size=2050),
            id="ciphertext_size_not_16_aligned",
        ),
        pytest.param(
            build_image(2064, b"\xaa" * 2048, ciphertext_size=2048),
            id="ciphertext_smaller_than_plaintext",
        ),
        pytest.param(
            build_image(2016, b"\xaa" * 2048, ciphertext_size=2048),
            id="padding_exceeds_block_size",
        ),
        pytest.param(
            build_image(2048, b"\xaa" * 2048)[:-1] + b"\xab",
            id="encrypted_digest_mismatch",
        ),
    ],
)
def test_invalid_chunk(image: bytes):
    with pytest.raises(InvalidInputFormat, match="Invalid SHRS header"):
        calculate_chunk(SHRSHandler, image)


def test_padded_firmware_is_extracted_in_full(tmp_path: Path):
    # The firmware is not 16-byte aligned: the header declares the plaintext size
    # (3001) and the 16-aligned ciphertext size (3008) separately. The chunk must
    # cover the ciphertext, otherwise the tail of the decrypted firmware is lost.
    plaintext = bytes((i * 7 + 3) % 256 for i in range(3001))
    expected = plaintext + b"\x07" * 7  # PKCS7 pad, kept by the extractor
    encryptor = Cipher(algorithms.AES(KEY), modes.CBC(b"\x01" * 16)).encryptor()
    ciphertext = encryptor.update(expected) + encryptor.finalize()
    assert len(ciphertext) == 3008

    image = build_image(3001, ciphertext, ciphertext_size=3008)
    chunk = calculate_chunk(SHRSHandler, image)

    assert chunk is not None
    assert chunk.start_offset == 0
    assert chunk.end_offset == HEADER_SIZE + len(ciphertext)

    # Extractors run on the carved slice, like carve_valid_chunk produces it
    inpath = tmp_path / f"{chunk.start_offset}-{chunk.end_offset}.shrs"
    inpath.write_bytes(image[chunk.start_offset : chunk.end_offset])

    SHRSExtractor().extract(inpath, tmp_path)

    assert (tmp_path / f"{inpath.name}.decrypted").read_bytes() == expected
