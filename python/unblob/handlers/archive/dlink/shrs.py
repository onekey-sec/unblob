import hashlib
import io
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from structlog import get_logger

from unblob.file_utils import File, InvalidInputFormat, iterate_file
from unblob.models import (
    Endian,
    Extractor,
    HandlerDoc,
    HandlerType,
    HexString,
    Reference,
    StructHandler,
    StructParser,
    ValidChunk,
)

logger = get_logger()

C_DEFINITIONS = r"""

    typedef struct dlink_shrs_header {
        char magic[4];                   /* SHRS */
        uint32 plaintext_size;           /* Length of decrypted firmware in bytes */
        uint32 ciphertext_size;          /* Length of encrypted firmware in bytes (16-byte aligned) */
        char iv[16];                     /* Length of AES 128 cbc IV */
        char decrypted_key_digest[64];          /* SHA512 64 byte message digest of decrypted firmware + key */
        char decrypted_digest[64];              /* SHA512 64 byte message digest of decrypted firmware */
        char encrypted_digest[64];              /* SHA512 64 byte message digest of encrypted firmware */
        char unused[512];                /* 512 unused NULL bytes (0xdc to 0x2dc) */
        char signature_1[512];           /* 512 byte Signature 1 */
        char signature_2[512];           /* 512 byte Signature 2 */
    } dlink_header_t;
"""

KEY = bytes.fromhex("c05fbf1936c99429ce2a0781f08d6ad8")
sha512 = hashlib.sha512()


class SHRSExtractor(Extractor):
    def __init__(self):
        self._struct_parser = StructParser(C_DEFINITIONS)

    def extract(self, inpath: Path, outdir: Path):
        outpath = outdir.joinpath(f"{inpath.name}.decrypted")
        with File.from_path(inpath) as file:
            header = self._struct_parser.parse(
                "dlink_header_t", file, endian=Endian.BIG
            )
            cipher = Cipher(algorithms.AES(KEY), modes.CBC(header.iv))
            decryptor = cipher.decryptor()
            outfile = outpath.open("wb")
            ciphertext = file.read(1024)
            while ciphertext and len(ciphertext) % 16 == 0:
                plaintext = decryptor.update(ciphertext)
                outfile.write(plaintext)
                ciphertext = file.read(1024)
        outfile.write(decryptor.finalize())
        outfile.close()


class SHRSHandler(StructHandler):
    NAME = "shrs"

    PATTERNS = [HexString("53 48 52 53")]

    C_DEFINITIONS = C_DEFINITIONS
    HEADER_STRUCT = "dlink_header_t"
    EXTRACTOR = SHRSExtractor()

    DOC = HandlerDoc(
        name="D-Link SHRS",
        description="SHRS is a D-Link firmware format with a custom header containing metadata, SHA-512 digests, and AES-CBC encryption parameters. The firmware data is encrypted using a fixed key and IV stored in the header.",
        handler_type=HandlerType.ARCHIVE,
        vendor="D-Link",
        references=[
            Reference(
                title="Breaking the D-Link DIR3060 Firmware Encryption - Recon - Part 1",
                url="https://0x00sec.org/t/breaking-the-d-link-dir3060-firmware-encryption-recon-part-1/21943",  # Replace with actual reference if available
            )
        ],
        limitations=[],
    )

    def is_valid_header(self, header, file: File) -> bool:
        if header.plaintext_size < len(header):
            return False

        if header.ciphertext_size % 16 != 0:
            return False

        if not 0 <= header.ciphertext_size - header.plaintext_size <= 16:
            return False

        digest_state = hashlib.sha512()
        digest_start = file.tell()

        for chunk in iterate_file(file, digest_start, header.ciphertext_size):
            digest_state.update(chunk)

        file.seek(digest_start, io.SEEK_SET)
        digest = digest_state.digest()
        return digest == header.encrypted_digest

    def calculate_chunk(self, file: File, start_offset: int) -> ValidChunk | None:
        header = self.parse_header(file, endian=Endian.BIG)

        if not self.is_valid_header(header, file):
            raise InvalidInputFormat("Invalid SHRS header.")

        return ValidChunk(
            start_offset=start_offset,
            end_offset=start_offset + len(header) + header.ciphertext_size,
        )
