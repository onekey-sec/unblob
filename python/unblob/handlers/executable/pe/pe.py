from pathlib import Path

import attrs

from unblob.file_utils import File, round_up
from unblob.models import (
    ExtractResult,
    Handler,
    HandlerDoc,
    HandlerType,
    HexString,
    Reference,
    ValidChunk,
)

from ._dotnet_bundle import DotNetBundlePayload
from ._headers import (
    CERTIFICATE_TABLE_ALIGNMENT,
    DataDirectory,
    PEHeaders,
)
from ._nsis import NSISPayload
from ._payload import PEPayload
from ._upx import UPXPayload

# Probed in order, the first payload found is extracted. NSIS comes first: makensis can
# compress its stub with UPX (!packhdr), and the installer data is what matters then.
PAYLOADS: tuple[PEPayload, ...] = (
    NSISPayload(),
    UPXPayload(),
    DotNetBundlePayload(),
)


@attrs.define(repr=False)
class PEChunk(ValidChunk):
    """A PE file with a payload, extracted with the payload's extractor."""

    payload: PEPayload = attrs.field(kw_only=True)

    def extract(self, inpath: Path, outdir: Path) -> ExtractResult | None:
        outdir.mkdir(parents=True, exist_ok=False)
        return self.payload.extractor.extract(inpath, outdir)


class PEHandler(Handler):
    NAME = "pe"

    PATTERNS = [
        # "MZ" followed by the DOS header up to e_lfanew, whose two upper bytes must be
        # zero: the PE signature sits within the first 64 KiB in practice.
        HexString("4d 5a [58] ?? ?? 00 00"),
    ]

    # each payload brings its own extractor, see PEChunk
    EXTRACTOR = None

    DOC = HandlerDoc(
        name="PE",
        description=(
            "PE (Portable Executable) is the executable file format of Windows and "
            "UEFI."
        ),
        handler_type=HandlerType.EXECUTABLE,
        vendor="Microsoft",
        references=[
            Reference(
                title="PE Format",
                url="https://learn.microsoft.com/en-us/windows/win32/debug/pe-format",
            ),
            Reference(
                title="NSIS firstheader definition (fileform.h, v3.11)",
                url="https://github.com/kichik/nsis/blob/v311/Source/exehead/fileform.h",
            ),
            Reference(
                title="UPX packheader definition (packhead.cpp, v4.2.2)",
                url="https://github.com/upx/upx/blob/v4.2.2/src/packhead.cpp",
            ),
            Reference(
                title=".NET single-file bundle manifest (Manifest.cs, v8.0.0)",
                url="https://github.com/dotnet/runtime/blob/v8.0.0/src/installer/managed/Microsoft.NET.HostModel/Bundle/Manifest.cs",
            ),
        ],
        limitations=[
            "Only NSIS, UPX and .NET single-file bundles are recognised.",
        ],
    )

    @staticmethod
    def _find_payload(
        file: File, headers: PEHeaders, image_end: int
    ) -> tuple[PEPayload, int] | None:
        """Return the first payload found in ``PAYLOADS`` order, with its end."""
        for payload in PAYLOADS:
            end = payload.get_end(file, headers, image_end)
            if end is not None:
                return payload, end
        return None

    @classmethod
    def get_dependencies(cls) -> list[str]:
        return [
            dependency
            for payload in PAYLOADS
            for dependency in payload.extractor.get_dependencies()
        ]

    def calculate_chunk(self, file: File, start_offset: int) -> ValidChunk | None:
        headers = PEHeaders.parse(file, start_offset)

        # offsets below are relative to start_offset
        found = self._find_payload(file, headers, headers.get_image_end(file))
        if found is None:
            # A PE without a known payload is not claimed: unblob has nothing to unpack,
            # and a chunk would hide its contents (e.g. data in resources) from the
            # pattern search, which keeps scanning the PE like any other data.
            return None
        payload, end = found

        # only a certificate table right after the image (or payload) belongs to this
        # PE, a table after other overlay data would pull that data into the chunk
        security = headers.get_data_directory(DataDirectory.SECURITY)
        if security is not None and security.virtual_address == round_up(
            end, CERTIFICATE_TABLE_ALIGNMENT
        ):
            end = security.virtual_address + security.dir_size

        return PEChunk(
            start_offset=start_offset, end_offset=start_offset + end, payload=payload
        )
