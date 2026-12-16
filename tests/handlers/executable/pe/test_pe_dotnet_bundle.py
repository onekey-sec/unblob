from pathlib import Path

import pytest

from unblob.handlers.executable.pe._dotnet_bundle import (
    BUNDLE_MARKER,
    HEADER_OFFSET_SIZE,
    DotNetBundlePayload,
)
from unblob.handlers.executable.pe.pe import PEChunk, PEHandler
from unblob.report import ExtractionProblem, PathTraversalProblem
from unblob.testing import (
    PE_END,
    PE_PREFIX,
    PE_SIZE_OF_HEADERS,
    PE_SUFFIX,
    build_pe,
    calculate_chunk,
    find_chunks,
    with_dotnet_bundle,
)

FILES = {
    "app.dll": b"assembly" * 0x40,
    "app.runtimeconfig.json": b"{}",
    "en/app.resources.dll": b"resources" * 0x10,
}


BUNDLE_VARIANTS = pytest.mark.parametrize(
    "major_version, compress",
    [pytest.param(2, False, id="v2-stored"), pytest.param(6, True, id="v6-compressed")],
)


@BUNDLE_VARIANTS
def test_dotnet_bundle(major_version: int, compress: bool):
    bundle = with_dotnet_bundle(FILES, major_version=major_version, compress=compress)
    content = PE_PREFIX + bundle + PE_SUFFIX

    assert find_chunks(PEHandler, content) == [
        (len(PE_PREFIX), len(PE_PREFIX) + len(bundle))
    ]
    chunk = calculate_chunk(PEHandler, content, len(PE_PREFIX))
    assert isinstance(chunk, PEChunk)
    assert isinstance(chunk.payload, DotNetBundlePayload)


def test_truncated_dotnet_bundle():
    bundle = with_dotnet_bundle(FILES)
    assert find_chunks(PEHandler, PE_PREFIX + bundle[:-1]) == []


def test_unpatched_apphost_is_not_claimed():
    apphost = build_pe(section_data=bytes(HEADER_OFFSET_SIZE) + BUNDLE_MARKER)
    assert calculate_chunk(PEHandler, apphost + PE_SUFFIX) is None


def test_marker_after_the_image_is_ignored():
    content = build_pe() + PE_END.to_bytes(HEADER_OFFSET_SIZE, "little") + BUNDLE_MARKER
    assert calculate_chunk(PEHandler, content) is None


@pytest.mark.parametrize(
    "bundle",
    [
        pytest.param(
            with_dotnet_bundle(FILES, major_version=0),
            id="version",
        ),
        pytest.param(
            with_dotnet_bundle(FILES, file_count=0),
            id="no-files",
        ),
        pytest.param(
            with_dotnet_bundle(FILES, offset_shift=-1),
            id="before-image",
        ),
        pytest.param(
            with_dotnet_bundle(FILES, offset_shift=0x1000),
            id="after-header",
        ),
    ],
)
def test_invalid_dotnet_bundle_is_not_claimed(bundle: bytes):
    assert calculate_chunk(PEHandler, bundle) is None


def extract_bundle(tmp_path: Path, bundle: bytes):
    inpath = tmp_path / "app.exe"
    inpath.write_bytes(bundle)
    outdir = tmp_path / "out"
    outdir.mkdir()
    return outdir, DotNetBundlePayload.extractor.extract(inpath, outdir)


@BUNDLE_VARIANTS
def test_extraction(tmp_path: Path, major_version: int, compress: bool):
    outdir, result = extract_bundle(
        tmp_path,
        with_dotnet_bundle(FILES, major_version=major_version, compress=compress),
    )

    assert result is not None
    assert result.reports == []
    assert {
        path.relative_to(outdir).as_posix(): path.read_bytes()
        for path in outdir.rglob("*")
        if path.is_file()
    } == FILES


def test_extract_reports_path_traversal(tmp_path: Path):
    _, result = extract_bundle(tmp_path, with_dotnet_bundle({"../../evil.dll": b"x"}))

    assert result is not None
    assert [type(report) for report in result.reports] == [PathTraversalProblem]
    assert not (tmp_path / "evil.dll").exists()


@pytest.mark.parametrize(
    "decoy_offset",
    [
        pytest.param(0, id="unpatched"),
        pytest.param(PE_END * 2, id="past-the-end-of-file"),
        # the start of the first bundled file: not a bundle header
        pytest.param(PE_END, id="invalid-header"),
    ],
)
def test_decoy_marker_before_the_real_one(decoy_offset: int):
    bundle = bytearray(with_dotnet_bundle(FILES))
    # a marker in the header padding, before the section data
    marker_at = PE_SIZE_OF_HEADERS - len(BUNDLE_MARKER)
    assert not any(bundle[marker_at - HEADER_OFFSET_SIZE : PE_SIZE_OF_HEADERS])
    bundle[marker_at - HEADER_OFFSET_SIZE : marker_at] = decoy_offset.to_bytes(
        HEADER_OFFSET_SIZE, "little"
    )
    bundle[marker_at:PE_SIZE_OF_HEADERS] = BUNDLE_MARKER

    content = PE_PREFIX + bytes(bundle) + PE_SUFFIX
    assert find_chunks(PEHandler, content) == [
        (len(PE_PREFIX), len(PE_PREFIX) + len(bundle))
    ]


def test_corrupt_compressed_file_is_reported(tmp_path: Path):
    bundle = bytearray(with_dotnet_bundle(FILES, compress=True))
    # the first stored byte is the start of the first deflate stream
    bundle[PE_END] = 0xFF

    outdir, result = extract_bundle(tmp_path, bytes(bundle))

    assert result is not None
    assert [type(report) for report in result.reports] == [ExtractionProblem]
    assert not (outdir / "app.dll").exists()
    assert {
        path.relative_to(outdir).as_posix(): path.read_bytes()
        for path in outdir.rglob("*")
        if path.is_file()
    } == {name: data for name, data in FILES.items() if name != "app.dll"}
