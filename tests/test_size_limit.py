import multiprocessing
from pathlib import Path

import pytest

from unblob.models import ExtractError, ExtractResult
from unblob.report import ExtractionProblem, MaxExtractedSizeExceededReport
from unblob.size_limit import (
    ExtractedSizeLimit,
    get_active_extraction,
    get_dir_size,
)


def test_get_dir_size(tmp_path: Path):
    (tmp_path / "a").write_bytes(b"x" * 10)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b").write_bytes(b"x" * 20)
    # symlinks are not followed
    (tmp_path / "link-to-a").symlink_to(tmp_path / "a")
    (tmp_path / "link-to-sub").symlink_to(tmp_path / "sub")

    assert get_dir_size(tmp_path) == 30


def test_get_dir_size_missing_dir(tmp_path: Path):
    assert get_dir_size(tmp_path / "nonexistent") == 0


def write_extractor(size: int, outdir: Path) -> ExtractResult | None:
    outdir.mkdir(exist_ok=True)
    (outdir / "data").write_bytes(b"\0" * size)
    return None


@pytest.mark.parametrize("max_size", [None, 0])
def test_limit_disabled(tmp_path: Path, max_size: int | None):
    limit = ExtractedSizeLimit(max_size)

    limit.extract(tmp_path / "out", write_extractor, 100, tmp_path / "out")

    assert limit.max_size is None
    assert not limit.is_reached()
    assert not limit.is_exceeded(10**15)


def test_limit_accounts_extracted_files(tmp_path: Path):
    limit = ExtractedSizeLimit(100)

    limit.extract(tmp_path / "out1", write_extractor, 40, tmp_path / "out1")
    limit.extract(tmp_path / "out2", write_extractor, 60, tmp_path / "out2")

    assert limit.extracted_size == 100
    assert limit.is_reached()
    assert not limit.is_exceeded()


def test_limit_refuses_extraction_when_reached(tmp_path: Path):
    limit = ExtractedSizeLimit(100)
    limit.add(100)

    with pytest.raises(ExtractError) as excinfo:
        limit.extract(tmp_path / "out", write_extractor, 1, tmp_path / "out")

    assert list(excinfo.value.reports) == [
        MaxExtractedSizeExceededReport(max_extracted_size=100, extracted_size=100)
    ]
    assert not (tmp_path / "out").exists()


def test_limit_reports_the_extraction_exceeding_it(tmp_path: Path):
    limit = ExtractedSizeLimit(100)
    problem = ExtractionProblem(problem="problem", resolution="resolution")

    def extractor(outdir: Path) -> ExtractResult:
        write_extractor(150, outdir)
        return ExtractResult(reports=[problem])

    with pytest.raises(ExtractError) as excinfo:
        limit.extract(tmp_path / "out", extractor, tmp_path / "out")

    # the reports of the extractor are kept
    assert list(excinfo.value.reports) == [
        problem,
        MaxExtractedSizeExceededReport(max_extracted_size=100, extracted_size=150),
    ]
    # the output of an extraction that cannot be interrupted is kept as is
    assert (tmp_path / "out" / "data").stat().st_size == 150


def test_limit_accounts_output_of_failed_extraction(tmp_path: Path):
    limit = ExtractedSizeLimit(100)

    def failing_extractor(outdir: Path):
        write_extractor(30, outdir)
        raise ExtractError

    with pytest.raises(ExtractError):
        limit.extract(tmp_path / "out", failing_extractor, tmp_path / "out")

    assert limit.extracted_size == 30


def test_limit_is_active_only_during_extraction(tmp_path: Path):
    limit = ExtractedSizeLimit(100)
    active_extractions = []

    def extractor(outdir: Path):
        del outdir
        active_extractions.append(get_active_extraction())

    limit.extract(tmp_path / "out", extractor, tmp_path / "out")

    [extraction] = active_extractions
    assert extraction is not None
    assert extraction.limit is limit
    assert extraction.extract_dir == tmp_path / "out"
    assert get_active_extraction() is None


def test_limit_is_shared_with_forked_processes():
    limit = ExtractedSizeLimit(100)

    process = multiprocessing.get_context("fork").Process(target=limit.add, args=(42,))
    process.start()
    process.join()

    assert process.exitcode == 0
    assert limit.extracted_size == 42
