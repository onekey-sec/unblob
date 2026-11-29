import threading
from pathlib import Path, PosixPath
from unittest import mock

import pytest

from unblob.extractors import Command
from unblob.extractors import command as command_module
from unblob.extractors.command import InvalidCommandTemplate
from unblob.models import ExtractError
from unblob.report import (
    ExtractCommandFailedReport,
    ExtractorDependencyNotFoundReport,
    ExtractorTimedOut,
    MaxExtractedSizeExceededReport,
)
from unblob.size_limit import ExtractedSizeLimit, get_dir_size


def test_command_templating():
    command = Command("{outdir}", "{inpath},{outdir}")
    cmdline = command._make_extract_command(  # noqa: SLF001
        Path("inputdir") / "input.file", Path("output")
    )

    assert cmdline == ["output", "inputdir/input.file,output"]


@pytest.mark.parametrize(
    "template",
    [
        "{no_such_placeholder}",
        "{malformed",
    ],
)
def test_command_templating_with_invalid_substitution(template):
    command = Command(template)

    with pytest.raises(InvalidCommandTemplate, match=template):
        command._make_extract_command(Path("input"), Path("output"))  # noqa: SLF001


def test_command_execution(tmpdir: Path):
    outdir = PosixPath(tmpdir)
    # fmt: off
    command = Command(
        "python",
        "-c",
        "import pathlib\n"
        "pathlib.Path('{outdir}/created').touch()",
    )
    # fmt: on

    command.extract(Path("foo"), outdir)

    assert (outdir / Path("created")).is_file()


def test_command_execution_failure(tmpdir: Path):
    outdir = PosixPath(tmpdir)
    command = Command(
        "python",
        "-c",
        "import sys\n"
        "sys.stdout.write('stdout')\n"
        "sys.stderr.write('stderr')\n"
        "sys.exit(1)",
    )

    with pytest.raises(ExtractError) as excinfo:
        command.extract(Path("input"), outdir)

    assert list(excinfo.value.reports) == [
        ExtractCommandFailedReport.model_construct(
            command=mock.ANY,
            stdout=b"stdout",
            stderr=b"stderr",
            exit_code=1,
        )
    ]


def test_command_execution_failure_with_stdout_redirect(tmpdir: Path):
    outdir = PosixPath(tmpdir)
    command = Command(
        "python",
        "-c",
        "import sys\n"
        "sys.stdout.write('stdout')\n"
        "sys.stderr.write('stderr')\n"
        "sys.exit(1)",
        stdout="out.txt",
    )

    with pytest.raises(ExtractError) as excinfo:
        command.extract(Path("input"), outdir)

    assert (outdir / "out.txt").read_bytes() == b"stdout"
    assert list(excinfo.value.reports) == [
        ExtractCommandFailedReport.model_construct(
            command=mock.ANY,
            stdout=b"",
            stderr=b"stderr",
            exit_code=1,
        )
    ]


def test_command_not_found(tmpdir: Path):
    outdir = PosixPath(tmpdir)
    command = Command("this-command-should-not-exist-in-any-system")

    with pytest.raises(ExtractError) as excinfo:
        command.extract(Path("input"), outdir)

    assert list(excinfo.value.reports) == [
        ExtractorDependencyNotFoundReport(
            dependencies=["this-command-should-not-exist-in-any-system"],
        )
    ]


def test_command_timeout(tmpdir: Path):
    outdir = PosixPath(tmpdir)
    command = Command("python", "-c", "import time; time.sleep(60)")

    with (
        mock.patch.object(command_module, "COMMAND_TIMEOUT", 0.1),
        pytest.raises(ExtractError) as excinfo,
    ):
        command.extract(Path("input"), outdir)

    assert list(excinfo.value.reports) == [
        ExtractorTimedOut(cmd="python -c 'import time; time.sleep(60)'", timeout=0.1)
    ]


# write zeros until killed, like a decompression bomb would
ENDLESS_FILE_WRITER = (
    "import time\n"
    "with open('{outdir}/bomb', 'wb') as f:\n"
    "    while True:\n"
    "        f.write(bytes(64 * 1024))\n"
    "        f.flush()\n"
    "        time.sleep(0.001)"
)
ENDLESS_STDOUT_WRITER = (
    "import sys, time\n"
    "while True:\n"
    "    sys.stdout.buffer.write(bytes(64 * 1024))\n"
    "    sys.stdout.buffer.flush()\n"
    "    time.sleep(0.001)"
)


@pytest.mark.parametrize(
    "script, stdout",
    [
        pytest.param(ENDLESS_FILE_WRITER, None, id="file"),
        pytest.param(ENDLESS_STDOUT_WRITER, "bomb", id="stdout"),
    ],
)
def test_command_killed_when_exceeding_max_extracted_size(
    tmpdir: Path, script: str, stdout: str | None
):
    outdir = PosixPath(tmpdir)
    command = Command("python", "-c", script, stdout=stdout)
    limit = ExtractedSizeLimit(1024 * 1024)
    limit.add(512 * 1024)  # previous extractions

    with (
        mock.patch.object(command_module, "SIZE_CHECK_INTERVAL", 0.01),
        pytest.raises(ExtractError) as excinfo,
    ):
        limit.extract(outdir, command.extract, Path("input"), outdir)

    [report] = excinfo.value.reports
    assert isinstance(report, MaxExtractedSizeExceededReport)
    assert report.max_extracted_size == 1024 * 1024
    assert report.extracted_size > 1024 * 1024
    # the output of the killed command is kept and counted
    assert limit.extracted_size == 512 * 1024 + (outdir / "bomb").stat().st_size
    assert limit.is_exceeded()


def test_command_within_max_extracted_size(tmpdir: Path):
    outdir = PosixPath(tmpdir)
    command = Command(
        "python", "-c", "open('{outdir}/created', 'wb').write(bytes(1000))"
    )
    limit = ExtractedSizeLimit(1024 * 1024)

    with mock.patch.object(command_module, "SIZE_CHECK_INTERVAL", 0.01):
        limit.extract(outdir, command.extract, Path("input"), outdir)

    assert (outdir / "created").stat().st_size == 1000
    assert limit.extracted_size == 1000


SLOW_FILE_WRITER = (
    "import time\n"
    "with open('{outdir}/bomb', 'wb') as f:\n"
    "    while True:\n"
    "        f.write(bytes(16 * 1024))\n"
    "        f.flush()\n"
    "        time.sleep(0.005)"
)


def test_parallel_commands_share_max_extracted_size(tmp_path: Path):
    # Two bombs extracted in parallel are stopped once they write the limit
    # together, not once each of them wrote the limit on its own.
    max_size = 1024 * 1024
    limit = ExtractedSizeLimit(max_size)
    command = Command("python", "-c", SLOW_FILE_WRITER)
    errors = []

    def extract(outdir: Path):
        outdir.mkdir()
        try:
            limit.extract(outdir, command.extract, Path("input"), outdir)
        except ExtractError as e:
            errors.append(e)

    with mock.patch.object(command_module, "SIZE_CHECK_INTERVAL", 0.01):
        threads = [
            threading.Thread(target=extract, args=(tmp_path / f"out{i}",))
            for i in range(2)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    assert len(errors) == 2
    assert limit.extracted_size == get_dir_size(tmp_path)
    assert max_size < limit.extracted_size < max_size * 3 // 2
