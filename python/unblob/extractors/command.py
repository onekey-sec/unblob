import shlex
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

from structlog import get_logger

from unblob.models import DirectoryExtractor, ExtractError, Extractor
from unblob.report import (
    ExtractCommandFailedReport,
    ExtractorDependencyNotFoundReport,
    ExtractorTimedOut,
)
from unblob.size_limit import get_active_extraction

if TYPE_CHECKING:
    import io

# value that is high enough not to block long running execution such as extraction of large
# disk images, but small enough to make sure unblob finish its execution at some point.
COMMAND_TIMEOUT = 12 * 60 * 60

# how often (at most) the output size of a running command is checked against
# the maximum extracted size
SIZE_CHECK_INTERVAL = 1.0

logger = get_logger()


class Command(Extractor):
    def __init__(self, executable, *args, stdout: str | None = None):
        """Extract using external extractor and template parameters.

        Has extra support for extractors (notably 7z), which can not be directed to output to a file, but can extract to stdout:
        When the parameter `stdout` is set, the command's stdout will be redirected to `outdir / stdout`.
        """
        self._executable = executable
        self._command_template = [executable, *args]
        self._stdout = stdout

    def extract(self, inpath: Path, outdir: Path):
        cmd = self._make_extract_command(inpath, outdir)
        command = shlex.join(cmd)
        logger.debug("Running extract command", command=command)
        stdout_file: int | io.FileIO = subprocess.PIPE

        def no_op():
            pass

        cleanup = no_op

        try:
            if self._stdout:
                stdout_file = (outdir / self._stdout).open(mode="wb", buffering=0)
                cleanup = stdout_file.close

            with subprocess.Popen(
                cmd, stdout=stdout_file, stderr=subprocess.PIPE
            ) as proc:
                try:
                    stdout, stderr = _communicate(proc, command)
                except BaseException:
                    # like subprocess.run(), don't leave the command running
                    proc.kill()
                    raise
            if proc.returncode != 0:
                error_report = ExtractCommandFailedReport(
                    command=command,
                    stdout=stdout or b"",
                    stderr=stderr or b"",
                    exit_code=proc.returncode,
                )

                logger.error("Extract command failed", **error_report.model_dump())
                raise ExtractError(error_report)
        except FileNotFoundError:
            error_report = ExtractorDependencyNotFoundReport(
                dependencies=self.get_dependencies()
            )
            logger.error(
                "Can't run extract command. Is the extractor installed?",
                **error_report.model_dump(),
            )
            raise ExtractError(error_report) from None
        except subprocess.TimeoutExpired as e:
            error_report = ExtractorTimedOut(cmd=e.cmd, timeout=e.timeout)
            logger.error(
                "Extract command timed out.",
                **error_report.model_dump(),
            )
            raise ExtractError(error_report) from None
        finally:
            cleanup()

    def _make_extract_command(self, inpath: Path, outdir: Path):
        replacements = dict(inpath=inpath, outdir=outdir)

        args = []
        for t in self._command_template:
            try:
                args.append(t.format(**replacements))
            except KeyError as k:
                raise InvalidCommandTemplate("Invalid template placeholder", t) from k
            except ValueError as v:
                raise InvalidCommandTemplate("The template is malformed", t) from v
        return args

    def get_dependencies(self) -> list[str]:
        return [self._executable]


def _communicate(
    proc: subprocess.Popen,
    command: str,
) -> tuple[bytes | None, bytes | None]:
    """Wait for the command to finish, like ``subprocess.run`` does.

    With a maximum extracted size in effect, the output of the running
    extraction is periodically added to the total extracted size, and the
    command is killed once the total exceeds the limit.
    """
    extraction = get_active_extraction()
    deadline = time.monotonic() + COMMAND_TIMEOUT
    # Check often at first, to stop fast decompression bombs early, then back
    # off, to keep the cost of walking big output directories low.
    check_interval = SIZE_CHECK_INTERVAL / 16
    # time the last size check took, walking huge output trees can be slow
    check_duration = 0.0
    while True:
        timeout = max(deadline - time.monotonic(), 0)
        if extraction is not None:
            timeout = min(timeout, max(check_interval, 10 * check_duration))
            check_interval = min(check_interval * 2, SIZE_CHECK_INTERVAL)
        try:
            return proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass

        if extraction is not None:
            check_start = time.monotonic()
            extraction.update()
            check_duration = time.monotonic() - check_start
            if extraction.limit.is_exceeded():
                proc.kill()
                proc.communicate()
                error_report = extraction.limit.make_report()
                logger.error(
                    "Maximum extracted size exceeded, extract command killed",
                    command=command,
                    **error_report.model_dump(),
                )
                raise ExtractError(error_report)

        if time.monotonic() >= deadline:
            proc.kill()
            proc.communicate()
            raise subprocess.TimeoutExpired(command, COMMAND_TIMEOUT)


class MultiFileCommand(DirectoryExtractor):
    def __init__(self, *args, **kwargs):
        self._command = Command(*args, **kwargs)

    def extract(self, paths: list[Path], outdir: Path):
        return self._command.extract(paths[0], outdir)

    def get_dependencies(self) -> list[str]:
        return self._command.get_dependencies()


class InvalidCommandTemplate(ValueError):
    pass
