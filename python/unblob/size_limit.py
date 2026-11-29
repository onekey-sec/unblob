"""Limit on the total size of extracted files (decompression bomb protection).

A small input can expand to an output many orders of magnitude bigger (zip
bombs, gzip'd zeros, archives nested in archives). Since unblob extracts
recursively, the total output of a single input file is capped: once the
extractors have written ``max_size`` bytes, no further chunk is extracted.

The counter is kept in shared memory, so every worker process sees the same
total. External extractors are additionally watched while they run, and they
are stopped as soon as their output would push the total over the limit (see
``unblob.extractors.command``).
"""

import contextvars
import ctypes
import multiprocessing
import os
from collections.abc import Callable
from pathlib import Path
from typing import ParamSpec

from structlog import get_logger

from .models import ExtractError, ExtractResult
from .report import MaxExtractedSizeExceededReport

logger = get_logger()

P = ParamSpec("P")

_active_extraction: contextvars.ContextVar["_ActiveExtraction | None"] = (
    contextvars.ContextVar("active_extraction", default=None)
)


def get_dir_size(path: Path) -> int:
    """Return the total apparent size of the regular files under ``path``.

    Symlinks are not followed. Files disappearing while we walk the tree (e.g.
    an extractor still running) are ignored.
    """
    total = 0
    try:
        entries = list(os.scandir(path))
    except OSError:
        return 0
    for entry in entries:
        try:
            if entry.is_dir(follow_symlinks=False):
                total += get_dir_size(Path(entry.path))
            elif entry.is_file(follow_symlinks=False):
                total += entry.stat(follow_symlinks=False).st_size
        except OSError:
            continue
    return total


class ExtractedSizeLimit:
    """Budget of bytes the extractors may write while processing one input file.

    ``max_size`` of ``None`` (or 0) disables the limit.

    Must be created before the worker processes are forked, so that they
    share the counter.
    """

    def __init__(self, max_size: int | None):
        self.max_size = max_size or None
        self._extracted_size = multiprocessing.get_context("fork").Value(
            ctypes.c_uint64, 0
        )

    @property
    def extracted_size(self) -> int:
        return self._extracted_size.value

    def add(self, size: int) -> None:
        with self._extracted_size.get_lock():
            self._extracted_size.value += size

    def is_reached(self) -> bool:
        """Whether the budget is used up, i.e. nothing should be extracted anymore."""
        return self.max_size is not None and self.extracted_size >= self.max_size

    def is_exceeded(self, pending: int = 0) -> bool:
        """Whether the total, plus ``pending`` bytes not yet accounted for, is over the limit."""
        return (
            self.max_size is not None and self.extracted_size + pending > self.max_size
        )

    def make_report(self, pending: int = 0) -> MaxExtractedSizeExceededReport:
        assert self.max_size is not None
        return MaxExtractedSizeExceededReport(
            max_extracted_size=self.max_size,
            extracted_size=self.extracted_size + pending,
        )

    def extract(
        self,
        extract_dir: Path,
        extract: Callable[P, ExtractResult | None],
        *args: P.args,
        **kwargs: P.kwargs,
    ) -> ExtractResult | None:
        """Run one extraction into ``extract_dir`` within the limit.

        - Refuses to start the extraction once the budget is used up.
        - Makes the limit visible to external extractor commands, which stop
          the extractor process when the limit is hit.
        - Adds whatever ended up in ``extract_dir`` to the total, even if the
          extraction failed or was stopped.
        - Reports the extraction that pushed the total over the limit. This
          only happens with extractors that cannot be stopped while running
          (Python code running in-process); their output is kept.

        Raises ``ExtractError`` with a ``MaxExtractedSizeExceededReport``
        whenever the limit prevented or interrupted the extraction.
        """
        if self.max_size is None:
            return extract(*args, **kwargs)

        if self.is_reached():
            report = self.make_report()
            logger.warning(
                "Maximum extracted size reached, chunk not extracted",
                extract_dir=extract_dir,
                **report.model_dump(),
            )
            raise ExtractError(report)

        extraction = _ActiveExtraction(self, extract_dir)
        token = _active_extraction.set(extraction)
        try:
            result = extract(*args, **kwargs)
        finally:
            _active_extraction.reset(token)
            extraction.update()

        if self.is_exceeded():
            report = self.make_report()
            logger.error(
                "Maximum extracted size exceeded",
                extract_dir=extract_dir,
                **report.model_dump(),
            )
            extraction_reports = result.reports if result else []
            raise ExtractError(*extraction_reports, report)

        return result


class _ActiveExtraction:
    """One running extraction, whose output is added to the total as it grows.

    Accounting the output of running extractions (not only of finished ones)
    makes extractions running in parallel see each other's output, so they
    are stopped together, and none of them can use up the whole budget on its
    own.
    """

    def __init__(self, limit: ExtractedSizeLimit, extract_dir: Path):
        self.limit = limit
        self.extract_dir = extract_dir
        self._accounted = 0

    def update(self) -> None:
        """Add the growth of ``extract_dir`` since the last update to the total."""
        size = get_dir_size(self.extract_dir)
        self.limit.add(size - self._accounted)
        self._accounted = size


def get_active_extraction() -> _ActiveExtraction | None:
    """Return the extraction running in the current context, if any."""
    return _active_extraction.get()
