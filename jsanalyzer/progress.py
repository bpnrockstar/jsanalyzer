"""
Progress bar utilities for JSAnalyzer.
Provides rich progress display with ETA, file names, and phase tracking.
Falls back gracefully if tqdm is not installed.
"""

import time
import sys
import logging
from typing import Optional, Iterable, Callable, Any

logger = logging.getLogger(__name__)

# Try to import tqdm for rich progress bars
try:
    from tqdm import tqdm
    TQDM_AVAILABLE = True
except ImportError:
    TQDM_AVAILABLE = False


class PhaseTimer:
    """Track timing for each scan phase."""

    def __init__(self):
        self.phases = {}
        self._current_phase = None
        self._phase_start = None

    def start_phase(self, name: str) -> None:
        self._current_phase = name
        self._phase_start = time.time()

    def end_phase(self, name: Optional[str] = None) -> float:
        phase = name or self._current_phase
        if phase and self._phase_start:
            elapsed = time.time() - self._phase_start
            self.phases[phase] = elapsed
            self._current_phase = None
            self._phase_start = None
            return elapsed
        return 0.0

    def get_summary(self) -> str:
        """Return a formatted timing summary."""
        if not self.phases:
            return "No phases recorded"

        lines = ["Phase Timing Summary:", "-" * 50]
        total = sum(self.phases.values())
        for name, elapsed in self.phases.items():
            pct = (elapsed / total * 100) if total > 0 else 0
            lines.append(f"  {name:<40} {elapsed:>7.1f}s  ({pct:.0f}%)")
        lines.append("-" * 50)
        lines.append(f"  {'TOTAL':<40} {total:>7.1f}s")
        return "\n".join(lines)


def progress_bar(
    iterable: Iterable,
    total: Optional[int] = None,
    desc: str = "",
    unit: str = "it",
    leave: bool = True,
    disable: bool = False,
    file=None,
) -> Iterable:
    """
    Wrap an iterable with a progress bar.
    Uses tqdm if available, otherwise a simple fallback.

    Args:
        iterable: Items to iterate over
        total: Total count (auto-detected for lists)
        desc: Description prefix
        unit: Unit name (e.g., 'files', 'detectors')
        leave: Keep the progress bar after completion
        disable: Disable progress bar entirely
        file: Output stream (defaults to stderr)

    Returns:
        Wrapped iterable with progress display
    """
    if disable:
        return iterable

    if file is None:
        file = sys.stderr

    if TQDM_AVAILABLE:
        return tqdm(
            iterable,
            total=total,
            desc=desc,
            unit=unit,
            leave=leave,
            file=file,
            ncols=100,
            bar_format='{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]',
        )
    else:
        return _FallbackProgress(iterable, total=total, desc=desc, unit=unit, file=file)


def progress_counter(
    total: int,
    desc: str = "",
    unit: str = "it",
    file=None,
):
    """
    Create a manual progress bar that can be updated with .update().
    Useful for futures/callback-based workflows.

    Returns:
        A progress bar object with .update(n) and .close() methods.
    """
    if file is None:
        file = sys.stderr

    if TQDM_AVAILABLE:
        return tqdm(
            total=total,
            desc=desc,
            unit=unit,
            file=file,
            ncols=100,
            bar_format='{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}]',
        )
    else:
        return _FallbackCounter(total=total, desc=desc, unit=unit, file=file)


class _FallbackProgress:
    """Simple fallback progress display when tqdm is not installed."""

    def __init__(self, iterable, total=None, desc="", unit="it", file=None):
        self._iterable = iterable
        self._total = total or (len(iterable) if hasattr(iterable, '__len__') else None)
        self._desc = desc
        self._unit = unit
        self._file = file or sys.stderr
        self._count = 0
        self._start = time.time()
        self._last_print = 0

    def __iter__(self):
        for item in self._iterable:
            yield item
            self._count += 1
            now = time.time()
            # Print every 2 seconds or on completion
            if now - self._last_print >= 2 or self._count == self._total:
                self._print_status()
                self._last_print = now

        # Final newline
        if self._count > 0:
            print(file=self._file)

    def _print_status(self):
        elapsed = time.time() - self._start
        rate = self._count / elapsed if elapsed > 0 else 0

        if self._total:
            pct = self._count / self._total * 100
            remaining = (self._total - self._count) / rate if rate > 0 else 0
            msg = (
                f"\r  {self._desc}: {self._count}/{self._total} {self._unit} "
                f"({pct:.0f}%) [{elapsed:.0f}s elapsed, ~{remaining:.0f}s remaining]"
            )
        else:
            msg = f"\r  {self._desc}: {self._count} {self._unit} [{elapsed:.0f}s elapsed]"

        print(msg, end="", file=self._file, flush=True)


class _FallbackCounter:
    """Simple fallback manual counter when tqdm is not installed."""

    def __init__(self, total=0, desc="", unit="it", file=None):
        self._total = total
        self._desc = desc
        self._unit = unit
        self._file = file or sys.stderr
        self._count = 0
        self._start = time.time()
        self._last_print = 0

    def update(self, n=1):
        self._count += n
        now = time.time()
        if now - self._last_print >= 2 or self._count == self._total:
            self._print_status()
            self._last_print = now

    def set_postfix_str(self, text):
        """Compatibility with tqdm.set_postfix_str."""
        pass

    def close(self):
        if self._count > 0:
            self._print_status()
            print(file=self._file)

    def _print_status(self):
        elapsed = time.time() - self._start
        rate = self._count / elapsed if elapsed > 0 else 0

        if self._total:
            pct = self._count / self._total * 100
            remaining = (self._total - self._count) / rate if rate > 0 else 0
            msg = (
                f"\r  {self._desc}: {self._count}/{self._total} {self._unit} "
                f"({pct:.0f}%) [{elapsed:.0f}s elapsed, ~{remaining:.0f}s remaining]"
            )
        else:
            msg = f"\r  {self._desc}: {self._count} {self._unit} [{elapsed:.0f}s elapsed]"

        print(msg, end="", file=self._file, flush=True)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def phase_header(name: str, phase_num: str = "") -> str:
    """Generate a formatted phase header with timestamp."""
    timestamp = time.strftime("%H:%M:%S")
    prefix = f"[{timestamp}] "
    if phase_num:
        return f"\n{'=' * 60}\n{prefix}PHASE {phase_num}: {name}\n{'=' * 60}"
    return f"\n{'=' * 60}\n{prefix}{name}\n{'=' * 60}"
