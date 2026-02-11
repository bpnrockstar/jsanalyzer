"""
Interactive CLI Dashboard for JSAnalyzer.

Uses the 'rich' library to provide real-time scan progress,
findings summary, and severity breakdown in the terminal.
"""

import logging
import time
from typing import List, Dict, Any, Optional

from jsanalyzer.core.finding import Finding, Severity

logger = logging.getLogger(__name__)

# Rich library (already in requirements.txt)
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import (
        Progress, SpinnerColumn, BarColumn, TextColumn,
        TimeElapsedColumn, TimeRemainingColumn, MofNCompleteColumn,
    )
    from rich.layout import Layout
    from rich.text import Text
    from rich.columns import Columns
    from rich import box
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


# Severity to color mapping
SEVERITY_STYLES = {
    "critical": "bold red",
    "high": "bold bright_red",
    "medium": "bold yellow",
    "low": "bold bright_yellow",
    "info": "bold blue",
}

SEVERITY_EMOJI = {
    "critical": "[red]CRIT[/]",
    "high": "[bright_red]HIGH[/]",
    "medium": "[yellow]MED [/]",
    "low": "[bright_yellow]LOW [/]",
    "info": "[blue]INFO[/]",
}


class ScanDashboard:
    """
    Rich-based interactive CLI dashboard for scan progress and results.

    Features:
    - Real-time progress bar with file count
    - Live findings counter by severity
    - Final findings summary table
    - Scan statistics panel
    """

    def __init__(self):
        if not RICH_AVAILABLE:
            logger.warning("'rich' library not available, using basic output")
        self.console = Console() if RICH_AVAILABLE else None
        self._findings_count: Dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        self._total_findings = 0
        self._start_time = None

    def print_banner(self):
        """Print a styled banner."""
        if not self.console:
            print("\n=== JSAnalyzer Enterprise - Security Scanner ===\n")
            return

        banner_text = Text()
        banner_text.append("JSAnalyzer Enterprise", style="bold cyan")
        banner_text.append(" - ", style="dim")
        banner_text.append("JavaScript Security Scanner", style="bold white")

        self.console.print(
            Panel(
                banner_text,
                border_style="cyan",
                box=box.DOUBLE,
                padding=(1, 2),
            )
        )

    def create_progress(self, total_files: int) -> Any:
        """
        Create a progress context manager for file scanning.

        Usage:
            with dashboard.create_progress(100) as progress:
                task = progress.add_task("Scanning", total=100)
                for file in files:
                    scan(file)
                    progress.update(task, advance=1)
        """
        self._start_time = time.time()

        if not RICH_AVAILABLE:
            return _FallbackProgress(total_files)

        return Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(bar_width=40),
            MofNCompleteColumn(),
            TextColumn("[cyan]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            console=self.console,
        )

    def update_finding_count(self, finding: Finding):
        """Track a new finding by severity."""
        sev = (
            finding.severity.value
            if hasattr(finding.severity, "value")
            else str(finding.severity).lower()
        )
        self._findings_count[sev.lower()] = (
            self._findings_count.get(sev.lower(), 0) + 1
        )
        self._total_findings += 1

    def show_findings_table(self, findings: List[Finding]):
        """Display findings in a formatted table."""
        if not self.console:
            self._print_findings_basic(findings)
            return

        if not findings:
            self.console.print(
                Panel(
                    "[green]No vulnerabilities found![/]",
                    title="Results",
                    border_style="green",
                )
            )
            return

        table = Table(
            title="Vulnerability Findings",
            box=box.ROUNDED,
            show_lines=True,
            title_style="bold white",
        )

        table.add_column("#", style="dim", width=4, justify="right")
        table.add_column("Severity", width=10, justify="center")
        table.add_column("Type", style="cyan", width=20)
        table.add_column("Title", style="white", width=35)
        table.add_column("Conf.", width=6, justify="right")
        table.add_column("Location", style="dim", width=25)

        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(
            findings,
            key=lambda f: severity_order.get(
                f.severity.value
                if hasattr(f.severity, "value")
                else str(f.severity).lower(),
                5,
            ),
        )

        for i, finding in enumerate(sorted_findings, 1):
            sev = (
                finding.severity.value
                if hasattr(finding.severity, "value")
                else str(finding.severity)
            ).lower()

            sev_display = SEVERITY_EMOJI.get(sev, sev.upper())
            vuln_type = (
                finding.vulnerability_type.value
                if hasattr(finding.vulnerability_type, "value")
                else str(finding.vulnerability_type)
            )

            confidence = ""
            if hasattr(finding, "confidence") and finding.confidence:
                confidence = f"{finding.confidence}%"

            location = ""
            if finding.location:
                fname = Path(finding.location.file_path).name if finding.location.file_path else ""
                line = finding.location.line_start or ""
                location = f"{fname}:{line}" if fname else ""

            title = finding.title[:33] + ".." if len(finding.title) > 35 else finding.title
            vuln_type = vuln_type[:18] + ".." if len(vuln_type) > 20 else vuln_type

            table.add_row(
                str(i), sev_display, vuln_type, title, confidence, location
            )

        self.console.print(table)

    def show_summary(
        self,
        findings: List[Finding],
        files_scanned: int = 0,
        scan_duration: float = 0.0,
        extra_stats: Optional[Dict[str, Any]] = None,
    ):
        """Display scan summary with statistics."""
        if not self.console:
            self._print_summary_basic(findings, files_scanned, scan_duration)
            return

        counts = self._count_by_severity(findings)

        # Severity breakdown
        sev_parts = []
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = counts.get(sev, 0)
            if count > 0:
                style = SEVERITY_STYLES.get(sev, "white")
                sev_parts.append(f"[{style}]{sev.upper()}: {count}[/]")

        sev_text = " | ".join(sev_parts) if sev_parts else "[green]No findings[/]"

        # Stats
        stats_lines = [
            f"[bold]Total Findings:[/] {len(findings)}",
            sev_text,
            f"[bold]Files Scanned:[/] {files_scanned}",
            f"[bold]Scan Duration:[/] {scan_duration:.1f}s",
        ]

        if extra_stats:
            for key, value in extra_stats.items():
                stats_lines.append(f"[bold]{key}:[/] {value}")

        self.console.print(
            Panel(
                "\n".join(stats_lines),
                title="[bold]Scan Summary[/]",
                border_style="cyan",
                box=box.ROUNDED,
            )
        )

    def show_detector_stats(self, detector_results: Dict[str, int]):
        """Show findings per detector."""
        if not self.console:
            return

        table = Table(
            title="Detector Results",
            box=box.SIMPLE,
        )
        table.add_column("Detector", style="cyan")
        table.add_column("Findings", justify="right", style="bold")

        for detector, count in sorted(
            detector_results.items(), key=lambda x: x[1], reverse=True
        ):
            if count > 0:
                table.add_row(detector, str(count))

        if table.row_count > 0:
            self.console.print(table)

    def _count_by_severity(self, findings: List[Finding]) -> Dict[str, int]:
        """Count findings by severity."""
        counts: Dict[str, int] = {}
        for f in findings:
            sev = (
                f.severity.value
                if hasattr(f.severity, "value")
                else str(f.severity).lower()
            )
            counts[sev.lower()] = counts.get(sev.lower(), 0) + 1
        return counts

    def _print_findings_basic(self, findings: List[Finding]):
        """Basic text output when rich is unavailable."""
        if not findings:
            print("\nNo vulnerabilities found!")
            return

        print(f"\n{'#':<4} {'Severity':<10} {'Type':<22} {'Title'}")
        print("-" * 75)
        for i, f in enumerate(findings, 1):
            sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            vuln = (
                f.vulnerability_type.value
                if hasattr(f.vulnerability_type, "value")
                else str(f.vulnerability_type)
            )
            print(f"{i:<4} {sev.upper():<10} {vuln:<22} {f.title}")

    def _print_summary_basic(
        self, findings: List[Finding], files_scanned: int, scan_duration: float
    ):
        """Basic text summary when rich is unavailable."""
        counts = self._count_by_severity(findings)
        print(f"\nScan Summary:")
        print(f"  Total Findings: {len(findings)}")
        for sev in ["critical", "high", "medium", "low", "info"]:
            if counts.get(sev, 0) > 0:
                print(f"  {sev.upper()}: {counts[sev]}")
        print(f"  Files Scanned: {files_scanned}")
        print(f"  Duration: {scan_duration:.1f}s")


class _FallbackProgress:
    """Fallback progress when rich is unavailable."""

    def __init__(self, total: int):
        self.total = total
        self._current = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        print()  # New line after progress

    def add_task(self, description: str, total: int = 0):
        print(f"{description} ({total or self.total} files)...")
        return 0

    def update(self, task_id: int, advance: int = 1):
        self._current += advance
        if self._current % 10 == 0 or self._current == self.total:
            print(f"  Progress: {self._current}/{self.total}", end="\r")


# Import Path for use in show_findings_table
from pathlib import Path
