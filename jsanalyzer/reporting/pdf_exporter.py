"""
PDF Report Generator for JSAnalyzer.

Generates professional security assessment PDF reports.
Uses reportlab when available, falls back to a simple text-based PDF.
"""

import logging
import io
from typing import List, Dict, Any, Optional
from pathlib import Path
from datetime import datetime

from jsanalyzer.core.finding import Finding, Severity

logger = logging.getLogger(__name__)

# Try to import reportlab
try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch, mm
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        PageBreak, HRFlowable, KeepTogether,
    )
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False


# Severity colors for PDF
SEVERITY_COLORS = {
    "critical": (0.8, 0.0, 0.0),     # Dark red
    "high": (0.9, 0.3, 0.0),          # Orange-red
    "medium": (0.9, 0.6, 0.0),        # Orange
    "low": (0.8, 0.8, 0.0),           # Yellow
    "info": (0.4, 0.6, 0.8),          # Blue
}


class PDFReportGenerator:
    """
    Generate professional PDF security assessment reports.

    Features:
    - Executive summary with severity breakdown
    - Detailed findings with remediation steps
    - Severity-colored indicators
    - CWE/CVSS/OWASP references
    - Table of contents
    """

    def __init__(self):
        if not REPORTLAB_AVAILABLE:
            logger.warning(
                "reportlab not installed. "
                "Install with: pip install reportlab"
            )

    def generate(
        self,
        findings: List[Finding],
        output_path: str,
        target_name: str = "Target Application",
        scan_date: Optional[str] = None,
        page_size: str = "letter",
    ) -> Optional[str]:
        """
        Generate a PDF report from scan findings.

        Args:
            findings: List of Finding objects
            output_path: Path to save PDF
            target_name: Name of the scanned target
            scan_date: Scan date string (auto-detected if None)
            page_size: "letter" or "a4"

        Returns:
            Path to generated PDF, or None if reportlab unavailable
        """
        if not REPORTLAB_AVAILABLE:
            logger.warning(
                "Cannot generate PDF: reportlab not installed. "
                "Install with: pip install reportlab"
            )
            return self._generate_text_fallback(findings, output_path, target_name)

        scan_date = scan_date or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        size = A4 if page_size.lower() == "a4" else letter

        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)

        doc = SimpleDocTemplate(
            str(output),
            pagesize=size,
            rightMargin=0.75 * inch,
            leftMargin=0.75 * inch,
            topMargin=0.75 * inch,
            bottomMargin=0.75 * inch,
        )

        styles = self._create_styles()
        story = []

        # Title page
        story.extend(self._build_title_page(styles, target_name, scan_date))
        story.append(PageBreak())

        # Executive summary
        story.extend(self._build_executive_summary(styles, findings))
        story.append(Spacer(1, 20))

        # Severity distribution table
        story.extend(self._build_severity_table(styles, findings))
        story.append(Spacer(1, 20))

        # Detailed findings
        story.extend(self._build_findings_section(styles, findings))

        # Build the PDF
        try:
            doc.build(story)
            logger.info(f"PDF report generated: {output}")
            return str(output)
        except Exception as e:
            logger.error(f"Failed to generate PDF: {e}")
            return None

    def _create_styles(self):
        """Create custom paragraph styles."""
        styles = getSampleStyleSheet()

        styles.add(ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontSize=28,
            spaceAfter=6,
            alignment=TA_CENTER,
        ))

        styles.add(ParagraphStyle(
            name="ReportSubtitle",
            parent=styles["Normal"],
            fontSize=14,
            textColor=colors.grey,
            alignment=TA_CENTER,
            spaceAfter=30,
        ))

        styles.add(ParagraphStyle(
            name="SectionHeader",
            parent=styles["Heading1"],
            fontSize=18,
            spaceAfter=12,
            spaceBefore=20,
            textColor=colors.HexColor("#1a1a2e"),
        ))

        styles.add(ParagraphStyle(
            name="SubSection",
            parent=styles["Heading2"],
            fontSize=14,
            spaceAfter=8,
            spaceBefore=12,
        ))

        styles.add(ParagraphStyle(
            name="FindingTitle",
            parent=styles["Heading3"],
            fontSize=12,
            spaceAfter=4,
            spaceBefore=8,
            textColor=colors.HexColor("#16213e"),
        ))

        styles.add(ParagraphStyle(
            name="BodyJustified",
            parent=styles["Normal"],
            fontSize=10,
            alignment=TA_JUSTIFY,
            spaceAfter=6,
        ))

        styles.add(ParagraphStyle(
            name="CodeBlock",
            parent=styles["Code"],
            fontSize=8,
            backColor=colors.HexColor("#f5f5f5"),
            borderWidth=1,
            borderColor=colors.HexColor("#dddddd"),
            borderPadding=6,
            spaceAfter=8,
        ))

        styles.add(ParagraphStyle(
            name="SeverityCritical",
            parent=styles["Normal"],
            fontSize=10,
            textColor=colors.white,
            backColor=colors.HexColor("#cc0000"),
        ))

        return styles

    def _build_title_page(self, styles, target_name: str, scan_date: str):
        """Build the title page."""
        elements = []
        elements.append(Spacer(1, 2 * inch))
        elements.append(Paragraph("SECURITY ASSESSMENT REPORT", styles["ReportTitle"]))
        elements.append(Spacer(1, 10))
        elements.append(
            HRFlowable(width="60%", thickness=2, color=colors.HexColor("#1a1a2e"))
        )
        elements.append(Spacer(1, 20))
        elements.append(
            Paragraph(f"Target: {target_name}", styles["ReportSubtitle"])
        )
        elements.append(
            Paragraph(f"Date: {scan_date}", styles["ReportSubtitle"])
        )
        elements.append(
            Paragraph("Generated by JSAnalyzer Enterprise", styles["ReportSubtitle"])
        )
        elements.append(Spacer(1, 1 * inch))
        elements.append(
            Paragraph(
                "CONFIDENTIAL - For authorized recipients only.",
                styles["ReportSubtitle"],
            )
        )
        return elements

    def _build_executive_summary(self, styles, findings: List[Finding]):
        """Build executive summary section."""
        elements = []
        elements.append(
            Paragraph("1. Executive Summary", styles["SectionHeader"])
        )

        # Count by severity
        counts = self._count_by_severity(findings)
        total = len(findings)

        summary_text = (
            f"The security assessment identified <b>{total}</b> findings across "
            f"the analyzed JavaScript codebase. "
        )

        if counts.get("critical", 0) > 0:
            summary_text += (
                f"<font color='red'><b>{counts['critical']} critical</b></font> "
                f"vulnerabilities require immediate attention. "
            )

        if counts.get("high", 0) > 0:
            summary_text += (
                f"<b>{counts['high']} high severity</b> issues were also identified. "
            )

        if total == 0:
            summary_text = (
                "The security assessment did not identify any vulnerabilities "
                "in the analyzed JavaScript codebase. The application appears "
                "to follow secure coding practices."
            )

        elements.append(Paragraph(summary_text, styles["BodyJustified"]))
        return elements

    def _build_severity_table(self, styles, findings: List[Finding]):
        """Build severity distribution table."""
        elements = []
        elements.append(
            Paragraph("2. Severity Distribution", styles["SectionHeader"])
        )

        counts = self._count_by_severity(findings)

        data = [
            ["Severity", "Count", "Description"],
            [
                "Critical",
                str(counts.get("critical", 0)),
                "Immediate exploitation risk, high business impact",
            ],
            [
                "High",
                str(counts.get("high", 0)),
                "Significant security risk, requires prompt remediation",
            ],
            [
                "Medium",
                str(counts.get("medium", 0)),
                "Moderate risk, should be addressed in next release",
            ],
            [
                "Low",
                str(counts.get("low", 0)),
                "Minor risk, address as part of ongoing hardening",
            ],
            [
                "Info",
                str(counts.get("info", 0)),
                "Informational findings, best practice recommendations",
            ],
        ]

        table = Table(data, colWidths=[1.2 * inch, 0.8 * inch, 4.5 * inch])
        table.setStyle(
            TableStyle(
                [
                    # Header
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a2e")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 10),
                    ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                    ("ALIGN", (1, 0), (1, -1), "CENTER"),
                    # Severity row colors
                    ("BACKGROUND", (0, 1), (0, 1), colors.HexColor("#cc0000")),
                    ("TEXTCOLOR", (0, 1), (0, 1), colors.white),
                    ("BACKGROUND", (0, 2), (0, 2), colors.HexColor("#e65100")),
                    ("TEXTCOLOR", (0, 2), (0, 2), colors.white),
                    ("BACKGROUND", (0, 3), (0, 3), colors.HexColor("#e6a000")),
                    ("BACKGROUND", (0, 4), (0, 4), colors.HexColor("#e6e600")),
                    ("BACKGROUND", (0, 5), (0, 5), colors.HexColor("#6699cc")),
                    ("TEXTCOLOR", (0, 5), (0, 5), colors.white),
                    # Grid
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ROWBACKGROUNDS", (1, 1), (-1, -1), [colors.white, colors.HexColor("#f9f9f9")]),
                    ("FONTSIZE", (0, 1), (-1, -1), 9),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )

        elements.append(table)
        return elements

    def _build_findings_section(self, styles, findings: List[Finding]):
        """Build detailed findings section."""
        elements = []
        elements.append(PageBreak())
        elements.append(
            Paragraph("3. Detailed Findings", styles["SectionHeader"])
        )

        if not findings:
            elements.append(
                Paragraph(
                    "No vulnerabilities were identified.",
                    styles["BodyJustified"],
                )
            )
            return elements

        # Sort by severity: critical first
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(
            findings,
            key=lambda f: severity_order.get(
                f.severity.value if hasattr(f.severity, "value") else str(f.severity).lower(),
                5,
            ),
        )

        for i, finding in enumerate(sorted_findings, 1):
            finding_elements = self._build_single_finding(styles, finding, i)
            elements.extend(finding_elements)
            elements.append(Spacer(1, 12))

        return elements

    def _build_single_finding(self, styles, finding: Finding, index: int):
        """Build a single finding entry."""
        elements = []

        sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        sev_upper = sev.upper()

        # Finding header with severity indicator
        color_map = {
            "critical": "#cc0000",
            "high": "#e65100",
            "medium": "#e6a000",
            "low": "#cccc00",
            "info": "#6699cc",
        }
        sev_color = color_map.get(sev.lower(), "#666666")

        header_text = (
            f"<font color='{sev_color}'>[{sev_upper}]</font> "
            f"Finding #{index}: {finding.title}"
        )
        elements.append(Paragraph(header_text, styles["FindingTitle"]))

        # Metadata table
        metadata_rows = []

        vuln_type = (
            finding.vulnerability_type.value
            if hasattr(finding.vulnerability_type, "value")
            else str(finding.vulnerability_type)
        )
        metadata_rows.append(["Type", vuln_type])
        metadata_rows.append(["Severity", sev_upper])

        if hasattr(finding, "confidence") and finding.confidence:
            metadata_rows.append(["Confidence", f"{finding.confidence}%"])

        if hasattr(finding, "cwe_ids") and finding.cwe_ids:
            metadata_rows.append(["CWE", ", ".join(finding.cwe_ids)])

        if hasattr(finding, "cvss_score") and finding.cvss_score:
            metadata_rows.append(["CVSS Score", str(finding.cvss_score)])

        if hasattr(finding, "owasp_category") and finding.owasp_category:
            metadata_rows.append(["OWASP", finding.owasp_category])

        if finding.location:
            loc = finding.location
            loc_str = f"{loc.file_path}:{loc.line_start}"
            if loc.line_end and loc.line_end != loc.line_start:
                loc_str += f"-{loc.line_end}"
            metadata_rows.append(["Location", loc_str])

        if metadata_rows:
            meta_table = Table(
                metadata_rows,
                colWidths=[1.2 * inch, 5.3 * inch],
            )
            meta_table.setStyle(
                TableStyle(
                    [
                        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9),
                        ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#444444")),
                        ("TOPPADDING", (0, 0), (-1, -1), 2),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                        ("LEFTPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            elements.append(meta_table)
            elements.append(Spacer(1, 6))

        # Description
        desc = finding.description or "No description available."
        # Escape XML special chars for reportlab
        desc = desc.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        elements.append(Paragraph(f"<b>Description:</b> {desc}", styles["BodyJustified"]))

        # Code snippet
        if finding.location and finding.location.code_snippet:
            snippet = finding.location.code_snippet[:500]
            snippet = snippet.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            elements.append(Paragraph(f"<b>Code:</b>", styles["BodyJustified"]))
            elements.append(Paragraph(snippet, styles["CodeBlock"]))

        # Remediation
        if finding.remediation:
            remediation = finding.remediation[:800]
            remediation = remediation.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            remediation = remediation.replace("\n", "<br/>")
            elements.append(
                Paragraph(f"<b>Remediation:</b><br/>{remediation}", styles["BodyJustified"])
            )

        # Separator
        elements.append(
            HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#dddddd"))
        )

        return elements

    def _count_by_severity(self, findings: List[Finding]) -> Dict[str, int]:
        """Count findings by severity level."""
        counts: Dict[str, int] = {}
        for f in findings:
            sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity).lower()
            counts[sev.lower()] = counts.get(sev.lower(), 0) + 1
        return counts

    def _generate_text_fallback(
        self,
        findings: List[Finding],
        output_path: str,
        target_name: str,
    ) -> Optional[str]:
        """
        Fallback: generate a text-based report when reportlab is unavailable.
        Saves as .txt instead of .pdf.
        """
        output = Path(output_path).with_suffix(".txt")
        output.parent.mkdir(parents=True, exist_ok=True)

        lines = []
        lines.append("=" * 70)
        lines.append("SECURITY ASSESSMENT REPORT")
        lines.append(f"Target: {target_name}")
        lines.append(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"Generated by JSAnalyzer Enterprise")
        lines.append("=" * 70)
        lines.append("")

        # Severity counts
        counts = self._count_by_severity(findings)
        lines.append("SEVERITY DISTRIBUTION")
        lines.append("-" * 40)
        for sev in ["critical", "high", "medium", "low", "info"]:
            lines.append(f"  {sev.upper():<12} {counts.get(sev, 0)}")
        lines.append(f"  {'TOTAL':<12} {len(findings)}")
        lines.append("")

        # Detailed findings
        lines.append("DETAILED FINDINGS")
        lines.append("=" * 70)

        for i, finding in enumerate(findings, 1):
            sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
            lines.append(f"\n[{sev.upper()}] Finding #{i}: {finding.title}")
            lines.append("-" * 50)

            if finding.description:
                lines.append(f"Description: {finding.description[:500]}")

            if finding.location:
                loc = finding.location
                lines.append(f"Location: {loc.file_path}:{loc.line_start}")
                if loc.code_snippet:
                    lines.append(f"Code: {loc.code_snippet[:200]}")

            if hasattr(finding, "cwe_ids") and finding.cwe_ids:
                lines.append(f"CWE: {', '.join(finding.cwe_ids)}")

            if finding.remediation:
                lines.append(f"Remediation: {finding.remediation[:300]}")

            lines.append("")

        text = "\n".join(lines)

        try:
            with open(str(output), "w", encoding="utf-8") as f:
                f.write(text)
            logger.info(f"Text report generated (PDF unavailable): {output}")
            return str(output)
        except OSError as e:
            logger.error(f"Failed to generate text report: {e}")
            return None
