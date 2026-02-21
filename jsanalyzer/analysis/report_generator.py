"""
Bug Bounty Report Template Auto-Generation.

Generates professional reports formatted for HackerOne, Bugcrowd,
and generic markdown templates from scan findings.
"""

import logging
from typing import List, Dict, Any, Optional
from datetime import datetime

from jsanalyzer.core.finding import Finding, Severity

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Generates bug bounty platform-ready reports from findings.
    
    Supported formats:
    - HackerOne markdown
    - Bugcrowd markdown  
    - Generic markdown
    - JSON summary
    """
    
    SEVERITY_EMOJI = {
        Severity.CRITICAL: "🔴",
        Severity.HIGH: "🟠",
        Severity.MEDIUM: "🟡",
        Severity.LOW: "🔵",
        Severity.INFO: "⚪",
    }
    
    def __init__(self, scanner_version: str = "1.0.0"):
        self.scanner_version = scanner_version
    
    def generate_hackerone(self, findings: List[Finding], target: str = "") -> str:
        """Generate HackerOne-formatted report."""
        if not findings:
            return "# No vulnerabilities found\n\nThe scan completed with no findings."
        
        # Sort by severity
        findings = sorted(findings, key=lambda f: self._severity_order(f.severity))
        
        report = []
        report.append(f"# Security Assessment Report — {target or 'Target'}")
        report.append(f"**Scanner:** JSAnalyzer v{self.scanner_version}")
        report.append(f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M UTC')}")
        report.append(f"**Findings:** {len(findings)}")
        report.append("")
        
        # Summary table
        report.append("## Summary")
        report.append("")
        report.append("| Severity | Count |")
        report.append("|----------|-------|")
        severity_counts = self._count_by_severity(findings)
        for sev, count in severity_counts.items():
            emoji = self.SEVERITY_EMOJI.get(sev, "")
            report.append(f"| {emoji} {sev.value} | {count} |")
        report.append("")
        
        # Individual findings
        for i, f in enumerate(findings, 1):
            report.append(f"---\n")
            report.append(f"## {i}. {f.title}")
            report.append("")
            report.append(f"**Severity:** {self.SEVERITY_EMOJI.get(f.severity, '')} {f.severity.value}")
            
            if f.metadata and f.metadata.get('cwe'):
                report.append(f"**CWE:** {f.metadata['cwe']}")
            
            report.append("")
            report.append("### Description")
            report.append(f.description or "No description.")
            report.append("")
            
            if f.location:
                report.append("### Location")
                report.append(f"- **File:** `{f.location.file_path}`")
                report.append(f"- **Line:** {f.location.line_start}")
                if f.location.code_snippet:
                    report.append("\n```javascript")
                    report.append(f.location.code_snippet)
                    report.append("```\n")
            
            # Steps to reproduce (for HackerOne)
            report.append("### Steps to Reproduce")
            report.append(f"1. Navigate to the affected file: `{f.location.file_path if f.location else 'N/A'}`")
            report.append(f"2. Observe the vulnerable code at line {f.location.line_start if f.location else 'N/A'}")
            report.append(f"3. {f.description[:100] if f.description else 'See code snippet above'}")
            report.append("")
            
            # Impact
            report.append("### Impact")
            impact_map = {
                Severity.CRITICAL: "An attacker could achieve remote code execution or complete account takeover.",
                Severity.HIGH: "An attacker could steal sensitive data or bypass authentication controls.",
                Severity.MEDIUM: "An attacker could potentially exploit this for limited data exposure or CSRF.",
                Severity.LOW: "Minor security weakness with limited exploitability.",
                Severity.INFO: "Informational finding — low risk but worth noting.",
            }
            report.append(impact_map.get(f.severity, "Security impact to be assessed."))
            report.append("")
            
            # Remediation
            if f.metadata and f.metadata.get('remediation'):
                report.append("### Remediation")
                report.append(f.metadata['remediation'])
                report.append("")
            elif f.metadata and f.metadata.get('fix'):
                report.append("### Remediation")
                report.append(f.metadata['fix'])
                report.append("")
        
        return '\n'.join(report)
    
    def generate_bugcrowd(self, findings: List[Finding], target: str = "") -> str:
        """Generate Bugcrowd-formatted report (similar structure, different headers)."""
        # Bugcrowd uses VRT taxonomy — map our types
        report = self.generate_hackerone(findings, target)
        # Add Bugcrowd-specific header
        header = (
            f"**Platform:** Bugcrowd\n"
            f"**VRT Classification:** See individual findings\n\n"
        )
        return report.replace("## Summary", header + "## Summary")
    
    def generate_markdown(self, findings: List[Finding], target: str = "") -> str:
        """Generate generic markdown report."""
        return self.generate_hackerone(findings, target)
    
    def generate_json_summary(self, findings: List[Finding], target: str = "") -> Dict[str, Any]:
        """Generate JSON summary of findings."""
        severity_counts = self._count_by_severity(findings)
        
        return {
            "target": target,
            "scanner": f"JSAnalyzer v{self.scanner_version}",
            "timestamp": datetime.now().isoformat(),
            "total_findings": len(findings),
            "severity_breakdown": {
                sev.value: count for sev, count in severity_counts.items()
            },
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "description": f.description,
                    "file": f.location.file_path if f.location else None,
                    "line": f.location.line_start if f.location else None,
                    "cwe": f.metadata.get('cwe') if f.metadata else None,
                    "confidence": f.calculate_confidence(),
                }
                for f in findings
            ],
        }
    
    def _count_by_severity(self, findings: List[Finding]) -> Dict[Severity, int]:
        """Count findings by severity."""
        counts: Dict[Severity, int] = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return dict(sorted(counts.items(), key=lambda x: self._severity_order(x[0])))
    
    @staticmethod
    def _severity_order(severity: Severity) -> int:
        """Ordering: CRITICAL=0, HIGH=1, etc."""
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        return order.get(severity, 5)
