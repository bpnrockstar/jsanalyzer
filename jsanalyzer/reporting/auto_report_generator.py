"""
Auto-Report Generator - One-Click Bug Bounty Reports.

Generates professional, platform-specific reports for:
- HackerOne
- Bugcrowd
- Intigriti
- Generic Markdown

Features:
- Auto-impact calculation
- CVSS scoring
- PoC generation
- Remediation steps
- Asset inventory
"""

import json
import logging
from typing import List, Dict, Any, Optional
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, Severity, VulnerabilityType

logger = logging.getLogger(__name__)


@dataclass
class ReportMetadata:
    """Metadata for the generated report."""
    target_domain: str
    scan_date: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    scanner_version: str = "1.0.0"


class AutoReportGenerator:
    """
    Automatically generates professional bug bounty reports.
    
    Supports multiple platforms and formats.
    """
    
    # CVSS base scores by vulnerability type
    CVSS_SCORES = {
        VulnerabilityType.DOM_XSS: 7.1,
        VulnerabilityType.PROTOTYPE_POLLUTION: 8.1,
        VulnerabilityType.OPEN_REDIRECT: 4.7,
        VulnerabilityType.CSRF: 6.5,
        VulnerabilityType.SSRF: 9.1,
        VulnerabilityType.SQL_INJECTION: 9.8,
        VulnerabilityType.AUTH_BYPASS: 9.1,
        VulnerabilityType.INFO_DISCLOSURE: 5.3,
    }
    
    # Impact templates by vulnerability type
    IMPACT_TEMPLATES = {
        VulnerabilityType.DOM_XSS: """
**Impact:**
An attacker can execute arbitrary JavaScript in the victim's browser, leading to:
- Session hijacking (steal cookies/tokens)
- Keylogging and form data theft
- Phishing attacks via fake login forms
- Malware distribution
- Account takeover when combined with CSRF
        """,
        VulnerabilityType.PROTOTYPE_POLLUTION: """
**Impact:**
Prototype pollution can lead to:
- Remote Code Execution (RCE) via gadget chains
- Denial of Service (DoS)
- Authentication bypass
- Property injection attacks
        """,
        VulnerabilityType.OPEN_REDIRECT: """
**Impact:**
Open redirects enable:
- Phishing attacks (redirect to attacker.com that looks like target.com)
- OAuth token theft (redirect to attacker after OAuth flow)
- Bypassing URL whitelists
- Social engineering attacks
        """,
        VulnerabilityType.CSRF: """
**Impact:**
CSRF allows attackers to:
- Perform state-changing actions on behalf of the victim
- Change account settings (email, password)
- Make unauthorized transactions
- Delete user data
        """,
        VulnerabilityType.SSRF: """
**Impact:**
SSRF can lead to:
- Internal network scanning
- Access to cloud metadata (AWS, GCP, Azure credentials)
- Reading local files via file:// protocol
- Port scanning and service fingerprinting
- Bypassing firewalls and IP whitelists
        """,
    }
    
    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_hackerone_report(
        self,
        findings: List[Finding],
        metadata: ReportMetadata,
        output_file: Optional[str] = None
    ) -> str:
        """
        Generate HackerOne-formatted markdown report.
        
        Args:
            findings: List of findings to include
            metadata: Report metadata
            output_file: Optional output filename
            
        Returns:
            Path to generated report
        """
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"hackerone_report_{timestamp}.md"
        
        output_path = self.output_dir / output_file
        
        # Group findings by severity
        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        high = [f for f in findings if f.severity == Severity.HIGH]
        medium = [f for f in findings if f.severity == Severity.MEDIUM]
        low = [f for f in findings if f.severity == Severity.LOW]
        
        report_lines = []
        
        # Header
        report_lines.append(f"# Security Vulnerability Report - {metadata.target_domain}")
        report_lines.append(f"\n**Scan Date:** {metadata.scan_date}")
        report_lines.append(f"**Total Findings:** {metadata.total_findings}")
        report_lines.append("")
        
        # Executive Summary
        report_lines.append("## Executive Summary")
        report_lines.append("")
        report_lines.append(f"This report details {metadata.total_findings} security vulnerabilities discovered in `{metadata.target_domain}` using automated static analysis.")
        report_lines.append("")
        report_lines.append("**Severity Breakdown:**")
        report_lines.append(f"- 🔴 Critical: {metadata.critical_count}")
        report_lines.append(f"- 🟠 High: {metadata.high_count}")
        report_lines.append(f"- 🟡 Medium: {metadata.medium_count}")
        report_lines.append(f"- 🟢 Low: {metadata.low_count}")
        report_lines.append("")
        
        # Critical findings first
        if critical:
            report_lines.append("---")
            report_lines.append("")
            report_lines.append("# 🔴 Critical Severity Findings")
            report_lines.append("")
            for i, finding in enumerate(critical, 1):
                report_lines.extend(self._format_finding_hackerone(finding, i))
        
        # High severity
        if high:
            report_lines.append("---")
            report_lines.append("")
            report_lines.append("# 🟠 High Severity Findings")
            report_lines.append("")
            for i, finding in enumerate(high, 1):
                report_lines.extend(self._format_finding_hackerone(finding, i))
        
        # Medium severity
        if medium:
            report_lines.append("---")
            report_lines.append("")
            report_lines.append("# 🟡 Medium Severity Findings")
            report_lines.append("")
            for i, finding in enumerate(medium, 1):
                report_lines.extend(self._format_finding_hackerone(finding, i))
        
        # Write report
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(report_lines))
        
        logger.info(f"HackerOne report generated: {output_path}")
        return str(output_path)
    
    def _format_finding_hackerone(self, finding: Finding, index: int) -> List[str]:
        """Format a single finding for HackerOne."""
        lines = []
        
        lines.append(f"## {index}. {finding.title}")
        lines.append("")
        
        # CVSS Score
        cvss = self._calculate_cvss(finding)
        lines.append(f"**CVSS Score:** {cvss} ({finding.severity.value.upper()})")
        lines.append("")
        
        # Summary
        lines.append("### Summary")
        lines.append(finding.description.split('\n')[0])  # First line
        lines.append("")
        
        # Vulnerability Details
        lines.append("### Vulnerability Details")
        lines.append(finding.description)
        lines.append("")
        
        # Impact
        impact = self._get_impact(finding)
        if impact:
            lines.append("### Impact")
            lines.append(impact.strip())
            lines.append("")
        
        # Steps to Reproduce
        lines.append("### Steps to Reproduce")
        poc = finding.metadata.get('poc', '')
        if poc:
            lines.append("```")
            lines.append(poc)
            lines.append("```")
        else:
            lines.append(f"1. Navigate to the affected file: `{finding.location.file_path}`")
            lines.append(f"2. Review line {finding.location.line_start}")
            lines.append("3. Exploit the vulnerability as described above")
        lines.append("")
        
        # Remediation
        lines.append("### Remediation")
        lines.append(finding.remediation or "Apply security best practices for this vulnerability type.")
        lines.append("")
        
        # Supporting Material
        if finding.location:
            lines.append("### Supporting Material/References")
            lines.append(f"- **File:** `{finding.location.file_path}`")
            lines.append(f"- **Line:** {finding.location.line_start}")
            if finding.metadata.get('code_snippet'):
                lines.append("")
                lines.append("**Code Snippet:**")
                lines.append("```javascript")
                lines.append(finding.metadata['code_snippet'])
                lines.append("```")
        lines.append("")
        
        return lines
    
    def generate_bugcrowd_report(
        self,
        findings: List[Finding],
        metadata: ReportMetadata,
        output_file: Optional[str] = None
    ) -> str:
        """Generate Bugcrowd-formatted report."""
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"bugcrowd_report_{timestamp}.md"
        
        output_path = self.output_dir / output_file
        
        report_lines = []
        
        # Bugcrowd prefers concise reports
        report_lines.append(f"# Vulnerability Report: {metadata.target_domain}")
        report_lines.append("")
        report_lines.append(f"**Submitted:** {metadata.scan_date}")
        report_lines.append(f"**Findings:** {metadata.total_findings} vulnerabilities")
        report_lines.append("")
        
        # List all findings with priority
        for finding in sorted(findings, key=lambda f: f.severity.value, reverse=True):
            report_lines.append("---")
            report_lines.append("")
            report_lines.extend(self._format_finding_bugcrowd(finding))
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(report_lines))
        
        logger.info(f"Bugcrowd report generated: {output_path}")
        return str(output_path)
    
    def _format_finding_bugcrowd(self, finding: Finding) -> List[str]:
        """Format finding for Bugcrowd (more concise)."""
        lines = []
        
        lines.append(f"## {finding.title}")
        lines.append("")
        lines.append(f"**Priority:** {finding.severity.value.upper()}")
        lines.append(f"**VRT Category:** {self._get_vrt_category(finding)}")
        lines.append("")
        
        lines.append("**Description:**")
        lines.append(finding.description[:500] + "..." if len(finding.description) > 500 else finding.description)
        lines.append("")
        
        lines.append("**Proof of Concept:**")
        lines.append(f"File: `{finding.location.file_path}:{finding.location.line_start}`")
        lines.append("")
        
        lines.append("**Remediation:**")
        lines.append(finding.remediation or "Follow OWASP guidelines.")
        lines.append("")
        
        return lines
    
    def generate_asset_inventory(
        self,
        findings: List[Finding],
        output_file: Optional[str] = None
    ) -> str:
        """Generate asset inventory table."""
        if not output_file:
            output_file = "asset_inventory.md"
        
        output_path = self.output_dir / output_file
        
        # Extract unique files
        files = set()
        for finding in findings:
            if finding.location and finding.location.file_path:
                files.add(finding.location.file_path)
        
        lines = []
        lines.append("# Asset Inventory")
        lines.append("")
        lines.append("| File | Findings | Severity |")
        lines.append("|------|----------|----------|")
        
        severity_order = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1
        }
        
        for file_path in sorted(files):
            file_findings = [f for f in findings if f.location and f.location.file_path == file_path]
            max_severity = max((f.severity for f in file_findings), key=lambda s: severity_order.get(s, 0)) if file_findings else Severity.LOW
            lines.append(f"| `{file_path}` | {len(file_findings)} | {max_severity.value.upper()} |")
        
        lines.append("")
        lines.append(f"**Total Assets:** {len(files)}")
        lines.append(f"**Total Findings:** {len(findings)}")
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        
        return str(output_path)
    
    def _calculate_cvss(self, finding: Finding) -> float:
        """Calculate CVSS score for finding."""
        base_score = self.CVSS_SCORES.get(finding.vulnerability_type, 5.0)
        
        # Adjust based on confidence
        confidence_multiplier = finding.confidence / 100.0
        
        # Adjust based on exploitability
        if hasattr(finding, 'exploit_score'):
            exploit_multiplier = finding.exploit_score
        else:
            exploit_multiplier = 0.7
        
        final_score = base_score * confidence_multiplier * exploit_multiplier
        return round(final_score, 1)
    
    def _get_impact(self, finding: Finding) -> str:
        """Get impact description for vulnerability type."""
        return self.IMPACT_TEMPLATES.get(finding.vulnerability_type, "")
    
    def _get_vrt_category(self, finding: Finding) -> str:
        """Map to Bugcrowd VRT category."""
        vrt_map = {
            VulnerabilityType.DOM_XSS: "Cross-Site Scripting (XSS) > DOM",
            VulnerabilityType.CSRF: "Cross-Site Request Forgery (CSRF)",
            VulnerabilityType.OPEN_REDIRECT: "Unvalidated Redirects and Forwards",
            VulnerabilityType.SSRF: "Server-Side Request Forgery (SSRF)",
            VulnerabilityType.SQL_INJECTION: "SQL Injection",
            VulnerabilityType.INFO_DISCLOSURE: "Information Disclosure",
        }
        return vrt_map.get(finding.vulnerability_type, "Other")
    
    def generate_summary_json(
        self,
        findings: List[Finding],
        metadata: ReportMetadata,
        output_file: Optional[str] = None
    ) -> str:
        """Generate machine-readable JSON summary."""
        if not output_file:
            output_file = "report_summary.json"
        
        output_path = self.output_dir / output_file
        
        summary = {
            "metadata": {
                "target": metadata.target_domain,
                "scan_date": metadata.scan_date,
                "scanner_version": metadata.scanner_version,
                "total_findings": metadata.total_findings
            },
            "severity_breakdown": {
                "critical": metadata.critical_count,
                "high": metadata.high_count,
                "medium": metadata.medium_count,
                "low": metadata.low_count
            },
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "type": str(f.vulnerability_type),
                    "file": f.location.file_path if f.location else None,
                    "line": f.location.line_start if f.location else None,
                    "cvss": self._calculate_cvss(f),
                    "confidence": f.confidence
                }
                for f in findings
            ]
        }
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(summary, f, indent=2)
        
        return str(output_path)
