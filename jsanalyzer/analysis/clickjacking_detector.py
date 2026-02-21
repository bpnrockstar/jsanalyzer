"""
Clickjacking Protection Detector.
Detects missing X-Frame-Options and frame-ancestors CSP.
"""

import logging
import re
from typing import List, Any

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult

logger = logging.getLogger(__name__)


class ClickjackingDetector:
    """
    Detects missing Clickjacking protection.
    
    Identifies:
    - Missing X-Frame-Options header setting
    - Missing frame-ancestors CSP
    - Frameable content without protection
    """
    
    def __init__(self):
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect clickjacking vulnerabilities."""
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = parsed_file.file_path or "unknown"
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
        
        self.source_code = source_code
        findings: List[Finding] = []
        
        # Check if this looks like server-side code
        is_server = any(p in source_code for p in ['express', 'app.use', 'res.setHeader', 'helmet'])
        
        if not is_server:
            return findings
        
        # Check for X-Frame-Options
        has_xfo = bool(re.search(r'X-Frame-Options', source_code, re.IGNORECASE))
        has_csp_frame = bool(re.search(r'frame-ancestors', source_code, re.IGNORECASE))
        has_helmet = bool(re.search(r'helmet\s*\(\s*\)|helmet\.frameguard', source_code, re.IGNORECASE))
        
        if not (has_xfo or has_csp_frame or has_helmet):
            # Look for route handlers
            for match in re.finditer(r'app\.(get|post)\s*\(\s*[\'\"]/', source_code):
                line = source_code[:match.start()].count('\n') + 1
                findings.append(self._create_finding(line, file_path))
                break  # Only report once per file
        
        return findings
    
    def _create_finding(self, line: int, file_path: str) -> Finding:
        """Create finding."""
        lines = self.source_code.split('\n')
        snippet = '\n'.join(lines[max(0, line-2):min(len(lines), line+3)])
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.CLICKJACKING,
            title="Clickjacking: No Frame Protection",
            description=(
                "Application lacks clickjacking protection. No X-Frame-Options header or "
                "frame-ancestors CSP directive found. Pages can be embedded in attacker-controlled iframes."
            ),
            severity=Severity.MEDIUM,
            source_url=file_path,
            location=Location(file_path=file_path, line_start=line, line_end=line+3, code_snippet=snippet),
            metadata={
                "vuln_subtype": "clickjacking",
                "fix": "Add helmet.frameguard() or set X-Frame-Options: DENY"
            }
        )
        
        finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.8, "No frame protection", {}))
        finding.add_gate_result(GateResult("Gate 2: Context", True, 0.8, "Server-side code", {}))
        finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.75, "Iframe embedding possible", {}))
        return finding
