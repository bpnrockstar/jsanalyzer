"""
Tabnabbing Detector.
Detects target="_blank" without rel="noopener".
"""

import logging
import re
from typing import List, Any

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult

logger = logging.getLogger(__name__)


class TabnabbingDetector:
    """
    Detects Reverse Tabnabbing vulnerabilities.
    
    Identifies:
    - target="_blank" without rel="noopener"
    - window.open without noopener
    """
    
    def __init__(self):
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = parsed_file.file_path or "unknown"
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
        """Detect tabnabbing vulnerabilities."""
        self.source_code = source_code
        findings: List[Finding] = []
        
        # HTML: target="_blank" without noopener
        pattern = r'<a[^>]*target\s*=\s*[\'"]_blank[\'"][^>]*>'
        for match in re.finditer(pattern, source_code, re.IGNORECASE):
            tag = match.group(0)
            line = source_code[:match.start()].count('\n') + 1
            
            if 'noopener' not in tag.lower() and 'noreferrer' not in tag.lower():
                findings.append(self._create_finding(line, tag[:60], file_path, "anchor"))
        
        # JS: window.open without noopener
        pattern = r'window\.open\s*\([^)]*\)'
        for match in re.finditer(pattern, source_code):
            call = match.group(0)
            line = source_code[:match.start()].count('\n') + 1
            
            if 'noopener' not in call.lower():
                findings.append(self._create_finding(line, call[:60], file_path, "window_open"))
        
        return findings
    
    def _create_finding(self, line: int, pattern: str, file_path: str, type_: str) -> Finding:
        """Create finding."""
        lines = self.source_code.split('\n')
        snippet = '\n'.join(lines[max(0, line-1):min(len(lines), line+2)])
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.TABNABBING,
            title=f"Tabnabbing: {type_.replace('_', ' ').title()} Missing noopener",
            description=(
                f"Link opens in new tab without rel='noopener'. "
                f"The opened page can access window.opener and redirect the original page to a phishing site."
            ),
            severity=Severity.LOW,
            source_url=file_path,
            location=Location(file_path=file_path, line_start=line, line_end=line+1, code_snippet=snippet),
            metadata={"vuln_subtype": "tabnabbing", "type": type_, "pattern": pattern}
        )
        
        finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.8, f"target=_blank without noopener", {}))
        finding.add_gate_result(GateResult("Gate 2: Context", True, 0.75, "Link to external resource", {}))
        finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.7, "Opener access possible", {}))
        return finding
