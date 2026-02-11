"""
SRI (Subresource Integrity) Missing Detector.
Detects external scripts without integrity attributes.
"""

import logging
import re
from typing import List, Any

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult

logger = logging.getLogger(__name__)


class SRIDetector:
    """
    Detects missing Subresource Integrity.
    
    Identifies:
    - External scripts without integrity attribute
    - CDN resources without hash verification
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
        """Detect missing SRI."""
        self.source_code = source_code
        findings: List[Finding] = []
        
        # Find external script tags
        script_pattern = r'<script[^>]*src\s*=\s*[\'"]https?://[^\'"]+[\'"][^>]*>'
        
        for match in re.finditer(script_pattern, source_code, re.IGNORECASE):
            tag = match.group(0)
            line = source_code[:match.start()].count('\n') + 1
            
            # Check if integrity attribute exists
            if 'integrity=' not in tag.lower():
                # Check if it's a CDN
                if any(cdn in tag for cdn in ['cdn.', 'cdnjs.', 'jsdelivr', 'unpkg', 'cloudflare']):
                    findings.append(self._create_finding(line, tag[:80], file_path, True))
                else:
                    findings.append(self._create_finding(line, tag[:80], file_path, False))
        
        return findings
    
    def _create_finding(self, line: int, tag: str, file_path: str, is_cdn: bool) -> Finding:
        """Create finding."""
        lines = self.source_code.split('\n')
        snippet = '\n'.join(lines[max(0, line-1):min(len(lines), line+2)])
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.SRI_MISSING,
            title=f"SRI Missing: {'CDN' if is_cdn else 'External'} Script",
            description=(
                f"External script loaded without Subresource Integrity (SRI). "
                f"If the {'CDN' if is_cdn else 'external server'} is compromised, malicious code could be injected."
            ),
            severity=Severity.MEDIUM if is_cdn else Severity.LOW,
            source_url=file_path,
            location=Location(file_path=file_path, line_start=line, line_end=line+1, code_snippet=snippet),
            metadata={"vuln_subtype": "sri_missing", "is_cdn": is_cdn, "tag": tag[:50]}
        )
        
        finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.8, "External script without SRI", {}))
        finding.add_gate_result(GateResult("Gate 2: Context", True, 0.85 if is_cdn else 0.7, "CDN resource" if is_cdn else "External", {}))
        finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.75, "Supply chain attack possible", {}))
        return finding
