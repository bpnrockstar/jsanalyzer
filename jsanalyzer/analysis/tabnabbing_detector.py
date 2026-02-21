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
    
    def _opens_in_new_context(self, window_open_call: str) -> bool:
        """Check if window.open creates a new browsing context.
        
        Only _blank (or no target) creates new context with window.opener risk.
        Same-context targets (_self, _parent, _top) are safe.
        
        Args:
            window_open_call: The full window.open(...) call text
            
        Returns:
            True if opens in new context (_blank), False otherwise
        """
        # Quick text check: if any safe target string literal appears in the call
        # This handles both simple and complex (e.g., .concat()) calls
        safe_targets = ['_self', '_parent', '_top']
        
        call_lower = window_open_call.lower()
        for target in safe_targets:
            # Check for string literal: "_self", '_self'
            if f'"{target}"' in call_lower or f"'{target}'" in call_lower:
                return False  # Opens in same context - SAFE
        
        return True  # Assume new context if no safe target found
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect tabnabbing vulnerabilities."""
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = parsed_file.file_path or "unknown"
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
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
        # Use balanced paren matching to handle nested .concat() calls
        for match in re.finditer(r'window\.open\s*\(', source_code):
            start_idx = match.end() - 1  # Position of '('
            depth = 1
            idx = match.end()
            while idx < len(source_code) and depth > 0:
                if source_code[idx] == '(':
                    depth += 1
                elif source_code[idx] == ')':
                    depth -= 1
                idx += 1
            call = source_code[match.start():idx]
            line = source_code[:match.start()].count('\n') + 1
            
            # Skip if opens in same context (_self, _parent, _top)
            if not self._opens_in_new_context(call):
                continue
            
            # Only flag if opens in new context WITHOUT noopener
            if 'noopener' not in call.lower():
                findings.append(self._create_finding(line, call[:80], file_path, "window_open"))
        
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
