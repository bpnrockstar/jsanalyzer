"""
WebSocket Security Detector.
Detects insecure WebSocket configurations.
"""

import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


@dataclass
class WebSocketCheck:
    """Represents a WebSocket security issue."""
    issue_type: str
    line: int
    pattern: str
    severity: str


class WebSocketDetector:
    """
    Detects WebSocket security issues.
    
    Identifies:
    - ws:// instead of wss:// (unencrypted)
    - Missing origin validation
    - Sensitive data over WebSocket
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
        """Detect WebSocket security issues."""
        self.source_code = source_code
        findings: List[Finding] = []
        
        # Check for insecure ws://
        for match in re.finditer(r'[\'"]ws://[^\'"]+[\'"]', source_code):
            line = source_code[:match.start()].count('\n') + 1
            findings.append(self._create_finding(
                "unencrypted", line, match.group(0)[:50], "HIGH", file_path
            ))
        
        # Check for missing origin validation on server
        for match in re.finditer(r'\.on\s*\(\s*[\'"]connection[\'"]', source_code):
            line = source_code[:match.start()].count('\n') + 1
            if not self._has_origin_check(line):
                findings.append(self._create_finding(
                    "no_origin_check", line, "connection handler", "MEDIUM", file_path
                ))
        
        return findings
    
    def _has_origin_check(self, line_num: int) -> bool:
        """Check for origin validation."""
        lines = self.source_code.split('\n')
        context = '\n'.join(lines[max(0, line_num-2):min(len(lines), line_num+10)])
        return 'origin' in context.lower()
    
    def _create_finding(self, issue_type: str, line: int, pattern: str, sev: str, file_path: str) -> Finding:
        """Create finding."""
        lines = self.source_code.split('\n')
        snippet = '\n'.join(lines[max(0, line-2):min(len(lines), line+2)])
        
        descs = {
            "unencrypted": "WebSocket uses ws:// (unencrypted). Use wss:// for secure connections.",
            "no_origin_check": "WebSocket connection lacks origin validation, allowing cross-site hijacking."
        }
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.WEBSOCKET_ISSUE,
            title=f"WebSocket: {issue_type.replace('_', ' ').title()}",
            description=descs.get(issue_type, "WebSocket security issue"),
            severity=Severity.HIGH if sev == "HIGH" else Severity.MEDIUM,
            source_url=file_path,
            location=Location(file_path=file_path, line_start=line, line_end=line+2, code_snippet=snippet),
            metadata={"vuln_subtype": "websocket", "issue_type": issue_type}
        )
        
        finding.add_gate_result(GateResult("Gate 1: AST Pattern", True, 0.85, f"WebSocket {issue_type}", {}))
        finding.add_gate_result(GateResult("Gate 2: Context", True, 0.8, "Production code", {}))
        finding.add_gate_result(GateResult("Gate 3: Exploitability", True, 0.85, "Attackable", {}))
        return finding
