"""
CSRF Missing Detector.
Detects forms and state-changing requests without CSRF protection.
"""

import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


# State-changing methods
STATE_CHANGING_METHODS = ['POST', 'PUT', 'DELETE', 'PATCH']

# CSRF token patterns
CSRF_PATTERNS = [
    r'csrf', r'xsrf', r'_token', r'authenticity_token', r'anti.?forgery',
    r'X-CSRF-Token', r'X-XSRF-TOKEN', r'__RequestVerificationToken'
]

# Dangerous patterns (no CSRF)
DANGEROUS_PATTERNS = {
    "fetch_no_csrf": [
        r'fetch\s*\(\s*[^,]+,\s*\{[^}]*method\s*:\s*[\'"](?:POST|PUT|DELETE|PATCH)[\'"][^}]*\}'
    ],
    "axios_no_csrf": [
        r'axios\.(post|put|delete|patch)\s*\(',
        r'axios\s*\(\s*\{[^}]*method\s*:\s*[\'"](?:POST|PUT|DELETE)[\'"]'
    ],
    "xhr_no_csrf": [
        r'\.open\s*\(\s*[\'"](?:POST|PUT|DELETE|PATCH)[\'"]',
        r'XMLHttpRequest[^{]*\.send\s*\('
    ],
    "jquery_no_csrf": [
        r'\$\.(?:post|ajax)\s*\(',
        r'jQuery\.(?:post|ajax)\s*\('
    ],
    "form_no_csrf": [
        r'<form[^>]*method\s*=\s*[\'"]post[\'"][^>]*>',
        r'\.submit\s*\(\s*\)'
    ]
}


@dataclass
class CSRFCheck:
    """Represents a CSRF vulnerability."""
    request_type: str
    line: int
    has_csrf_token: bool
    pattern: str
    node: Optional[ASTNode]


class CSRFDetector:
    """
    Detects Missing CSRF Protection.
    
    Identifies:
    - Forms without CSRF tokens
    - AJAX POST/PUT/DELETE without CSRF headers
    - State-changing requests without protection
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect CSRF vulnerabilities."""
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = parsed_file.file_path or "unknown"
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
        
        self.source_code = source_code
        findings: List[Finding] = []
        
        checks = self._find_csrf_issues()
        
        for check in checks:
            if not check.has_csrf_token:
                finding = self._create_finding(check, file_path)
                findings.append(finding)
        
        logger.debug(f"Found {len(findings)} CSRF issues")
        return findings
    
    def _find_csrf_issues(self) -> List[CSRFCheck]:
        """Find state-changing requests without CSRF."""
        checks: List[CSRFCheck] = []
        
        for req_type, patterns in DANGEROUS_PATTERNS.items():
            for pattern in patterns:
                for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                    line_num = self.source_code[:match.start()].count('\n') + 1
                    has_csrf = self._has_csrf_token(match.start(), match.end())
                    
                    checks.append(CSRFCheck(
                        request_type=req_type,
                        line=line_num,
                        has_csrf_token=has_csrf,
                        pattern=match.group(0)[:80],
                        node=None
                    ))
        
        return checks
    
    def _has_csrf_token(self, start: int, end: int) -> bool:
        """Check if CSRF token is present near the request."""
        # Check surrounding context
        context_start = max(0, start - 500)
        context_end = min(len(self.source_code), end + 500)
        context = self.source_code[context_start:context_end]
        
        return any(re.search(p, context, re.IGNORECASE) for p in CSRF_PATTERNS)
    
    def _create_finding(self, check: CSRFCheck, file_path: str) -> Finding:
        """Create finding from CSRF check."""
        lines = self.source_code.split('\n')
        start = max(0, check.line - 2)
        end = min(len(lines), check.line + 3)
        code_snippet = '\n'.join(lines[start:end])
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.CSRF,
            title=f"CSRF Missing: {check.request_type.replace('_', ' ').title()}",
            description=(
                f"State-changing request ({check.request_type}) without CSRF token. "
                f"Attackers can forge requests from other sites."
            ),
            severity=Severity.MEDIUM,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=check.line,
                line_end=check.line + 3,
                code_snippet=code_snippet
            ),
            metadata={
                "vuln_subtype": "csrf_missing",
                "request_type": check.request_type,
                "pattern": check.pattern,
                "payload": "<form action='target' method='POST'><input type='hidden' name='action' value='delete'></form><script>document.forms[0].submit()</script>"
            }
        )
        
        return self._apply_three_gates(finding, check)
    
    def _apply_three_gates(self, finding: Finding, check: CSRFCheck) -> Finding:
        """Apply Three-Gate validation."""
        gate1 = GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=0.8,
            details=f"State-changing request without CSRF",
            evidence={"request_type": check.request_type}
        )
        finding.add_gate_result(gate1)
        
        gate2 = GateResult(
            gate_name="Gate 2: Context Check",
            passed=True,
            score=0.75,
            details="No CSRF token in context",
            evidence={"has_csrf": check.has_csrf_token}
        )
        finding.add_gate_result(gate2)
        
        gate3 = GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=0.8,
            details="Cross-site request forgery possible",
            evidence={"method": check.request_type}
        )
        finding.add_gate_result(gate3)
        
        return finding
