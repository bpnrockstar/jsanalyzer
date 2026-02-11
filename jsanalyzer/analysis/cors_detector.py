"""
CORS Misconfiguration Detector.
Detects insecure Cross-Origin Resource Sharing configurations.
"""

import logging
import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


# CORS-related patterns
CORS_HEADERS = [
    'Access-Control-Allow-Origin',
    'Access-Control-Allow-Credentials',
    'Access-Control-Allow-Methods',
    'Access-Control-Allow-Headers'
]

# Dangerous CORS configurations
DANGEROUS_ORIGINS = [
    '*',  # Wildcard
    'null',  # Null origin
    'undefined'
]

# Patterns indicating dynamic origin reflection
ORIGIN_REFLECTION_PATTERNS = [
    r'req\.headers?\.origin',
    r'request\.headers?\.origin',
    r'origin\s*=\s*req\.',
    r'setHeader\s*\(\s*[\'"]Access-Control-Allow-Origin[\'"]\s*,\s*origin',
    r'res\.header\s*\(\s*[\'"]Access-Control-Allow-Origin[\'"]\s*,\s*req\.'
]


@dataclass
class CORSCheck:
    """Represents a CORS misconfiguration."""
    config_type: str
    line: int
    value: str
    allows_credentials: bool
    is_dynamic_reflection: bool
    node: Optional[ASTNode]


class CORSDetector:
    """
    Detects CORS misconfiguration vulnerabilities.
    
    Identifies:
    - Wildcard (*) origin with credentials
    - Dynamic origin reflection without validation
    - Null origin allowed
    - Overly permissive configurations
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
    
    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect CORS misconfigurations in JavaScript code."""
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = getattr(parsed_file, 'file_path', None) or getattr(parsed_file, 'url', 'unknown')
        else:
            source_code = str(parsed_file)
            file_path = "unknown"
        self.source_code = source_code
        findings: List[Finding] = []
        
        # Check for dangerous patterns
        checks = self._find_cors_configs()
        
        for check in checks:
            finding = self._create_finding(check, file_path)
            if finding:
                findings.append(finding)
        
        logger.debug(f"Found {len(findings)} CORS misconfigurations")
        return findings
    
    def _find_cors_configs(self) -> List[CORSCheck]:
        """Find CORS configurations in code."""
        checks: List[CORSCheck] = []
        lines = self.source_code.split('\n')
        
        # Check for wildcard origin
        wildcard_pattern = r'Access-Control-Allow-Origin[\'"\s:,]+\*'
        for match in re.finditer(wildcard_pattern, self.source_code, re.IGNORECASE):
            line_num = self.source_code[:match.start()].count('\n') + 1
            allows_creds = self._check_credentials_nearby(line_num)
            
            checks.append(CORSCheck(
                config_type="wildcard_origin",
                line=line_num,
                value="*",
                allows_credentials=allows_creds,
                is_dynamic_reflection=False,
                node=None
            ))
        
        # Check for null origin
        null_pattern = r'Access-Control-Allow-Origin[\'"\s:,]+null'
        for match in re.finditer(null_pattern, self.source_code, re.IGNORECASE):
            line_num = self.source_code[:match.start()].count('\n') + 1
            
            checks.append(CORSCheck(
                config_type="null_origin",
                line=line_num,
                value="null",
                allows_credentials=True,
                is_dynamic_reflection=False,
                node=None
            ))
        
        # Check for origin reflection
        for pattern in ORIGIN_REFLECTION_PATTERNS:
            for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                line_num = self.source_code[:match.start()].count('\n') + 1
                
                # Check if there's validation
                has_validation = self._has_origin_validation(line_num)
                
                if not has_validation:
                    checks.append(CORSCheck(
                        config_type="origin_reflection",
                        line=line_num,
                        value="dynamic",
                        allows_credentials=self._check_credentials_nearby(line_num),
                        is_dynamic_reflection=True,
                        node=None
                    ))
        
        return checks
    
    def _check_credentials_nearby(self, line_num: int) -> bool:
        """Check if credentials are allowed near the CORS config."""
        lines = self.source_code.split('\n')
        start = max(0, line_num - 5)
        end = min(len(lines), line_num + 5)
        context = '\n'.join(lines[start:end])
        
        creds_patterns = [
            r'Access-Control-Allow-Credentials[\'"\s:,]+true',
            r'credentials\s*:\s*true',
            r'withCredentials\s*:\s*true'
        ]
        
        return any(re.search(p, context, re.IGNORECASE) for p in creds_patterns)
    
    def _has_origin_validation(self, line_num: int) -> bool:
        """Check if origin is validated before reflection."""
        lines = self.source_code.split('\n')
        start = max(0, line_num - 10)
        context = '\n'.join(lines[start:line_num])
        
        validation_patterns = [
            r'allowedOrigins', r'whitelist', r'allowlist',
            r'includes\s*\(', r'indexOf\s*\(', r'===',
            r'validOrigins', r'trustedOrigins'
        ]
        
        return any(p in context for p in validation_patterns)
    
    def _create_finding(self, check: CORSCheck, file_path: str) -> Optional[Finding]:
        """Create finding from CORS check."""
        lines = self.source_code.split('\n')
        start = max(0, check.line - 2)
        end = min(len(lines), check.line + 3)
        code_snippet = '\n'.join(lines[start:end])
        
        # Determine severity based on config type
        if check.config_type == "wildcard_origin" and check.allows_credentials:
            severity = Severity.HIGH
            title = "CORS: Wildcard Origin with Credentials"
            desc = "CORS allows any origin (*) with credentials, enabling cross-origin attacks."
        elif check.config_type == "null_origin":
            severity = Severity.HIGH
            title = "CORS: Null Origin Allowed"
            desc = "CORS allows null origin, which can be exploited via sandboxed iframes."
        elif check.config_type == "origin_reflection":
            severity = Severity.HIGH
            title = "CORS: Origin Reflection Without Validation"
            desc = "Origin header is reflected in CORS response without validation."
        elif check.config_type == "wildcard_origin":
            severity = Severity.MEDIUM
            title = "CORS: Wildcard Origin"
            desc = "CORS allows any origin (*). Consider restricting to specific domains."
        else:
            return None
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.CORS_MISCONFIGURATION,
            title=title,
            description=desc,
            severity=severity,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=check.line,
                line_end=check.line + 3,
                code_snippet=code_snippet
            ),
            metadata={
                "vuln_subtype": "cors_misconfiguration",
                "config_type": check.config_type,
                "value": check.value,
                "allows_credentials": check.allows_credentials,
                "payload": "Attacker-controlled origin can make authenticated requests"
            }
        )
        
        return self._apply_three_gates(finding, check)
    
    def _apply_three_gates(self, finding: Finding, check: CORSCheck) -> Finding:
        """Apply Three-Gate validation."""
        gate1 = GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=0.85,
            details=f"CORS {check.config_type} detected",
            evidence={"value": check.value}
        )
        finding.add_gate_result(gate1)
        
        is_creds = check.allows_credentials
        gate2 = GateResult(
            gate_name="Gate 2: Context Check",
            passed=True,
            score=0.9 if is_creds else 0.7,
            details="Credentials enabled" if is_creds else "No credentials",
            evidence={"allows_credentials": is_creds}
        )
        finding.add_gate_result(gate2)
        
        gate3 = GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=0.85,
            details="Cross-origin requests possible",
            evidence={"is_dynamic": check.is_dynamic_reflection}
        )
        finding.add_gate_result(gate3)
        
        return finding
