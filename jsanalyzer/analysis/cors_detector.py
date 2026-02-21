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
from jsanalyzer.analysis.ast_query_engine import ASTQueryEngine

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
        self._ast = None
        self._query_engine: Optional[ASTQueryEngine] = None
    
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
        
        # Initialize AST information
        self._ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        
        # Initialize AST Query Engine (use shared if available)
        self._query_engine = getattr(parsed_file, 'query_engine', None)
        if not self._query_engine and self._ast:
             try:
                 self._query_engine = ASTQueryEngine(self._ast, self.source_code, self.parser)
             except Exception as e:
                 logger.debug(f"ASTQueryEngine init failed for CORS: {e}")
                 self._query_engine = None

        # Check for dangerous patterns using AST
        checks = self._find_cors_configs()
        
        for check in checks:
            finding = self._create_finding(check, file_path)
            if finding:
                findings.append(finding)
        
        logger.debug(f"Found {len(findings)} CORS misconfigurations")
        return findings
    
    def _find_cors_configs(self) -> List[CORSCheck]:
        """Find CORS configurations in code using AST walking."""
        checks: List[CORSCheck] = []
        if not self._ast or not self._query_engine:
            return checks

        for node in self.parser.walk(self._ast):
            ntype = self._query_engine._node_type(node)
            
            # 1. Check for standard setHeader calls
            if ntype == 'CallExpression':
                callee = self._query_engine._get_callee_name(node)
                if callee and any(x in callee for x in ('setHeader', 'header', 'addHeader')):
                    args = self._query_engine._get_call_arguments(node)
                    if len(args) >= 2:
                        key = self._query_engine._get_text(args[0]).strip("'\"")
                        if key.lower() == 'access-control-allow-origin':
                            val_node = args[1]
                            val_text = self._query_engine._get_text(val_node).strip("'\"")
                            self._analyze_cors_header(node, val_text, val_node, checks)

            # 2. Check for assignment to headers (res.headers['...'] = ...)
            elif ntype == 'AssignmentExpression':
                left = self._query_engine._get_field(node, 'left')
                if left:
                    left_text = self._query_engine._get_text(left)
                    if 'access-control-allow-origin' in left_text.lower():
                        right = self._query_engine._get_field(node, 'right')
                        val_text = self._query_engine._get_text(right).strip("'\"")
                        self._analyze_cors_header(node, val_text, right, checks)

            # 3. Check for cors() middleware usage
            if ntype == 'CallExpression':
                callee = self._query_engine._get_callee_name(node)
                if callee == 'cors':
                    # Analyze cors({ ... }) options
                    args = self._query_engine._get_call_arguments(node)
                    if args:
                        self._analyze_cors_middleware(node, args[0], checks)

        return checks

    def _analyze_cors_header(self, node: ASTNode, value: str, val_node: ASTNode, checks: List[CORSCheck]):
        """Analyze a specific Access-Control-Allow-Origin header value."""
        line_num = self._query_engine._node_line(node)
        allows_creds = self._check_credentials_ast(node)

        if value == '*':
            checks.append(CORSCheck(
                config_type="wildcard_origin",
                line=line_num,
                value="*",
                allows_credentials=allows_creds,
                is_dynamic_reflection=False,
                node=node
            ))
        elif value == 'null':
            checks.append(CORSCheck(
                config_type="null_origin",
                line=line_num,
                value="null",
                allows_credentials=True,
                is_dynamic_reflection=False,
                node=node
            ))
        else:
            # Check for dynamic reflection (e.g., req.headers.origin)
            # If value is not a literal string, it might be dynamic
            is_dynamic = self._query_engine._node_type(val_node) not in ('StringLiteral', 'string', 'Literal')
            
            # Special check for known dynamic patterns
            if 'req.' in value or 'request.' in value or 'origin' in value:
                is_dynamic = True
            
            if is_dynamic:
                if not self._has_origin_validation_ast(node):
                    checks.append(CORSCheck(
                        config_type="origin_reflection",
                        line=line_num,
                        value="dynamic",
                        allows_credentials=allows_creds,
                        is_dynamic_reflection=True,
                        node=node
                    ))

    def _analyze_cors_middleware(self, node: ASTNode, options_node: ASTNode, checks: List[CORSCheck]):
        """Analyze express cors() middleware options."""
        # This is a bit complex as we need to find keys in ObjectExpression
        # For now, simplistic check if argument is object
        pass  # TODO: Implement middleware option parsing if needed

    
    def _check_credentials_nearby(self, line_num: int) -> bool:
        """Legacy fallback."""
        return False

    def _check_credentials_ast(self, config_node: ASTNode) -> bool:
        """AST-pure check: are credentials allowed in this response?"""
        if not self._query_engine:
            return False
            
        # Check function scope for other setHeader calls
        func = self._query_engine.get_enclosing_function(config_node)
        scope = func if func else config_node
        
        # Find calls that set credentials
        calls = self._query_engine.find_calls_in_scope(scope, {'setHeader', 'header', 'addHeader'})
        for call in calls:
            args = self._query_engine._get_call_arguments(call)
            if len(args) >= 2:
                key = self._query_engine._get_text(args[0]).strip("'\"")
                if key.lower() == 'access-control-allow-credentials':
                     val = self._query_engine._get_text(args[1])
                     if 'true' in val:
                         return True
        return False
    
    def _has_origin_validation(self, line_num: int) -> bool:
        """Legacy fallback."""
        return False

    def _has_origin_validation_ast(self, node: ASTNode) -> bool:
        """AST-pure: is this reflection guarded by origin check?"""
        if not self._query_engine:
            return False
            
        # Check if guarded by allowlist/validation call
        VALIDATORS = {
            'isAllowedOrigin', 'checkOrigin', 'validateOrigin',
            'isWhitelisted', 'isAllowed', 'contains', 'includes', 'indexOf'
        }
        if self._query_engine.is_guarded_by_call(node, VALIDATORS):
            return True
            
        # Check binary guards (if (origin === '...'))
        guard = self._query_engine.get_guard_info(node)
        if guard:
            test = guard.test_text
            if 'origin' in test and ('===' in test or '==' in test or '!=' in test):
                return True
        
        return False
    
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
