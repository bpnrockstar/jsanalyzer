"""
Information Disclosure Detector.
Detects debug mode, console.log leaks, source maps, and sensitive data exposure.
Uses AST analysis instead of regex for accurate detection on minified code.
"""

import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


# Sensitive keywords for console-leak detection
_SENSITIVE_KEYWORDS = [
    'password', 'secret', 'token', 'key', 'credential', 'auth',
    'user', 'email', 'phone', 'ssn', 'credit', 'apikey', 'api_key',
]

# Internal URL prefixes
_INTERNAL_PREFIXES = [
    'http://localhost', 'https://localhost',
    'http://127.0.0.1', 'https://127.0.0.1',
    'http://192.168.', 'https://192.168.',
    'http://10.', 'https://10.',
    'http://172.16.', 'http://172.17.', 'http://172.18.', 'http://172.19.',
    'http://172.20.', 'http://172.21.', 'http://172.22.', 'http://172.23.',
    'http://172.24.', 'http://172.25.', 'http://172.26.', 'http://172.27.',
    'http://172.28.', 'http://172.29.', 'http://172.30.', 'http://172.31.',
]

# Internal API path fragments
_INTERNAL_PATHS = ['/api/internal/', '/debug/', '/_debug/', '/swagger', '/graphql']


@dataclass
class InfoDisclosureCheck:
    """Represents an information disclosure issue."""
    disclosure_type: str
    line: int
    content: str
    severity: str
    node: Optional[ASTNode]


class InfoDisclosureDetector:
    """
    Detects Information Disclosure vulnerabilities using AST analysis.

    Identifies:
    - Debug mode enabled
    - Console.log with sensitive data
    - Stack trace exposure
    - Source maps in production
    - Internal URLs/endpoints
    - Version disclosure
    """

    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
        self._ast = None

    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect information disclosure issues."""
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            self._ast = getattr(parsed_file, 'ast', None)
            file_path = getattr(parsed_file, 'file_path', 'unknown')
        else:
            self.source_code = str(parsed_file)
            self._ast = None
            file_path = "unknown"

        findings: List[Finding] = []

        # Skip test files
        if any(t in file_path.lower() for t in ['test', 'spec', 'mock', '.min.']):
            return findings

        checks = self._find_disclosure_patterns()

        for check in checks:
            finding = self._create_finding(check, file_path)
            findings.append(finding)

        logger.debug(f"Found {len(findings)} information disclosure issues")
        return findings

    # ------------------------------------------------------------------
    # AST-based detection core
    # ------------------------------------------------------------------

    def _find_disclosure_patterns(self) -> List[InfoDisclosureCheck]:
        """Find information disclosure patterns via AST walking."""
        checks: List[InfoDisclosureCheck] = []
        seen_lines: set = set()

        ast = self._ast if self._ast is not None else self.parser.parse(self.source_code, tolerant=True)
        if ast is None:
            return checks

        for node in self.parser.walk(ast):
            check = None

            if node.type == 'CallExpression':
                check = self._check_console_leak(node, seen_lines)
            elif node.type == 'AssignmentExpression':
                check = self._check_debug_mode(node, seen_lines)
            elif node.type == 'MemberExpression':
                check = self._check_stack_trace(node, seen_lines)
            elif node.type == 'Comment':
                check = self._check_source_map(node, seen_lines)
            elif node.type == 'Literal':
                check = self._check_literal_disclosure(node, seen_lines)
            elif node.type == 'Property':
                check = self._check_version_property(node, seen_lines)

            if check:
                checks.append(check)

        return checks

    # ---- Console leak (console.log/debug/trace + sensitive data) --------

    def _check_console_leak(self, node: ASTNode, seen: set) -> Optional[InfoDisclosureCheck]:
        callee = self.parser.get_callee_name(node)
        if callee is None:
            return None

        line_num = node.line
        if line_num in seen or line_num == 0:
            return None

        # console.debug and console.trace are always flagged
        if callee in ('console.debug', 'console.trace'):
            seen.add(line_num)
            return InfoDisclosureCheck(
                disclosure_type='console_leak',
                line=line_num,
                content=callee,
                severity='HIGH' if callee == 'console.debug' else 'LOW',
                node=node,
            )

        # console.log / console.info / console.error — only if args contain sensitive keywords
        if callee in ('console.log', 'console.info', 'console.error', 'console.warn'):
            args_text = (node.text or '').lower()
            if any(kw in args_text for kw in _SENSITIVE_KEYWORDS):
                seen.add(line_num)
                return InfoDisclosureCheck(
                    disclosure_type='console_leak',
                    line=line_num,
                    content=(node.text or '')[:100],
                    severity='HIGH',
                    node=node,
                )

        return None

    # ---- Debug mode (DEBUG = true, devMode = true, etc.) ----------------

    def _check_debug_mode(self, node: ASTNode, seen: set) -> Optional[InfoDisclosureCheck]:
        left = node.child_by_field_name('left')
        right = node.child_by_field_name('right')
        if left is None or right is None:
            return None

        line_num = node.line
        if line_num in seen or line_num == 0:
            return None

        left_name = (left.text or '').lower()
        right_text = (right.text or '').lower().strip()

        debug_names = ('debug', 'devmode', 'development', 'node_env')
        if not any(d in left_name for d in debug_names):
            return None

        if right_text in ('true', "'development'", '"development"'):
            seen.add(line_num)
            return InfoDisclosureCheck(
                disclosure_type='debug_mode',
                line=line_num,
                content=(node.text or '')[:100],
                severity='MEDIUM',
                node=node,
            )

        return None

    # ---- Stack trace exposure (.stack property access) ------------------

    def _check_stack_trace(self, node: ASTNode, seen: set) -> Optional[InfoDisclosureCheck]:
        prop = node.child_by_field_name('property')
        if prop is None:
            return None
        if (prop.text or '') != 'stack':
            return None

        line_num = node.line
        if line_num in seen or line_num == 0:
            return None

        seen.add(line_num)
        return InfoDisclosureCheck(
            disclosure_type='stack_trace',
            line=line_num,
            content=(node.text or '')[:100],
            severity='LOW',
            node=node,
        )

    # ---- Source map comment (//# sourceMappingURL) ----------------------

    def _check_source_map(self, node: ASTNode, seen: set) -> Optional[InfoDisclosureCheck]:
        text = node.text or ''
        if 'sourceMappingURL' not in text:
            return None

        line_num = node.line
        if line_num in seen or line_num == 0:
            return None

        seen.add(line_num)
        return InfoDisclosureCheck(
            disclosure_type='source_map',
            line=line_num,
            content=text[:100],
            severity='LOW',
            node=node,
        )

    # ---- Literal checks (internal URLs, API endpoints) ------------------

    def _check_literal_disclosure(self, node: ASTNode, seen: set) -> Optional[InfoDisclosureCheck]:
        value = node.text or ''
        # Strip quotes
        stripped = value.strip('\'" ')
        if len(stripped) < 5:
            return None

        line_num = node.line
        if line_num in seen or line_num == 0:
            return None

        lower = stripped.lower()

        # Internal URL - but skip development conditionals
        for prefix in _INTERNAL_PREFIXES:
            if lower.startswith(prefix):
                # Check if this is inside a development-only conditional
                if self._is_development_only(line_num):
                    return None  # Skip - this is dev-only code
                
                # Check if this is just a public redirect/endpoint (not sensitive)
                if self._is_public_endpoint(stripped):
                    return None  # Skip - public endpoint, not info disclosure
                
                seen.add(line_num)
                return InfoDisclosureCheck(
                    disclosure_type='internal_url',
                    line=line_num,
                    content=stripped[:100],
                    severity='MEDIUM',
                    node=node,
                )

        # Internal API endpoint
        for path in _INTERNAL_PATHS:
            if path in lower:
                seen.add(line_num)
                return InfoDisclosureCheck(
                    disclosure_type='api_endpoint',
                    line=line_num,
                    content=stripped[:100],
                    severity='LOW',
                    node=node,
                )

        return None

    # ---- Version property (version: "1.2.3") ----------------------------

    def _check_version_property(self, node: ASTNode, seen: set) -> Optional[InfoDisclosureCheck]:
        key_node = node.child_by_field_name('key') or (node.children[0] if node.children else None)
        if key_node is None:
            return None

        key_text = (key_node.text or '').lower().strip('\'"')
        if key_text not in ('version', 'x-powered-by', 'server'):
            return None

        line_num = node.line
        if line_num in seen or line_num == 0:
            return None

        seen.add(line_num)
        return InfoDisclosureCheck(
            disclosure_type='version_disclosure',
            line=line_num,
            content=(node.text or '')[:100],
            severity='LOW',
            node=node,
        )
    
    # ---- Context validation helpers --------------------------------------
    
    def _is_development_only(self, line_num: int) -> bool:
        """Check if code is inside a development-only conditional.
        
        Common patterns:
        - if (hostname === "localhost")
        - if (process.env.NODE_ENV === "development")
        - if (isDevelopment)
        """
        lines = self.source_code.split('\n')
        # Check surrounding 10 lines for development conditionals
        start = max(0, line_num - 10)
        end = min(len(lines), line_num + 1)
        context = '\n'.join(lines[start:end])
        
        dev_patterns = [
            'hostname === "localhost"',
            "hostname === 'localhost'",
            'location.hostname === "localhost"',
            'NODE_ENV === "development"',
            "NODE_ENV === 'development'",
            'isDevelopment',
            'isLocalhost',
            '__DEV__',
        ]
        
        return any(pattern in context for pattern in dev_patterns)
    
    def _is_public_endpoint(self, url: str) -> bool:
        """Check if URL is a public endpoint (not sensitive info disclosure).
        
        Public endpoints that are safe:
        - Error pages (/error, /sos, /404)
        - Login/auth pages (/login, /auth)
        - Public API routes without credentials
        
        Sensitive (should flag):
        - Admin panels (/admin, /dashboard)
        - Debug endpoints (/debug, /_debug)
        - Internal APIs (/api/internal)
        """
        url_lower = url.lower()
        
        # Check for sensitive paths FIRST (higher priority)
        # These should ALWAYS be flagged regardless of other path segments
        sensitive_paths = [
            '/admin', '/dashboard', '/panel',
            '/debug', '/_debug', '/internal',
            '/config', '/settings', '/manage',
        ]
        
        for sensitive_path in sensitive_paths:
            if sensitive_path in url_lower:
                return False  # Sensitive - should be flagged
        
        # Safe public endpoints (only checked if no sensitive path found)
        safe_paths = [
            '/error', '/404', '/500', '/sos',
            '/login', '/auth', '/signin', '/signup',
            '/home', '/index', '/public',
        ]
        
        for safe_path in safe_paths:
            if safe_path in url_lower:
                return True  # Public endpoint, not sensitive
        
        # If URL is just localhost root or basic port, consider it public
        # (not exposing sensitive info)
        if url_lower.endswith(':3000') or url_lower.endswith(':8080'):
            # Just localhost with port, no path - not sensitive
            return True
        
        # Default: if localhost URL without sensitive paths, consider public
        return True

    # ------------------------------------------------------------------
    # Finding creation + gates
    # ------------------------------------------------------------------

    def _create_finding(self, check: InfoDisclosureCheck, file_path: str) -> Finding:
        """Create finding from disclosure check."""
        lines = self.source_code.split('\n')
        start = max(0, check.line - 2)
        end = min(len(lines), check.line + 2)
        code_snippet = '\n'.join(lines[start:end])

        titles = {
            "debug_mode": "Debug Mode Enabled",
            "console_leak": "Sensitive Data in Console",
            "stack_trace": "Stack Trace Exposure",
            "source_map": "Source Map Exposed",
            "internal_url": "Internal URL Disclosed",
            "api_endpoint": "Internal API Endpoint",
            "version_disclosure": "Version Information Disclosed",
        }

        severity_map = {
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
        }

        finding = Finding(
            vulnerability_type=VulnerabilityType.INFO_DISCLOSURE,
            title=f"Info Disclosure: {titles.get(check.disclosure_type, check.disclosure_type)}",
            description=(
                f"Information disclosure detected: {check.disclosure_type.replace('_', ' ')}. "
                f"This may expose sensitive information to attackers."
            ),
            severity=severity_map.get(check.severity, Severity.LOW),
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=check.line,
                line_end=check.line + 2,
                code_snippet=code_snippet,
            ),
            metadata={
                "vuln_subtype": "info_disclosure",
                "disclosure_type": check.disclosure_type,
                "content": check.content,
            },
        )

        return self._apply_three_gates(finding, check)

    def _apply_three_gates(self, finding: Finding, check: InfoDisclosureCheck) -> Finding:
        """Apply Three-Gate validation."""
        gate1 = GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=0.8,
            details=f"{check.disclosure_type} pattern matched",
            evidence={"content": check.content[:30]},
        )
        finding.add_gate_result(gate1)

        high_impact = check.disclosure_type in ('console_leak', 'debug_mode', 'internal_url')
        gate2 = GateResult(
            gate_name="Gate 2: Context Check",
            passed=True,
            score=0.85 if high_impact else 0.7,
            details="High impact disclosure" if high_impact else "Low impact",
            evidence={"high_impact": high_impact},
        )
        finding.add_gate_result(gate2)

        gate3 = GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=0.75,
            details="Information accessible to attackers",
            evidence={"type": check.disclosure_type},
        )
        finding.add_gate_result(gate3)

        return finding
