"""
HTTP Parameter Pollution (HPP) Detector.
Detects when applications incorrectly handle duplicate URL parameters.
"""

import logging
import re
from typing import List, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


# HTTP request/fetch methods that could be vulnerable
HPP_SINKS = {
    'fetch', 'axios.get', 'axios.post', 'axios.delete', 'axios.put',
    '$.ajax', '$.get', '$.post', 'XMLHttpRequest.open',
    'window.location', 'location.href', 'location.assign'
}

# URL/query string building functions
URL_BUILDERS = {
    'URLSearchParams', 'querystring.stringify', 'qs.stringify',
    'new URL(', '`http', '`https', '"http', '"https'
}

# User input sources
USER_INPUT_SOURCES = {
    'req.query', 'req.params', 'request.query', 'request.params',
    'location.search', 'window.location.search', 'URLSearchParams',
    'query', 'params', 'searchParams'
}


@dataclass
class HPPCandidate:
    line: int
    code: str
    has_user_input: bool
    is_url_construction: bool
    confidence: float


class HTTPParameterPollutionDetector:
    """Detects HTTP Parameter Pollution vulnerabilities."""

    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""

    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect HTTP Parameter Pollution vulnerabilities."""
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = getattr(parsed_file, 'file_path', 'unknown')
            if hasattr(parsed_file, 'url'):
                file_path = parsed_file.url
            ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"
            ast = self.parser.parse(self.source_code)

        findings: List[Finding] = []

        # PHASE 1 FIX: Skip HPP detection in webpack bundles.
        # HPP in client-side bundles generates mostly false positives.
        head = self.source_code[:5000]
        is_webpack = any(sig in head for sig in [
            'webpackJsonp', 'webpackChunk', '__webpack_require__',
            'webpackRequire', '__webpack_modules__'
        ])
        if is_webpack:
            return findings

        if not ast:
            return findings

        # Find HPP candidates
        candidates = self._find_hpp_candidates(ast)

        for candidate in candidates:
            finding = self._create_finding(candidate, file_path)
            # Apply gates
            finding = self._gate1_ast_pattern(finding, candidate)
            finding = self._gate2_context_check(finding, candidate)
            finding = self._gate3_exploitability(finding, candidate)
            findings.append(finding)

        return findings

    def _find_hpp_candidates(self, ast: Any) -> List[HPPCandidate]:
        """Find potential HPP vulnerabilities."""
        candidates = []

        # Handle Tree-sitter Tree object
        if hasattr(ast, 'root_node'):
            ast = ast.root_node

        lines = self.source_code.split('\n')

        def visitor(node):
            if not node:
                return

            # Get node type
            node_type = None
            if hasattr(node, 'type'):
                val = node.type
                node_type = val() if callable(val) else val
            elif isinstance(node, dict) and 'type' in node:
                node_type = node['type']

            # Look for function calls and template literals
            if node_type in ['call_expression', 'CallExpression', 'template_string', 'string']:
                candidate = self._analyze_for_hpp(node, lines)
                if candidate:
                    candidates.append(candidate)

            # Recursively visit children
            if hasattr(node, 'children'):
                for child in node.children:
                    visitor(child)
            elif isinstance(node, dict) and 'body' in node:
                body = node['body']
                if isinstance(body, list):
                    for child in body:
                        visitor(child)
                else:
                    visitor(body)

        visitor(ast)
        return candidates

    def _analyze_for_hpp(self, node, lines: List[str]) -> Optional[HPPCandidate]:
        """Analyze a node for HPP patterns."""
        line_num = self._get_line_number(node)
        if line_num >= len(lines):
            return None

        code = lines[line_num] if line_num < len(lines) else ""

        # Check for URL construction with user input
        is_url_construction = False
        has_sink = False

        # Check for URL construction patterns
        for builder in URL_BUILDERS:
            if builder in code:
                is_url_construction = True
                break

        # Check for HTTP request sinks
        for sink in HPP_SINKS:
            if sink in code:
                has_sink = True
                break

        # Must have either URL construction or HTTP sink
        if not (is_url_construction or has_sink):
            return None

        # Check for user input
        has_user_input = self._has_user_input(code, lines, line_num)

        # Look for parameter duplication patterns
        has_duplication_risk = self._check_duplication_risk(code)

        if has_user_input and (is_url_construction or has_sink):
            confidence = 0.4  # Base

            if has_user_input:
                confidence += 0.3

            if has_duplication_risk:
                confidence += 0.2

            if is_url_construction and has_sink:
                confidence += 0.1

            return HPPCandidate(
                line=line_num + 1,
                code=code.strip(),
                has_user_input=has_user_input,
                is_url_construction=is_url_construction,
                confidence=confidence
            )

        return None

    def _get_line_number(self, node) -> int:
        """Extract line number from AST node."""
        # Tree-sitter
        if hasattr(node, 'start_point'):
            return node.start_point[0]
        # Esprima
        elif hasattr(node, 'loc') and node.loc:
            return node.loc.start.line - 1
        # Dict
        elif isinstance(node, dict):
            if 'loc' in node and node['loc']:
                return node['loc']['start']['line'] - 1
        return 0

    def _has_user_input(self, code: str, lines: List[str], line_num: int) -> bool:
        """Check if code uses user input."""
        # Check current line
        for source in USER_INPUT_SOURCES:
            if source in code:
                return True

        # Check previous few lines (up to 5)
        for i in range(max(0, line_num - 5), line_num):
            if i < len(lines):
                for source in USER_INPUT_SOURCES:
                    if source in lines[i]:
                        return True

        return False

    def _check_duplication_risk(self, code: str) -> bool:
        """Check if code has patterns that suggest duplication risk."""
        # Template literals with query parameters
        if re.search(r'\$\{[^}]*\}.*[?&]', code):
            return True

        # String concatenation with query params
        if re.search(r'[+\s]["\'].*[?&]', code):
            return True

        # URLSearchParams without explicit array handling
        if 'URLSearchParams' in code and 'getAll' not in code:
            return True

        return False

    def _create_finding(self, candidate: HPPCandidate, file_path: str) -> Finding:
        """Create a Finding from candidate."""
        title = "HTTP Parameter Pollution (HPP) Vulnerability"

        description = (
            f"Potential HTTP Parameter Pollution vulnerability at line {candidate.line}. "
            f"The application constructs URLs or query parameters with user input, "
            f"which may allow attackers to inject duplicate parameters. "
        )

        if candidate.has_user_input:
            description += (
                "User-controlled input is used in parameter construction, "
                "allowing attackers to manipulate backend parameter parsing."
            )

        remediation = (
            "Mitigate HPP vulnerabilities:\n"
            "1. Use URLSearchParams with explicit parameter handling\n"
            "2. Implement server-side parameter validation\n"
            "3. Use parameter arrays instead of concatenation\n"
            "4. Validate and sanitize all user input\n\n"
            "Example safe code:\n"
            "```javascript\n"
            "const params = new URLSearchParams();\n"
            "params.set('amount', sanitize(userInput)); // set() prevents duplicates\n"
            "fetch(`/api/transfer?${params}`);\n"
            "```"
        )

        finding = Finding(
            vulnerability_type=VulnerabilityType.OTHER,
            title=title,
            description=description,
            severity=Severity.MEDIUM if candidate.has_user_input else Severity.LOW,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=candidate.line,
                line_end=candidate.line,
                code_snippet=candidate.code
            ),
            remediation=remediation,
            references=[
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution",
                "https://cwe.mitre.org/data/definitions/235.html"
            ],
            metadata={
                'has_user_input': candidate.has_user_input,
                'is_url_construction': candidate.is_url_construction,
                'detector_class': 'HTTPParameterPollutionDetector'
            }
        )

        return finding

    def _gate1_ast_pattern(self, finding: Finding, candidate: HPPCandidate) -> Finding:
        """Gate 1: AST Pattern Detection."""
        score = 0.6  # Base score

        if candidate.is_url_construction:
            score += 0.2

        if candidate.has_user_input:
            score += 0.2

        finding.ast_score = min(score, 1.0)
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=finding.ast_score,
            details="Detected URL construction with potential parameter pollution",
            evidence={
                'url_construction': candidate.is_url_construction,
                'user_input': candidate.has_user_input
            }
        ))

        return finding

    def _gate2_context_check(self, finding: Finding, candidate: HPPCandidate) -> Finding:
        """Gate 2: Context Validation."""
        score = 0.5

        if candidate.has_user_input:
            score += 0.4

        finding.context_score = min(score, 1.0)
        finding.add_gate_result(GateResult(
            gate_name="Gate 2: Context Check",
            passed=True,
            score=finding.context_score,
            details="Analyzed data flow and parameter handling",
            evidence={'user_input': candidate.has_user_input}
        ))

        return finding

    def _gate3_exploitability(self, finding: Finding, candidate: HPPCandidate) -> Finding:
        """Gate 3: Exploitability Assessment."""
        score = 0.5

        if candidate.has_user_input:
            score += 0.3

        if candidate.is_url_construction:
            score += 0.2

        finding.exploit_score = min(score, 1.0)
        finding.add_gate_result(GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=finding.exploit_score,
            details="Assessed exploitability based on user input and URL construction",
            evidence={
                'user_controlled': candidate.has_user_input,
                'url_builder': candidate.is_url_construction
            }
        ))

        # Generate POC if highly exploitable
        if score >= 0.7:
            finding.poc = self._generate_poc()
            finding.poc_steps = [
                "1. Identify the vulnerable parameter in the URL",
                "2. Craft a request with duplicate parameters: ?amount=1&amount=999999",
                "3. Observe if backend processes first, last, or array of values",
                "4. Exploit logic to bypass validation or escalate privileges"
            ]

        return finding

    def _generate_poc(self) -> str:
        """Generate proof-of-concept HPP payload."""
        return """# HTTP Parameter Pollution PoC

# Normal request
GET /api/transfer?amount=100 HTTP/1.1

# HPP Attack - Test different parsing behaviors
GET /api/transfer?amount=1&amount=999999 HTTP/1.1

# Backend may process:
# - First value: amount=1 (bypass amount limits)
# - Last value: amount=999999 (transfer large amount)
# - Array: amount=[1, 999999] (unexpected behavior)

# Real-world exploit example
GET /api/updateProfile?role=user&role=admin HTTP/1.1
# If backend takes last value, user becomes admin
"""
