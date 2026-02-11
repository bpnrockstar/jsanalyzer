"""
Client-Side Path Traversal Detector.
Detects path traversal in client-side file operations and API calls.
"""

import logging
import re
from typing import List, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


# Path-based sinks
PATH_SINKS = {
    'fetch', 'axios.get', 'axios.post', 'XMLHttpRequest.open',
    '$.ajax', '$.get', '$.getJSON',
    'readFile', 'readFileSync', 'createReadStream',
    'open', 'openFile', 'require', 'import('
}

# Traversal indicators
TRAVERSAL_INDICATORS = {
    '../', '..\\', '%2e%2e%2f', '%2e%2e%5c',
    'path.join', 'path.resolve', 'path.normalize'
}

# User input sources
USER_INPUT_SOURCES = {
    'req.query', 'req.params', 'request.query', 'request.params',
    'location.search', 'window.location.search',
    'URLSearchParams', 'query', 'params', 'hash'
}


@dataclass
class PathTraversalCandidate:
    line: int
    code: str
    sink_type: str
    has_user_input: bool
    has_traversal_pattern: bool
    confidence: float


class PathTraversalDetector:
    """Detects path traversal in file operations."""

    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""

    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect path traversal vulnerabilities."""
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

        if not ast:
            return findings

        # Find path traversal candidates
        candidates = self._find_path_traversal_candidates(ast)

        for candidate in candidates:
            finding = self._create_finding(candidate, file_path)
            # Apply gates
            finding = self._gate1_ast_pattern(finding, candidate)
            finding = self._gate2_context_check(finding, candidate)
            finding = self._gate3_exploitability(finding, candidate)
            findings.append(finding)

        return findings

    def _find_path_traversal_candidates(self, ast: Any) -> List[PathTraversalCandidate]:
        """Find potential path traversal vulnerabilities."""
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

            # Look for function calls
            if node_type in ['call_expression', 'CallExpression']:
                candidate = self._analyze_for_path_traversal(node, lines)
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

    def _analyze_for_path_traversal(self, node, lines: List[str]) -> Optional[PathTraversalCandidate]:
        """Analyze a node for path traversal patterns."""
        line_num = self._get_line_number(node)
        if line_num >= len(lines):
            return None

        code = lines[line_num] if line_num < len(lines) else ""

        # Check for path-based sinks
        sink_found = None
        for sink in PATH_SINKS:
            if sink in code:
                sink_found = sink
                break

        if not sink_found:
            return None

        # Check for user input
        has_user_input = self._has_user_input(code, lines, line_num)

        # Check for traversal patterns
        has_traversal_pattern = self._has_traversal_pattern(code, lines, line_num)

        if has_user_input or has_traversal_pattern:
            confidence = 0.5  # Base

            if has_user_input:
                confidence += 0.3

            if has_traversal_pattern:
                confidence += 0.2

            return PathTraversalCandidate(
                line=line_num + 1,
                code=code.strip(),
                sink_type=sink_found,
                has_user_input=has_user_input,
                has_traversal_pattern=has_traversal_pattern,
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

    def _has_traversal_pattern(self, code: str, lines: List[str], line_num: int) -> bool:
        """Check for path traversal patterns."""
        # Check current line
        for indicator in TRAVERSAL_INDICATORS:
            if indicator in code:
                return True

        # Check if path construction with template literals
        if re.search(r'`[^`]*\$\{[^}]*\}[^`]*/', code):
            return True

        # Check if string concatenation with paths
        if re.search(r'[+]\s*["\'][./\\]', code):
            return True

        return False

    def _create_finding(self, candidate: PathTraversalCandidate, file_path: str) -> Finding:
        """Create a Finding from candidate."""
        title = "Path Traversal Vulnerability"

        description = (
            f"Path traversal vulnerability detected at line {candidate.line} "
            f"in '{candidate.sink_type}'. "
            f"The application constructs file paths using potentially user-controlled input, "
            f"allowing attackers to access files outside the intended directory. "
        )

        if candidate.has_user_input:
            description += (
                "User-controlled input flows into path construction, "
                "enabling directory traversal attacks using '../' sequences."
            )

        if candidate.has_traversal_pattern:
            description += (
                "Path construction patterns suggest potential for traversal exploitation."
            )

        remediation = (
            "Mitigate path traversal vulnerabilities:\n"
            "1. Never use user input directly in file paths\n"
            "2. Use path.basename() to strip directory components\n"
            "3. Validate paths against whitelist of allowed files\n"
            "4. Use path.resolve() and verify result is within allowed directory\n"
            "5. Implement strict input validation\n\n"
            "Example vulnerable code:\n"
            "```javascript\n"
            "// BAD: Direct path traversal\n"
            "const file = req.query.file;\n"
            "fetch(`/api/files/${file}`); // Attack: ../../../../etc/passwd\n"
            "```\n\n"
            "Example safe code:\n"
            "```javascript\n"
            "// GOOD: Validate and sanitize\n"
            "const path = require('path');\n"
            "const filename = path.basename(req.query.file); // Strips directory\n"
            "const safePath = path.join(__dirname, 'uploads', filename);\n\n"
            "// Verify path is within allowed directory\n"
            "const resolved = path.resolve(safePath);\n"
            "const allowed = path.resolve(__dirname, 'uploads');\n"
            "if (!resolved.startsWith(allowed)) {\n"
            "  throw new Error('Invalid path');\n"
            "}\n"
            "fetch(`/api/files/${filename}`);\n"
            "```"
        )

        finding = Finding(
            vulnerability_type=VulnerabilityType.OTHER,
            title=title,
            description=description,
            severity=Severity.HIGH if candidate.has_user_input else Severity.MEDIUM,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=candidate.line,
                line_end=candidate.line,
                code_snippet=candidate.code
            ),
            remediation=remediation,
            references=[
                "https://owasp.org/www-community/attacks/Path_Traversal",
                "https://cwe.mitre.org/data/definitions/22.html",
                "https://portswigger.net/web-security/file-path-traversal"
            ],
            metadata={
                'sink_type': candidate.sink_type,
                'has_user_input': candidate.has_user_input,
                'has_traversal_pattern': candidate.has_traversal_pattern,
                'detector_class': 'PathTraversalDetector'
            }
        )

        return finding

    def _gate1_ast_pattern(self, finding: Finding, candidate: PathTraversalCandidate) -> Finding:
        """Gate 1: AST Pattern Detection."""
        score = 0.7  # Base score

        if candidate.has_traversal_pattern:
            score += 0.2

        finding.ast_score = min(score, 1.0)
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=finding.ast_score,
            details=f"Detected path operation: {candidate.sink_type}",
            evidence={'sink': candidate.sink_type, 'traversal_pattern': candidate.has_traversal_pattern}
        ))

        return finding

    def _gate2_context_check(self, finding: Finding, candidate: PathTraversalCandidate) -> Finding:
        """Gate 2: Context Validation."""
        score = 0.5

        if candidate.has_user_input:
            score += 0.4

        finding.context_score = min(score, 1.0)
        finding.add_gate_result(GateResult(
            gate_name="Gate 2: Context Check",
            passed=True,
            score=finding.context_score,
            details="Analyzed data flow to path sink",
            evidence={'has_user_input': candidate.has_user_input}
        ))

        return finding

    def _gate3_exploitability(self, finding: Finding, candidate: PathTraversalCandidate) -> Finding:
        """Gate 3: Exploitability Assessment."""
        score = 0.6

        if candidate.has_user_input:
            score += 0.3

        if candidate.has_traversal_pattern:
            score += 0.1

        finding.exploit_score = min(score, 1.0)
        finding.add_gate_result(GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=finding.exploit_score,
            details="Assessed file access exploitation potential",
            evidence={
                'user_controlled': candidate.has_user_input,
                'traversal_pattern': candidate.has_traversal_pattern
            }
        ))

        # Generate POC if highly exploitable
        if score >= 0.8:
            finding.poc = self._generate_poc()
            finding.poc_steps = [
                "1. Identify the file/path parameter in the request",
                "2. Test with basic traversal: ../../../../etc/passwd",
                "3. Try URL encoding: %2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                "4. Test different encodings and bypass techniques",
                "5. Access sensitive files or application source code"
            ]

        return finding

    def _generate_poc(self) -> str:
        """Generate proof-of-concept path traversal payload."""
        return """# Path Traversal PoC

# Normal request
GET /api/files?file=document.pdf HTTP/1.1

# Basic traversal attack
GET /api/files?file=../../../../etc/passwd HTTP/1.1

# URL encoded traversal
GET /api/files?file=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1

# Double encoding
GET /api/files?file=%252e%252e%252f%252e%252e%252f%252e%252e%252fetc%252fpasswd HTTP/1.1

# Windows targets
GET /api/files?file=..\\..\\..\\windows\\system32\\config\\sam HTTP/1.1

# Application source code disclosure
GET /api/files?file=../../../../app/config/database.yml HTTP/1.1
GET /api/files?file=../../../../.env HTTP/1.1

# Common sensitive files to test:
# - /etc/passwd (Linux users)
# - /etc/shadow (Linux password hashes)
# - /etc/hosts (Network configuration)
# - /.env (Environment variables)
# - /app/config/* (App configuration)
# - /var/log/* (Application logs)
"""
