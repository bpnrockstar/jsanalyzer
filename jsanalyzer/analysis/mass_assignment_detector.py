"""
Mass Assignment Detector.
Detects dangerous object spreading/assignment patterns that allow privilege escalation.
"""

import logging
import re
from typing import List, Any, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser

logger = logging.getLogger(__name__)


# Dangerous patterns for mass assignment
MASS_ASSIGNMENT_PATTERNS = [
    # Object spreading
    r'\{[^}]*\.\.\.req\.(body|query|params)[^}]*\}',
    r'\{[^}]*\.\.\.request\.(body|query|params)[^}]*\}',
    r'\{[^}]*\.\.\.input[^}]*\}',

   # Object.assign
    r'Object\.assign\s*\([^,]+,\s*req\.(body|query|params)',
    r'Object\.assign\s*\([^,]+,\s*request\.(body|query)',
    r'Object\.assign\s*\([^,]+,\s*input\)',

    # ORM methods
    r'\.updateAttributes\s*\(\s*req\.(body|query|params)',
    r'\.update\s*\(\s*req\.(body|query|params)',
    r'\.create\s*\(\s*req\.(body|query|params)',
    r'\.save\s*\(\s*req\.(body|query|params)',

    # Lodash/Underscore
    r'_\.assign\s*\([^,]+,\s*req\.(body|query)',
    r'_\.extend\s*\([^,]+,\s*req\.(body|query)',
]

# Protected fields that should never be mass-assigned
PROTECTED_FIELDS = {
    'isAdmin', 'is_admin', 'admin', 'role', 'roles', 'permissions',
    'verified', 'is_verified', 'emailVerified', 'email_verified',
    'balance', 'credits', 'premium', 'subscription',
    'password', 'passwordHash', 'password_hash',
    'apiKey', 'api_key', 'secret', 'token'
}


@dataclass
class MassAssignmentCandidate:
    line: int
    code: str
    pattern_type: str
    has_protected_fields: bool
    confidence: float


class MassAssignmentDetector:
    """Detects mass assignment vulnerabilities."""

    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""

    def detect(self, parsed_file: Any) -> List[Finding]:
        """Detect mass assignment vulnerabilities."""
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

        # Find mass assignment candidates
        candidates = self._find_mass_assignment_candidates()

        for candidate in candidates:
            finding = self._create_finding(candidate, file_path)
            # Apply gates
            finding = self._gate1_ast_pattern(finding, candidate)
            finding = self._gate2_context_check(finding, candidate)
            finding = self._gate3_exploitability(finding, candidate)
            findings.append(finding)

        return findings

    def _find_mass_assignment_candidates(self) -> List[MassAssignmentCandidate]:
        """Find potential mass assignment vulnerabilities using regex patterns."""
        candidates = []
        lines = self.source_code.split('\n')

        for line_num, line in enumerate(lines):
            # Check each pattern
            for pattern in MASS_ASSIGNMENT_PATTERNS:
                match = re.search(pattern, line)
                if match:
                    # Found a mass assignment pattern
                    pattern_type = self._identify_pattern_type(pattern)

                    # Check if code has protected fields nearby
                    has_protected_fields = self._has_protected_fields_context(lines, line_num)

                    confidence = 0.6  # Base

                    # Higher confidence for certain patterns
                    if 'Object.assign' in line or 'spread' in pattern_type:
                        confidence += 0.2

                    if has_protected_fields:
                        confidence += 0.2

                    candidates.append(MassAssignmentCandidate(
                        line=line_num + 1,
                        code=line.strip(),
                        pattern_type=pattern_type,
                        has_protected_fields=has_protected_fields,
                        confidence=confidence
                    ))
                    break  # Only record one pattern per line

        return candidates

    def _identify_pattern_type(self, pattern: str) -> str:
        """Identify the type of mass assignment pattern."""
        if '...' in pattern:
            return 'object_spread'
        elif 'Object.assign' in pattern:
            return 'object_assign'
        elif 'updateAttributes' in pattern or 'update' in pattern or 'create' in pattern:
            return 'orm_method'
        elif '_.' in pattern:
            return 'lodash_utility'
        else:
            return 'unknown'

    def _has_protected_fields_context(self, lines: List[str], line_num: int) -> bool:
        """Check if protected fields appear in surrounding context."""
        # Check 10 lines before and after
        start = max(0, line_num - 10)
        end = min(len(lines), line_num + 10)

        for i in range(start, end):
            line = lines[i].lower()
            for field in PROTECTED_FIELDS:
                if field.lower() in line:
                    return True

        return False

    def _create_finding(self, candidate: MassAssignmentCandidate, file_path: str) -> Finding:
        """Create a Finding from candidate."""
        title = "Mass Assignment Vulnerability"

        description = (
            f"Mass assignment vulnerability detected at line {candidate.line} "
            f"using {candidate.pattern_type}. "
            f"The application allows direct assignment of user-controlled data to objects, "
            f"which may enable attackers to modify protected fields like 'isAdmin', 'role', or 'balance'. "
        )

        if candidate.has_protected_fields:
            description += (
                "Protected fields were detected in the surrounding code, "
                "increasing the likelihood of privilege escalation or data manipulation."
            )

        remediation = (
            "Mitigate mass assignment vulnerabilities:\n"
            "1. Use explicit field whitelisting instead of mass assignment\n"
            "2. Create separate DTOs for user input\n"
            "3. Use libraries with built-in protection (class-validator, joi)\n"
            "4. Never directly spread/assign req.body to models\n\n"
            "Example vulnerable code:\n"
            "```javascript\n"
            "// BAD: Mass assignment allows isAdmin manipulation\n"
            "const user = { ...req.body };\n"
            "await user.save();\n"
            "// Attack: POST {username: 'hacker', isAdmin: true}\n"
            "```\n\n"
            "Example safe code:\n"
            "```javascript\n"
            "// GOOD: Explicit field whitelisting\n"
            "const user = {\n"
            "  username: req.body.username,\n"
            "  email: req.body.email,\n"
            "  // isAdmin is NOT assignable from user input\n"
            "};\n"
            "await user.save();\n\n"
            "// OR use validation library\n"
            "const { username, email } = validateInput(req.body, allowedFields);\n"
            "```"
        )

        finding = Finding(
            vulnerability_type=VulnerabilityType.OTHER,
            title=title,
            description=description,
            severity=Severity.HIGH if candidate.has_protected_fields else Severity.MEDIUM,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=candidate.line,
                line_end=candidate.line,
                code_snippet=candidate.code
            ),
            remediation=remediation,
            references=[
                "https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html",
                "https://cwe.mitre.org/data/definitions/915.html",
                "https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/"
            ],
            metadata={
                'pattern_type': candidate.pattern_type,
                'has_protected_fields': candidate.has_protected_fields,
                'detector_class': 'MassAssignmentDetector'
            }
        )

        return finding

    def _gate1_ast_pattern(self, finding: Finding, candidate: MassAssignmentCandidate) -> Finding:
        """Gate 1: AST Pattern Detection."""
        score = 0.7  # Base score

        if candidate.pattern_type in ['object_spread', 'object_assign']:
            score += 0.2

        finding.ast_score = min(score, 1.0)
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=True,
            score=finding.ast_score,
            details=f"Detected mass assignment pattern: {candidate.pattern_type}",
            evidence={'pattern': candidate.pattern_type}
        ))

        return finding

    def _gate2_context_check(self, finding: Finding, candidate: MassAssignmentCandidate) -> Finding:
        """Gate 2: Context Validation."""
        score = 0.5

        if candidate.has_protected_fields:
            score += 0.4

        finding.context_score = min(score, 1.0)
        finding.add_gate_result(GateResult(
            gate_name="Gate 2: Context Check",
            passed=True,
            score=finding.context_score,
            details="Analyzed surrounding code for protected fields",
            evidence={'protected_fields_present': candidate.has_protected_fields}
        ))

        return finding

    def _gate3_exploitability(self, finding: Finding, candidate: MassAssignmentCandidate) -> Finding:
        """Gate 3: Exploitability Assessment."""
        score = 0.6

        if candidate.has_protected_fields:
            score += 0.3

        if candidate.pattern_type in ['object_spread', 'object_assign']:
            score += 0.1

        finding.exploit_score = min(score, 1.0)
        finding.add_gate_result(GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=finding.exploit_score,
            details="Assessed privilege escalation potential",
            evidence={
                'pattern': candidate.pattern_type,
                'protected_fields': candidate.has_protected_fields
            }
        ))

        # Generate POC if highly exploitable
        if score >= 0.8:
            finding.poc = self._generate_poc()
            finding.poc_steps = [
                "1. Identify the mass assignment endpoint (user update, profile edit, etc.)",
                "2. Capture a normal request to understand expected fields",
                "3. Add protected fields to the request: {isAdmin: true, role: 'admin'}",
                "4. Submit request and verify privilege escalation",
                "5. Check if user gained admin access or elevated permissions"
            ]

        return finding

    def _generate_poc(self) -> str:
        """Generate proof-of-concept mass assignment payload."""
        return """# Mass Assignment PoC

# Normal user registration/update request
POST /api/users HTTP/1.1
Content-Type: application/json

{
  "username": "testuser",
  "email": "test@example.com"
}

# Mass Assignment Attack - Privilege Escalation
POST /api/users HTTP/1.1
Content-Type: application/json

{
  "username": "hacker",
  "email": "hacker@example.com",
  "isAdmin": true,           # Escalate to admin
  "role": "admin",            # Set admin role
  "verified": true,           # Bypass email verification
  "balance": 999999,          # Increase account balance
  "premium": true             # Unlock premium features
}

# If mass assignment is not protected, these fields will be set
# Result: User becomes admin with unlimited balance
"""
