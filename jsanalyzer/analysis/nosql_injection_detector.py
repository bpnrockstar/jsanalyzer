"""
NoSQL Injection Detector.
Detects MongoDB/Mongoose injection vulnerabilities in JavaScript.
"""

import logging
import re
from typing import List, Any, Dict, Optional
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

# Lazy import to avoid circular deps
_TaintValidator = None

def _get_taint_validator():
    global _TaintValidator
    if _TaintValidator is None:
        from jsanalyzer.analysis.taint_validator import TaintValidator
        _TaintValidator = TaintValidator
    return _TaintValidator


# Dangerous MongoDB operators that allow injection
DANGEROUS_OPERATORS = [
    '$where',      # Executes JavaScript - most dangerous
    '$regex',      # ReDoS and bypass potential
    '$expr',       # Expression evaluation
    '$function',   # Custom JavaScript function
    '$accumulator' # Aggregation with JS
]

# Methods that accept queries
MONGO_QUERY_METHODS = [
    'find', 'findOne', 'findById', 'findOneAndUpdate',
    'findOneAndDelete', 'findOneAndReplace', 'findByIdAndUpdate',
    'findByIdAndDelete', 'updateOne', 'updateMany', 'deleteOne',
    'deleteMany', 'countDocuments', 'aggregate', 'distinct',
    'replaceOne', 'bulkWrite', 'watch'
]

# User input sources
USER_INPUT_SOURCES = [
    'req.body', 'req.query', 'req.params', 'request.body',
    'ctx.request.body', 'ctx.query', 'ctx.params',
    'event.body', 'JSON.parse',
    # Frontend sources
    'location.search', 'URLSearchParams', 'formData'
]


@dataclass
class NoSQLInjectionPattern:
    """Represents a detected NoSQL injection pattern."""
    method: str
    line: int
    operator: Optional[str]
    user_input_source: Optional[str]
    is_parameterized: bool
    severity: Severity


class NoSQLInjectionDetector:
    """
    Detects NoSQL Injection vulnerabilities.
    
    Identifies:
    - Direct user input in MongoDB queries
    - $where operator usage with user data
    - Unvalidated $regex patterns
    - Operator injection via object properties
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code: str = ""
        self._taint = None  # TaintValidator instance
    
    def detect(self, source_code: Any, file_path: str = "unknown") -> List[Finding]:
        """Detect NoSQL injection vulnerabilities."""
        # Handle ParsedFile or string
        if hasattr(source_code, 'content'):
            self.source_code = source_code.content
            ast = source_code.ast
            if hasattr(source_code, 'url'):
                file_path = source_code.url
        else:
            self.source_code = str(source_code)
            ast = self.parser.parse(self.source_code)
        
        findings: List[Finding] = []
        
        if not ast:
            return findings

        # Initialize taint validator from pre-computed flows
        try:
            TV = _get_taint_validator()
            self._taint = TV(source_code)
        except Exception:
            self._taint = None
        
        # Strategy 1: AST-based detection using parser.walk()
        findings.extend(self._detect_from_ast_walk(ast, file_path))
        
        # Strategy 2: Regex-based pattern detection (backup for edge cases)
        seen_lines = {f.location.line_start for f in findings if f.location}
        regex_findings = self._detect_from_regex(file_path)
        for f in regex_findings:
            if f.location and f.location.line_start not in seen_lines:
                findings.append(f)
        
        return findings
    
    def _detect_from_ast_walk(self, ast: Any, file_path: str) -> List[Finding]:
        """Detect NoSQL injection via AST walking using parser.walk().

        Walks all CallExpression nodes, checks if callee is a Mongo query method,
        then inspects arguments for user input (taint-first, text fallback).
        """
        findings: List[Finding] = []
        seen_lines: set = set()
        lines = self.source_code.split('\n')

        for node in self.parser.walk(ast):
            if node.type != 'CallExpression':
                continue

            callee_name = self.parser.get_callee_name(node)
            if not callee_name:
                continue

            # Extract method name (last part after .)
            method = callee_name.split('.')[-1] if '.' in callee_name else callee_name
            if method not in MONGO_QUERY_METHODS:
                continue

            line_num = node.line
            if line_num in seen_lines or line_num == 0:
                continue

            # Check arguments for user input and dangerous operators
            node_text = getattr(node, 'text', '') or ''
            if isinstance(node_text, bytes):
                node_text = node_text.decode('utf-8', errors='replace')

            # Check for dangerous operators in arguments
            dangerous_op = None
            for op in DANGEROUS_OPERATORS:
                if op in node_text:
                    dangerous_op = op
                    break

            # Check for user input — taint-first
            has_user_input = False
            if self._taint and self._taint.has_user_input_flow(line_num, tolerance=3):
                has_user_input = True
            else:
                # Text-based fallback
                context_start = max(0, line_num - 5)
                context_end = min(len(lines), line_num + 3)
                context = '\n'.join(lines[context_start:context_end])
                has_user_input = any(src in context for src in USER_INPUT_SOURCES)

            if not has_user_input and not dangerous_op:
                continue

            seen_lines.add(line_num)

            if dangerous_op:
                severity = Severity.CRITICAL
                details = f"Dangerous operator {dangerous_op} used with potential user input"
            else:
                severity = Severity.HIGH
                details = "User input flows into MongoDB query without validation"

            findings.append(self._create_finding(
                method=callee_name,
                line=line_num,
                file_path=file_path,
                severity=severity,
                details=details
            ))

        return findings
    
    def _detect_from_regex(self, file_path: str) -> List[Finding]:
        """Fallback regex-based detection."""
        findings: List[Finding] = []
        lines = self.source_code.split('\n')
        
        # Pattern 1: $where with user input
        where_pattern = re.compile(
            r'\$where\s*:\s*.*?(req\.|request\.|ctx\.|event\.body|JSON\.parse)',
            re.IGNORECASE
        )
        
        # Pattern 2: Direct query construction
        query_pattern = re.compile(
            r'(find|findOne|findById|updateOne|deleteOne)\s*\(\s*(req\.|request\.|ctx\.)',
            re.IGNORECASE
        )
        
        # Pattern 3: $regex with user input
        regex_pattern = re.compile(
            r'\$regex\s*:\s*.*?(req\.|request\.|location\.)',
            re.IGNORECASE
        )
        
        for idx, line in enumerate(lines, 1):
            # Check $where
            if where_pattern.search(line):
                findings.append(self._create_finding(
                    method="$where query",
                    line=idx,
                    file_path=file_path,
                    severity=Severity.CRITICAL,
                    details="$where operator with user-controlled input allows JavaScript execution"
                ))
            
            # Check direct query
            match = query_pattern.search(line)
            if match:
                findings.append(self._create_finding(
                    method=match.group(1),
                    line=idx,
                    file_path=file_path,
                    severity=Severity.HIGH,
                    details="User input directly used in MongoDB query - operator injection possible"
                ))
            
            # Check $regex
            if regex_pattern.search(line):
                findings.append(self._create_finding(
                    method="$regex query",
                    line=idx,
                    file_path=file_path,
                    severity=Severity.MEDIUM,
                    details="User-controlled $regex can cause ReDoS or bypass filters"
                ))
        
        return findings
    
    def _create_finding(
        self,
        method: str,
        line: int,
        file_path: str,
        severity: Severity,
        details: str
    ) -> Finding:
        """Create a NoSQL injection finding."""
        lines = self.source_code.split('\n')
        snippet = lines[line - 1] if line <= len(lines) else ""
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.OTHER,  # Add NOSQL_INJECTION to enum
            severity=severity,
            title=f"NoSQL Injection in {method}",
            description=f"""
NoSQL Injection vulnerability detected in MongoDB query.

**Method:** `{method}`
**Issue:** {details}

**Attack Scenario:**
1. Attacker sends malicious JSON: `{{"$gt": ""}}`
2. Query bypasses authentication/filters
3. Data exfiltration or unauthorized access

**Payload Examples:**
- Auth bypass: `{{"password": {{"$gt": ""}}}}`
- $where injection: `{{"$where": "this.password == 'admin'"}}`
- Operator injection: `{{"$ne": null}}`
            """.strip(),
            location=Location(
                file_path=file_path,
                line_start=line,
                line_end=line,
                code_snippet=snippet
            ),
            ast_score=0.85,
            context_score=0.8,
            exploit_score=0.9,
            remediation="""
**Immediate Fixes:**
1. Use MongoDB query builders (mongoose schema validation)
2. Sanitize with `mongo-sanitize` package
3. Whitelist allowed operators
4. Use parameterized queries

**Code Example:**
```javascript
// UNSAFE
User.find({ email: req.body.email });

// SAFE - Explicit string cast
User.find({ email: String(req.body.email) });

// SAFE - Schema validation
const emailSchema = Joi.string().email().required();
const { email } = await emailSchema.validateAsync(req.body);
User.find({ email });
```
            """.strip()
        )
        
        # Add gate result
        finding.add_gate_result(GateResult(
            gate_name="Pattern Detection",
            passed=True,
            score=0.85,
            details=f"Detected {method} with user input flow"
        ))
        
        return finding
