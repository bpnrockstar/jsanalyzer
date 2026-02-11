"""
Unsafe Code Execution Detector.
Detects eval(), new Function(), and other dangerous code execution patterns.
Uses AST analysis instead of regex for accurate detection on minified code.
"""

import logging
from typing import List, Dict, Any, Optional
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


@dataclass
class EvalIssue:
    """Represents an unsafe code execution issue."""
    issue_type: str
    line: int
    code: str
    has_user_input: bool
    severity: str


# User input sources
USER_INPUT_SOURCES = [
    'location', 'document.URL', 'document.referrer', 'window.name',
    'location.search', 'location.hash', 'location.href', 'location.pathname',
    'URLSearchParams', 'params', 'query', 'req.body', 'req.query', 'req.params',
    'input', 'textarea', 'formData', 'event.data', 'postMessage',
    'localStorage', 'sessionStorage', 'cookie', 'fetch', 'ajax', 'xhr',
]

# Dangerous execution patterns -- metadata only (detection is AST-based)
EVAL_PATTERNS = {
    "direct_eval": {
        "severity": "CRITICAL",
        "description": "Direct eval() usage - can execute arbitrary JavaScript"
    },
    "function_constructor": {
        "severity": "CRITICAL",
        "description": "Function constructor - equivalent to eval()"
    },
    "timeout_string": {
        "severity": "HIGH",
        "description": "setTimeout/setInterval with string argument - executes as code"
    },
    "indirect_eval": {
        "severity": "CRITICAL",
        "description": "Indirect eval pattern - attempts to bypass CSP or filters"
    },
    "document_write": {
        "severity": "HIGH",
        "description": "document.write() - can inject arbitrary HTML/scripts"
    },
    "inner_html": {
        "severity": "HIGH",
        "description": "innerHTML assignment - XSS risk if user input flows here"
    },
    "insert_adjacent": {
        "severity": "HIGH",
        "description": "insertAdjacentHTML - XSS risk with user input"
    },
    "jquery_html": {
        "severity": "HIGH",
        "description": "jQuery .html()/.append() - XSS risk with user input"
    },
    "script_injection": {
        "severity": "CRITICAL",
        "description": "Dynamic script injection - can load attacker-controlled scripts"
    },
    "react_dangerous": {
        "severity": "HIGH",
        "description": "React dangerouslySetInnerHTML - XSS risk without sanitization"
    },
    "angular_bypass": {
        "severity": "HIGH",
        "description": "Angular security bypass - disables built-in XSS protection"
    },
    "vue_vhtml": {
        "severity": "HIGH",
        "description": "Vue v-html directive - XSS risk without sanitization"
    },
    "srcdoc": {
        "severity": "HIGH",
        "description": "iframe srcdoc - can inject HTML/JavaScript"
    },
    "dynamic_require": {
        "severity": "MEDIUM",
        "description": "Dynamic require/import - potential code loading"
    },
    "vm_execution": {
        "severity": "CRITICAL",
        "description": "VM module execution - sandbox breakout risk"
    },
    "worker_wasm": {
        "severity": "HIGH",
        "description": "Worker/WASM execution - risky code loading"
    },
}


class EvalDetector:
    """
    Detects unsafe code execution patterns using AST analysis.
    
    Identifies:
    - eval() and Function() usage
    - setTimeout/setInterval with strings
    - Indirect eval patterns (CSP bypass)
    - innerHTML/document.write
    - Framework-specific dangerous patterns
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""
        self._ast = None
        self._is_webpack = False
        self._is_minified = False
        self._taint = None  # TaintValidator instance
    
    def detect(self, parsed_file: Any, context=None) -> List[Finding]:
        """Detect unsafe code execution patterns."""
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            self._ast = getattr(parsed_file, 'ast', None)
            file_path = getattr(parsed_file, 'file_path', 'unknown')
            if hasattr(parsed_file, 'url'):
                file_path = parsed_file.url
        else:
            self.source_code = str(parsed_file)
            self._ast = None
            file_path = "unknown"

        findings: List[Finding] = []

        # Skip test/minified files
        if any(t in file_path.lower() for t in ['test', 'spec', 'mock']):
            return findings

        # Use AnalyzabilityContext if provided, otherwise detect internally
        if context:
            self._is_webpack = context.is_webpack
            self._is_minified = context.is_minified
        else:
            head = self.source_code[:5000]
            self._is_webpack = any(sig in head for sig in [
                'webpackJsonp', 'webpackChunk', '__webpack_require__',
                'webpackRequire', '__webpack_modules__'
            ])
            # Simple heuristic: high average line length → minified
            num_lines = self.source_code.count('\n') + 1
            avg_line = len(self.source_code) / max(num_lines, 1)
            self._is_minified = self._is_webpack or avg_line > 300
        
        # Initialize taint validator from pre-computed flows
        try:
            TV = _get_taint_validator()
            self._taint = TV(parsed_file)
        except Exception:
            self._taint = None

        issues = self._find_eval_issues()
        
        for issue in issues:
            finding = self._create_finding(issue, file_path)
            findings.append(finding)
        
        logger.debug(f"Found {len(findings)} eval/code execution issues")
        return findings
    
    # ------------------------------------------------------------------
    # AST-based detection core
    # ------------------------------------------------------------------

    def _find_eval_issues(self) -> List[EvalIssue]:
        """Find dangerous code execution patterns via AST walking."""
        issues: List[EvalIssue] = []
        seen_lines: set = set()

        # Use pre-parsed AST from ParsedFile, or parse fresh
        ast = self._ast if self._ast is not None else self.parser.parse(self.source_code, tolerant=True)
        if ast is None:
            return issues

        lines = self.source_code.split('\n')

        for node in self.parser.walk(ast):
            issue = None

            if node.type in ('CallExpression', 'NewExpression'):
                issue = self._check_dangerous_call(node, lines, seen_lines)
            elif node.type == 'AssignmentExpression':
                issue = self._check_dangerous_assignment(node, lines, seen_lines)
            elif node.type == 'JSXAttribute':
                issue = self._check_dangerous_jsx(node, lines, seen_lines)
            elif node.type == 'Property':
                issue = self._check_dangerous_property(node, lines, seen_lines)

            if issue:
                issues.append(issue)

        return issues

    # ---- Call / New expression checks ------------------------------------

    def _check_dangerous_call(self, node: ASTNode, lines: List[str], seen: set) -> Optional[EvalIssue]:
        """Classify a CallExpression / NewExpression as dangerous (or None)."""
        callee_name = self.parser.get_callee_name(node)
        if not callee_name:
            return None

        line_num = node.line
        if line_num in seen or line_num == 0:
            return None

        issue_type = self._classify_call(node, callee_name)
        if issue_type is None:
            return None

        return self._build_issue(issue_type, line_num, lines, seen)

    def _classify_call(self, node: ASTNode, callee: str) -> Optional[str]:
        """Map a callee name to an issue type."""
        # Direct eval
        if callee == 'eval':
            return 'direct_eval'

        # Function constructor (new Function(...) or Function(...))
        if callee == 'Function':
            return 'function_constructor'

        # setTimeout / setInterval with a string first argument
        if callee in ('setTimeout', 'setInterval'):
            if self._first_arg_is_string(node):
                return 'timeout_string'
            return None

        # document.write / writeln
        if callee in ('document.write', 'document.writeln'):
            return 'document_write'

        # insertAdjacentHTML
        if callee == 'insertAdjacentHTML' or callee.endswith('.insertAdjacentHTML'):
            return 'insert_adjacent'

        # jQuery .html() / .append() / .prepend()
        last_part = callee.rsplit('.', 1)[-1] if '.' in callee else ''
        if last_part in ('html', 'append', 'prepend'):
            # Only flag jQuery-style calls ($(...).html / jQuery(...).html)
            if callee.startswith('$') or callee.startswith('jQuery'):
                return 'jquery_html'

        # createElement("script")
        if callee == 'createElement' or callee.endswith('.createElement'):
            if self._first_arg_is_value(node, 'script'):
                return 'script_injection'
            return None

        # Angular security bypass
        _angular_bypasses = (
            'bypassSecurityTrustHtml', 'bypassSecurityTrustScript',
            'bypassSecurityTrustUrl', 'bypassSecurityTrustResourceUrl',
        )
        for bp in _angular_bypasses:
            if bp in callee:
                return 'angular_bypass'

        # VM module execution (vm.runInContext, vm.compileFunction, etc.)
        if callee.startswith('vm.') and ('runIn' in callee or 'compileFunction' in callee):
            return 'vm_execution'

        # WebAssembly.compile / process.binding
        if callee in ('WebAssembly.compile', 'process.binding'):
            return 'worker_wasm'

        # new Worker(...)
        if callee == 'Worker' and node.type == 'NewExpression':
            return 'worker_wasm'

        # Dynamic require / import with a variable (not string literal)
        if callee in ('require', 'import'):
            if self._first_arg_is_variable(node):
                return 'dynamic_require'

        # Indirect eval patterns ------------------------------------------
        # (0, eval)(...)
        if callee == '(0, eval)' or '(0,eval)' in (node.text or ''):
            return 'indirect_eval'

        # window["eval"] / globalThis["eval"]
        if callee in ('window.eval', 'globalThis.eval'):
            return 'indirect_eval'

        # .constructor.constructor() chain
        if '.constructor.constructor' in callee:
            return 'indirect_eval'

        return None

    # ---- Assignment checks (innerHTML, outerHTML, srcdoc) ---------------

    def _check_dangerous_assignment(self, node: ASTNode, lines: List[str], seen: set) -> Optional[EvalIssue]:
        """Check if an assignment writes to a dangerous sink property."""
        left = node.child_by_field_name('left')
        if left is None:
            return None

        # We need a MemberExpression on the left (e.g. el.innerHTML = ...)
        if left.type != 'MemberExpression':
            return None

        prop = left.child_by_field_name('property')
        if prop is None:
            return None

        prop_name = prop.text if prop.text else ''

        issue_type: Optional[str] = None
        if prop_name in ('innerHTML', 'outerHTML'):
            issue_type = 'inner_html'
        elif prop_name == 'srcdoc':
            issue_type = 'srcdoc'
        elif prop_name == 'src':
            # .src assignment → script_injection only if user input nearby
            # Handled downstream by user-input check
            issue_type = 'script_injection'

        if issue_type is None:
            return None

        line_num = node.line
        if line_num in seen or line_num == 0:
            return None

        return self._build_issue(issue_type, line_num, lines, seen)

    # ---- JSX attribute checks (dangerouslySetInnerHTML) -----------------

    def _check_dangerous_jsx(self, node: ASTNode, lines: List[str], seen: set) -> Optional[EvalIssue]:
        """Check JSX attributes for dangerous patterns."""
        # The attribute name child
        name_node = node.child_by_field_name('name') or (node.children[0] if node.children else None)
        if name_node is None:
            return None

        attr_name = name_node.text if name_node.text else ''
        issue_type: Optional[str] = None

        if attr_name == 'dangerouslySetInnerHTML':
            issue_type = 'react_dangerous'
        elif attr_name == 'v-html':
            issue_type = 'vue_vhtml'

        if issue_type is None:
            return None

        line_num = node.line
        if line_num in seen or line_num == 0:
            return None

        return self._build_issue(issue_type, line_num, lines, seen)

    # ---- Property checks (__html in React) ------------------------------

    def _check_dangerous_property(self, node: ASTNode, lines: List[str], seen: set) -> Optional[EvalIssue]:
        """Check object properties (e.g. __html: something)."""
        key_node = node.child_by_field_name('key') or (node.children[0] if node.children else None)
        if key_node is None:
            return None

        key_name = key_node.text if key_node.text else ''
        if key_name == '__html':
            line_num = node.line
            if line_num in seen or line_num == 0:
                return None
            return self._build_issue('react_dangerous', line_num, lines, seen)

        return None

    # ------------------------------------------------------------------
    # Helpers for argument inspection
    # ------------------------------------------------------------------

    def _get_call_arguments(self, node: ASTNode) -> List[ASTNode]:
        """Return the argument nodes of a CallExpression/NewExpression."""
        raw = node.node if isinstance(node, ASTNode) else node
        # Tree-sitter: arguments field → its children minus punctuation
        if hasattr(raw, 'child_by_field_name') and callable(raw.child_by_field_name):
            args_node = raw.child_by_field_name('arguments')
            if args_node and hasattr(args_node, 'children'):
                return [
                    ASTNode(c, parent=node) for c in args_node.children
                    if hasattr(c, 'type') and c.type not in ('(', ')', ',')
                ]
        # Esprima: .arguments list
        if hasattr(raw, 'arguments') and isinstance(raw.arguments, list):
            return [ASTNode(a, parent=node) for a in raw.arguments]
        return []

    def _first_arg_is_string(self, node: ASTNode) -> bool:
        """True if the first argument is a string or template literal."""
        args = self._get_call_arguments(node)
        if not args:
            return False
        return args[0].type in ('Literal', 'TemplateLiteral')

    def _first_arg_is_value(self, node: ASTNode, value: str) -> bool:
        """True if the first argument is a literal whose text equals *value*."""
        args = self._get_call_arguments(node)
        if not args:
            return False
        first = args[0]
        txt = (first.text or '').strip('\'"` ')
        return txt == value

    def _first_arg_is_variable(self, node: ASTNode) -> bool:
        """True if the first argument is an identifier (not a literal)."""
        args = self._get_call_arguments(node)
        if not args:
            return False
        return args[0].type == 'Identifier'

    # ------------------------------------------------------------------
    # Issue builder + context checks
    # ------------------------------------------------------------------

    def _build_issue(self, issue_type: str, line_num: int, lines: List[str], seen: set) -> Optional[EvalIssue]:
        """Common logic: sanitization check, user-input check, minified filtering."""
        # Sanitization nearby → skip
        if self._has_sanitization_nearby(line_num, lines):
            return None

        has_user_input = self._has_user_input_nearby(line_num, lines)

        # In minified / webpack code require strict evidence of user input
        if self._is_minified:
            strict = self._has_strict_user_input_nearby(line_num, lines)
            if not strict and issue_type in (
                'function_constructor', 'indirect_eval', 'timeout_string',
                'document_write', 'inner_html', 'insert_adjacent',
                'jquery_html', 'script_injection',
            ):
                return None

        seen.add(line_num)

        start = max(0, line_num - 2)
        end = min(len(lines), line_num + 2)
        code = '\n'.join(lines[start:end])

        severity = EVAL_PATTERNS.get(issue_type, {}).get('severity', 'HIGH')
        if not has_user_input and severity == 'CRITICAL':
            severity = 'HIGH'

        return EvalIssue(
            issue_type=issue_type,
            line=line_num,
            code=code[:300],
            has_user_input=has_user_input,
            severity=severity,
        )

    # ------------------------------------------------------------------
    # Context heuristics (text-based — intentionally lightweight)
    # ------------------------------------------------------------------

    def _has_sanitization_nearby(self, line_num: int, lines: List[str]) -> bool:
        """Check whether sanitization is present in a small window."""
        start = max(0, line_num - 5)
        end = min(len(lines), line_num + 5)
        ctx = '\n'.join(lines[start:end]).lower()

        sanitizers = [
            'dompurify', 'sanitize', 'escapehtml', 'encodehtml', 'xss-filters',
            'textcontent', 'innertext', 'createtextnode',
            'validator.escape', 'cleanhtml', 'purify.sanitize', 'htmlentities',
        ]
        return any(s in ctx for s in sanitizers)
    
    def _has_user_input_nearby(self, line_num: int, lines: List[str]) -> bool:
        """Check if user input reaches this line — taint-first, proximity fallback."""
        # Priority 1: Actual taint flow confirmation
        if self._taint and self._taint.has_user_input_flow(line_num, tolerance=3):
            return True

        # Priority 2: Text-based proximity heuristic (fallback)
        start = max(0, line_num - 10)
        end = min(len(lines), line_num + 5)
        context = '\n'.join(lines[start:end]).lower()
        
        return any(src.lower() in context for src in USER_INPUT_SOURCES)

    def _has_strict_user_input_nearby(self, line_num: int, lines: List[str]) -> bool:
        """Stricter user input check for minified/webpack code."""
        start = max(0, line_num - 5)
        end = min(len(lines), line_num + 3)
        context = '\n'.join(lines[start:end])

        strict_indicators = [
            'location.search', 'location.hash', 'location.href',
            'document.URL', 'document.referrer', 'window.name',
            'req.body', 'req.query', 'req.params', 'request.body',
            'event.data', 'postMessage', 'URLSearchParams',
            'JSON.parse', 'useParams', 'useSearchParams',
        ]
        return any(ind in context for ind in strict_indicators)
    
    def _create_finding(self, issue: EvalIssue, file_path: str) -> Finding:
        """Create finding from eval issue."""
        severity_map = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW
        }
        
        titles = {
            "direct_eval": "Code Injection: eval()",
            "function_constructor": "Code Injection: Function Constructor",
            "timeout_string": "Code Injection: setTimeout/setInterval String",
            "indirect_eval": "Code Injection: Indirect eval (CSP Bypass)",
            "document_write": "XSS: document.write()",
            "inner_html": "XSS: innerHTML Assignment",
            "insert_adjacent": "XSS: insertAdjacentHTML",
            "jquery_html": "XSS: jQuery .html()",
            "script_injection": "Code Injection: Dynamic Script",
            "react_dangerous": "XSS: React dangerouslySetInnerHTML",
            "angular_bypass": "XSS: Angular Security Bypass",
            "vue_vhtml": "XSS: Vue v-html Directive",
            "srcdoc": "XSS: iframe srcdoc",
        }
        
        user_input_warning = ""
        if issue.has_user_input:
            user_input_warning = "\n\n⚠️ **User input detected nearby** - high risk of exploitation!"
        
        finding = Finding(
            vulnerability_type=VulnerabilityType.DOM_XSS if 'xss' in issue.issue_type.lower() or 'html' in issue.issue_type.lower() else VulnerabilityType.COMMAND_INJECTION,
            title=titles.get(issue.issue_type, f"Unsafe Code Execution: {issue.issue_type}"),
            description=f"{EVAL_PATTERNS[issue.issue_type]['description']}{user_input_warning}\n\n**Code:**\n```javascript\n{issue.code}\n```",
            severity=severity_map.get(issue.severity, Severity.HIGH),
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=issue.line,
                line_end=issue.line + 4,
                code_snippet=issue.code
            ),
            metadata={
                "vuln_subtype": "code_execution",
                "issue_type": issue.issue_type,
                "has_user_input": issue.has_user_input,
                "bounty_tip": self._get_bounty_tip(issue.issue_type)
            }
        )
        
        return self._apply_gates(finding, issue)
    
    def _get_bounty_tip(self, issue_type: str) -> str:
        """Get bug bounty tips."""
        tips = {
            "direct_eval": "Look for user input flowing to eval - check URL params, postMessage",
            "function_constructor": "Same as eval - check if string argument contains user input",
            "indirect_eval": "Used to bypass CSP - report as CSP bypass if CSP is present",
            "inner_html": "Chain with DOM clobbering or prototype pollution for complex XSS",
            "react_dangerous": "Check if unsanitized user data flows here - common in markdown renderers",
            "angular_bypass": "Usually intentional but check if user input reaches here",
            "script_injection": "Check if src URL can be controlled - leads to arbitrary JS execution",
        }
        return tips.get(issue_type, "Check if user input can reach this sink")
    
    def _apply_gates(self, finding: Finding, issue: EvalIssue) -> Finding:
        """Apply three-gate validation."""
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: Pattern Detection",
            passed=True,
            score=0.90,
            details=f"Dangerous pattern matched: {issue.issue_type}",
            evidence={"pattern": issue.issue_type}
        ))
        
        user_input_score = 0.95 if issue.has_user_input else 0.70
        finding.add_gate_result(GateResult(
            gate_name="Gate 2: User Input Analysis",
            passed=True,
            score=user_input_score,
            details="User input detected" if issue.has_user_input else "No direct user input detected",
            evidence={"has_user_input": issue.has_user_input}
        ))
        
        exploit_score = 0.90 if issue.has_user_input else 0.65
        finding.add_gate_result(GateResult(
            gate_name="Gate 3: Exploitability",
            passed=True,
            score=exploit_score,
            details="Likely exploitable" if issue.has_user_input else "Requires further analysis",
            evidence={"severity": issue.severity}
        ))
        
        return finding
