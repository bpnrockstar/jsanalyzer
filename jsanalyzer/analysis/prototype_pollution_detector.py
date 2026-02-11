
import logging
import re
from typing import List, Any, Set
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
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


class PrototypePollutionDetector:
    """
    Detects Prototype Pollution vulnerabilities.

    PHASE 1 FIX: Context-aware detection to reduce false positives on minified code.

    Key improvements:
    1. Detect minified code and raise evidence threshold
    2. Only flag a[b] = c if b could be __proto__/constructor/prototype
    3. Skip locally-defined empty objects (let obj = {}; obj[k] = v is safe)
    4. Skip webpack module patterns
    5. Require user-input evidence for dynamic property assignments
    """

    # Dangerous prototype keys that indicate real PP risk
    DANGEROUS_KEYS = {'__proto__', 'constructor', 'prototype'}

    # Patterns indicating DIRECT user-controlled input (always counts as evidence)
    STRONG_USER_INPUT = [
        'req.body', 'req.query', 'req.params', 'request.body',
        'request.query', 'request.params',
        'location.search', 'location.hash', 'location.href',
        'params.get', 'searchParams.get', 'URLSearchParams',
        'event.data', 'ctx.request', 'ctx.query', 'ctx.params',
    ]

    # Indirect indicators (only count in non-minified code — too common in webpack bundles)
    WEAK_USER_INPUT = [
        'JSON.parse',
    ]

    def __init__(self):
        self.parser = ASTParser()
        self.source_code = ""
        self._is_minified = False
        self._is_webpack = False
        self._taint = None  # TaintValidator instance

        # HIGH-CONFIDENCE patterns: require user input or direct __proto__ access
        self.STRONG_REGEX_PATTERNS = [
            # Object.assign with user input
            (r'Object\.assign\s*\(\s*{}\s*,\s*(?:JSON\.parse|req\.body)', "Object.assign with user input"),
            (r'Object\.assign\s*\(\s*\w+\s*,\s*req\.(body|query|params)', "Object.assign with request data"),

            # Direct __proto__ string access - ALWAYS dangerous
            (r'\w+\[[\'""]__proto__[\'""]\]\s*=', "Direct __proto__ assignment"),

            # Lodash/jQuery deep merge with user input
            (r'[_.]\.merge\s*\([^)]*req\.(body|query|params)', "lodash merge with user input"),
            (r'\$\.extend\s*\(\s*true\s*,[^)]*req\.(body|query|params)', "jQuery deep extend with user input"),

            # Dynamic property with user input
            (r'\w+\[\s*\w+\s*\]\s*=\s*(?:req\.|params\.|query\.)', "Dynamic property assignment with user input"),
        ]

        # WEAK patterns: only use on non-minified source code
        # constructor.prototype and Object.setPrototypeOf are used by Babel for class
        # inheritance in webpack bundles — NOT prototype pollution in transpiled code
        self.WEAK_REGEX_PATTERNS = [
            (r'\w+\.constructor\.prototype', "Direct prototype chain access"),
            (r'Object\.setPrototypeOf\s*\(', "Object.setPrototypeOf"),
            (r'[_.]\.merge\s*\(', "lodash/underscore merge - Check for dangerous recursion"),
            (r'[_.]\.extend\s*\(', "lodash/underscore extend - Potential PP"),
            (r'[_.]\.defaults\s*\(', "lodash/underscore defaults - Potential PP"),
            (r'[_.]\.assign\s*\(', "lodash/underscore assign - Potential PP"),
            (r'deepMerge\s*\(', "deepMerge - Potential Recursive Merge without guards"),
            (r'\$\.extend\s*\(\s*true\s*,', "jQuery deep extend - Vulnerable to PP"),
            (r'Object\.create\s*\(', "Object.create - potential prototype manipulation"),
        ]

    def detect(self, parsed_file: Any, context=None) -> List[Finding]:
        findings: List[Finding] = []
        if hasattr(parsed_file, 'content'):
            self.source_code = parsed_file.content
            file_path = parsed_file.file_path
        else:
            self.source_code = str(parsed_file)
            file_path = "unknown"

        # Use AnalyzabilityContext if provided, otherwise detect internally
        if context:
            self._is_minified = context.is_minified
            self._is_webpack = context.is_webpack
        else:
            self._is_webpack = self._detect_webpack_bundle()
            self._is_minified = self._detect_minified_code() or self._is_webpack

        if self._is_minified:
            logger.debug("Prototype Pollution detector: minified/bundled code detected, raising evidence threshold")

        # Initialize taint validator from pre-computed flows
        try:
            TV = _get_taint_validator()
            self._taint = TV(parsed_file)
        except Exception:
            self._taint = None

        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)

        # AST-based detection with scope awareness
        for node in self.parser.walk(ast):
            if node.type in ('AssignmentExpression', 'assignment_expression'):
                left = self._get_left_node(node)
                if not left:
                    continue

                l_type = getattr(left, 'type', '')
                if l_type in ('MemberExpression', 'member_expression', 'subscript_expression'):
                    node_text = self._get_node_text(node)

                    if '[' in node_text and ']' in node_text:
                        # PHASE 1 FIX: Check if this is actually dangerous
                        if not self._is_dangerous_assignment(node, node_text):
                            continue

                        line_idx = node.line - 1
                        lines = self.source_code.split('\n')
                        start = max(0, line_idx - 10)
                        context = '\n'.join(lines[start:line_idx + 1])

                        context_no_comments = re.sub(r'//.*$', '', context, flags=re.MULTILINE)
                        context_no_comments = re.sub(r'/\*.*?\*/', '', context_no_comments, flags=re.DOTALL)

                        # If guards already present, skip
                        if '__proto__' in context_no_comments or 'constructor' in context_no_comments or 'prototype' in context_no_comments:
                            continue

                        left_side = node_text.split('=')[0]
                        if re.search(r'\[\s*[\'"`]', left_side):
                            # Static string key like obj["someStr"] - not PP
                            continue

                        # Determine confidence based on evidence
                        # In minified code, use strict mode (only STRONG user input indicators)
                        has_user_input = self._has_user_input_nearby(context_no_comments, strict=self._is_minified, line_num=node.line)
                        has_merge_context = any(kw in context.lower() for kw in ('merge', 'clone', 'extend', 'deep'))

                        # Extract rich metadata for PoC generation
                        merge_fn = self._extract_merge_function(context_no_comments)
                        pollution_vector = self._detect_pollution_vector(node_text, context_no_comments)
                        user_input_src = self._identify_user_input_source(context_no_comments, node.line)
                        has_key_filter = self._has_key_filtering(context_no_comments)

                        pp_metadata = {
                            'detection_method': 'ast',
                            'merge_function': merge_fn,
                            'pollution_vector': pollution_vector,
                            'user_input_source': user_input_src,
                            'has_key_filter': has_key_filter,
                        }

                        if has_user_input:
                            findings.append(self._create_finding(node, file_path, high_conf=True, metadata=pp_metadata))
                        elif has_merge_context and not self._is_minified:
                            findings.append(self._create_finding(node, file_path, high_conf=True, metadata=pp_metadata))
                        elif not self._is_minified:
                            # Only report on non-minified code without strong evidence
                            findings.append(self._create_finding(node, file_path, high_conf=False, metadata=pp_metadata))
                        # In minified code without user input evidence: SKIP (was causing 564 FPs)

        # Regex Backup - use STRONG patterns always, WEAK only on source code
        self._run_regex_detection(findings, file_path)

        return findings

    def _detect_minified_code(self) -> bool:
        """Detect if source code is minified (short var names, long lines)."""
        if not self.source_code:
            return False

        # Sample first 10000 chars for performance
        sample = self.source_code[:10000]

        # Check single-letter variable ratio
        single_letter = len(re.findall(r'\b[a-z]\b', sample))
        total_idents = len(re.findall(r'\b[a-zA-Z_$][a-zA-Z0-9_$]*\b', sample))
        if total_idents > 0 and (single_letter / total_idents) > 0.25:
            return True

        # Check average line length
        lines = sample.split('\n')
        if lines:
            avg_len = sum(len(line) for line in lines) / len(lines)
            if avg_len > 500:
                return True

        return False

    def _detect_webpack_bundle(self) -> bool:
        """Detect if code is a webpack bundle."""
        # Only check first 5000 chars (webpack bootstrap is at the top)
        head = self.source_code[:5000]
        webpack_sigs = [
            'webpackJsonp', 'webpackChunk', '__webpack_require__',
            'webpackRequire', '__webpack_modules__',
        ]
        return any(sig in head for sig in webpack_sigs)

    def _is_dangerous_assignment(self, node: ASTNode, node_text: str) -> bool:
        """
        PHASE 1 FIX: Determine if a[b] = c is actually dangerous.

        In minified code like t[r] = e, this is almost NEVER prototype pollution.
        We require stronger evidence:
        1. The key (b) could be __proto__/constructor/prototype
        2. OR there's user input flowing in
        3. OR this is inside a merge/extend/clone function
        """
        # If we're in minified code, require strong evidence
        if self._is_minified:
            # In minified code, only flag if we see dangerous keywords nearby
            line_idx = node.line - 1
            lines = self.source_code.split('\n')
            if 0 <= line_idx < len(lines):
                line = lines[line_idx]
                # Check for dangerous key references
                if any(dk in line for dk in self.DANGEROUS_KEYS):
                    return True
                # Check for user input indicators (strict mode in minified code)
                if self._has_user_input_nearby(line, strict=self._is_minified, line_num=node.line):
                    return True
                return False

        # For non-minified code, the original heuristic is acceptable
        return True

    def _has_user_input_nearby(self, context: str, strict: bool = False, line_num: int = 0) -> bool:
        """Check if there's evidence of user input near the assignment.

        Args:
            context: Code context to search
            strict: If True, only match STRONG indicators (for minified code)
            line_num: Line number for taint-based lookup
        """
        # Priority 1: Taint flow confirms user input
        if self._taint and line_num and self._taint.has_user_input_flow(line_num, tolerance=3):
            return True

        # Priority 2: Text-based heuristic
        if any(indicator in context for indicator in self.STRONG_USER_INPUT):
            return True
        if not strict and any(indicator in context for indicator in self.WEAK_USER_INPUT):
            return True
        return False

    def _run_regex_detection(self, findings: List[Finding], file_path: str) -> None:
        """Run regex-based detection with minification awareness."""
        seen_lines: Set[int] = {f.location.line_start for f in findings if f.location}

        # STRONG patterns: always run
        for pattern, desc in self.STRONG_REGEX_PATTERNS:
            for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                line_num = self.source_code[:match.start()].count('\n') + 1
                if line_num in seen_lines:
                    continue
                seen_lines.add(line_num)

                # Extract merge function name from matched text for PoC
                match_context_start = max(0, match.start() - 200)
                match_context = self.source_code[match_context_start:match.end() + 200]
                merge_fn = self._extract_merge_function(match_context)
                pollution_vector = self._detect_pollution_vector(match.group(0), match_context)
                user_input_src = self._identify_user_input_source(match_context, line_num)

                findings.append(Finding(
                    vulnerability_type=VulnerabilityType.PROTOTYPE_POLLUTION,
                    severity=Severity.HIGH,
                    title="Potential Prototype Pollution",
                    description=f"Detected prototype pollution vector.\nPattern: `{pattern}`\nRisk: {desc}",
                    location=Location(file_path, line_num, line_num, match.group(0)),
                    metadata={
                        'detection_method': 'regex_strong',
                        'merge_function': merge_fn,
                        'pollution_vector': pollution_vector,
                        'user_input_source': user_input_src,
                        'has_key_filter': self._has_key_filtering(match_context),
                    },
                    ast_score=0.9,
                    context_score=0.8,
                    exploit_score=0.8
                ))

        # WEAK patterns: ONLY on non-minified source code
        if not self._is_minified:
            for pattern, desc in self.WEAK_REGEX_PATTERNS:
                for match in re.finditer(pattern, self.source_code, re.IGNORECASE):
                    line_num = self.source_code[:match.start()].count('\n') + 1
                    if line_num in seen_lines:
                        continue
                    seen_lines.add(line_num)

                    match_context_start = max(0, match.start() - 200)
                    match_context = self.source_code[match_context_start:match.end() + 200]
                    merge_fn = self._extract_merge_function(match_context)
                    pollution_vector = self._detect_pollution_vector(match.group(0), match_context)

                    findings.append(Finding(
                        vulnerability_type=VulnerabilityType.PROTOTYPE_POLLUTION,
                        severity=Severity.MEDIUM,
                        title="Potential Prototype Pollution (Regex)",
                        description=f"Detected potential prototype pollution vector.\nPattern: `{pattern}`\nRisk: {desc}",
                        location=Location(file_path, line_num, line_num, match.group(0)),
                        metadata={
                            'detection_method': 'regex_weak',
                            'merge_function': merge_fn,
                            'pollution_vector': pollution_vector,
                            'user_input_source': 'unknown',
                            'has_key_filter': self._has_key_filtering(match_context),
                        },
                        ast_score=0.6,
                        context_score=0.5,
                        exploit_score=0.5
                    ))

    def _get_left_node(self, node: ASTNode) -> Any:
        if hasattr(node.node, 'left'):
            return node.node.left

        if hasattr(node.node, 'children'):
            if len(node.node.children) > 0:
                return node.node.children[0]
        return None

    def _get_node_text(self, node: ASTNode) -> str:
        raw_node = node.node if hasattr(node, 'node') else node

        if hasattr(raw_node, 'text'):
            text = raw_node.text
            return text.decode('utf-8') if isinstance(text, bytes) else str(text)

        if hasattr(raw_node, 'range') and isinstance(raw_node.range, (list, tuple)):
            start, end = raw_node.range
            return self.source_code[start:end]

        if hasattr(node, 'line') and self.source_code:
            lines = self.source_code.split('\n')
            if 0 <= node.line - 1 < len(lines):
                return lines[node.line - 1].strip()

        return ""

    # ------------------------------------------------------------------
    # Rich metadata extraction for analysis-derived PoC generation
    # ------------------------------------------------------------------

    def _extract_merge_function(self, context: str) -> str:
        """Identify the specific merge/extend function from nearby code."""
        # Ordered by specificity — return first match
        merge_patterns = [
            (r'_\.merge\s*\(', 'lodash.merge'),
            (r'_\.defaultsDeep\s*\(', 'lodash.defaultsDeep'),
            (r'_\.extend\s*\(', 'lodash.extend'),
            (r'_\.defaults\s*\(', 'lodash.defaults'),
            (r'_\.assign\s*\(', 'lodash.assign'),
            (r'\$\.extend\s*\(\s*true', 'jQuery.extend(deep)'),
            (r'\$\.extend\s*\(', 'jQuery.extend'),
            (r'Object\.assign\s*\(', 'Object.assign'),
            (r'Object\.setPrototypeOf\s*\(', 'Object.setPrototypeOf'),
            (r'deepMerge\s*\(', 'deepMerge'),
            (r'deepExtend\s*\(', 'deepExtend'),
            (r'deepCopy\s*\(', 'deepCopy'),
            (r'merge\s*\(', 'merge'),
            (r'extend\s*\(', 'extend'),
            (r'clone\s*\(', 'clone'),
        ]
        for pattern, name in merge_patterns:
            if re.search(pattern, context, re.IGNORECASE):
                return name
        return 'unknown'

    def _detect_pollution_vector(self, node_text: str, context: str) -> str:
        """Determine the prototype pollution path: __proto__ vs constructor.prototype."""
        text = (node_text + ' ' + context).lower()
        if '__proto__' in text:
            return '__proto__'
        if 'constructor' in text and 'prototype' in text:
            return 'constructor.prototype'
        if 'constructor' in text:
            return 'constructor'
        # Dynamic bracket access — both vectors possible
        return '__proto__'  # default/most common vector

    def _identify_user_input_source(self, context: str, line_num: int) -> str:
        """Identify the specific user input source flowing into the assignment."""
        # Priority 1: Taint engine provides confirmed source
        if self._taint and line_num:
            source_types = getattr(self._taint, 'get_source_types_near_line', None)
            if source_types:
                sources = source_types(line_num, tolerance=5)
                if sources:
                    return ', '.join(sources)

        # Priority 2: Text-based identification of specific source
        for src in self.STRONG_USER_INPUT:
            if src in context:
                return src
        for src in self.WEAK_USER_INPUT:
            if src in context:
                return src
        return 'unknown'

    def _has_key_filtering(self, context: str) -> bool:
        """Check if the code already filters dangerous prototype keys."""
        filter_patterns = [
            r'hasOwnProperty',
            r'[\'"]__proto__[\'"]',
            r'[\'"]constructor[\'"]',
            r'[\'"]prototype[\'"]',
            r'Object\.create\(null\)',
            r'Object\.freeze\s*\(\s*Object\.prototype',
            r'key\s*!==?\s*[\'"]__proto__',
            r'key\s*===?\s*[\'"]__proto__',
            r'blacklist|blocklist|deny_keys|BLOCKED_KEYS',
        ]
        for pat in filter_patterns:
            if re.search(pat, context, re.IGNORECASE):
                return True
        return False

    def _create_finding(self, node: ASTNode, file_path: str, high_conf: bool, metadata: dict = None) -> Finding:
        lines = self.source_code.split('\n')
        start = max(0, node.line - 2)
        end = min(len(lines), node.line + 3)
        code_snippet = '\n'.join(lines[start:end])

        # Build rich metadata for downstream PoC generation
        finding_metadata = metadata or {}
        if 'detection_method' not in finding_metadata:
            finding_metadata['detection_method'] = 'ast'

        return Finding(
            vulnerability_type=VulnerabilityType.PROTOTYPE_POLLUTION,
            severity=Severity.HIGH if high_conf else Severity.MEDIUM,
            title="Potential Prototype Pollution",
            description="Dynamic assignment to object properties without input sanitization can lead to prototype pollution. "
                        "Ensure keys like `__proto__`, `constructor`, and `prototype` are blocked.",
            location=Location(
                file_path=file_path,
                line_start=node.line,
                line_end=node.line,
                code_snippet=code_snippet
            ),
            metadata=finding_metadata,
            ast_score=0.9 if high_conf else 0.7,
            context_score=0.8,
            exploit_score=0.7
        )
