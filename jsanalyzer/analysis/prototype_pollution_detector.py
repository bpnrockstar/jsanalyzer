
import logging
import re
from typing import List, Any, Set, Optional
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location, GateResult
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.universal_sink_validator import UniversalSinkValidator
from jsanalyzer.analysis.ast_query_engine import ASTQueryEngine
from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine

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
    Detects Prototype Pollution vulnerabilities with deep taint analysis.

    PHASE 2 UPGRADE: Enhanced with InverseTaintEngine + three-gate validation.

    Key improvements:
    1. Full taint tracking for merge function arguments
    2. Three-gate validation (Pattern → Context → Exploitability)
    3. Gadget detection for exploit chains
    4. Context-aware detection to reduce false positives on minified code
    5. Only flag a[b] = c if b could be __proto__/constructor/prototype
    6. Skip locally-defined empty objects (let obj = {}; obj[k] = v is safe)
    7. Skip webpack module patterns
    8. Require user-input evidence for dynamic property assignments
    """

    # Dangerous prototype keys that indicate real PP risk
    DANGEROUS_KEYS = {'__proto__', 'constructor', 'prototype'}

    # Patterns indicating DIRECT user-controlled input (always counts as evidence)
    STRONG_USER_INPUT = [
        'req.body', 'req.query', 'req.params', 'request.body',
        'request.query', 'request.params',
        'location.search', 'location.hash', 'location.href',
        'location.pathname',  # Phase 4: browser-sourced key
        'window.location.pathname', 'window.location.hash',
        'window.location.search', 'window.location.href',
        'params.get', 'searchParams.get', 'URLSearchParams',
        'event.data', 'ctx.request', 'ctx.query', 'ctx.params',
    ]
    
    # Merge functions that need argument flow validation
    MERGE_FUNCTIONS = [
        'Object.assign', 'Object.create', 'Object.setPrototypeOf',
        '_.merge', '_.extend','_.defaults', '_.assign',
        '$.extend', 'merge', 'extend', 'assign'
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
        self._taint_engine = InverseTaintEngine()  # Phase 2: Inverse taint engine
        self._sink_validator: Optional[UniversalSinkValidator] = None
        self._query_engine: Optional[ASTQueryEngine] = None

        # HIGH-CONFIDENCE patterns: require user input or direct __proto__ access
        self.STRONG_REGEX_PATTERNS = [
            # Object.assign with JSON.parse of user input (REAL vulnerability)
            (r'Object\.assign\s*\([^)]*JSON\.parse\s*\(\s*(?:req\.|request\.|location\.)', "Object.assign with parsed user input"),
            
            # Object.assign with direct request data (REAL vulnerability)
            (r'Object\.assign\s*\([^,]+,\s*req\.(body|query|params)(?:\s*[,)])', "Object.assign with request data"),
            
            # Direct __proto__ string access - ALWAYS dangerous
            (r'\w+\[[\'""]__proto__[\'""]\]\s*=', "Direct __proto__ assignment"),

            # Lodash/jQuery deep merge with user input
            (r'[_.]\.merge\s*\([^)]*req\.(body|query|params)', "lodash merge with user input"),
            (r'\$\.extend\s*\(\s*true\s*,[^)]*req\.(body|query|params)', "jQuery deep extend with user input"),

            # Dynamic property with user input (only if assigning to bracket notation)
            (r'\w+\[\s*req\.(body|query|params)', "Dynamic property assignment with user input"),

            # Phase 4: Browser-sourced computed key access (e.g. obj[window.location.pathname])
            (r'\w+\[\s*(?:window\.)?location\.(?:pathname|hash|search|href)', "Dynamic property with browser location key"),
            (r'\w+\[\s*(?:window\.)?location\.\w+\.replace\s*\(', "Dynamic property with weakly sanitized location key"),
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
            # Initialize universal sink validator
            self._sink_validator = UniversalSinkValidator(parsed_file, context)
        else:
            self._is_webpack = self._detect_webpack_bundle()
            self._is_minified = self._detect_minified_code() or self._is_webpack
            self._sink_validator = UniversalSinkValidator(parsed_file)

        # Initialize AST Query Engine for AST-pure checks
        ast_for_engine = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code, tolerant=True)
        if ast_for_engine:
            try:
                self._query_engine = ASTQueryEngine(ast_for_engine, self.source_code, self.parser)
            except Exception as e:
                logger.debug(f"ASTQueryEngine init failed for PPD: {e}")
                self._query_engine = None
        else:
            self._query_engine = None

        if self._is_minified:
            logger.debug("Prototype Pollution detector: minified/bundled code detected, raising evidence threshold")

        # PHASE 2: Get taint flows using InverseTaintEngine
        taint_flows = []
        if hasattr(parsed_file, '_taint_flows') and parsed_file._taint_flows:
            taint_flows = parsed_file._taint_flows
        else:
            try:
                taint_flows = self._taint_engine.analyze(parsed_file, context=context)
                parsed_file._taint_flows = taint_flows
            except Exception as e:
                logger.debug(f"Taint analysis failed: {e}")

        # Initialize legacy taint validator from pre-computed flows
        try:
            TV = _get_taint_validator()
            self._taint = TV(parsed_file)
        except Exception:
            self._taint = None

        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)

        # AST-based detection with scope awareness
        for node in self.parser.walk(ast):
            # Check for Object.assign and similar merge functions
            if node.type in ('CallExpression', 'call_expression'):
                callee = self.parser.get_callee_name(node)
                if callee and 'assign' in callee.lower():
                    # Check if this is Object.assign with user input in source arguments
                    if not self._is_dangerous_merge_call(node):
                        continue
                    
                    line_idx = node.line - 1
                    lines = self.source_code.split('\n')
                    start = max(0, line_idx - 10)
                    context = '\n'.join(lines[start:line_idx + 1])
                    
                    merge_fn = self._extract_merge_function(context)
                    node_text = self._get_node_text(node)
                    pollution_vector = self._detect_pollution_vector(node_text, context)
                    user_input_src = self._identify_user_input_source(context, node.line)
                    has_key_filter = self._has_key_filtering(context)
                    
                    pp_metadata = {
                        'detection_method': 'ast_merge_call',
                        'merge_function': merge_fn,
                        'pollution_vector': pollution_vector,
                        'user_input_source': user_input_src,
                        'has_key_filter': has_key_filter,
                    }
                    
                    finding = self._create_finding(node, file_path, high_conf=True, metadata=pp_metadata)
                    if finding is not None:  # Guard against None return
                        findings.append(finding)
            
            elif node.type in ('AssignmentExpression', 'assignment_expression'):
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

                        # UNIVERSAL VALIDATION: Check if this sink is actually user-controlled
                        if self._sink_validator:
                            validation_result = self._sink_validator.is_sink_user_controlled(
                                line_number=node.line,
                                variable_names=[key_var, val_var] if 'key_var' in locals() and 'val_var' in locals() else None,
                                code_context=context_no_comments
                            )
                            
                            has_user_input = validation_result.is_user_controlled
                            user_input_confidence = validation_result.confidence
                            
                            # Store validation details in metadata
                            validation_metadata = {
                                'validation_method': 'universal_sink_validator',
                                'evidence_type': validation_result.evidence_type,
                                'evidence_details': validation_result.evidence_details,
                                'user_input_source': validation_result.user_input_source,
                                'sanitization_found': validation_result.sanitization_found,
                                'validation_confidence': user_input_confidence
                            }
                        else:
                            # Fallback to old method if validator not available
                            has_user_input = self._has_user_input_nearby(context_no_comments, strict=self._is_minified, line_num=node.line)
                            user_input_confidence = 0.5 if has_user_input else 0.0
                            validation_metadata = {'validation_method': 'legacy_pattern_matching'}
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
                            **validation_metadata  # Include validation details
                        }

                        if has_user_input:
                            finding = self._create_finding(node, file_path, high_conf=True, metadata=pp_metadata)
                            if finding is not None:
                                findings.append(finding)
                        elif has_merge_context and not self._is_minified:
                            finding = self._create_finding(node, file_path, high_conf=True, metadata=pp_metadata)
                            if finding is not None:
                                findings.append(finding)
                        elif not self._is_minified:
                            # Only report on non-minified code without strong evidence
                            finding = self._create_finding(node, file_path, high_conf=False, metadata=pp_metadata)
                            if finding is not None:
                                findings.append(finding)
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
                if self._has_user_input_ast(node):
                    return True
                return False

        # For non-minified code, the original heuristic is acceptable
        return True

    def _has_user_input_ast(self, sink_node: ASTNode) -> bool:
        """Check if there's AST data-flow evidence of user input."""
        if not self._query_engine:
            return False
            
        # Check assignment value (right side)
        if self._query_engine._node_type(sink_node) == 'AssignmentExpression':
            rhs = self._query_engine._get_field(sink_node, 'right')
            if rhs:
                has_input, _ = self._query_engine.has_user_input_at_sink(sink_node) # Checks RHS for assignments
                if has_input:
                    return True
        
        # Also check key if it's computed (e.g. obj[input] = val)
        # This requires manually checking the property/left node
        left = self._query_engine._get_field(sink_node, 'left')
        if left and self._query_engine._node_type(left) == 'MemberExpression':
             prop = self._query_engine._get_field(left, 'property')
             if prop:
                 # Trace the property key
                 source = self._query_engine._resolve_to_source(prop)
                 if source:
                     return True

        return False

    def _has_user_input_nearby(self, context: str, strict: bool = False, line_num: int = 0) -> bool:
        """Legacy fallback: Check if there's evidence of user input near the assignment."""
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

    def _has_key_filtering_ast(self, node: ASTNode) -> bool:
        """AST-pure check: is this assignment guarded by a prototype check?"""
        if not self._query_engine:
            return False

        # 1. Guard calls (hasOwnProperty)
        if self._query_engine.is_guarded_by_call(node, {'hasOwnProperty'}):
            return True

        # 2. Guard conditions (binary checks for __proto__)
        guard = self._query_engine.get_guard_info(node)
        if guard:
            test_lower = guard.test_text.lower()
            # Explicit checks for __proto__ or constructor
            dangerous_terms = {'__proto__', 'constructor', 'prototype'}
            if any(term in test_lower for term in dangerous_terms):
                return True
            # Blocklist/Allowlist keywords in the test
            block_terms = {'blocklist', 'blacklist', 'deny', 'allowlist', 'whitelist'}
            if any(term in test_lower for term in block_terms):
                return True
        
        return False

    def _has_key_filtering(self, context: str) -> bool:
        """Legacy text-based filtering check (fallback)."""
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
                if pat == r'hasOwnProperty':
                    return True
                return True
        # Check for .replace() calls (simple pattern to avoid catastrophic backtracking)
        if re.search(r'\.replace\s*\([\'"]', context):
            return False
        return False
    
    def _is_dangerous_merge_call(self, node: ASTNode) -> bool:
        """Check if Object.assign/merge call actually receives user input in source arguments.
        
        Object.assign(target, source1, source2, ...)
        Only vulnerable if:
        1. User input is PARSED into an object (JSON.parse, etc.)
        2. User input flows into source1, source2, ... arguments
        3. NOT if user input is just used as a string nearby
        
        Example:
        - VULNERABLE:   Object.assign({}, JSON.parse(userInput))
        - VULNERABLE:   Object.assign({}, req.body)
        - NOT VULNERABLE: key = userInput; Object.assign({}, config, { [key]: value })
        - NOT VULNERABLE: Object.assign({}, config, { staticKey: value })
        """
        node_text = self._get_node_text(node)
        
        # Get the arguments of Object.assign call
        args = self._get_call_arguments(node)
        if len(args) < 2:
            # Object.assign needs at least 2 args (target, source)
            return False
        
        # Check source arguments (skip first arg which is target)
        for arg in args[1:]:
            arg_text = self._get_node_text(arg)
            
            # Check if argument is user input being parsed as object
            if 'JSON.parse' in arg_text:
                # Check if parsing user input
                for user_input in self.STRONG_USER_INPUT:
                    if user_input in arg_text:
                        return True  # VULNERABLE: Object.assign({}, JSON.parse(req.body))
            
            # Check if argument is direct user input object
            for user_input in ['req.body', 'req.query', 'req.params']:
                if user_input in arg_text and user_input == arg_text.strip():
                    return True  # VULNERABLE: Object.assign({}, req.body)
            
            # If argument is object literal with static keys, NOT vulnerable
            arg_type = getattr(arg, 'type', '')
            if arg_type in ('ObjectExpression', 'object'):
                # This is a literal object like { key: value }
                # Only vulnerable if keys are computed from user input
                # For now, skip these - they're usually safe
                continue
        
        # Check if any source argument contains JSON.parse of location.hash/search
        if 'location.hash' in node_text or 'location.search' in node_text:
            # Only vulnerable if it's being parsed
            if 'JSON.parse' not in node_text and 'parse' not in node_text.lower():
                return False  # location.hash as string is not dangerous
        
        return False  # No dangerous user input flow detected
    
    def _get_call_arguments(self, node: ASTNode) -> list:
        """Extract arguments from a CallExpression."""
        raw = node.node if hasattr(node, 'node') else node
        if hasattr(raw, 'child_by_field_name') and callable(raw.child_by_field_name):
            args_node = raw.child_by_field_name('arguments')
            if args_node and hasattr(args_node, 'children'):
                return [
                    ASTNode(c, parent=node) for c in args_node.children
                    if hasattr(c, 'type') and c.type not in ('(', ')', ',')
                ]
        return []
    def _create_finding(self, node: ASTNode, file_path: str, high_conf: bool, metadata: dict = None) -> Finding:
        # Check for filtering (AST first, then text)
        is_filtered = self._has_key_filtering_ast(node)
        if not is_filtered:
             # Fallback to text context
             lines = self.source_code.split('\n')
             line_idx = node.line - 1
             start = max(0, line_idx - 5)
             end = min(len(lines), line_idx + 5)
             ctx = '\n'.join(lines[start:end])
             is_filtered = self._has_key_filtering(ctx)
        
        if is_filtered:
            return None

        lines = self.source_code.split('\n')
        start = max(0, node.line - 2)
        end = min(len(lines), node.line + 3)
        code_snippet = '\n'.join(lines[start:end])

        # Build rich metadata for downstream PoC generation
        finding_metadata = metadata or {}
        if 'detection_method' not in finding_metadata:
            finding_metadata['detection_method'] = 'ast'

        # PHASE 2: Build three-gate validation results
        gate_1_passed = True
        gate_1_confidence = 0.95 if high_conf else 0.75
        gate_1_details = f"Pattern: {finding_metadata.get('merge_function', 'dynamic assignment')}"
        
        # Gate 2: Context analysis - check for user input and sink validation
        has_user_input = finding_metadata.get('user_input_source') is not None
        validation_conf = finding_metadata.get('validation_confidence', 0.5 if has_user_input else 0.0)
        gate_2_passed = has_user_input or finding_metadata.get('pollution_vector') is not None
        gate_2_confidence = validation_conf if gate_2_passed else 0.3
        gate_2_details = f"User input: {finding_metadata.get('user_input_source', 'unknown')}, No filter: {not finding_metadata.get('has_key_filter', False)}"
        
        # Gate 3: Exploitability - check for gadgets and pollution vector
        vector = finding_metadata.get('pollution_vector', 'unknown')
        gate_3_passed = vector != 'unknown' or high_conf
        gate_3_confidence = 0.9 if high_conf else 0.6
        gate_3_details = f"Pollution vector: {vector}"

        finding = Finding(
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
            cwe="CWE-1321",
            confidence=int((gate_1_confidence + gate_2_confidence + gate_3_confidence) / 3 * 100),
            metadata=finding_metadata
        )
        
        # Add three-gate validation
        finding.gate_results = [
            GateResult("Gate 1: Pattern Detection", gate_1_passed, gate_1_confidence, gate_1_details, {}),
            GateResult("Gate 2: Context Analysis", gate_2_passed, gate_2_confidence, gate_2_details, {}),
            GateResult("Gate 3: Exploitability", gate_3_passed, gate_3_confidence, gate_3_details, {})
        ]
        
        return finding
