"""
Inverse Taint Engine.
Implements 'Sink-First' taint analysis for performance optimization.

Enhanced with:
- SCOPE-AWARE symbol table (ScopeStack) — fixes cross-function variable confusion
- Entry-point-only taint sourcing (don't treat ALL function params as user input)
- Scope boundary enforcement (source and sink must be in same scope or connected)
- Variable origin tracing (clear taint for webpack requires and literals)
- AnalyzabilityContext integration for minified/bundled code awareness
- Path-sensitive branch tracking (if/else don't share taint)
"""

import re
import logging
from typing import Dict, List, Any, Optional, Set, Tuple
from dataclasses import dataclass, field
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.taint_engine import (
    TAINT_SOURCES, TAINT_SINKS, SANITIZERS,
    TaintSource, TaintSink, TaintFlow, TaintType,
    ScopeStack, Scope,
)

logger = logging.getLogger(__name__)

# Entry point indicators that mark a function as receiving user input
ENTRY_POINT_INDICATORS = {
    # Event handler assignments
    'addEventListener', 'on', 'onclick', 'onsubmit', 'onchange', 'oninput',
    'onkeyup', 'onkeydown', 'onkeypress', 'onmouseover', 'onmousedown',
    'onfocus', 'onblur', 'onload', 'onerror', 'onmessage',
    # Express/Koa route handlers
    'app.get', 'app.post', 'app.put', 'app.delete', 'app.patch',
    'app.use', 'router.get', 'router.post', 'router.put', 'router.delete',
    'router.use', 'router.patch',
    # Framework lifecycle methods
    'componentDidMount', 'componentDidUpdate', 'componentWillReceiveProps',
    'mounted', 'created', 'updated', 'beforeMount',
    'ngOnInit', 'ngOnChanges', 'ngAfterViewInit',
    'useEffect', 'useMemo', 'useCallback',
    # Module exports
    'module.exports', 'exports', 'export',
    # DOM content loaded
    'DOMContentLoaded', 'load', 'ready',
}

# Patterns that identify webpack module require calls
WEBPACK_REQUIRE_PATTERNS = [
    re.compile(r'^[a-z]\(\d+\)$'),                         # n(42)
    re.compile(r'^[a-z]\(["\'][a-zA-Z0-9./_+-]+["\']\)$'), # n("0jOF")
    re.compile(r'^[a-z]\.\w\(\d+\)$'),                     # n.e(15)
    re.compile(r'__webpack_require__\s*\('),                 # __webpack_require__(id)
    re.compile(r'^[a-z]\.\w\.bind\('),                      # n.t.bind(null, "id", 7)
]

# Safe literal node types that should clear taint
LITERAL_TYPES = {
    'Literal', 'string', 'number', 'boolean', 'null', 'undefined',
    'string_fragment', 'true', 'false', 'numeric_literal',
    'string_literal',
}

# Safe construction types
SAFE_CONSTRUCTION_TYPES = {
    'ObjectExpression', 'object', 'ArrayExpression', 'array',
    'array_expression', 'object_expression',
}


class InverseTaintEngine:
    """
    Sink-First Taint Tracking with entry-point awareness and scope boundaries.

    Strategy:
    1. Scan AST once to build a Symbol Table (Variable Definitions) and identify Sinks.
    2. Identify entry-point functions (event handlers, exports, route handlers).
    3. For each Sink, trace its input variable backwards using the Symbol Table.
    4. If a Source is reached (entry-point param, direct source, or external), report a Flow.
    5. Verify source and sink are in same scope or connected by call chain.
    """

    def __init__(self):
        self.parser = ASTParser()
        # SCOPE-AWARE symbol table: replaces flat Dict[str, ASTNode]
        self.scope_stack = ScopeStack()
        self.definitions: Dict[str, ASTNode] = {}  # Kept as fallback/compat layer
        # Multi-valued definition store: var_name -> [(defining_line, ASTNode), ...]
        # Allows same-named vars in different functions to coexist
        self._all_defs: Dict[str, List[Tuple[int, ASTNode]]] = {}
        self.function_params: Set[str] = set()  # ALL function parameters
        self.entry_point_params: Set[str] = set()  # Only params from entry-point functions
        self.sinks: List[TaintSink] = []
        self.source_code = ""
        self.function_boundaries: List[Tuple[int, int, str]] = []  # (start, end, name)
        self._analyzability_context = None
        self._is_minified = False
        self._is_webpack = False
        # Track which scope each definition belongs to
        self._def_scopes: Dict[str, str] = {}  # var_name -> scope_id
        # Branch regions: (then_start, then_end, else_start, else_end)
        # Used for path-sensitive analysis
        self._branch_regions: List[Tuple[int, int, int, int]] = []

    def analyze(self, parsed_file: Any, context=None) -> List[TaintFlow]:
        """
        Analyze code using inverse taint tracking.

        Args:
            parsed_file: ParsedFile object with .content and .ast
            context: Optional AnalyzabilityContext from FileClassifier
        """
        self.definitions = {}
        self._all_defs = {}
        self.scope_stack = ScopeStack()  # Reset scope-aware tracking
        self._def_scopes = {}
        self.function_params = set()
        self.entry_point_params = set()
        self.sinks = []
        self.function_boundaries = []
        self._branch_regions = []
        self.source_code = parsed_file.content if hasattr(parsed_file, 'content') else str(parsed_file)
        self._analyzability_context = context

        # Determine if minified/webpack from context or heuristics
        if context:
            self._is_minified = context.is_minified
            self._is_webpack = context.is_webpack
        else:
            self._is_minified = self._detect_minified_heuristic()
            self._is_webpack = self._detect_webpack_heuristic()
        
        # Early bailout for heavily minified files (performance optimization)
        # Taint analysis on 50k+ line minified files is prohibitively expensive
        if context and hasattr(context, 'should_skip_aggressive_detectors'):
            if context.should_skip_aggressive_detectors:
                logger.debug(
                    f"InverseTaintEngine: Skipping heavily minified file "
                    f"(score: {getattr(context, 'minification_score', 0):.2f}, "
                    f"{getattr(context, 'total_lines', 0)} lines)"
                )
                return []
        elif self._is_minified and len(self.source_code) > 1024 * 1024:  # 1MB+ minified
            logger.debug(
                f"InverseTaintEngine: Skipping large minified file "
                f"({len(self.source_code)} bytes)"
            )
            return []

        ast = parsed_file.ast if hasattr(parsed_file, 'ast') else self.parser.parse(self.source_code)

        if not ast:
            return []

        # Pass 1: Build Symbol Table, Find Sinks, Map Function Boundaries
        self._scan_definitions_and_sinks(ast)

        # Pass 2: Trace backwards from Sinks
        flows = []
        for sink in self.sinks:
            flow = self._trace_sink(sink)
            if flow:
                # Pass 3: Scope boundary enforcement
                if self._validate_flow_scope(flow):
                    flows.append(flow)

        return flows

    def _detect_minified_heuristic(self) -> bool:
        """Quick heuristic to detect minified code without full classification."""
        if not self.source_code:
            return False
        sample = self.source_code[:5000]
        lines = sample.split('\n')
        if lines:
            avg_len = sum(len(l) for l in lines) / len(lines)
            if avg_len > 500:
                return True
        all_idents = re.findall(r'\b[a-zA-Z_$][a-zA-Z0-9_$]*\b', sample)
        if all_idents:
            single = sum(1 for i in all_idents if len(i) == 1)
            if single / len(all_idents) > 0.4:
                return True
        return False

    def _detect_webpack_heuristic(self) -> bool:
        """Quick heuristic to detect webpack bundles."""
        sample = self.source_code[:3000]
        return bool(re.search(r'__webpack_require__|webpackJsonp|webpackChunk', sample))

    def _scan_definitions_and_sinks(self, ast: Any) -> None:
        """Single pass to find defs, sinks, and entry points. Uses scope-aware tracking."""
        # Track context for entry-point detection
        current_assignment_target = None
        # Track function nodes so we can pop scope when we exit them
        func_scope_stack: List[Tuple[int, str]] = []  # (end_line, scope_id)

        for node in self.parser.walk(ast):
            # Pop any function scopes we've exited (based on line numbers)
            node_line = node.line or 0
            while func_scope_stack and node_line > func_scope_stack[-1][0]:
                self.scope_stack.pop_scope(line_end=func_scope_stack[-1][0])
                func_scope_stack.pop()

            # 1. Track Function Parameters and identify entry points
            if node.type in ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression',
                             'MethodDefinition', 'method_definition'):

                func = node.node
                param_names = []

                # Extract param names (esprima)
                if hasattr(func, 'params') and func.params:
                    for param in func.params:
                        param_name = self.parser.get_identifier_name(param)
                        if param_name:
                            param_names.append(param_name)
                            self.function_params.add(param_name)
                # Extract param names (tree-sitter)
                elif hasattr(func, 'children') and func.children:
                    for child in func.children:
                        if hasattr(child, 'type') and child.type == 'formal_parameters':
                            if hasattr(child, 'children'):
                                for param_child in child.children:
                                    if hasattr(param_child, 'type') and param_child.type == 'identifier':
                                        param_text = param_child.text
                                        param_name = param_text.decode('utf-8') if isinstance(param_text, bytes) else param_text
                                        if param_name:
                                            param_names.append(param_name)
                                            self.function_params.add(param_name)

                # Record function boundaries
                start_line = node.line
                end_line = start_line
                if hasattr(func, 'loc') and func.loc:
                    if hasattr(func.loc, 'end'):
                        end_line = func.loc.end.line
                elif hasattr(func, 'end_point'):
                    end_line = func.end_point[0]

                func_name = ""
                if node.type == 'FunctionDeclaration' and hasattr(func, 'id') and func.id:
                    func_name = self.parser.get_identifier_name(func.id) or ""

                self.function_boundaries.append((start_line, end_line, func_name))

                # Push a new scope for this function
                new_scope = self.scope_stack.push_scope(
                    scope_type="function",
                    line_start=start_line
                )
                func_scope_stack.append((end_line, new_scope.id))

                # Determine if this is an entry-point function
                is_entry_point = self._is_entry_point_function(node, func_name)

                if is_entry_point:
                    for pname in param_names:
                        self.entry_point_params.add(pname)
                        logger.debug(f"Entry-point parameter: {pname} (from {func_name or 'anonymous'})")
                elif not self._is_minified:
                    # For non-minified code, still allow function params as weak sources
                    for pname in param_names:
                        self.entry_point_params.add(pname)

            # 2. Track Definitions (Assignments & Declarations) — SCOPE-AWARE
            elif node.type == 'VariableDeclarator':
                decl = node.node

                # Esprima
                if hasattr(decl, 'id') and hasattr(decl, 'init') and decl.init:
                    var_name = self.parser.get_identifier_name(decl.id)
                    if var_name:
                        wrapped = ASTNode(decl.init, None, node.line)
                        # Store in BOTH scope-aware and flat (for backward compat)
                        self.definitions[var_name] = wrapped
                        self._def_scopes[var_name] = self.scope_stack.current_scope.id
                        # Multi-valued store for scope-aware lookup
                        if var_name not in self._all_defs:
                            self._all_defs[var_name] = []
                        self._all_defs[var_name].append((node.line, wrapped))

                # Tree-sitter
                elif hasattr(decl, 'children') and decl.children and len(decl.children) >= 3:
                    id_node = decl.children[0]
                    init_node = decl.children[2]

                    if hasattr(id_node, 'type') and id_node.type == 'identifier':
                        var_name = id_node.text.decode('utf-8') if isinstance(id_node.text, bytes) else id_node.text
                        if var_name:
                            wrapped = ASTNode(init_node, None, node.line)
                            self.definitions[var_name] = wrapped
                            self._def_scopes[var_name] = self.scope_stack.current_scope.id
                            if var_name not in self._all_defs:
                                self._all_defs[var_name] = []
                            self._all_defs[var_name].append((node.line, wrapped))

            elif node.type == 'AssignmentExpression':
                assign = node.node
                if hasattr(assign, 'left') and hasattr(assign, 'right'):
                    var_name = self.parser.get_identifier_name(assign.left)
                    if var_name:
                        wrapped = ASTNode(assign.right, None, node.line)
                        self.definitions[var_name] = wrapped
                        self._def_scopes[var_name] = self.scope_stack.current_scope.id
                        if var_name not in self._all_defs:
                            self._all_defs[var_name] = []
                        self._all_defs[var_name].append((node.line, wrapped))

            # 3. Identify Sinks
            self._check_for_sink(node)

            # 4. Track if/else branch boundaries for path sensitivity
            if node.type in ('IfStatement', 'if_statement'):
                self._record_branch_region(node)

        # Pop remaining scopes
        while func_scope_stack:
            self.scope_stack.pop_scope(line_end=func_scope_stack[-1][0])
            func_scope_stack.pop()

    def _is_entry_point_function(self, node: ASTNode, func_name: str) -> bool:
        """
        Determine if a function is an entry-point that receives user input.
        """
        # Named function matching entry point indicators
        if func_name:
            for indicator in ENTRY_POINT_INDICATORS:
                if indicator in func_name or func_name.startswith('on') or func_name.startswith('handle'):
                    return True

        # Check parent context for assignment targets
        # e.g., element.onclick = function(e) { ... }
        # e.g., app.get('/path', function(req, res) { ... })
        parent = node.parent
        if parent and hasattr(parent, 'node'):
            parent_node = parent.node

            # Assignment: element.onclick = func
            if hasattr(parent_node, 'type'):
                parent_type = parent_node.type
                if parent_type in ('AssignmentExpression', 'assignment_expression'):
                    left = self.parser.get_identifier_name(
                        parent_node.left if hasattr(parent_node, 'left') else None
                    )
                    if left:
                        for indicator in ENTRY_POINT_INDICATORS:
                            if indicator in left:
                                return True

            # Call argument: addEventListener('click', func)
            # or app.get('/path', func)
            if hasattr(parent_node, 'type'):
                parent_type = parent_node.type
                if parent_type in ('CallExpression', 'call_expression'):
                    callee = self.parser.get_callee_name(parent)
                    if callee:
                        for indicator in ENTRY_POINT_INDICATORS:
                            if indicator in callee:
                                return True

        # Check for module.exports / export
        if func_name and 'export' in func_name.lower():
            return True

        return False

    # ── Scope-Aware Variable Lookup ──────────────────────────────────────

    def _record_branch_region(self, node: ASTNode) -> None:
        """Record the line boundaries of if-then vs else blocks.

        This enables path-sensitive analysis: a definition in the 'then' branch
        should not satisfy a use in the 'else' branch (and vice versa).
        """
        raw = node.node
        then_start = then_end = else_start = else_end = 0

        # Esprima-style
        if hasattr(raw, 'consequent'):
            cons = raw.consequent
            if hasattr(cons, 'loc') and cons.loc:
                then_start = getattr(getattr(cons.loc, 'start', None), 'line', 0)
                then_end = getattr(getattr(cons.loc, 'end', None), 'line', 0)
            alt = getattr(raw, 'alternate', None)
            if alt and hasattr(alt, 'loc') and alt.loc:
                else_start = getattr(getattr(alt.loc, 'start', None), 'line', 0)
                else_end = getattr(getattr(alt.loc, 'end', None), 'line', 0)

        # Tree-sitter-style
        elif hasattr(raw, 'children') and raw.children:
            for child in raw.children:
                ctype = getattr(child, 'type', '')
                if ctype in ('statement_block', 'expression_statement') and then_start == 0:
                    then_start = getattr(child, 'start_point', (0,))[0]
                    then_end = getattr(child, 'end_point', (0,))[0]
                elif ctype == 'else_clause':
                    else_start = getattr(child, 'start_point', (0,))[0]
                    else_end = getattr(child, 'end_point', (0,))[0]

        if then_start and then_end and else_start and else_end:
            self._branch_regions.append((then_start, then_end, else_start, else_end))

    def _on_opposite_branches(self, line_a: int, line_b: int) -> bool:
        """Check if two lines are on opposite branches of the same if/else."""
        for then_s, then_e, else_s, else_e in self._branch_regions:
            a_in_then = then_s <= line_a <= then_e
            a_in_else = else_s <= line_a <= else_e
            b_in_then = then_s <= line_b <= then_e
            b_in_else = else_s <= line_b <= else_e
            if (a_in_then and b_in_else) or (a_in_else and b_in_then):
                return True
        return False

    def _find_enclosing_function(self, line: int) -> Optional[Tuple[int, int]]:
        """Find the tightest enclosing function boundary for a given line.

        Returns (start_line, end_line) of the enclosing function, or None if
        the line is in global scope.
        """
        best: Optional[Tuple[int, int]] = None
        for start, end, _name in self.function_boundaries:
            if start <= line <= end:
                if best is None or (end - start) < (best[1] - best[0]):
                    best = (start, end)
        return best

    def _scope_aware_lookup(self, var_name: str, context_line: int) -> Optional[ASTNode]:
        """Look up a variable definition, preferring the one in the same function scope.

        Priority:
          1. Definition in the SAME enclosing function as *context_line*,
             NOT on an opposite branch of an if/else
          2. Definition in global scope (no enclosing function)
          3. Last definition (fallback for backward compat)
        """
        entries = self._all_defs.get(var_name)
        if not entries:
            return self.definitions.get(var_name)

        if len(entries) == 1:
            def_line, def_node = entries[0]
            # Even with single entry, check branch exclusion
            if self._on_opposite_branches(def_line, context_line):
                return None
            return def_node

        ctx_func = self._find_enclosing_function(context_line)

        # Priority 1: same function scope, not on opposite branch
        for def_line, def_node in entries:
            def_func = self._find_enclosing_function(def_line)
            if def_func == ctx_func:
                if not self._on_opposite_branches(def_line, context_line):
                    return def_node

        # Priority 2: global scope definition
        for def_line, def_node in entries:
            if self._find_enclosing_function(def_line) is None:
                if not self._on_opposite_branches(def_line, context_line):
                    return def_node

        # Priority 3: fallback to flat dict (last write wins)
        return self.definitions.get(var_name)

    def _check_for_sink(self, node: ASTNode) -> None:
        """Check if node is a sink."""
        # Assignment Sinks (element.innerHTML = ...)
        if node.type == 'AssignmentExpression':
            left = self.parser.get_node_field(node, 'left')
            left_name = self.parser.get_identifier_name(left) if left else None
            if left_name:
                for sink_name, (category, desc) in TAINT_SINKS.items():
                    if left_name.endswith(sink_name) or left_name == sink_name:
                        self.sinks.append(TaintSink(sink_name, category, node, node.line, desc))
                        break

        # Call Sinks (eval(...)) or New Expressions (new Function(...))
        elif node.type in ('CallExpression', 'NewExpression'):
            callee = self.parser.get_callee_name(node)
            if callee:
                for sink_name, (category, desc) in TAINT_SINKS.items():
                    if sink_name in callee:
                        self.sinks.append(TaintSink(sink_name, category, node, node.line, desc))
                        break

        # JSX Attribute Sinks (dangerouslySetInnerHTML={...}, v-html="...")
        elif node.type in ('JSXAttribute', 'jsx_attribute'):
            name = self.parser.get_jsx_attribute_name(node)
            if name:
                for sink_name, (category, desc) in TAINT_SINKS.items():
                    if name == sink_name:
                        self.sinks.append(TaintSink(sink_name, category, node, node.line, desc))
                        break

    def _trace_sink(self, sink: TaintSink) -> Optional[TaintFlow]:
        """Trace a sink's input backwards to find a source."""
        inputs = self._get_sink_inputs(sink)

        for input_name in inputs:
            # Recursive trace — pass sink's line for scope-aware lookup
            visited = set()
            source = self._recursive_trace(input_name, visited, context_line=sink.line)

            if source:
                return TaintFlow(source=source, sink=sink, path=[source.node, sink.node], confidence=0.9)

        return None

    def _recursive_trace(self, var_name: str, visited: Set[str], depth: int = 0,
                         context_line: int = 0) -> Optional[TaintSource]:
        """Recursively trace variable origin with safe-origin checks.

        Args:
            var_name: Variable name to trace
            visited: Set of already-visited variable names (cycle detection)
            depth: Current recursion depth
            context_line: Line number of the sink/use site — drives scope-aware lookup
        """
        if depth > 10:  # Prevent infinite cycles
            return None
        if var_name in visited:
            return None
        visited.add(var_name)

        # 1. Check if it's an entry-point parameter (confirmed user input path)
        if var_name in self.entry_point_params:
            # For minified code, single-letter params from non-entry-points are NOT user input
            if self._is_minified and len(var_name) <= 2 and var_name not in self.entry_point_params:
                return None
            logger.debug(f"Found taint source: entry-point parameter '{var_name}'")
            return TaintSource(var_name, TaintType.USER_INPUT, ASTNode(None, None), 0, "Function parameter (user input)")

        # For minified code: single-letter non-entry-point params are NOT tainted
        if self._is_minified and var_name in self.function_params and var_name not in self.entry_point_params:
            if len(var_name) <= 2:
                return None

        # 2. Is it a direct Source?
        if var_name in TAINT_SOURCES:
            type_, desc = TAINT_SOURCES[var_name]
            return TaintSource(var_name, type_, ASTNode(None, None), 0, desc)

        # Check prefix match (e.g. req.query.param matching req.query)
        for source_prefix, (type_, desc) in TAINT_SOURCES.items():
            if var_name.startswith(source_prefix + ".") or var_name.startswith(source_prefix + "["):
                return TaintSource(var_name, type_, ASTNode(None, None), 0, desc)
        
        # Enhanced minified code support: Check suffix match for object properties (e.g. t.url matching .url)
        for source_suffix, (type_, desc) in TAINT_SOURCES.items():
            if source_suffix.startswith(".") and var_name.endswith(source_suffix):
                # Only match if there's an object/variable before the property (not starting with .)
                if not var_name.startswith(".") and "." in var_name:
                    logger.debug(f"Found minified property source: '{var_name}' matches '{source_suffix}'")
                    return TaintSource(var_name, type_, ASTNode(None, None), 0, f"Object property: {desc}")

        # 3. Look up definition — SCOPE-AWARE
        def_node = self._scope_aware_lookup(var_name, context_line) if context_line else self.definitions.get(var_name)
        if def_node is not None:

            # --- SAFE ORIGIN CHECKS (Change 8: Variable Origin Tracing) ---

            # CHECK A: Webpack require → NOT tainted
            node_text = self._get_node_text_safe(def_node)
            if node_text:
                for wp_pattern in WEBPACK_REQUIRE_PATTERNS:
                    if wp_pattern.match(node_text.strip()):
                        logger.debug(f"Safe origin: webpack require for '{var_name}': {node_text}")
                        return None

            # CHECK B: Literal assignment → NOT tainted
            if def_node.type in LITERAL_TYPES:
                return None

            # CHECK B2: Enhanced literal value filtering for false positive reduction
            if node_text:
                # Skip literal strings (quoted values) that are clearly not user input
                if (node_text.startswith('"') and node_text.endswith('"')) or (node_text.startswith("'") and node_text.endswith("'")):
                    # Allow certain patterns that might be dynamic
                    literal_content = node_text[1:-1]  # Remove quotes
                    # Skip if it's a static path/URL without variables
                    if not any(pattern in literal_content for pattern in ['${', '#{', '%{', '{{', '<script', 'javascript:', 'data:']):
                        if literal_content.startswith('/') and not any(char in literal_content for char in ['?', '&', '=']):
                            logger.debug(f"Skipping literal path assignment for false positive reduction: {node_text}")
                            return None
                        if re.match(r'^[a-zA-Z0-9_-]+$', literal_content):  # Simple alphanumeric strings
                            logger.debug(f"Skipping simple literal string for false positive reduction: {node_text}")
                            return None
                
                # Skip numeric literals
                if re.match(r'^\d+(\.\d+)?$', node_text.strip()):
                    return None
                    
                # Skip boolean literals
                if node_text.strip().lower() in ('true', 'false', 'null', 'undefined'):
                    return None

            # CHECK C: Object/Array literal → NOT tainted
            if def_node.type in SAFE_CONSTRUCTION_TYPES:
                return None

            # CHECK D: Type comparison context → NOT tainted
            if node_text and self._is_type_check_context(node_text):
                return None

            # --- END SAFE ORIGIN CHECKS ---

            # Check MemberExpression (location.hash)
            if def_node.type == 'MemberExpression':
                name = self.parser.get_identifier_name(def_node.node)
                if name and name in TAINT_SOURCES:
                    type_, desc = TAINT_SOURCES[name]
                    return TaintSource(name, type_, def_node, def_node.line, desc)

                # Enhanced minified support: Check if property suffix matches taint patterns
                if name:
                    for source_suffix, (type_, desc) in TAINT_SOURCES.items():
                        if source_suffix.startswith(".") and name.endswith(source_suffix):
                            logger.debug(f"Found minified member property source: '{name}' matches '{source_suffix}'")
                            return TaintSource(name, type_, def_node, def_node.line, f"Member property: {desc}")

                # Check if base object is an entry-point parameter
                if name:
                    parts = name.split('.')
                    if parts and parts[0] in self.entry_point_params:
                        return TaintSource(name, TaintType.USER_INPUT, def_node, def_node.line, "Function parameter property")

            # Check CallExpression (source())
            elif def_node.type == 'CallExpression':
                callee = self.parser.get_callee_name(def_node)
                if callee:
                    if callee in TAINT_SOURCES:
                        type_, desc = TAINT_SOURCES[callee]
                        return TaintSource(callee, type_, def_node, def_node.line, desc)

                    # Method propagator matching
                    for source_key in TAINT_SOURCES:
                        if source_key.startswith('.') and callee.endswith(source_key):
                            base_obj = callee[:callee.rfind('.')]
                            if base_obj:
                                return self._recursive_trace(base_obj, visited, depth + 1,
                                                             context_line=def_node.line or context_line)

            # Check BinaryExpression (concatenation)
            elif def_node.type in ('BinaryExpression', 'binary_expression'):
                identifiers = self._extract_identifiers_recursive(def_node.node)
                for ident in identifiers:
                    if ident != var_name:
                        res = self._recursive_trace(ident, visited.copy(), depth + 1,
                                                     context_line=def_node.line or context_line)
                        if res:
                            return res

            # Check identifier (alias) -> x = y
            val_name = self.parser.get_identifier_name(def_node.node)
            if val_name:
                return self._recursive_trace(val_name, visited, depth + 1,
                                              context_line=def_node.line or context_line)

            return None

        # Variable not in definitions: potential external/global
        # For minified code, DON'T assume unknown vars are user input
        if self._is_minified:
            return None

        # For non-minified code, heuristic: unknown multi-char vars might be external input
        if var_name and not var_name.isupper() and len(var_name) > 2:
            logger.debug(f"Found potential external source: '{var_name}'")
            return TaintSource(var_name, TaintType.UNKNOWN, ASTNode(None, None), 0, "External/Global Variable")

        return None

    def _get_node_text_safe(self, node: ASTNode) -> Optional[str]:
        """Safely get text representation of a node."""
        if not node or not node.node:
            return None
        raw_node = node.node
        # Tree-sitter node: has .text attribute
        if hasattr(raw_node, 'text'):
            text = raw_node.text
            if isinstance(text, bytes):
                return text.decode('utf-8', errors='replace')
            return str(text) if text else None
        # Esprima: try to reconstruct
        if hasattr(raw_node, 'raw'):
            return raw_node.raw
        if hasattr(raw_node, 'value') and isinstance(raw_node.value, str):
            return raw_node.value
        return None

    def _is_type_check_context(self, node_text: str) -> bool:
        """Check if a node is part of a type-checking expression, not data flow."""
        type_check_pattern = re.compile(
            r'["\']\s*(?:Map|Set|Arguments|String|Number|Boolean|Array|Object|Function|'
            r'Symbol|RegExp|Date|Error|Promise|WeakMap|WeakSet|Uint8Array|'
            r'Int8Array|Int16Array|Int32Array|Uint16Array|Uint32Array|Float32Array|'
            r'Float64Array|Uint8ClampedArray)\s*["\']',
            re.IGNORECASE
        )
        return bool(type_check_pattern.search(node_text))

    def _validate_flow_scope(self, flow: TaintFlow) -> bool:
        """
        Validate that source and sink are in the same scope or connected.

        For minified code:
        - Source and sink must be in the same function, OR
        - There must be a verified call chain connecting them
        - If >500 lines apart with no chain, reject

        For non-minified code:
        - More lenient: allow cross-function flows but reduce confidence
        """
        source_line = flow.source.line
        sink_line = flow.sink.line
        line_distance = abs(sink_line - source_line)

        # Find which functions contain the source and sink
        source_func = self._find_containing_function(source_line)
        sink_func = self._find_containing_function(sink_line)

        # Same function: always valid
        if source_func and sink_func and source_func == sink_func:
            return True

        # Different functions or unknown
        if self._is_minified:
            # For minified code: strict enforcement
            if line_distance > 500:
                # Too far apart with no proof of connection
                logger.debug(
                    f"Rejected flow: {flow.source.name} → {flow.sink.name} "
                    f"({line_distance} lines apart in minified code)"
                )
                return False
            # Within 500 lines but different functions: allow with reduced confidence
            flow.confidence *= 0.3
            return True
        else:
            # For non-minified: allow but reduce confidence for distant flows
            if line_distance > 200:
                flow.confidence *= 0.5
            return True

    def _find_containing_function(self, line: int) -> Optional[str]:
        """Find which function contains a given line number."""
        for start, end, name in self.function_boundaries:
            if start <= line <= end:
                return f"{name}@{start}" if name else f"anon@{start}"
        return None

    def _get_sink_inputs(self, sink: TaintSink) -> List[str]:
        """
        Extract input variables from sink.

        Handles:
        - Template literals: `Hello ${user}` -> extracts 'user'
        - Binary expressions: "Debug: " + debugStr -> extracts 'debugStr'
        - Call expressions: eval(configStr) -> extracts 'configStr'
        
        Enhanced with literal value filtering for false positive reduction.
        """
        inputs = []
        node = sink.node.node

        # Assignment: input is right side
        if sink.node.type == 'AssignmentExpression':
            if hasattr(node, 'right'):
                # Check if the right side is a literal before extracting identifiers
                if not self._is_literal_assignment(node.right):
                    inputs.extend(self._extract_identifiers_recursive(node.right))
            elif hasattr(node, 'children') and node.children and len(node.children) >= 3:
                right_node = node.children[2]
                if not self._is_literal_assignment(right_node):
                    inputs.extend(self._extract_identifiers_recursive(right_node))

        # Call: input is args
        elif sink.node.type in ('CallExpression', 'NewExpression'):
            if hasattr(node, 'arguments'):
                for arg in node.arguments:
                    if not self._is_literal_assignment(arg):
                        inputs.extend(self._extract_identifiers_recursive(arg))
            elif hasattr(node, 'children') and node.children:
                for child in node.children:
                    if hasattr(child, 'type') and child.type == 'arguments':
                        if hasattr(child, 'children') and child.children:
                            for arg_child in child.children:
                                if hasattr(arg_child, 'type') and arg_child.type not in ('(', ')', ','):
                                    if not self._is_literal_assignment(arg_child):
                                        inputs.extend(self._extract_identifiers_recursive(arg_child))

        # JSX Attribute: value
        elif sink.node.type in ('JSXAttribute', 'jsx_attribute'):
            val = self.parser.get_node_field(sink.node, 'value')
            if val and not self._is_literal_assignment(val):
                inputs.extend(self._extract_identifiers_recursive(val))
            elif hasattr(sink.node, 'children') and sink.node.children and len(sink.node.children) >= 3:
                if not self._is_literal_assignment(sink.node.children[2]):
                    inputs.extend(self._extract_identifiers_recursive(sink.node.children[2]))

        return inputs

    def _is_literal_assignment(self, node: Any) -> bool:
        """
        Check if a node represents a literal value that should not be considered
        as user input for false positive reduction.
        
        Returns True for:
        - String literals like "/safe-page", "hello", "#section1"
        - Numeric literals like 42, 3.14
        - Boolean literals like true, false, null, undefined
        - Simple static paths without dynamic content
        """
        if not node:
            return False
            
        node_type = getattr(node, 'type', None)
        if not node_type:
            return False
            
        # Direct literal types
        if node_type in LITERAL_TYPES:
            return True
            
        # Check if it's a literal node with value
        if hasattr(node, 'value') and node.value is not None:
            # String literals
            if isinstance(node.value, str):
                # Skip simple paths like "/login", "/logout", "page.html"
                if node.value.startswith('/') and not any(char in node.value for char in ['?', '&', '=', '${', '#{']):
                    logger.debug(f"Skipping literal path for false positive reduction: {node.value}")
                    return True
                # Skip simple alphanumeric strings  
                if re.match(r'^[a-zA-Z0-9_#.-]+$', node.value):
                    logger.debug(f"Skipping literal string for false positive reduction: {node.value}")
                    return True
            # Numeric literals
            elif isinstance(node.value, (int, float)):
                return True
            # Boolean literals
            elif isinstance(node.value, bool):
                return True
                
        # Check raw text for tree-sitter nodes
        if hasattr(node, 'text'):
            text_val = node.text.decode('utf-8') if isinstance(node.text, bytes) else str(node.text)
            # Quoted string literals
            if (text_val.startswith('"') and text_val.endswith('"')) or (text_val.startswith("'") and text_val.endswith("'")):
                literal_content = text_val[1:-1]
                # Skip simple paths without dynamic content
                if literal_content.startswith('/') and not any(pattern in literal_content for pattern in ['?', '&', '=', '${', '#{', '%{', '{{']):
                    logger.debug(f"Skipping literal path for false positive reduction: {text_val}")
                    return True
                # Skip simple strings
                if re.match(r'^[a-zA-Z0-9_#.-]+$', literal_content):
                    logger.debug(f"Skipping literal string for false positive reduction: {text_val}")
                    return True
            # Unquoted literals
            if re.match(r'^\d+(\.\d+)?$', text_val.strip()):  # Numbers
                return True
            if text_val.strip().lower() in ('true', 'false', 'null', 'undefined'):  # Booleans
                return True
                
        return False

    def _extract_identifiers_recursive(self, node: Any) -> List[str]:
        """
        Recursively extract all identifier names from a node.

        Handles: Identifiers, Template literals, Binary expressions,
        Call expressions, Member expressions
        """
        identifiers = []

        if not node:
            return identifiers

        node_type = getattr(node, 'type', None)
        if not node_type:
            return identifiers

        # TREE-SITTER: identifier node
        if node_type == 'identifier':
            if hasattr(node, 'text'):
                text = node.text.decode('utf-8') if isinstance(node.text, bytes) else node.text
                if text:
                    identifiers.append(text)
                    return identifiers

        # ESPRIMA: Direct identifier
        name = self.parser.get_identifier_name(node)
        if name:
            identifiers.append(name)
            return identifiers

        # Template literal
        if node_type in ('TemplateLiteral', 'template_string'):
            if hasattr(node, 'expressions'):
                for expr in node.expressions:
                    identifiers.extend(self._extract_identifiers_recursive(expr))
            elif hasattr(node, 'children') and node.children:
                for child in node.children:
                    identifiers.extend(self._extract_identifiers_recursive(child))

        # Binary expression
        elif node_type in ('BinaryExpression', 'binary_expression'):
            if hasattr(node, 'left'):
                identifiers.extend(self._extract_identifiers_recursive(node.left))
            if hasattr(node, 'right'):
                identifiers.extend(self._extract_identifiers_recursive(node.right))
            elif hasattr(node, 'children') and node.children:
                for child in node.children:
                    identifiers.extend(self._extract_identifiers_recursive(child))

        # Call expression
        elif node_type in ('CallExpression', 'call_expression'):
            if hasattr(node, 'arguments'):
                for arg in node.arguments:
                    identifiers.extend(self._extract_identifiers_recursive(arg))
            elif hasattr(node, 'children') and node.children:
                for child in node.children:
                    identifiers.extend(self._extract_identifiers_recursive(child))

        # Member expression
        elif node_type in ('MemberExpression', 'member_expression'):
            member_name = self.parser.get_identifier_name(node)
            if member_name:
                identifiers.append(member_name)

        # Generic fallback
        else:
            if hasattr(node, 'children') and node.children:
                for child in node.children:
                    identifiers.extend(self._extract_identifiers_recursive(child))
            elif hasattr(node, 'properties') and node.properties:
                for prop in node.properties:
                    identifiers.extend(self._extract_identifiers_recursive(prop))
            elif hasattr(node, 'elements') and node.elements:
                for elem in node.elements:
                    if elem:
                        identifiers.extend(self._extract_identifiers_recursive(elem))
            elif hasattr(node, 'value') and hasattr(node, 'type') and node.type == 'Property':
                if node.value:
                    identifiers.extend(self._extract_identifiers_recursive(node.value))

        return identifiers
