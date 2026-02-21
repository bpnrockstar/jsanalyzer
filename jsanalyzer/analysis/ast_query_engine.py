"""
AST Query Engine — Shared Infrastructure for Pure AST-Based Detection.
=====================================================================

Replaces ALL text-proximity heuristics ("join ±N lines and substring-search")
with proper AST relationship queries.

Built once per file in a single O(N) walk, then queried by every detector.

Key primitives:
  1. get_parent(node)            — direct parent
  2. get_ancestors(node)         — full chain to root
  3. get_enclosing_function(node)— nearest function/arrow/method
  4. get_enclosing_if(node)      — nearest IfStatement ancestor
  5. is_guarded_by_call(node, names) — is node inside an if whose test
                                       calls one of the named functions?
  6. trace_argument_source(call, idx) — trace call argument back to origin
  7. find_calls_in_scope(scope, names) — find calls within a subtree
  8. is_return_value_used(call)  — is the call result assigned/consumed?

Data structures (built in one pass):
  - Parent map:   node_id → parent ASTNode
  - Scope map:    node_id → enclosing function ASTNode
  - Def map:      variable_name → [DefEntry(line, value_node, scope)]
  - Call index:   line → [CallExpression ASTNodes]
  - If index:     sorted list of IfStatement ASTNodes

Architecture note:
  This engine is PURELY structural. It queries the AST tree relationships
  and performs local data-flow resolution (tracing a variable through
  assignments back to a source). It does NOT replace the full taint engine
  — but it answers the exact questions that text-proximity heuristics were
  (incorrectly) answering before.
"""

import logging
from typing import Dict, List, Set, Optional, Any, Tuple
from dataclasses import dataclass, field
from collections import defaultdict

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------
# Canonical taint source names — used by trace_argument_source()
# These are the member expressions / API names that represent
# user-controlled input in JavaScript.
# ---------------------------------------------------------------
CANONICAL_SOURCES: Set[str] = {
    # URL-based
    'location.hash', 'location.search', 'location.href',
    'location.pathname', 'location.origin',
    'document.URL', 'document.documentURI', 'document.referrer',
    'window.name', 'window.location',
    # Storage
    'localStorage.getItem', 'sessionStorage.getItem',
    'document.cookie',
    # DOM input
    '.value',   # form input values
    '.innerHTML', '.innerText', '.textContent',
    # PostMessage
    'event.data', 'e.data', 'evt.data', 'msg.data',
    # Server-side (Node/Express)
    'req.body', 'req.query', 'req.params', 'req.headers',
    'request.body', 'request.query', 'request.params',
    'req.cookies', 'request.cookies',
    # URL parsing APIs
    'URLSearchParams', 'URL',
    # React
    'useParams', 'useSearchParams', 'useLocation',
    'props.', 'this.props.',
    'router.query', 'router.asPath',
    # General
    'JSON.parse', 'postMessage',
}

# Prefixes that indicate tainted origin (e.g., "location.search.substring()")
SOURCE_PREFIXES: List[str] = sorted(
    [s for s in CANONICAL_SOURCES if not s.startswith('.')],
    key=len, reverse=True  # longest-first for greedy matching
)


# ---------------------------------------------------------------
# Known sanitizer call names
# ---------------------------------------------------------------
SANITIZER_CALLS: Set[str] = {
    'DOMPurify.sanitize', 'sanitize', 'escapeHtml', 'encodeHtml',
    'createTextNode', 'validator.escape', 'cleanHtml', 'purify.sanitize',
    'htmlEntities', 'xssFilters', 'escape', 'encodeURIComponent',
    'encodeURI', 'sanitizeUrl', 'sanitizeHtml', 'dompurify',
    'xss', 'he.encode', 'entities.encode', 'striptags',
}

# Sanitizer → what sink types it protects
# If a sanitizer is NOT in this map, we assume it protects everything
SANITIZER_SINK_COVERAGE: Dict[str, Set[str]] = {
    'encodeURIComponent': {'url', 'redirect', 'href', 'src', 'action'},
    'encodeURI':          {'url', 'redirect', 'href', 'src', 'action'},
    'sanitizeUrl':        {'url', 'redirect', 'href', 'src'},
    'DOMPurify.sanitize': {'innerHTML', 'outerHTML', 'html', 'write', 'writeln'},
    'escapeHtml':         {'innerHTML', 'outerHTML', 'html', 'write', 'writeln'},
    'sanitizeHtml':       {'innerHTML', 'outerHTML', 'html', 'write', 'writeln'},
    'he.encode':          {'innerHTML', 'outerHTML', 'html'},
    'entities.encode':    {'innerHTML', 'outerHTML', 'html'},
    'striptags':          {'innerHTML', 'outerHTML', 'html'},
    'validator.escape':   {'innerHTML', 'outerHTML', 'html'},
}


@dataclass
class DefEntry:
    """A variable definition/assignment in the AST."""
    name: str
    line: int
    value_node: Optional[Any] = None   # ASTNode of the RHS
    scope_node: Optional[Any] = None   # enclosing function node
    is_declaration: bool = False        # const/let/var vs. assignment


@dataclass
class GuardInfo:
    """Information about a conditional guard protecting a code block."""
    if_node: Any          # the IfStatement ASTNode
    test_text: str        # source text of the condition
    guard_calls: List[str]  # function names called in the condition
    guard_identifiers: List[str]  # identifiers referenced in the condition
    line: int


class ASTQueryEngine:
    """
    Shared AST query engine. Built ONCE per file, used by ALL detectors.

    Replaces every instance of:
        lines[start:end]  →  text join  →  substring search
    with proper AST-based queries.
    """

    def __init__(self, ast: Any, source_code: str, parser: Any):
        self._ast = ast
        self._source = source_code
        self._parser = parser
        self._source_lines = source_code.split('\n')

        # ── Indexes built in one pass ──────────────────────────
        self._parent_map: Dict[int, Any] = {}          # id(raw_node) → parent ASTNode
        self._scope_map: Dict[int, Any] = {}           # id(raw_node) → enclosing func ASTNode
        self._defs: Dict[str, List[DefEntry]] = defaultdict(list)
        self._calls_by_line: Dict[int, List[Any]] = defaultdict(list)
        self._if_nodes: List[Any] = []
        self._all_nodes_by_line: Dict[int, List[Any]] = defaultdict(list)
        self._node_position_cache: Dict[int, Tuple[Tuple, Tuple]] = {}  # id → (start, end)

        self._build_indexes()

    # ==============================================================
    #  PRIMITIVE 1: get_parent
    # ==============================================================
    def get_parent(self, node: Any) -> Optional[Any]:
        """Return the direct AST parent of this node."""
        # Try the ASTNode's own parent first (set during walk)
        if hasattr(node, 'parent') and node.parent is not None:
            return node.parent

        # Fall back to parent map
        raw = self._raw(node)
        return self._parent_map.get(id(raw))

    # ==============================================================
    #  PRIMITIVE 2: get_ancestors
    # ==============================================================
    def get_ancestors(self, node: Any) -> List[Any]:
        """Return all ancestors from node up to root (nearest first)."""
        ancestors = []
        current = node
        seen = set()
        while True:
            parent = self.get_parent(current)
            if parent is None:
                break
            pid = id(self._raw(parent))
            if pid in seen:
                break  # cycle protection
            seen.add(pid)
            ancestors.append(parent)
            current = parent
        return ancestors

    # ==============================================================
    #  PRIMITIVE 3: get_enclosing_function
    # ==============================================================
    def get_enclosing_function(self, node: Any) -> Optional[Any]:
        """Walk up AST to find the nearest enclosing function/arrow/method."""
        FUNC_TYPES = {
            'FunctionDeclaration', 'FunctionExpression',
            'ArrowFunctionExpression', 'MethodDefinition',
            'function_declaration', 'function', 'arrow_function',
            'method_definition', 'generator_function',
        }
        # Check scope map first (O(1))
        raw = self._raw(node)
        cached = self._scope_map.get(id(raw))
        if cached is not None:
            return cached

        for ancestor in self.get_ancestors(node):
            ntype = self._node_type(ancestor)
            if ntype in FUNC_TYPES:
                return ancestor
        return None

    # ==============================================================
    #  PRIMITIVE 4: get_enclosing_if
    # ==============================================================
    def get_enclosing_if(self, node: Any) -> Optional[Any]:
        """Walk up to find the nearest enclosing IfStatement."""
        for ancestor in self.get_ancestors(node):
            if self._node_type(ancestor) == 'IfStatement':
                return ancestor
        return None

    # ==============================================================
    #  PRIMITIVE 5: is_guarded_by_call  (THE KILLER FEATURE)
    # ==============================================================
    def is_guarded_by_call(self, node: Any, guard_names: Set[str]) -> bool:
        """
        Check if `node` is inside the CONSEQUENT (then-branch) of an
        IfStatement whose TEST expression calls one of `guard_names`.

        This is the AST-pure replacement for:
            context = '\\n'.join(lines[start:end]).lower()
            return any(kw in context for kw in validation_keywords)

        Example — returns True for:
            if (hasOwnProperty.call(obj, key)) {
                obj[key] = value;   // ← node is HERE
            }

        Returns False for:
            // hasOwnProperty appears in a comment nearby
            obj[key] = value;  // ← node is HERE

        Also handles negated checks (node in else-branch):
            if (!validateUrl(url)) { throw ...; }
            fetch(url);  // ← url is validated because bad urls throw
        """
        node_line = self._node_line(node)

        for ancestor in self.get_ancestors(node):
            ntype = self._node_type(ancestor)
            if ntype != 'IfStatement':
                continue

            # Get the test/condition
            test = self._get_field(ancestor, 'test') \
                   or self._get_field(ancestor, 'condition')
            if not test:
                continue

            # Walk the test subtree to find call expressions
            calls_in_test = self._collect_calls_in_subtree(test)
            for call_node in calls_in_test:
                callee = self._get_callee_name(call_node)
                if not callee:
                    continue
                # Flexible matching: "validateUrl" matches "validateUrl",
                # "obj.hasOwnProperty" matches "hasOwnProperty"
                callee_lower = callee.lower()
                for guard in guard_names:
                    guard_lower = guard.lower()
                    if (callee_lower == guard_lower or
                        callee_lower.endswith('.' + guard_lower) or
                        guard_lower in callee_lower):
                        # Verify node is in the consequent (then-branch)
                        consequent = self._get_field(ancestor, 'consequent') \
                                     or self._get_field(ancestor, 'body')
                        if consequent and self._node_is_descendant_of(node, consequent):
                            return True
                        # Also check: if negated guard throws/returns, the code
                        # AFTER the if is effectively guarded
                        alternate = self._get_field(ancestor, 'alternate')
                        if not alternate:
                            # No else branch — check if consequent contains
                            # return/throw (meaning post-if code is guarded)
                            if self._subtree_terminates(consequent):
                                # Node is AFTER the if — it's guarded
                                if_end_line = self._node_end_line(ancestor)
                                if node_line > if_end_line:
                                    return True
                        break  # matched a guard, no need to check more

            # Also check: identifiers in test that match guard_names
            # e.g., `if (isAuthenticated) { ... }`
            idents_in_test = self._collect_identifiers_in_subtree(test)
            for ident in idents_in_test:
                ident_lower = ident.lower()
                for guard in guard_names:
                    if guard.lower() == ident_lower:
                        consequent = self._get_field(ancestor, 'consequent') \
                                     or self._get_field(ancestor, 'body')
                        if consequent and self._node_is_descendant_of(node, consequent):
                            return True

        return False

    # ==============================================================
    #  PRIMITIVE 6: trace_argument_source
    # ==============================================================
    def trace_argument_source(self, call_node: Any, arg_index: int = 0,
                              max_depth: int = 15) -> Optional[str]:
        """
        Given a CallExpression AST node, trace what the Nth argument
        resolves to. Returns the taint source name if user-controlled.

        Example:
            const x = location.search;
            eval(x);  // call_node=eval(x), arg_index=0 → 'location.search'

        This replaces:
            lines[start:end] joined → any(src in context for src in sources)
        """
        args = self._get_call_arguments(call_node)
        if not args or arg_index >= len(args):
            return None
        arg_node = args[arg_index]
        return self._resolve_to_source(arg_node, depth=0, max_depth=max_depth)

    # ==============================================================
    #  PRIMITIVE 7: find_calls_in_scope
    # ==============================================================
    def find_calls_in_scope(self, scope_node: Any,
                             callee_names: Set[str]) -> List[Any]:
        """
        Find all CallExpression nodes within a subtree that call
        one of the given callee names.
        """
        results = []
        for sub in self._parser.walk(scope_node):
            if self._node_type(sub) == 'CallExpression':
                callee = self._get_callee_name(sub)
                if callee:
                    callee_lower = callee.lower()
                    for name in callee_names:
                        if (callee_lower == name.lower() or
                            callee_lower.endswith('.' + name.lower())):
                            results.append(sub)
                            break
        return results

    # ==============================================================
    #  PRIMITIVE 8: is_return_value_used
    # ==============================================================
    def is_return_value_used(self, call_node: Any) -> bool:
        """
        Check if the return value of a call expression is consumed.

        Returns False for standalone calls:
            DOMPurify.sanitize(x);  // return value discarded!

        Returns True for:
            const clean = DOMPurify.sanitize(x);  // assigned
            el.innerHTML = DOMPurify.sanitize(x);  // used in assignment
            foo(DOMPurify.sanitize(x));             // passed as argument
        """
        parent = self.get_parent(call_node)
        if not parent:
            return False
        ptype = self._node_type(parent)
        # If parent is ExpressionStatement, the return is discarded
        if ptype == 'ExpressionStatement':
            return False
        # Otherwise it's used (assignment, call arg, return, binary expr, etc.)
        return True

    # ==============================================================
    #  COMPOSITE: has_sanitizer_call_protecting
    # ==============================================================
    def has_sanitizer_call_protecting(self, sink_node: Any,
                                      sink_type: str = '') -> Tuple[bool, str]:
        """
        High-level query: Is this sink protected by a sanitizer?

        Checks:
        1. Is the sink guarded by an if-statement that calls a sanitizer?
        2. Is the sink's argument the RETURN VALUE of a sanitizer?
        3. Does the argument trace through a variable that was assigned
           from a sanitizer call?

        Returns (is_sanitized, sanitizer_name_or_reason).
        """
        # Strategy 1: Guard check
        if self.is_guarded_by_call(sink_node, SANITIZER_CALLS):
            return True, 'guarded_by_sanitizer_call'

        # Strategy 2: Direct argument is sanitizer call
        args = self._get_call_arguments(sink_node)
        if args:
            first_arg = args[0]
            if self._node_type(first_arg) == 'CallExpression':
                callee = self._get_callee_name(first_arg)
                if callee and self._matches_any(callee, SANITIZER_CALLS):
                    # Verify sink-type compatibility
                    if self._sanitizer_covers_sink(callee, sink_type):
                        return True, callee
                    else:
                        return False, f'{callee}_wrong_sink_type'

        # Strategy 3: Trace argument through definitions
        if args:
            source = self._resolve_to_sanitizer(args[0], depth=0)
            if source:
                if self._sanitizer_covers_sink(source, sink_type):
                    return True, source
                else:
                    return False, f'{source}_wrong_sink_type'

        return False, 'no_sanitizer_found'

    # ==============================================================
    #  COMPOSITE: has_user_input_at_sink
    # ==============================================================
    def has_user_input_at_sink(self, sink_node: Any,
                                arg_index: int = 0) -> Tuple[bool, Optional[str]]:
        """
        High-level query: Does user input flow to this sink's argument?

        Returns (has_user_input, source_name).
        """
        origin = self.trace_argument_source(sink_node, arg_index)
        if origin:
            return True, origin

        # For assignment sinks (innerHTML = x), trace the RHS
        if self._node_type(sink_node) == 'AssignmentExpression':
            rhs = self._get_field(sink_node, 'right')
            if rhs:
                source = self._resolve_to_source(rhs)
                if source:
                    return True, source

        return False, None

    # ==============================================================
    #  COMPOSITE: is_server_side_context
    # ==============================================================
    def is_server_side_context(self, node: Any) -> bool:
        """
        Per-FUNCTION (not per-file!) server-side classification.

        Checks:
        1. Is node inside a function named getServerSideProps/handler/middleware?
        2. Is the enclosing function exported via module.exports?
        3. Does the file require('http'/'express'/etc)?
        """
        func = self.get_enclosing_function(node)
        if func:
            func_name = self._get_function_name(func)
            if func_name:
                SERVER_NAMES = {
                    'getServerSideProps', 'getStaticProps', 'getInitialProps',
                    'loader', 'action', 'handler', 'middleware', 'api',
                    'serverSideProps', 'onRequest', 'onCall',
                }
                for sn in SERVER_NAMES:
                    if sn.lower() in func_name.lower():
                        return True

            # Check if function is assigned to module.exports
            for ancestor in self.get_ancestors(func):
                if self._node_type(ancestor) == 'AssignmentExpression':
                    left = self._get_field(ancestor, 'left')
                    if left:
                        left_text = self._get_text(left)
                        if left_text and ('module.exports' in left_text or
                                          'exports.' in left_text):
                            return True

        # Check file-level: does it import server modules?
        return self._file_has_server_imports()

    # ==============================================================
    #  COMPOSITE: get_guard_info
    # ==============================================================
    def get_guard_info(self, node: Any) -> Optional[GuardInfo]:
        """
        Get detailed information about the conditional guard protecting
        this node (if any).
        """
        for ancestor in self.get_ancestors(node):
            if self._node_type(ancestor) != 'IfStatement':
                continue

            test = self._get_field(ancestor, 'test') \
                   or self._get_field(ancestor, 'condition')
            if not test:
                continue

            test_text = self._get_text(test) or ''
            calls = [self._get_callee_name(c) or ''
                     for c in self._collect_calls_in_subtree(test)]
            idents = self._collect_identifiers_in_subtree(test)

            return GuardInfo(
                if_node=ancestor,
                test_text=test_text,
                guard_calls=[c for c in calls if c],
                guard_identifiers=idents,
                line=self._node_line(ancestor),
            )
        return None

    # ==============================================================
    #  COMPOSITE: is_in_object_property
    # ==============================================================
    def is_in_object_property(self, node: Any, property_names: Set[str]) -> bool:
        """
        Check if node is inside an object property with one of the given names.

        Example: property_names = {'credentials'}
        Returns True for:
            { credentials: true, origin: '*' }
              ↑ node is the 'true' literal here
        """
        for ancestor in self.get_ancestors(node):
            atype = self._node_type(ancestor)
            if atype in ('Property', 'pair'):
                key = self._get_field(ancestor, 'key')
                if key:
                    key_text = self._get_text(key)
                    if key_text and key_text.strip('\'"') in property_names:
                        return True
                break  # only check nearest Property ancestor
        return False

    # ==============================================================
    #  Internal helpers
    # ==============================================================

    def _build_indexes(self):
        """Single O(N) walk to build all indexes."""
        try:
            func_stack: List[Any] = []  # stack of enclosing functions
            FUNC_TYPES = {
                'FunctionDeclaration', 'FunctionExpression',
                'ArrowFunctionExpression', 'MethodDefinition',
                'function_declaration', 'function', 'arrow_function',
                'method_definition', 'generator_function',
            }

            for node in self._parser.walk(self._ast):
                raw = self._raw(node)
                node_id = id(raw)
                ntype = self._node_type(node)
                nline = self._node_line(node)

                # Parent index
                if hasattr(node, 'parent') and node.parent is not None:
                    self._parent_map[node_id] = node.parent

                # Position cache
                start_pt = getattr(raw, 'start_point', None)
                end_pt = getattr(raw, 'end_point', None)
                if start_pt is not None and end_pt is not None:
                    self._node_position_cache[node_id] = (
                        tuple(start_pt) if not isinstance(start_pt, tuple) else start_pt,
                        tuple(end_pt) if not isinstance(end_pt, tuple) else end_pt,
                    )

                # Scope tracking
                if ntype in FUNC_TYPES:
                    func_stack.append(node)
                if func_stack:
                    self._scope_map[node_id] = func_stack[-1]

                # Def-assignment map
                if ntype == 'VariableDeclarator':
                    name_node = self._get_field(node, 'name') \
                                or self._get_field(node, 'id')
                    init_node = self._get_field(node, 'init') \
                                or self._get_field(node, 'value')
                    if name_node:
                        var_name = self._get_text(name_node)
                        if var_name and len(var_name) < 200:  # sanity limit
                            self._defs[var_name].append(DefEntry(
                                name=var_name,
                                line=nline,
                                value_node=init_node,
                                scope_node=func_stack[-1] if func_stack else None,
                                is_declaration=True,
                            ))

                elif ntype == 'AssignmentExpression':
                    left = self._get_field(node, 'left')
                    right = self._get_field(node, 'right')
                    if left:
                        var_name = self._get_text(left)
                        if var_name and len(var_name) < 200:
                            self._defs[var_name].append(DefEntry(
                                name=var_name,
                                line=nline,
                                value_node=right,
                                scope_node=func_stack[-1] if func_stack else None,
                                is_declaration=False,
                            ))

                # Call index
                if ntype == 'CallExpression':
                    self._calls_by_line[nline].append(node)

                # If index
                if ntype == 'IfStatement':
                    self._if_nodes.append(node)

                # Line index
                if nline > 0:
                    self._all_nodes_by_line[nline].append(node)

            # Note: func_stack tracking is approximate since walk() is DFS
            # but we don't pop. The scope_map is supplemented by the
            # get_enclosing_function() ancestor walk which is exact.

        except Exception as e:
            logger.warning(f"ASTQueryEngine index build error: {e}")

    # ── Node access helpers (work with both ASTNode & raw nodes) ──

    def _raw(self, node: Any) -> Any:
        """Get the raw tree-sitter/esprima node from an ASTNode wrapper."""
        return getattr(node, 'node', node)

    def _node_type(self, node: Any) -> str:
        """Get normalized node type."""
        if hasattr(node, 'type'):
            t = node.type
            if callable(t):
                return str(t())
            return str(t)
        raw = self._raw(node)
        if hasattr(raw, 'type'):
            return str(raw.type)
        return ''

    def _node_line(self, node: Any) -> int:
        """Get node start line number."""
        if hasattr(node, 'line'):
            line = node.line
            if callable(line):
                return int(line())
            return int(line)
        raw = self._raw(node)
        sp = getattr(raw, 'start_point', None)
        if sp is not None:
            return (sp[0] + 1) if sp else 0
        loc = getattr(raw, 'loc', None)
        if loc and hasattr(loc, 'start'):
            return getattr(loc.start, 'line', 0)
        return 0

    def _node_end_line(self, node: Any) -> int:
        """Get node end line number."""
        raw = self._raw(node)
        ep = getattr(raw, 'end_point', None)
        if ep is not None:
            return (ep[0] + 1) if ep else 0
        loc = getattr(raw, 'loc', None)
        if loc and hasattr(loc, 'end'):
            return getattr(loc.end, 'line', 0)
        return self._node_line(node)

    def _get_text(self, node: Any) -> Optional[str]:
        """Get source text of a node."""
        try:
            return self._parser.get_node_text(node)
        except Exception:
            if hasattr(node, 'text'):
                t = node.text
                return t.decode('utf-8') if isinstance(t, bytes) else t
        return None

    def _get_field(self, node: Any, field_name: str) -> Optional[Any]:
        """Get a child by field name."""
        try:
            result = self._parser.get_node_field(node, field_name)
            if result is not None:
                return result
        except Exception:
            pass
        # Try child_by_field_name directly
        if hasattr(node, 'child_by_field_name'):
            try:
                child = node.child_by_field_name(field_name)
                if child is not None:
                    return child
            except Exception:
                pass
        # Esprima fallback: attribute access
        raw = self._raw(node)
        attr = getattr(raw, field_name, None)
        if attr is not None and hasattr(attr, 'type'):
            return attr
        return None

    def _get_callee_name(self, call_node: Any) -> Optional[str]:
        """Get the callee name of a CallExpression."""
        try:
            return self._parser.get_callee_name(call_node)
        except Exception:
            callee = self._get_field(call_node, 'callee') \
                     or self._get_field(call_node, 'function')
            if callee:
                return self._get_text(callee)
        return None

    def _get_call_arguments(self, call_node: Any) -> List[Any]:
        """Get argument nodes from a CallExpression."""
        try:
            args = self._parser.get_call_arguments(call_node)
            if args:
                return args
        except Exception:
            pass
        # Fallback: try 'arguments' field
        args_node = self._get_field(call_node, 'arguments')
        if args_node:
            if hasattr(args_node, 'named_children'):
                children = args_node.named_children
                if isinstance(children, property):
                    children = args_node.named_children
                return list(children) if children else []
            if isinstance(args_node, list):
                return args_node
        return []

    def _get_function_name(self, func_node: Any) -> Optional[str]:
        """Get the name of a function node."""
        # Try 'name' field
        name_node = self._get_field(func_node, 'name')
        if name_node:
            return self._get_text(name_node)
        # Try identifier name
        try:
            return self._parser.get_identifier_name(func_node)
        except Exception:
            pass
        return None

    # ── Subtree queries ──

    def _collect_calls_in_subtree(self, node: Any) -> List[Any]:
        """Collect all CallExpression nodes in a subtree."""
        calls = []
        try:
            for sub in self._parser.walk(node):
                if self._node_type(sub) == 'CallExpression':
                    calls.append(sub)
        except Exception:
            pass
        return calls

    def _collect_identifiers_in_subtree(self, node: Any) -> List[str]:
        """Collect all identifier names in a subtree."""
        idents = []
        try:
            for sub in self._parser.walk(node):
                if self._node_type(sub) == 'Identifier':
                    name = self._get_text(sub)
                    if name:
                        idents.append(name)
        except Exception:
            pass
        return idents

    def _node_is_descendant_of(self, node: Any, ancestor: Any) -> bool:
        """Check if node is inside ancestor's subtree (by position)."""
        raw_n = self._raw(node)
        raw_a = self._raw(ancestor)

        # Use cached positions for speed
        nid = id(raw_n)
        aid = id(raw_a)

        if nid in self._node_position_cache and aid in self._node_position_cache:
            n_start, n_end = self._node_position_cache[nid]
            a_start, a_end = self._node_position_cache[aid]
            return a_start <= n_start and n_end <= a_end

        # Fallback: start_point/end_point
        n_sp = getattr(raw_n, 'start_point', None)
        n_ep = getattr(raw_n, 'end_point', None)
        a_sp = getattr(raw_a, 'start_point', None)
        a_ep = getattr(raw_a, 'end_point', None)

        if all(x is not None for x in (n_sp, n_ep, a_sp, a_ep)):
            return (tuple(a_sp) <= tuple(n_sp) and tuple(n_ep) <= tuple(a_ep))

        # Last fallback: line-based containment
        n_line = self._node_line(node)
        a_start_line = self._node_line(ancestor)
        a_end_line = self._node_end_line(ancestor)
        return a_start_line <= n_line <= a_end_line

    def _subtree_terminates(self, node: Any) -> bool:
        """Check if a subtree always returns/throws (guard termination)."""
        try:
            for sub in self._parser.walk(node):
                ntype = self._node_type(sub)
                if ntype in ('ReturnStatement', 'ThrowStatement'):
                    return True
        except Exception:
            pass
        return False

    # ── Data-flow resolution ──

    def _resolve_to_source(self, node: Any, depth: int = 0,
                           max_depth: int = 15,
                           visited: Optional[Set[str]] = None) -> Optional[str]:
        """
        Trace a node back to its original taint source through assignments.

        This is the AST-pure replacement for:
            context = '\\n'.join(lines[...]).lower()
            return any(src in context for src in USER_INPUT_SOURCES)
        """
        if depth > max_depth:
            return None
        if visited is None:
            visited = set()

        text = self._get_text(node)
        if not text:
            return None

        # Cycle detection
        cache_key = f"{text}:{self._node_line(node)}"
        if cache_key in visited:
            return None
        visited.add(cache_key)

        # Direct match: is this text itself a taint source?
        if text in CANONICAL_SOURCES:
            return text

        # Prefix match: location.search.substring(0, 10) → location.search
        for prefix in SOURCE_PREFIXES:
            if text.startswith(prefix + '.') or text.startswith(prefix + '[') \
               or text.startswith(prefix + '('):
                return prefix

        ntype = self._node_type(node)

        # CallExpression: trace the first argument or the receiver
        if ntype == 'CallExpression':
            # Check if the callee IS a taint source (e.g., URLSearchParams.get())
            callee = self._get_callee_name(node)
            if callee:
                for prefix in SOURCE_PREFIXES:
                    if callee.startswith(prefix):
                        return prefix
                # .get(), .getItem() — propagators
                if callee.endswith('.get') or callee.endswith('.getItem'):
                    # Trace the receiver
                    callee_node = self._get_field(node, 'callee') \
                                  or self._get_field(node, 'function')
                    if callee_node:
                        obj = self._get_field(callee_node, 'object')
                        if obj:
                            return self._resolve_to_source(obj, depth + 1,
                                                           max_depth, visited)

            # Trace through first argument of propagator calls
            # e.g., JSON.parse(input) → trace input
            PROPAGATORS = {'JSON.parse', 'decodeURIComponent', 'decodeURI',
                           'atob', 'unescape', 'String', 'toString',
                           'trim', 'toLowerCase', 'toUpperCase',
                           'substring', 'slice', 'split', 'join',
                           'concat', 'replace', 'replaceAll'}
            if callee and any(callee.endswith(p) or callee == p for p in PROPAGATORS):
                args = self._get_call_arguments(node)
                if args:
                    return self._resolve_to_source(args[0], depth + 1,
                                                   max_depth, visited)

        # MemberExpression: check full text, object, and property
        if ntype == 'MemberExpression':
            # Full text might be a source
            if text and text in CANONICAL_SOURCES:
                return text
            # Check .value on form inputs
            prop = self._get_field(node, 'property')
            if prop:
                prop_text = self._get_text(prop)
                if prop_text and f'.{prop_text}' in CANONICAL_SOURCES:
                    return f'.{prop_text}'
            # Trace the object
            obj = self._get_field(node, 'object')
            if obj:
                return self._resolve_to_source(obj, depth + 1, max_depth, visited)

        # Identifier: look up in def map
        if ntype == 'Identifier' and text:
            defs = self._defs.get(text, [])
            if defs:
                # Find the most recent definition before this usage
                node_line = self._node_line(node)
                best = None
                for d in defs:
                    if d.line <= node_line:
                        if best is None or d.line > best.line:
                            best = d
                if best and best.value_node:
                    return self._resolve_to_source(best.value_node, depth + 1,
                                                   max_depth, visited)

        # BinaryExpression: trace both sides (string concatenation)
        if ntype == 'BinaryExpression':
            left = self._get_field(node, 'left')
            right = self._get_field(node, 'right')
            if left:
                source = self._resolve_to_source(left, depth + 1, max_depth, visited)
                if source:
                    return source
            if right:
                source = self._resolve_to_source(right, depth + 1, max_depth, visited)
                if source:
                    return source

        # TemplateLiteral: check expressions
        if ntype in ('TemplateLiteral', 'template_string'):
            try:
                for sub in self._parser.walk(node):
                    sub_type = self._node_type(sub)
                    if sub_type in ('TemplateSubstitution', 'template_substitution',
                                    'Identifier', 'MemberExpression', 'CallExpression'):
                        source = self._resolve_to_source(sub, depth + 1, max_depth, visited)
                        if source:
                            return source
            except Exception:
                pass

        # ConditionalExpression (ternary): check both branches
        if ntype in ('ConditionalExpression', 'ternary_expression'):
            consequent = self._get_field(node, 'consequent')
            alternate = self._get_field(node, 'alternate')
            if consequent:
                source = self._resolve_to_source(consequent, depth + 1, max_depth, visited)
                if source:
                    return source
            if alternate:
                source = self._resolve_to_source(alternate, depth + 1, max_depth, visited)
                if source:
                    return source

        # AwaitExpression: trace the inner expression
        if ntype == 'AwaitExpression':
            inner = self._get_field(node, 'argument')
            if inner:
                return self._resolve_to_source(inner, depth + 1, max_depth, visited)

        return None

    def _resolve_to_sanitizer(self, node: Any, depth: int = 0,
                               max_depth: int = 10) -> Optional[str]:
        """
        Trace if a node's value comes from a sanitizer call's return value.
        Returns the sanitizer name if found.
        """
        if depth > max_depth:
            return None

        ntype = self._node_type(node)

        # Direct: it's a sanitizer call
        if ntype == 'CallExpression':
            callee = self._get_callee_name(node)
            if callee and self._matches_any(callee, SANITIZER_CALLS):
                return callee

        # Identifier: check if assigned from sanitizer
        if ntype == 'Identifier':
            text = self._get_text(node)
            if text:
                defs = self._defs.get(text, [])
                node_line = self._node_line(node)
                for d in reversed(defs):
                    if d.line <= node_line and d.value_node:
                        result = self._resolve_to_sanitizer(d.value_node, depth + 1)
                        if result:
                            return result

        return None

    def _sanitizer_covers_sink(self, sanitizer: str, sink_type: str) -> bool:
        """Check if a sanitizer actually protects this sink type."""
        if not sink_type:
            return True  # unknown sink type → assume covered
        # Normalize sanitizer name
        san_lower = sanitizer.lower()
        for known_san, covered_sinks in SANITIZER_SINK_COVERAGE.items():
            if known_san.lower() in san_lower or san_lower in known_san.lower():
                return any(s in sink_type.lower() for s in covered_sinks)
        # Not in coverage map → assume it covers everything
        return True

    def _matches_any(self, name: str, name_set: Set[str]) -> bool:
        """Check if name matches any entry in the set (case-insensitive, suffix-aware)."""
        name_lower = name.lower()
        for s in name_set:
            s_lower = s.lower()
            if name_lower == s_lower or name_lower.endswith('.' + s_lower):
                return True
        return False

    def _file_has_server_imports(self) -> bool:
        """Check if the file imports server-side modules (cached)."""
        if hasattr(self, '_cached_server_imports'):
            return self._cached_server_imports

        SERVER_MODULES = {
            'http', 'https', 'express', 'koa', 'fastify', 'hapi',
            'net', 'child_process', 'fs', 'path', 'os',
            'next', 'nuxt', 'nest',
        }
        result = False
        try:
            for node in self._parser.walk(self._ast):
                ntype = self._node_type(node)
                if ntype == 'CallExpression':
                    callee = self._get_callee_name(node)
                    if callee == 'require':
                        args = self._get_call_arguments(node)
                        if args:
                            mod = self._get_text(args[0])
                            if mod and mod.strip('\'"') in SERVER_MODULES:
                                result = True
                                break
                elif ntype in ('ImportDeclaration', 'import_statement'):
                    source = self._get_field(node, 'source')
                    if source:
                        mod = self._get_text(source)
                        if mod and mod.strip('\'"') in SERVER_MODULES:
                            result = True
                            break
        except Exception:
            pass

        self._cached_server_imports = result
        return result

    # ── Variable definition lookup ──

    def get_definitions(self, var_name: str) -> List[DefEntry]:
        """Get all definitions of a variable."""
        return self._defs.get(var_name, [])

    def get_latest_definition_before(self, var_name: str,
                                     before_line: int) -> Optional[DefEntry]:
        """Get the most recent definition of a variable before a given line."""
        defs = self._defs.get(var_name, [])
        best = None
        for d in defs:
            if d.line <= before_line:
                if best is None or d.line > best.line:
                    best = d
        return best

    # ── Stats ──

    def stats(self) -> Dict[str, int]:
        """Get index statistics."""
        return {
            'parent_entries': len(self._parent_map),
            'scope_entries': len(self._scope_map),
            'def_entries': sum(len(v) for v in self._defs.values()),
            'unique_vars': len(self._defs),
            'call_lines': len(self._calls_by_line),
            'if_nodes': len(self._if_nodes),
        }
