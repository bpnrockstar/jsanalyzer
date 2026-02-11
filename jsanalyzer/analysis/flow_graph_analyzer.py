"""
Business Logic Flow Graph Analyzer
===================================

Visualizes application state transitions, API dependencies, and business flows.

This helps bug bounty hunters understand:
- How the application works (Login → 2FA → Dashboard)
- Critical business flows (Checkout, Payment, Registration)
- Privilege boundaries (guest → user → admin transitions)
- API call sequences and dependencies

Output:
- Mermaid diagram of state transitions
- JSON graph for programmatic analysis
- List of "risky" transitions (client-side only)

Implementation: Fully AST-based via ASTParser — no regex for detection.
"""

import logging
import re
from typing import List, Dict, Any, Set, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path
import json

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


@dataclass
class StateTransition:
    """Represents a state transition in the application."""
    from_state: str
    to_state: str
    action: str
    file_path: str
    line: int
    is_client_side: bool = True  # Assume client-side unless proven otherwise


@dataclass
class APICall:
    """Represents an API call."""
    method: str  # GET, POST, etc.
    endpoint: str
    file_path: str
    line: int
    context: str  # What business flow is this part of?


@dataclass
class FlowGraph:
    """Complete flow graph of the application."""
    states: Set[str] = field(default_factory=set)
    transitions: List[StateTransition] = field(default_factory=list)
    api_calls: List[APICall] = field(default_factory=list)
    
    def to_mermaid(self) -> str:
        """Generate Mermaid diagram."""
        lines = ["```mermaid", "stateDiagram-v2"]
        
        # Add transitions
        for trans in self.transitions:
            # Mark risky transitions with [!]
            marker = " [!]" if trans.is_client_side else ""
            lines.append(f"    {trans.from_state} --> {trans.to_state}: {trans.action}{marker}")
        
        lines.append("```")
        return "\n".join(lines)
    
    def to_json(self) -> str:
        """Generate JSON representation."""
        return json.dumps({
            "states": list(self.states),
            "transitions": [
                {
                    "from": t.from_state,
                    "to": t.to_state,
                    "action": t.action,
                    "file": t.file_path,
                    "line": t.line,
                    "client_side": t.is_client_side
                }
                for t in self.transitions
            ],
            "api_calls": [
                {
                    "method": a.method,
                    "endpoint": a.endpoint,
                    "file": a.file_path,
                    "line": a.line,
                    "context": a.context
                }
                for a in self.api_calls
            ]
        }, indent=2)
    
    def get_risky_transitions(self) -> List[StateTransition]:
        """Get transitions that are client-side only (risky)."""
        return [t for t in self.transitions if t.is_client_side]
    
    def save_mermaid(self, output_path: Path):
        """Save Mermaid diagram to file."""
        content = f"""# Business Logic Flow Graph

## State Transitions

{self.to_mermaid()}

## Risky Transitions (Client-Side Only)

The following state transitions are controlled entirely by client-side code and may be bypassable:

"""
        risky = self.get_risky_transitions()
        if risky:
            for trans in risky:
                content += f"- **{trans.from_state} → {trans.to_state}** via `{trans.action}` ({trans.file_path}:{trans.line})\n"
        else:
            content += "*No risky transitions detected.*\n"
        
        content += f"\n## API Calls\n\n"
        for api in self.api_calls:
            content += f"- **{api.method} {api.endpoint}** in {api.context} ({api.file_path}:{api.line})\n"
        
        output_path.write_text(content, encoding='utf-8')
        logger.info(f"Flow graph saved to {output_path}")


class FlowGraphAnalyzer:
    """
    Analyzes JavaScript code to build a business logic flow graph.

    Fully AST-based: walks the parse tree for CallExpression and
    AssignmentExpression nodes instead of relying on regex patterns.
    This correctly handles object-syntax calls like
    ``this.setState({ user: 'admin' })`` that regex would miss.
    """

    # Callee names that represent state transitions
    _STATE_SETTER_NAMES: frozenset = frozenset([
        'setState', 'setStatus', 'setStep', 'setPhase', 'setStage',
        'setMode', 'setView', 'setScreen', 'setCurrentStep',
        'setCurrentState', 'setCurrentStatus', 'goToStep',
        'transitionTo', 'changeState', 'updateState', 'dispatch',
        'useState',
    ])

    # Left-hand identifiers/members that represent state assignments
    _STATE_ASSIGN_NAMES: frozenset = frozenset([
        'state', 'currentState', 'appState', 'status', 'currentStatus',
        'step', 'currentStep', 'phase', 'stage', 'mode', 'view', 'screen',
    ])

    # Callee names / prefixes that represent API (HTTP) calls
    _API_CALLEE_NAMES: frozenset = frozenset([
        'fetch', 'axios', 'ajax', 'http', 'https',
        'superagent', 'got', 'request', 'ky', 'ofetch',
    ])

    # HTTP methods recognised from member-call syntax (axios.post, http.get)
    _HTTP_METHODS: frozenset = frozenset([
        'get', 'post', 'put', 'delete', 'patch', 'head', 'options',
    ])

    def __init__(self):
        self.parser = ASTParser()

    def analyze(self, parsed_files: List[Any]) -> FlowGraph:
        """
        Analyze multiple files to build a complete flow graph.

        Args:
            parsed_files: List of ParsedFile objects

        Returns:
            FlowGraph object
        """
        graph = FlowGraph()

        for parsed_file in parsed_files:
            if not parsed_file or not getattr(parsed_file, 'content', None):
                continue

            source = parsed_file.content
            file_path = getattr(parsed_file, 'file_path', 'unknown')
            ast = getattr(parsed_file, 'ast', None)
            if ast is None:
                ast = self.parser.parse(source, tolerant=True)

            if ast is None:
                # Safe Mode: AST failed — fall back to regex with explicit warning
                logger.warning(
                    f"[FlowGraph] AST parse failed for '{file_path}' — "
                    f"falling back to regex-based Safe Mode"
                )
                transitions = self._extract_transitions_regex_fallback(source, file_path)
                graph.transitions.extend(transitions)
                for trans in transitions:
                    graph.states.add(trans.from_state)
                    graph.states.add(trans.to_state)
                continue

            transitions = self._extract_transitions(ast, source, file_path)
            graph.transitions.extend(transitions)

            api_calls = self._extract_api_calls(ast, source, file_path)
            graph.api_calls.extend(api_calls)

            for trans in transitions:
                graph.states.add(trans.from_state)
                graph.states.add(trans.to_state)

        logger.info(
            f"Flow graph: {len(graph.states)} states, "
            f"{len(graph.transitions)} transitions, "
            f"{len(graph.api_calls)} API calls"
        )
        return graph

    # ------------------------------------------------------------------
    # State transitions (AST-based)
    # ------------------------------------------------------------------

    def _extract_transitions(self, ast: Any, source: str,
                             file_path: str) -> List[StateTransition]:
        """Walk the AST to find state-transition calls and assignments."""
        transitions: List[StateTransition] = []

        for node in self.parser.walk(ast):
            # --- 1) CallExpression: setState('active'), setStep(2), dispatch({type:'LOGIN'}) ---
            if node.type == 'CallExpression':
                callee_name = self.parser.get_callee_name(node) or ''
                # Match full name or last segment (e.g. this.setState → setState)
                short_name = callee_name.rsplit('.', 1)[-1] if '.' in callee_name else callee_name
                if short_name not in self._STATE_SETTER_NAMES:
                    continue

                # --- 1a) useState hook: const [state, setState] = useState('initial') ---
                if short_name == 'useState':
                    self._handle_use_state(node, file_path, transitions)
                    continue

                to_state = self._extract_to_state_from_call(node)
                if not to_state:
                    continue

                from_state = self._infer_from_state_ast(node, source)
                action = callee_name or short_name

                transitions.append(StateTransition(
                    from_state=from_state,
                    to_state=to_state,
                    action=action,
                    file_path=file_path,
                    line=node.line,
                    is_client_side=True,
                ))

            # --- 2) AssignmentExpression: state = 'active', this.status = 'done' ---
            elif node.type == 'AssignmentExpression':
                left = node.child_by_field_name('left')
                if left is None:
                    continue

                left_text = (left.text or '').strip()
                # Normalise this.state / self.state → state
                bare_name = left_text.rsplit('.', 1)[-1] if '.' in left_text else left_text
                if bare_name not in self._STATE_ASSIGN_NAMES:
                    continue

                right = node.child_by_field_name('right')
                if right is None:
                    continue

                to_state = self._resolve_value_text(right)
                if not to_state:
                    continue

                from_state = self._infer_from_state_ast(node, source)

                transitions.append(StateTransition(
                    from_state=from_state,
                    to_state=to_state,
                    action=f"{left_text} = {to_state}",
                    file_path=file_path,
                    line=node.line,
                    is_client_side=True,
                ))

        return transitions

    def _handle_use_state(self, call_node: ASTNode, file_path: str,
                          transitions: List[StateTransition]) -> None:
        """
        Handle React useState hook: ``const [state, setState] = useState('initial')``.

        Extracts the initial state from the first argument and infers a
        setter name from the array-destructuring pattern on the left-hand side.
        This creates a transition ``initial_state → <dynamic>`` to capture
        the hook's default value in the flow graph.
        """
        # Extract initial state from first argument
        initial_state = self._extract_to_state_from_call(call_node)
        if not initial_state:
            initial_state = "default"

        # Walk up to VariableDeclarator to get the destructured name
        setter_name = "setState"
        parent = call_node.parent
        if parent and parent.type in ('VariableDeclarator', 'variable_declarator'):
            # Left side should be array pattern: [state, setState]
            name_node = parent.child_by_field_name('name')
            if name_node and name_node.type in ('ArrayPattern', 'array_pattern'):
                idents = [
                    c for c in (name_node.children or [])
                    if c.type in ('Identifier', 'identifier')
                ]
                if len(idents) >= 2:
                    setter_name = idents[1].text or "setState"
                elif len(idents) == 1:
                    setter_name = idents[0].text or "setState"

        transitions.append(StateTransition(
            from_state="init",
            to_state=initial_state,
            action=f"useState({initial_state})",
            file_path=file_path,
            line=call_node.line,
            is_client_side=True,
        ))

    def _extract_to_state_from_call(self, call_node: ASTNode) -> Optional[str]:
        """
        Extract the destination state from a state-setter call.

        Handles:
        - setState('active')            → 'active'
        - setState({ status: 'done' })  → 'status:done'
        - setStep(2)                    → '2'
        - dispatch({ type: 'LOGIN' })   → 'LOGIN'
        """
        args = call_node.child_by_field_name('arguments')
        if args is None:
            # Tree-sitter: arguments is a named child, try children directly
            for child in (call_node.children or []):
                if child.type == 'arguments':
                    args = child
                    break
        if args is None:
            return None

        # Get the first argument
        first_arg = None
        for child in (args.children or []):
            # Skip punctuation tokens like ( , )
            if child.type not in ('(', ')', ',', 'comment'):
                first_arg = child
                break

        if first_arg is None:
            return None

        # String literal → direct value
        if first_arg.type in ('string', 'template_string', 'String', 'Literal'):
            return self._strip_quotes(first_arg.text or '')

        # Number → stringified
        if first_arg.type in ('number', 'Number'):
            return first_arg.text or ''

        # Object expression → extract key:value pairs for state description
        if first_arg.type in ('ObjectExpression', 'object'):
            return self._summarise_object(first_arg)

        # Arrow / callback with single state set inside → recurse
        if first_arg.type in ('ArrowFunctionExpression', 'arrow_function'):
            # prevState => ({ status: 'done' })
            for inner in self.parser.walk(first_arg.node):
                if inner.type in ('ObjectExpression', 'object'):
                    summary = self._summarise_object(
                        ASTNode(inner, _source_code=first_arg._source_code)
                        if not isinstance(inner, ASTNode)
                        else inner
                    )
                    if summary:
                        return summary

        # Identifier → use variable name as-is (best-effort)
        if first_arg.type in ('Identifier', 'identifier'):
            return first_arg.text or None

        return None

    def _summarise_object(self, obj_node: ASTNode) -> Optional[str]:
        """Summarise an object literal like { status: 'done', step: 2 }."""
        parts: List[str] = []
        for child in (obj_node.children or []):
            if child.type in ('Property', 'property', 'pair',
                              'shorthand_property_identifier'):
                key = child.child_by_field_name('key')
                value = child.child_by_field_name('value')
                k = (key.text if key else '') or ''
                v = self._strip_quotes(value.text or '') if value else ''
                if k and v:
                    parts.append(f"{k}:{v}")
                elif k:
                    parts.append(k)
        return ', '.join(parts) if parts else None

    def _resolve_value_text(self, node: ASTNode) -> Optional[str]:
        """Get a human-readable value from an AST node (string, number, identifier)."""
        if node.type in ('string', 'template_string', 'String', 'Literal'):
            return self._strip_quotes(node.text or '')
        if node.type in ('number', 'Number'):
            return node.text or ''
        if node.type in ('Identifier', 'identifier'):
            return node.text or ''
        if node.type in ('ObjectExpression', 'object'):
            return self._summarise_object(node)
        # Fallback: first 40 chars of raw text
        raw = (node.text or '')[:40]
        return raw if raw else None

    # ------------------------------------------------------------------
    # From-state inference (AST-based)
    # ------------------------------------------------------------------

    def _infer_from_state_ast(self, node: ASTNode, source: str) -> str:
        """
        Walk UP the AST to find the nearest enclosing IfStatement/SwitchCase
        whose condition checks a state variable — that gives the from_state.
        """
        current = node.parent
        while current is not None:
            if current.type == 'IfStatement':
                cond = current.child_by_field_name('condition')
                if cond:
                    state_val = self._extract_state_comparison(cond)
                    if state_val:
                        return state_val

            elif current.type in ('SwitchCase', 'switch_case'):
                # case 'logged_in':  → from_state = 'logged_in'
                test = current.child_by_field_name('test')
                if test is None:
                    # tree-sitter: first meaningful child
                    for child in (current.children or []):
                        if child.type not in ('case', ':', 'comment'):
                            test = child
                            break
                if test:
                    val = self._strip_quotes(test.text or '')
                    if val:
                        return val

            current = current.parent

        return "unknown"

    def _extract_state_comparison(self, cond_node: ASTNode) -> Optional[str]:
        """
        From a condition like ``state === 'active'``, extract ``'active'``.
        Works on BinaryExpression with === / == / !== operators.
        """
        if cond_node.type not in ('BinaryExpression', 'binary_expression'):
            # Might be a wrapper — check children
            for child in (cond_node.children or []):
                if child.type in ('BinaryExpression', 'binary_expression'):
                    result = self._extract_state_comparison(child)
                    if result:
                        return result
            return None

        left = cond_node.child_by_field_name('left')
        right = cond_node.child_by_field_name('right')
        if left is None or right is None:
            return None

        left_text = (left.text or '').strip()
        right_text = (right.text or '').strip()

        # Normalise member expressions like this.state → state
        left_bare = left_text.rsplit('.', 1)[-1] if '.' in left_text else left_text
        right_bare = right_text.rsplit('.', 1)[-1] if '.' in right_text else right_text

        if left_bare in self._STATE_ASSIGN_NAMES:
            return self._strip_quotes(right_text)
        if right_bare in self._STATE_ASSIGN_NAMES:
            return self._strip_quotes(left_text)

        return None

    # ------------------------------------------------------------------
    # API call extraction (AST-based)
    # ------------------------------------------------------------------

    def _extract_api_calls(self, ast: Any, source: str,
                           file_path: str) -> List[APICall]:
        """Walk the AST to find fetch/axios/ajax/http calls."""
        api_calls: List[APICall] = []

        for node in self.parser.walk(ast):
            if node.type != 'CallExpression':
                continue

            callee_name = self.parser.get_callee_name(node) or ''
            if not callee_name:
                continue

            method, endpoint = self._parse_api_call(node, callee_name)
            if endpoint is None:
                continue

            context = self._infer_context_ast(node)

            api_calls.append(APICall(
                method=method,
                endpoint=endpoint,
                file_path=file_path,
                line=node.line,
                context=context,
            ))

        return api_calls

    def _parse_api_call(self, call_node: ASTNode,
                        callee_name: str) -> Tuple[str, Optional[str]]:
        """
        Parse a CallExpression into (HTTP_METHOD, endpoint_string).

        Handles:
        - fetch('/api/users')              → ('GET', '/api/users')
        - fetch('/api/x', { method: 'POST' }) → ('POST', '/api/x')
        - axios.post('/api/x')             → ('POST', '/api/x')
        - http.get('/api/x')               → ('GET', '/api/x')
        - $.ajax({ url: '/api/x', method: 'POST' }) → ('POST', '/api/x')
        """
        parts = callee_name.split('.')
        last_part = parts[-1] if parts else callee_name
        base_part = parts[0] if parts else callee_name

        # ---- 1) axios.post('/url') / http.get('/url') style ----
        if last_part.lower() in self._HTTP_METHODS and base_part.lower() in self._API_CALLEE_NAMES:
            method = last_part.upper()
            endpoint = self._get_first_string_arg(call_node)
            return (method, endpoint)

        # ---- 2) fetch('/url') / fetch('/url', { method: 'POST' }) ----
        if last_part.lower() in self._API_CALLEE_NAMES:
            endpoint = self._get_first_string_arg(call_node)
            if endpoint is None:
                return ('GET', None)
            method = self._extract_method_from_options(call_node) or 'GET'
            return (method, endpoint)

        # ---- 3) $.ajax({ url: '/api', method: 'POST' }) ----
        if last_part.lower() == 'ajax':
            return self._parse_ajax_options(call_node)

        return ('GET', None)

    def _get_first_string_arg(self, call_node: ASTNode) -> Optional[str]:
        """Get the first string-literal argument of a CallExpression."""
        args = call_node.child_by_field_name('arguments')
        if args is None:
            for child in (call_node.children or []):
                if child.type == 'arguments':
                    args = child
                    break
        if args is None:
            return None

        for child in (args.children or []):
            if child.type in ('string', 'template_string', 'String', 'Literal'):
                return self._strip_quotes(child.text or '')
        return None

    def _extract_method_from_options(self, call_node: ASTNode) -> Optional[str]:
        """
        From fetch('/url', { method: 'POST' }), extract 'POST' from the
        second argument (options object).
        """
        args = call_node.child_by_field_name('arguments')
        if args is None:
            for child in (call_node.children or []):
                if child.type == 'arguments':
                    args = child
                    break
        if args is None:
            return None

        # Find second non-punctuation child (the options object)
        arg_count = 0
        for child in (args.children or []):
            if child.type in ('(', ')', ',', 'comment'):
                continue
            arg_count += 1
            if arg_count == 2 and child.type in ('ObjectExpression', 'object'):
                return self._find_property_value(child, 'method')
        return None

    def _parse_ajax_options(self, call_node: ASTNode) -> Tuple[str, Optional[str]]:
        """Parse $.ajax({ url: '/api', method: 'POST' })."""
        args = call_node.child_by_field_name('arguments')
        if args is None:
            for child in (call_node.children or []):
                if child.type == 'arguments':
                    args = child
                    break
        if args is None:
            return ('GET', None)

        for child in (args.children or []):
            if child.type in ('ObjectExpression', 'object'):
                url = self._find_property_value(child, 'url')
                method = (self._find_property_value(child, 'method') or
                          self._find_property_value(child, 'type') or 'GET')
                return (method.upper(), url)

        return ('GET', None)

    def _find_property_value(self, obj_node: ASTNode, key_name: str) -> Optional[str]:
        """Find the string value of a property in an object literal by key name."""
        for child in (obj_node.children or []):
            if child.type in ('Property', 'property', 'pair'):
                key = child.child_by_field_name('key')
                if key and (key.text or '').strip().strip('"\'') == key_name:
                    value = child.child_by_field_name('value')
                    if value:
                        return self._strip_quotes(value.text or '')
        return None

    # ------------------------------------------------------------------
    # Context inference (AST-based)
    # ------------------------------------------------------------------

    def _infer_context_ast(self, node: ASTNode) -> str:
        """
        Walk UP the AST to find the enclosing function name.
        This gives the business context (e.g. 'handleCheckout').
        """
        current = node.parent
        while current is not None:
            if current.type in ('FunctionDeclaration', 'function_declaration'):
                name = current.child_by_field_name('name')
                if name and name.text:
                    return name.text

            elif current.type == 'MethodDefinition':
                key = current.child_by_field_name('name') or current.child_by_field_name('key')
                if key and key.text:
                    return key.text

            elif current.type in ('VariableDeclarator', 'variable_declarator'):
                # const handleLogin = async () => { ... }
                name = current.child_by_field_name('name')
                if name and name.text:
                    return name.text

            current = current.parent

        return "unknown"

    # ------------------------------------------------------------------
    # Utilities
    # ------------------------------------------------------------------

    @staticmethod
    def _strip_quotes(text: str) -> str:
        """Remove surrounding quotes / backticks from a string."""
        text = text.strip()
        if len(text) >= 2 and text[0] in ('"', "'", '`') and text[-1] == text[0]:
            return text[1:-1]
        return text

    # ------------------------------------------------------------------
    # Regex-based Safe Mode fallback (only when AST parse fails)
    # ------------------------------------------------------------------

    # Pre-compiled patterns — used ONLY when AST is unavailable.
    _SAFE_MODE_PATTERNS: List[Tuple[re.Pattern, str]] = [
        # setState('value') / setState("value")
        (re.compile(
            r"""(?:this\.)?setState\(\s*['"]([^'"]+)['"]\s*\)""",
        ), 'setState'),
        # setState({ key: 'value' })
        (re.compile(
            r"""(?:this\.)?setState\(\s*\{([^}]+)\}\s*\)""",
        ), 'setState'),
        # dispatch({ type: 'ACTION' })
        (re.compile(
            r"""dispatch\(\s*\{\s*type:\s*['"]([^'"]+)['"]\s*""",
        ), 'dispatch'),
        # useState('value')
        (re.compile(
            r"""useState\(\s*['"]([^'"]+)['"]\s*\)""",
        ), 'useState'),
        # state = 'value' / this.state = 'value'
        (re.compile(
            r"""(?:this\.)?(?:state|status|step|phase|stage|mode)\s*=\s*['"]([^'"]+)['"]""",
        ), 'assign'),
    ]

    def _extract_transitions_regex_fallback(
        self, source: str, file_path: str,
    ) -> List[StateTransition]:
        """
        Regex-based 'Safe Mode' for state transition extraction.

        This is ONLY invoked when AST parsing fails for a file. It uses
        pre-compiled regex patterns to catch the most common state-setter
        calls. Results are lower fidelity than AST traversal but ensure
        no data is silently lost.

        Args:
            source: Raw JavaScript source code.
            file_path: File path for reporting.

        Returns:
            List of StateTransition objects extracted via regex.
        """
        transitions: List[StateTransition] = []
        lines = source.split('\n')

        for line_idx, line_text in enumerate(lines, start=1):
            for pattern, action_label in self._SAFE_MODE_PATTERNS:
                for match in pattern.finditer(line_text):
                    raw_value = match.group(1).strip()
                    if not raw_value:
                        continue
                    # For object-style matches, summarize key:value pairs
                    if '{' in line_text and action_label in ('setState',):
                        to_state = self._summarise_regex_object(raw_value)
                    else:
                        to_state = raw_value
                    transitions.append(StateTransition(
                        from_state="unknown",
                        to_state=to_state,
                        action=f"{action_label}(regex-fallback)",
                        file_path=file_path,
                        line=line_idx,
                        is_client_side=True,
                    ))
        return transitions

    @staticmethod
    def _summarise_regex_object(raw: str) -> str:
        """Best-effort key:value extraction from a regex-captured object body."""
        pairs: List[str] = []
        for part in raw.split(','):
            part = part.strip()
            if ':' in part:
                k, v = part.split(':', 1)
                pairs.append(f"{k.strip()}:{v.strip().strip(chr(34)).strip(chr(39))}")
        return ', '.join(pairs) if pairs else raw


def analyze_flow_graph(parsed_files: List[Any]) -> FlowGraph:
    """Convenience function to analyze flow graph."""
    analyzer = FlowGraphAnalyzer()
    return analyzer.analyze(parsed_files)
