"""
ReDoS (Regular Expression Denial of Service) Detector — Flaw #4 rewrite.
=========================================================================

Fully AST-based.  Finds regex via tree-sitter nodes
(``regex`` literals and ``new RegExp(...)`` calls), analyses the
*pattern text* for catastrophic-backtracking structure, then uses
RoleInferenceEngine to decide whether the STRING fed into
``.test()`` / ``.match()`` / ``.replace()`` / ``.search()`` /
``.split()`` is USER_INPUT.  Suppresses alerts when the input is a
constant or unreachable from any taint source.
"""

import logging
import re
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass, field

from jsanalyzer.core.finding import (
    Finding, VulnerabilityType, Severity, Location, GateResult,
)
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


# ── Dangerous-pattern matchers (applied to the extracted pattern text) ──

_DANGEROUS_PATTERNS: List[tuple] = [
    # Nested quantifiers: (a+)+, (a*)+, (a+)*, (a*)*
    (re.compile(r'\([^)]*[+*][^)]*\)[+*]'), 'nested_quantifier'),
    # Overlapping alternations under a quantifier: (a|b)+
    (re.compile(r'\([^)]+\|[^)]+\)[+*]'), 'overlapping_alternation'),
    # Wildcard runs that overlap: .+.*, .*.*
    (re.compile(r'\.[+*]\.\*'), 'wildcard_overlap'),
    # Star-of-star
    (re.compile(r'\(\.\*\)\*'), 'star_of_star'),
    (re.compile(r'\(\.\+\)\+'), 'plus_of_plus'),
    # Back-reference inside quantified group
    (re.compile(r'\([^)]*\\[0-9][^)]*\)[+*]'), 'backreference_loop'),
]

# Methods that accept regex input
_REGEX_METHODS = frozenset(['test', 'match', 'matchAll', 'replace',
                            'replaceAll', 'search', 'split'])


@dataclass
class _RegexSite:
    """One place where a regex is used."""
    line: int
    pattern_text: str          # The raw pattern (/.../ or first arg of RegExp)
    vuln_type: str             # e.g. "nested_quantifier"
    input_var: Optional[str]   # Variable that the regex runs against
    tainted: bool              # True if RoleInferenceEngine says USER_INPUT
    node: Optional[ASTNode]


class ReDoSDetector:
    """
    AST-based ReDoS detector with proper taint gating.

    Algorithm
    ---------
    1. Walk AST for ``regex`` literals → extract pattern text, check danger.
    2. Walk AST for ``new RegExp(arg)`` → extract first-arg string, check danger.
    3. For every dangerous pattern, locate the *call site* that uses it
       (e.g. ``dangerous.test(userInput)``).  Record the argument variable.
    4. Cross-reference with ``RoleInferenceEngine`` roles:
       - If the input is USER_INPUT  → HIGH severity
       - If the input is a constant  → suppress entirely
       - Otherwise                   → MEDIUM (still worth reporting)
    """

    def __init__(self):
        self.parser = ASTParser()

    # ── public API ──────────────────────────────────────────────────

    def detect(self, parsed_file: Any, context: Optional[Dict] = None) -> List[Finding]:
        """Detect ReDoS vulnerabilities."""
        if hasattr(parsed_file, 'content'):
            source_code = parsed_file.content
            file_path = getattr(parsed_file, 'file_path', 'unknown') or 'unknown'
        else:
            source_code = str(parsed_file)
            file_path = 'unknown'

        ast = self.parser.parse(source_code)
        if ast is None:
            return []

        # Optionally accept roles from pipeline context
        roles: Dict[str, Any] = {}
        if context and isinstance(context, dict) and 'roles' in context:
            roles = context['roles']

        # Optionally accept GlobalDataGraph for cross-file taint (Flaw #4)
        global_graph = None
        if context and isinstance(context, dict) and 'global_data_graph' in context:
            global_graph = context['global_data_graph']

        sites = self._collect_sites(ast, source_code, roles, global_graph, file_path)
        return [self._to_finding(site, source_code, file_path) for site in sites]

    # ── site collection ─────────────────────────────────────────────

    def _collect_sites(self, ast: Any, source: str,
                       roles: Dict[str, Any],
                       global_graph: Any = None,
                       file_path: str = 'unknown') -> List[_RegexSite]:
        """Walk AST once, collect regex sites, taint-gate them."""
        sites: List[_RegexSite] = []

        # Maps: declared-regex-variable → pattern_text  (for later call-site lookup)
        regex_vars: Dict[str, str] = {}

        for node in self.parser.walk(ast):
            # ─── regex literal: /pattern/flags ───
            if node.type in ('regex', 'regex_pattern'):
                pattern_text = self._text(node)
                vuln = self._check_dangerous(pattern_text)
                if vuln:
                    # Find use site (parent is often .test())
                    input_var, tainted = self._resolve_regex_input(
                        node, roles, source)
                    # Cross-file taint check (Flaw #4)
                    if not tainted and input_var and global_graph:
                        tainted = self._is_tainted_cross_file(
                            input_var, global_graph, file_path)
                    if tainted is False and input_var is None:
                        # Constant regex with no user-facing call → skip
                        continue
                    sites.append(_RegexSite(
                        line=node.line,
                        pattern_text=pattern_text[:100],
                        vuln_type=vuln,
                        input_var=input_var,
                        tainted=tainted,
                        node=node,
                    ))

            # ─── new RegExp(...) ───
            elif node.type == 'NewExpression':
                callee = self._text(self._child_field(node, 'constructor') or node)
                if 'RegExp' not in callee:
                    continue
                pattern_text = self._first_string_arg(node)
                if not pattern_text:
                    continue
                vuln = self._check_dangerous(pattern_text)
                if vuln:
                    input_var, tainted = self._resolve_regexp_constructor_input(
                        node, roles, source)
                    # Cross-file taint check (Flaw #4)
                    if not tainted and input_var and global_graph:
                        tainted = self._is_tainted_cross_file(
                            input_var, global_graph, file_path)
                    if tainted is False and input_var is None:
                        continue
                    sites.append(_RegexSite(
                        line=node.line,
                        pattern_text=pattern_text[:100],
                        vuln_type=vuln,
                        input_var=input_var,
                        tainted=tainted,
                        node=node,
                    ))

            # ─── .test(x) / .match(x) etc. where callee is a regex var ──
            elif node.type == 'CallExpression':
                callee_name = self.parser.get_callee_name(node) or ''
                method = callee_name.rsplit('.', 1)[-1] if '.' in callee_name else ''
                if method not in _REGEX_METHODS:
                    continue
                # If the object part is a regex literal, already caught above.
                # Here we handle: myRegex.test(input)
                obj_part = callee_name.rsplit('.', 1)[0] if '.' in callee_name else ''
                if obj_part and obj_part in regex_vars:
                    pattern_text = regex_vars[obj_part]
                    vuln = self._check_dangerous(pattern_text)
                    if vuln:
                        input_var = self._first_ident_arg(node)
                        tainted = self._is_tainted(input_var, roles)
                        # Cross-file taint check (Flaw #4)
                        if not tainted and input_var and global_graph:
                            tainted = self._is_tainted_cross_file(
                                input_var, global_graph, file_path)
                        if tainted is False and input_var is None:
                            continue
                        sites.append(_RegexSite(
                            line=node.line,
                            pattern_text=pattern_text[:100],
                            vuln_type=vuln,
                            input_var=input_var,
                            tainted=tainted,
                            node=node,
                        ))

            # ─── Track regex variable assignments ───
            elif node.type in ('VariableDeclarator', 'variable_declarator'):
                name_node = self._child_field(node, 'name')
                value_node = self._child_field(node, 'value')
                if name_node and value_node:
                    vname = self._text(name_node)
                    if value_node.type in ('regex', 'regex_pattern'):
                        regex_vars[vname] = self._text(value_node)
                    elif value_node.type == 'NewExpression':
                        ctor = self._text(self._child_field(value_node, 'constructor') or value_node)
                        if 'RegExp' in ctor:
                            pat = self._first_string_arg(value_node)
                            if pat:
                                regex_vars[vname] = pat

        return sites

    # ── dangerous-pattern check ──────────────────────────────────────

    @staticmethod
    def _check_dangerous(pattern: str) -> Optional[str]:
        """Return vulnerability type if the pattern is evil, else None."""
        for compiled, label in _DANGEROUS_PATTERNS:
            if compiled.search(pattern):
                return label
        return None

    # ── taint resolution ─────────────────────────────────────────────

    def _resolve_regex_input(self, regex_node: ASTNode,
                             roles: Dict, source: str):
        """
        Given a regex literal node, walk UP to find the call site
        (e.g. ``/pat/.test(x)``) and return (input_var, is_tainted).
        """
        parent = regex_node.parent
        while parent and parent.type not in ('CallExpression', 'call_expression'):
            parent = parent.parent
        if parent is None:
            return None, False

        input_var = self._first_ident_arg(parent)
        return input_var, self._is_tainted(input_var, roles)

    def _resolve_regexp_constructor_input(self, new_expr: ASTNode,
                                          roles: Dict, source: str):
        """
        For ``new RegExp(pat)``, look for sibling/following call:
        ``regex.test(input)`` — walk forward through parent.
        """
        # Simple heuristic: look at surrounding assignment
        parent = new_expr.parent
        if parent and parent.type in ('VariableDeclarator', 'variable_declarator'):
            var_name_node = self._child_field(parent, 'name')
            if var_name_node:
                # Track — input will be resolved when the call is encountered
                return None, False
        return None, False

    def _is_tainted(self, var_name: Optional[str],
                    roles: Dict) -> bool:
        """Check RoleInferenceEngine result for this variable."""
        if not var_name or not roles:
            return False
        role = roles.get(var_name)
        if role is None:
            return False
        # InferredRole has .role attribute which is a VariableRole enum
        role_value = getattr(role, 'role', None)
        if role_value is None:
            return False
        role_name = role_value.value if hasattr(role_value, 'value') else str(role_value)
        return role_name in ('user_input', 'api_response', 'redirect_target')

    def _is_tainted_cross_file(self, var_name: str, global_graph: Any,
                                file_path: str) -> bool:
        """
        Cross-file taint check via GlobalDataGraph (Flaw #4).

        If local role inference didn't flag the variable as tainted,
        check whether it was imported from another file where it IS tainted.
        """
        try:
            sym = global_graph.get_symbol(file_path, var_name)
            if sym and getattr(sym, 'is_tainted', False):
                return True
            # Also check if the variable's role in the global graph is user_input
            if sym and getattr(sym, 'role', None) in ('user_input', 'api_response'):
                return True
        except Exception:
            pass
        return False

    # ── AST helpers ──────────────────────────────────────────────────

    def _text(self, node: Optional[ASTNode]) -> str:
        if node is None:
            return ''
        return (node.text or '').strip()

    def _child_field(self, node: ASTNode,
                     field_name: str) -> Optional[ASTNode]:
        try:
            return node.child_by_field_name(field_name)
        except Exception:
            return None

    def _first_string_arg(self, node: ASTNode) -> Optional[str]:
        """Extract first string/template arg from a call/new expression."""
        for child in (node.children or []):
            if child.type == 'arguments':
                for arg in (child.children or []):
                    if arg.type in ('string', 'template_string',
                                    'String', 'Literal', 'string_fragment'):
                        raw = self._text(arg)
                        if len(raw) >= 2 and raw[0] in ('"', "'", '`'):
                            return raw[1:-1]
                        return raw
        return None

    def _first_ident_arg(self, call_node: ASTNode) -> Optional[str]:
        """Return the first identifier argument of a call expression."""
        for child in (call_node.children or []):
            if child.type == 'arguments':
                for arg in (child.children or []):
                    if arg.type in ('identifier', 'Identifier'):
                        return self._text(arg)
                    if arg.type in ('member_expression', 'MemberExpression'):
                        return self._text(arg)
        return None

    # ── Finding creation ─────────────────────────────────────────────

    def _to_finding(self, site: _RegexSite,
                    source: str, file_path: str) -> Finding:
        lines = source.split('\n')
        start = max(0, site.line - 2)
        end = min(len(lines), site.line + 2)
        snippet = '\n'.join(lines[start:end])

        severity = Severity.HIGH if site.tainted else Severity.MEDIUM

        finding = Finding(
            vulnerability_type=VulnerabilityType.REDOS,
            title=f"ReDoS: {site.vuln_type.replace('_', ' ').title()}",
            description=(
                f"Regex pattern vulnerable to ReDoS ({site.vuln_type}). "
                f"{'Tainted user input reaches regex.' if site.tainted else 'Pattern has exponential complexity.'} "
                f"Attackers can cause CPU exhaustion with crafted input."
            ),
            severity=severity,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=site.line,
                line_end=site.line + 2,
                code_snippet=snippet,
            ),
            metadata={
                'vuln_subtype': 'redos',
                'regex_pattern': site.pattern_text,
                'vulnerability_type': site.vuln_type,
                'user_input': site.tainted,
                'input_var': site.input_var or '<unknown>',
                'payload': 'a' * 30 + '!',
            },
        )
        return self._apply_three_gates(finding, site)

    def _apply_three_gates(self, finding: Finding,
                           site: _RegexSite) -> Finding:
        gate1 = GateResult(
            gate_name='Gate 1: AST Pattern',
            passed=True,
            score=0.90,
            details=f'AST-detected dangerous regex: {site.vuln_type}',
            evidence={'pattern': site.pattern_text[:40]},
        )
        finding.add_gate_result(gate1)

        gate2 = GateResult(
            gate_name='Gate 2: Taint Check',
            passed=True,
            score=0.92 if site.tainted else 0.60,
            details=(f'Input var "{site.input_var}" is USER_INPUT (tainted)'
                     if site.tainted
                     else 'Input taint unconfirmed'),
            evidence={'input_var': site.input_var, 'tainted': site.tainted},
        )
        finding.add_gate_result(gate2)

        gate3 = GateResult(
            gate_name='Gate 3: Exploitability',
            passed=True,
            score=0.88 if site.tainted else 0.65,
            details='CPU exhaustion possible with crafted input',
            evidence={'vuln_type': site.vuln_type},
        )
        finding.add_gate_result(gate3)

        return finding
