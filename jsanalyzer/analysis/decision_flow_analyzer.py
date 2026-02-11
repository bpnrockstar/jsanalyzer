"""
Decision Flow Analyzer — Flaws #2, #7
======================================

Scans every IfStatement, SwitchCase, and ConditionalExpression.
For each, extracts ALL controlling identifiers (not just the first),
cross-references with RoleInferenceEngine, and produces structured
BusinessLogicFact objects instead of direct findings.

Stops doing: if "discount" in code: flag()
Instead does: walk AST → find decision → resolve controlling vars →
              check roles → produce fact with evidence.
"""

import logging
from enum import Enum
from typing import List, Dict, Set, Any, Optional
from dataclasses import dataclass, field

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.role_inference_engine import (
    RoleInferenceEngine, InferredRole, VariableRole, OwnerType,
)

logger = logging.getLogger(__name__)


# =====================================================================
# Data structures
# =====================================================================

class FactType(Enum):
    """Types of facts produced by the analyzer."""
    DECISION_CONTROLLED_BY_USER_INPUT = "decision_controlled_by_user_input"
    DECISION_CONTROLLED_BY_PRIVILEGE_FLAG = "decision_controlled_by_privilege_flag"
    DECISION_CONTROLLED_BY_STATE_FLAG = "decision_controlled_by_state_flag"
    DECISION_CONTROLLED_BY_PAYMENT_DATA = "decision_controlled_by_payment_data"
    DECISION_CONTROLLED_BY_AUTH_DECISION = "decision_controlled_by_auth_decision"
    DECISION_CLIENT_ONLY = "decision_client_only"
    DECISION_SERVER_BACKED = "decision_server_backed"
    NEUTRAL = "neutral"


class TrustBoundary(Enum):
    """Where a decision is enforced."""
    CLIENT_ONLY = "client_only"
    SERVER_VERIFIED = "server_verified"
    AMBIGUOUS = "ambiguous"


@dataclass
class ControllingVariable:
    """A single variable that influences a decision."""
    name: str
    role: VariableRole
    owner: OwnerType
    confidence: float
    evidence: str


@dataclass
class BusinessLogicFact:
    """
    A structured fact about a security-relevant decision.
    NOT a finding — the reasoning engine combines facts to produce findings.
    """
    fact_type: FactType
    line: int
    file_path: str
    condition_text: str
    controlling_variables: List[ControllingVariable]
    trust_boundary: TrustBoundary
    guarded_action: str                     # What the branch DOES
    guarded_action_type: str                # 'api_call' | 'redirect' | 'state_mutation' | 'dom_write' | 'other'
    confidence: float
    evidence: str
    code_snippet: str = ""


# Server-call indicators for trust boundary detection
_SERVER_CALL_INDICATORS = frozenset([
    'fetch', 'axios', 'ajax', 'XMLHttpRequest', 'http.get', 'http.post',
    'http.request', 'https.get', 'https.request', 'superagent', 'got',
    'request', 'ky', 'ofetch',
])

# Risky roles that trigger fact generation
_RISKY_ROLES = frozenset([
    VariableRole.USER_INPUT,
    VariableRole.PRIVILEGE_FLAG,
    VariableRole.STATE_FLAG,
    VariableRole.PAYMENT_DATA,
    VariableRole.AUTH_DECISION,
    VariableRole.DERIVED_DATA,    # Derived from user input is still risky
])

# Map role → fact type
_ROLE_TO_FACT: Dict[VariableRole, FactType] = {
    VariableRole.USER_INPUT: FactType.DECISION_CONTROLLED_BY_USER_INPUT,
    VariableRole.DERIVED_DATA: FactType.DECISION_CONTROLLED_BY_USER_INPUT,
    VariableRole.PRIVILEGE_FLAG: FactType.DECISION_CONTROLLED_BY_PRIVILEGE_FLAG,
    VariableRole.STATE_FLAG: FactType.DECISION_CONTROLLED_BY_STATE_FLAG,
    VariableRole.PAYMENT_DATA: FactType.DECISION_CONTROLLED_BY_PAYMENT_DATA,
    VariableRole.AUTH_DECISION: FactType.DECISION_CONTROLLED_BY_AUTH_DECISION,
}

# Action categories
_ACTION_API_CALLS = frozenset([
    'fetch', 'axios', 'ajax', 'XMLHttpRequest', 'http', 'https',
])
_ACTION_REDIRECTS = frozenset([
    'location.href', 'location.assign', 'location.replace',
    'window.open', 'navigate', 'redirect',
])
_ACTION_STATE_MUTATIONS = frozenset([
    'setState', 'setRole', 'setAdmin', 'setPermission',
    'setStatus', 'setStep', 'dispatch',
])
_ACTION_DOM_WRITES = frozenset([
    'innerHTML', 'outerHTML', 'document.write', 'insertAdjacentHTML',
    'dangerouslySetInnerHTML',
])

# Third-party analytics/tracking sinks (PATCH #3)
_THIRD_PARTY_SINKS = frozenset([
    'analytics.track', 'gtag', 'fbq', 'segment.track', 'mixpanel.track',
    'amplitude.track', '_gaq.push', 'dataLayer.push', 'ga.send',
    'heap.track', 'intercom', 'hotjar', 'fullstory', 'logrocket',
    'sentry.captureEvent', 'bugsnag.notify', 'trackEvent'
])

# Payment-specific sinks (high risk when combined with PAYMENT_DATA)
_PAYMENT_SINKS = frozenset([
    'stripe.createPayment', 'paypal.payment', 'braintree.client',
    'square.payments', 'checkout.com', '/pay', '/charge', '/payment',
    '/checkout', '/billing', '/order', '/purchase'
])


class DecisionFlowAnalyzer:
    """
    Scans every condition node in the AST and produces BusinessLogicFact
    objects for downstream reasoning.

    Key improvement over the old DecisionPointTracker:
    1. Extracts ALL controlling identifiers, not just the first
    2. Cross-references each with RoleInferenceEngine
    3. Marks as risky if ANY variable is USER_INPUT or PRIVILEGE_FLAG
    4. Produces facts, not findings
    """

    def __init__(self, parser: Optional[ASTParser] = None,
                 role_engine: Optional[RoleInferenceEngine] = None):
        self._parser = parser or ASTParser()
        self._role_engine = role_engine or RoleInferenceEngine(self._parser)

    def analyze(self, ast: Any, source: str, file_path: str,
                roles: Optional[Dict[str, InferredRole]] = None,
                intents: Optional[List[Any]] = None) -> List[BusinessLogicFact]:
        """
        Analyze all decision points in the AST.

        Args:
            ast: Parsed AST (tree-sitter or esprima)
            source: Original source code
            file_path: File path for reporting
            roles: Pre-computed roles (if None, will compute via RoleInferenceEngine)
            intents: Function intent information for context-aware risk assessment (PATCH #4)

        Returns:
            List of BusinessLogicFact objects
        """
        if ast is None:
            return []

        # Compute roles if not provided
        if roles is None:
            roles = self._role_engine.infer_all(ast, source)

        facts: List[BusinessLogicFact] = []
        lines = source.split('\n')

        for node in self._parser.walk(ast):
            if node.type == 'IfStatement':
                fact = self._analyze_if(node, roles, lines, file_path, intents)
                if fact:
                    facts.append(fact)

            elif node.type in ('SwitchStatement', 'switch_statement'):
                facts.extend(self._analyze_switch(node, roles, lines, file_path, intents))

            elif node.type == 'ConditionalExpression':
                fact = self._analyze_ternary(node, roles, lines, file_path, intents)
                if fact:
                    facts.append(fact)

        logger.debug(f"DecisionFlowAnalyzer: {len(facts)} facts from {file_path}")
        return facts

    # ------------------------------------------------------------------
    # IfStatement analysis
    # ------------------------------------------------------------------

    def _analyze_if(self, node: ASTNode, roles: Dict[str, InferredRole],
                    lines: List[str], file_path: str, 
                    intents: Optional[List[Any]] = None) -> Optional[BusinessLogicFact]:
        """Analyze a single if-statement with intent-aware risk assessment."""
        cond = node.child_by_field_name('condition')
        if cond is None:
            return None

        # Extract ALL controlling identifiers from the condition
        ctrl_vars = self._extract_all_controlling_vars(cond, roles)
        if not ctrl_vars:
            return None

        # Check if any controlling variable has a risky role
        risky_vars = [cv for cv in ctrl_vars if cv.role in _RISKY_ROLES]
        if not risky_vars:
            return None

        # Enhanced: Owner-based risk assessment (PATCH #2)
        client_owned_vars = [cv for cv in risky_vars if getattr(cv, 'owner', None) and 
                           cv.owner.value == 'client']
        server_owned_vars = [cv for cv in risky_vars if getattr(cv, 'owner', None) and 
                           cv.owner.value == 'server']
        
        # Higher risk if controlled by client-owned data
        risk_multiplier = 1.0
        if client_owned_vars:
            risk_multiplier = 1.3  # Client data = higher risk
        elif server_owned_vars:
            risk_multiplier = 0.8  # Server data = lower risk
            
        # Enhanced: Temporal mutation risk (PATCH #4)  
        mutable_vars = [cv for cv in risky_vars if getattr(cv, 'is_mutable_over_time', False)]
        if mutable_vars:
            risk_multiplier *= 1.4  # Variables modified in async callbacks = higher risk

        # Build fact
        best_var = max(risky_vars, key=lambda v: v.confidence)

        # Determine what the branch DOES
        consequence = node.child_by_field_name('consequence')
        guarded_action, action_type = self._classify_guarded_action(consequence)

        # Enhanced: Intent-aware third-party context filtering (PATCH #4)
        context_multiplier = self._get_context_risk_multiplier(
            consequence, best_var.role if best_var else None, intents, node.line
        )
        risk_multiplier *= context_multiplier

        # Determine trust boundary (pass controlling var names for verification)
        ctrl_names = {cv.name for cv in ctrl_vars}
        trust = self._infer_trust_boundary(consequence, ctrl_names)

        # Build fact type
        fact_type = _ROLE_TO_FACT.get(best_var.role, FactType.NEUTRAL)

        # Client-only check override
        if trust == TrustBoundary.CLIENT_ONLY:
            fact_type = FactType.DECISION_CLIENT_ONLY

        cond_text = (cond.text or '')[:200]
        snippet = self._snippet(lines, node.line)
        evidence_parts = [f"{cv.name}({cv.role.value})" for cv in risky_vars]

        return BusinessLogicFact(
            fact_type=fact_type,
            line=node.line,
            file_path=file_path,
            condition_text=cond_text,
            controlling_variables=risky_vars,
            trust_boundary=trust,
            guarded_action=guarded_action,
            guarded_action_type=action_type,
            confidence=min(0.95, best_var.confidence * risk_multiplier),  # Apply owner-based risk
            evidence=f"Decision controlled by: {', '.join(evidence_parts)}",
            code_snippet=snippet,
        )

    # ------------------------------------------------------------------
    # Switch analysis
    # ------------------------------------------------------------------

    def _analyze_switch(self, node: ASTNode, roles: Dict[str, InferredRole],
                        lines: List[str], file_path: str, 
                        intents: Optional[List[Any]] = None) -> List[BusinessLogicFact]:
        """Analyze a switch statement — the discriminant is the controlling var."""
        facts: List[BusinessLogicFact] = []

        discriminant = node.child_by_field_name('discriminant')
        if discriminant is None:
            return facts

        ctrl_vars = self._extract_all_controlling_vars(discriminant, roles)
        risky_vars = [cv for cv in ctrl_vars if cv.role in _RISKY_ROLES]
        if not risky_vars:
            return facts

        best_var = max(risky_vars, key=lambda v: v.confidence)
        evidence_parts = [f"{cv.name}({cv.role.value})" for cv in risky_vars]
        snippet = self._snippet(lines, node.line)

        facts.append(BusinessLogicFact(
            fact_type=_ROLE_TO_FACT.get(best_var.role, FactType.NEUTRAL),
            line=node.line,
            file_path=file_path,
            condition_text=(discriminant.text or '')[:200],
            controlling_variables=risky_vars,
            trust_boundary=TrustBoundary.CLIENT_ONLY,
            guarded_action="switch dispatch",
            guarded_action_type="other",
            confidence=best_var.confidence,
            evidence=f"Switch on: {', '.join(evidence_parts)}",
            code_snippet=snippet,
        ))

        return facts

    # ------------------------------------------------------------------
    # Ternary analysis
    # ------------------------------------------------------------------

    def _analyze_ternary(self, node: ASTNode, roles: Dict[str, InferredRole],
                         lines: List[str], file_path: str, 
                         intents: Optional[List[Any]] = None) -> Optional[BusinessLogicFact]:
        """Analyze a ternary/conditional expression."""
        cond = node.child_by_field_name('condition')
        if cond is None:
            return None

        ctrl_vars = self._extract_all_controlling_vars(cond, roles)
        risky_vars = [cv for cv in ctrl_vars if cv.role in _RISKY_ROLES]
        if not risky_vars:
            return None

        best_var = max(risky_vars, key=lambda v: v.confidence)
        evidence_parts = [f"{cv.name}({cv.role.value})" for cv in risky_vars]
        snippet = self._snippet(lines, node.line)

        return BusinessLogicFact(
            fact_type=_ROLE_TO_FACT.get(best_var.role, FactType.NEUTRAL),
            line=node.line,
            file_path=file_path,
            condition_text=(cond.text or '')[:200],
            controlling_variables=risky_vars,
            trust_boundary=TrustBoundary.CLIENT_ONLY,
            guarded_action="ternary expression",
            guarded_action_type="other",
            confidence=best_var.confidence,
            evidence=f"Ternary controlled by: {', '.join(evidence_parts)}",
            code_snippet=snippet,
        )

    # ------------------------------------------------------------------
    # Controlling variable extraction — THE KEY FIX (Flaw #7)
    # ------------------------------------------------------------------

    def _extract_all_controlling_vars(self, cond_node: ASTNode,
                                      roles: Dict[str, InferredRole]) -> List[ControllingVariable]:
        """
        Extract ALL identifiers from a condition expression and look up
        their roles. This is the fix for Flaw #7 — the old code only
        grabbed the first Identifier.

        For: if (isAdmin && isPaid && step > 2)
        Returns: [isAdmin(PRIVILEGE_FLAG), isPaid(STATE_FLAG), step(STATE_FLAG)]
        """
        identifiers: Set[str] = set()
        self._collect_condition_identifiers(cond_node, identifiers)

        result: List[ControllingVariable] = []
        for ident_name in identifiers:
            role_info = roles.get(ident_name)
            if role_info:
                result.append(ControllingVariable(
                    name=ident_name,
                    role=role_info.role,
                    owner=role_info.owner,
                    confidence=role_info.confidence,
                    evidence=role_info.assigned_from,
                ))
            else:
                # Unknown role — might still be relevant for logging
                result.append(ControllingVariable(
                    name=ident_name,
                    role=VariableRole.UNKNOWN,
                    owner=OwnerType.UNKNOWN,
                    confidence=0.0,
                    evidence="no role inferred",
                ))

        return result

    def _collect_condition_identifiers(self, node: ASTNode, out: Set[str]):
        """
        Recursively walk a condition subtree and collect all Identifier names.

        Handles:
        - Simple: isAdmin
        - Binary: a === 'admin' && b > 0
        - Unary: !isLoggedIn
        - MemberExpression: user.role (extracts 'user' and 'role')
        - CallExpression: hasPermission() (extracts 'hasPermission')
        """
        if node.type in ('Identifier', 'identifier'):
            text = node.text or ''
            # Skip JS keywords and common non-variable tokens
            if text and text not in ('undefined', 'null', 'true', 'false',
                                     'NaN', 'Infinity', 'arguments', 'this'):
                out.add(text)
            return

        # MemberExpression: extract the root object
        if node.type in ('MemberExpression', 'member_expression'):
            obj = node.child_by_field_name('object')
            prop = node.child_by_field_name('property')
            if obj and obj.type in ('Identifier', 'identifier'):
                out.add(obj.text or '')
            if prop and prop.type in ('Identifier', 'identifier', 'property_identifier'):
                out.add(prop.text or '')
            return

        # CallExpression in condition: hasPermission(), isAdmin()
        if node.type in ('CallExpression', 'call_expression'):
            callee_name = self._parser.get_callee_name(node)
            if callee_name:
                # Extract the function name part
                parts = callee_name.split('.')
                for part in parts:
                    if part and part not in ('this', 'window', 'document', 'console'):
                        out.add(part)
            return

        # Recurse into children
        for child in (node.children or []):
            self._collect_condition_identifiers(child, out)

    # ------------------------------------------------------------------
    # Guarded action analysis
    # ------------------------------------------------------------------

    def _classify_guarded_action(self, body_node: Optional[ASTNode]) -> tuple:
        """
        Classify what the if-branch DOES.
        Returns (action_description, action_type).
        """
        if body_node is None:
            return ("empty", "other")

        body_text = (body_node.text or '').lower()

        # Check for each action category
        for child in self._parser.walk(body_node.node):
            if child.type in ('CallExpression', 'call_expression'):
                callee = self._parser.get_callee_name(child)
                if callee:
                    callee_lower = callee.lower()
                    last = callee.rsplit('.', 1)[-1].lower() if '.' in callee else callee_lower

                    # Fix pattern matching like the fetch fix
                    if any(callee_lower == s or callee_lower.endswith('.' + s) for s in _ACTION_API_CALLS):
                        return (callee, "api_call")
                    
                    # Redirect patterns - precise matching
                    is_redirect = any(
                        callee_lower == s or callee_lower.endswith('.' + s)
                        for s in ('navigate', 'redirect')
                    ) or any(
                        s in callee_lower
                        for s in ('location.assign', 'location.replace', 'window.open')
                    )
                    if is_redirect:
                        return (callee, "redirect")
                    
                    # State mutations - precise matching
                    if any(callee_lower == s or callee_lower.endswith('.' + s) for s in _ACTION_STATE_MUTATIONS):
                        return (callee, "state_mutation")
                    
                    # DOM writes - property access patterns need special handling
                    is_dom_write = any(
                        callee_lower == s or callee_lower.endswith('.' + s)
                        for s in ('document.write', 'insertAdjacentHTML')
                    ) or any(
                        s in callee_lower
                        for s in ('innerHTML', 'outerHTML', 'dangerouslySetInnerHTML')
                    )
                    if is_dom_write:
                        return (callee, "dom_write")

                    return (callee, "other")

            if child.type in ('AssignmentExpression', 'assignment_expression'):
                return ((child.text or '')[:60], "state_mutation")

        return (body_text[:60], "other")

    # ------------------------------------------------------------------
    # Trust boundary inference
    # ------------------------------------------------------------------

    def _infer_trust_boundary(self, body_node: Optional[ASTNode],
                               ctrl_var_names: Optional[Set[str]] = None) -> TrustBoundary:
        """
        Determine if the guarded action involves a server call AND
        if the server response affects whether the action happens (Flaw #6).

        SERVER_VERIFIED only if:
          1. The decision result is sent to the server, AND
          2. The server response is used (assigned, awaited, .then'd)
             indicating the outcome affects the action.
          3. (Flaw #3 tightening) The server call receives the controlling
             variables or their data as arguments — otherwise it's just
             a fire-and-forget log, not a validation call.

        Otherwise → CLIENT_ONLY (including fire-and-forget fetch calls).
        """
        if body_node is None:
            return TrustBoundary.CLIENT_ONLY

        for child in self._parser.walk(body_node.node):
            if child.type in ('CallExpression', 'call_expression'):
                callee = self._parser.get_callee_name(child)
                if callee and any(s in callee.lower() for s in _SERVER_CALL_INDICATORS):
                    # Check if response is CONSUMED (not fire-and-forget)
                    if not self._response_is_consumed(child):
                        continue

                    # Check if controlling variables flow into the call args
                    if ctrl_var_names and not self._call_receives_ctrl_vars(
                            child, ctrl_var_names):
                        # Response consumed but decision data not sent →
                        # server call is unrelated to the decision (e.g. logging)
                        continue

                    return TrustBoundary.SERVER_VERIFIED

        return TrustBoundary.CLIENT_ONLY

    def _call_receives_ctrl_vars(self, call_node: ASTNode,
                                  ctrl_var_names: Set[str]) -> bool:
        """
        Check whether any controlling variable (or a derivative) appears
        as an argument to the server call.

        Handles:
          - Direct: fetch("/api/check", { body: isAdmin })
          - Nested: fetch("/api", { body: JSON.stringify({role: isAdmin}) })
          - Template: fetch(`/api/check?admin=${isAdmin}`)

        If the call has no arguments at all, return True (benefit of doubt).
        """
        # Collect all identifiers in the call's argument subtree
        arg_idents: Set[str] = set()
        for child in (call_node.children or []):
            if child.type == 'arguments':
                self._collect_idents_recursive(child, arg_idents)
                break

        if not arg_idents:
            # No identifiable args → could be a URL-only call, be conservative
            return False

        return bool(ctrl_var_names & arg_idents)

    def _collect_idents_recursive(self, node: ASTNode, out: Set[str]):
        """Collect all Identifier text from a subtree."""
        if node.type in ('Identifier', 'identifier'):
            text = node.text or ''
            if text and text not in ('undefined', 'null', 'true', 'false'):
                out.add(text)
        for child in (node.children or []):
            self._collect_idents_recursive(child, out)

    def _response_is_consumed(self, call_node: ASTNode) -> bool:
        """
        Check if a fetch/API call's response is consumed (not fire-and-forget).

        Consumed patterns:
          - const result = await fetch(...)          (AwaitExpression in VariableDeclarator)
          - fetch(...).then(...)                     (MemberExpression .then)
          - const r = fetch(...)                     (assigned to variable)
          - if (await fetch(...))                    (used in condition)

        Not consumed:
          - fetch("/log/admin-access")               (bare statement)
        """
        parent = call_node.parent
        if parent is None:
            return False

        # fetch(...).then(...) → consumed
        if parent.type in ('MemberExpression', 'member_expression'):
            prop = parent.child_by_field_name('property')
            if prop and (prop.text or '').lower() in ('then', 'catch', 'finally'):
                return True

        # await fetch(...) → check if the await result is used
        if parent.type in ('AwaitExpression', 'await_expression'):
            grandparent = parent.parent
            if grandparent and grandparent.type in (
                'VariableDeclarator', 'AssignmentExpression',
                'ReturnStatement', 'IfStatement', 'ConditionalExpression',
                'SwitchStatement',
            ):
                return True
            # Bare `await fetch(...)` as statement — still consumed (pattern implies waiting)
            return True

        # const result = fetch(...) → consumed (promise assigned)
        if parent.type == 'VariableDeclarator':
            return True

        # result = fetch(...) → consumed
        if parent.type == 'AssignmentExpression':
            return True

        # return fetch(...) → consumed (caller will use it)
        if parent.type in ('ReturnStatement', 'return_statement'):
            return True

        return False

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _snippet(self, lines: List[str], line: int, ctx: int = 3) -> str:
        start = max(0, line - ctx - 1)
        end = min(len(lines), line + ctx)
        return '\n'.join(lines[start:end])

    def _get_context_risk_multiplier(self, consequence_node: Optional[ASTNode], 
                                     controlling_role: Optional[VariableRole],
                                     intents: Optional[List[Any]] = None,
                                     line: int = 0) -> float:
        """
        Enhanced intent-aware third-party context filtering (PATCH #4).
        
        Rules:
        - If IntentCategory = TRACKING + analytics sink → LOW risk even for price
        - If IntentCategory = PAYMENT/COUPON + analytics sink → Keep higher risk for payment path
        - Third-party sinks get different treatment based on function context
        """
        if not consequence_node or not controlling_role:
            return 1.0
            
        # Determine the intent category for the current context
        intent_category = self._determine_context_intent(intents, line) if intents else None
            
        # Look for call expressions in the consequence
        has_third_party_sink = False
        has_payment_sink = False
        third_party_sinks_found = []
        
        for node in self._parser.walk(consequence_node.node):
            if node.type == 'CallExpression':
                callee = self._parser.get_callee_name(node) or ''
                callee_lower = callee.lower()
                
                # Check for third-party analytics/tracking calls
                for sink in _THIRD_PARTY_SINKS:
                    if sink in callee_lower:
                        has_third_party_sink = True
                        third_party_sinks_found.append(sink)
                        break
                    
                # Check for payment-related calls
                if any(sink in callee_lower for sink in _PAYMENT_SINKS):
                    has_payment_sink = True
                    
                # Check URL arguments for payment endpoints
                try:
                    args = getattr(node, 'arguments', [])
                    if args:
                        first_arg = args[0]
                        arg_text = str(getattr(first_arg, 'value', '') or getattr(first_arg, 'text', ''))
                        if any(sink in arg_text for sink in _PAYMENT_SINKS):
                            has_payment_sink = True
                except:
                    pass
        
        # =====================================================================
        # PATCH #4 — Intent-aware risk assessment
        # =====================================================================
        
        # Intent-based context adjustments
        if intent_category:
            from jsanalyzer.analysis.reasoning_engine import IntentCategory  # Avoid circular import
            
            if intent_category == IntentCategory.TRACKING:
                # TRACKING intent + analytics sinks → very low risk even for price data
                if has_third_party_sink and any(
                    analytics in ''.join(third_party_sinks_found) 
                    for analytics in ['gtag', 'analytics', 'segment', 'mixpanel', 'amplitude']
                ):
                    return 0.3  # Very low risk for legitimate tracking
                    
            elif intent_category in (IntentCategory.PAYMENT, IntentCategory.COUPON):
                # PAYMENT/COUPON intent - be more cautious
                if controlling_role == VariableRole.PAYMENT_DATA:
                    if has_third_party_sink and has_payment_sink:
                        # Price flows to BOTH analytics AND payment → higher risk
                        return 1.2  # Slightly increase risk for dual flow
                    elif has_third_party_sink and not has_payment_sink:
                        # Price flows ONLY to analytics in payment context → medium risk
                        return 0.7  # Still some concern in payment context
                    elif has_payment_sink:
                        # Price flows to payment endpoint → normal high risk
                        return 1.0
        
        # Legacy risk assessment (when no intent available)
        if controlling_role == VariableRole.PAYMENT_DATA:
            if has_third_party_sink and not has_payment_sink:
                # PAYMENT_DATA flowing to analytics only → lower risk
                return 0.6  # Reduce risk significantly
            elif has_payment_sink:
                # PAYMENT_DATA flowing to actual payment endpoints → normal risk
                return 1.0
        
        # For other roles, third-party sinks are less concerning
        if has_third_party_sink and not has_payment_sink:
            return 0.8
            
        return 1.0  # Default: no risk adjustment

    def _determine_context_intent(self, intents: List[Any], line: int) -> Optional[Any]:
        """
        Determine the most relevant intent for the current line/context.
        Used for intent-aware risk assessment.
        """
        if not intents:
            return None
            
        # Find the closest intent to this line
        closest_intent = None
        min_distance = float('inf')
        
        for intent in intents:
            intent_line = getattr(intent, 'line', 0)
            if intent_line > 0:
                distance = abs(line - intent_line)
                if distance < min_distance:
                    min_distance = distance
                    closest_intent = intent
        
        # Only consider intents within reasonable proximity (within 50 lines)
        if closest_intent and min_distance <= 50:
            return getattr(closest_intent, 'category', None)
            
        return None
