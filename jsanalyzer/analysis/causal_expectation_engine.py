"""
CAUSAL EXPECTATION ENGINE — Additive semantic reasoning layer

This module adds "Claude-like" causal reasoning on top of existing facts.
It does NOT replace detectors but adds expectation-based checks.

Example:
- If IntentCategory.PAYMENT → expect state transition to PAID/SUCCESS
- If IntentCategory.AUTH → expect token persistence
- If IntentCategory.COUPON → expect server validation
"""

from enum import Enum
from typing import Dict, List, Any, Optional, Set
from dataclasses import dataclass

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.reasoning_engine import IntentCategory
from jsanalyzer.analysis.decision_flow_analyzer import BusinessLogicFact, FactType


class ExpectationType(Enum):
    """Types of causal expectations we can check."""
    PAYMENT_STATE_UPDATE = "payment_state_update"
    AUTH_TOKEN_PERSISTENCE = "auth_token_persistence" 
    COUPON_SERVER_VALIDATION = "coupon_server_validation"
    STATE_PERSISTENCE = "state_persistence"
    ERROR_HANDLING = "error_handling"


@dataclass
class CausalExpectation:
    """A semantic expectation about what should happen."""
    expectation_type: ExpectationType
    intent_category: IntentCategory
    expected_patterns: List[str]  # AST patterns or API calls we expect to see
    confidence: float
    line: int
    evidence: str


@dataclass
class ExpectationViolation:
    """When reality doesn't match expectations."""
    expectation: CausalExpectation
    violation_reason: str
    risk_level: str  # "low", "medium", "high"
    suggested_fix: str


class CausalExpectationEngine:
    """
    Additive reasoning layer that consumes existing facts and adds
    expectation-based semantic analysis.
    """
    
    def __init__(self, parser: Optional[ASTParser] = None):
        self._parser = parser or ASTParser()
        
        # Payment state keywords we expect after PAYMENT intent
        self._PAYMENT_SUCCESS_STATES = {
            'paid', 'success', 'completed', 'confirmed', 'approved', 
            'processed', 'finalized', 'charged'
        }
        
        # Auth persistence patterns we expect after AUTH intent
        self._AUTH_PERSISTENCE_PATTERNS = {
            'localStorage.setItem', 'sessionStorage.setItem', 'document.cookie',
            'setToken', 'saveAuth', 'storeCredentials'
        }
        
        # Validation patterns we expect for sensitive operations
        self._VALIDATION_PATTERNS = {
            'fetch', 'axios', 'ajax', 'XMLHttpRequest', 'validate', 'verify'
        }

    def analyze_expectations(self, 
                           intents: List[Any],  # From IntentClassifier
                           facts: List[BusinessLogicFact],  # From reasoning_engine 
                           workflow_states: List[Any],  # From WorkflowStateModel
                           ast: Any,
                           source: str) -> List[ExpectationViolation]:
        """
        Main entry point: analyze existing facts and find expectation violations.
        """
        violations = []
        
        # Group intents by category for expectation checking
        intent_groups = self._group_intents_by_category(intents)
        
        # Check payment expectations
        if IntentCategory.PAYMENT in intent_groups:
            payment_violations = self._check_payment_expectations(
                intent_groups[IntentCategory.PAYMENT], workflow_states, ast, source
            )
            violations.extend(payment_violations)
        
        # Check auth expectations  
        if IntentCategory.AUTH in intent_groups:
            auth_violations = self._check_auth_expectations(
                intent_groups[IntentCategory.AUTH], ast, source
            )
            violations.extend(auth_violations)
            
        # Check coupon/discount expectations
        if IntentCategory.COUPON in intent_groups:
            coupon_violations = self._check_coupon_expectations(
                intent_groups[IntentCategory.COUPON], facts, ast, source
            )
            violations.extend(coupon_violations)
            
        # =====================================================================
        # PATCH #6 — Causal Correctness (client-only payment/auth detection)
        # =====================================================================
        
        # Check for client-only payment logic
        if IntentCategory.PAYMENT in intent_groups:
            client_payment_violations = self._check_client_only_payment_logic(
                intent_groups[IntentCategory.PAYMENT], ast, source
            )
            violations.extend(client_payment_violations)
            
        # Check for client-only auth logic  
        if IntentCategory.AUTH in intent_groups:
            client_auth_violations = self._check_client_only_auth_logic(
                intent_groups[IntentCategory.AUTH], ast, source
            )
            violations.extend(client_auth_violations)
            
        return violations

    def _group_intents_by_category(self, intents: List[Any]) -> Dict[IntentCategory, List[Any]]:
        """Group intents by their category for targeted expectation checking."""
        groups = {}
        for intent in intents:
            category = getattr(intent, 'category', None)
            if category:
                if category not in groups:
                    groups[category] = []
                groups[category].append(intent)
        return groups

    def _check_payment_expectations(self, 
                                   payment_intents: List[Any],
                                   workflow_states: List[Any], 
                                   ast: Any, 
                                   source: str) -> List[ExpectationViolation]:
        """
        Enhanced Payment Expectation Rule:
        If PAYMENT intent exists AND sets PAID/SUCCESS state → require server confirmation
        """
        violations = []
        
        for intent in payment_intents:
            # Get function AST node for this payment intent
            func_node = getattr(intent, 'node', None)
            if not func_node:
                continue
                
            # Check if this function sets payment success state
            success_assignments = self._find_payment_state_assignments(func_node)
            
            for assignment in success_assignments:
                # For each PAID/SUCCESS assignment, check if it depends on server response
                server_dependency = self._check_server_response_dependency(
                    func_node, assignment['line'], assignment['variable']
                )
                
                if not server_dependency:
                    expectation = CausalExpectation(
                        expectation_type=ExpectationType.PAYMENT_STATE_UPDATE,
                        intent_category=IntentCategory.PAYMENT,
                        expected_patterns=['await fetch()', 'await axios()', 'response.ok'],
                        confidence=0.85,
                        line=assignment['line'],
                        evidence=f"Payment success state '{assignment['value']}' set without server confirmation"
                    )
                    
                    violations.append(ExpectationViolation(
                        expectation=expectation,
                        violation_reason="Premature PAID status without server confirmation",
                        risk_level="high",
                        suggested_fix="Ensure payment success depends on server response validation"
                    ))
                
        return violations

    def _check_auth_expectations(self, 
                                auth_intents: List[Any],
                                ast: Any, 
                                source: str) -> List[ExpectationViolation]:
        """
        Auth Expectation Rule:
        If AUTH intent exists → expect token persistence to localStorage/cookie
        """
        violations = []
        
        for intent in auth_intents:
            has_persistence = self._find_auth_persistence(intent, ast, source)
            
            if not has_persistence:
                expectation = CausalExpectation(
                    expectation_type=ExpectationType.AUTH_TOKEN_PERSISTENCE,
                    intent_category=IntentCategory.AUTH,
                    expected_patterns=list(self._AUTH_PERSISTENCE_PATTERNS),
                    confidence=0.75,
                    line=getattr(intent, 'line', 0),
                    evidence=f"Auth function '{getattr(intent, 'name', 'unknown')}' lacks token storage"
                )
                
                violations.append(ExpectationViolation(
                    expectation=expectation,
                    violation_reason="Auth function missing session persistence",
                    risk_level="high",
                    suggested_fix="Add localStorage.setItem() or cookie storage after auth success"
                ))
                
        return violations
        
    def _check_coupon_expectations(self,
                                  coupon_intents: List[Any],
                                  facts: List[BusinessLogicFact],
                                  ast: Any,
                                  source: str) -> List[ExpectationViolation]:
        """
        Coupon Expectation Rule:
        If COUPON intent exists → expect server validation before applying discount
        """
        violations = []
        
        for intent in coupon_intents:
            has_server_validation = self._find_server_validation(intent, ast, source)
            has_client_only_logic = self._find_client_only_coupon_logic(intent, facts)
            
            if has_client_only_logic and not has_server_validation:
                expectation = CausalExpectation(
                    expectation_type=ExpectationType.COUPON_SERVER_VALIDATION,
                    intent_category=IntentCategory.COUPON,
                    expected_patterns=list(self._VALIDATION_PATTERNS),
                    confidence=0.85,
                    line=getattr(intent, 'line', 0),
                    evidence=f"Coupon function '{getattr(intent, 'name', 'unknown')}' applies discount client-side only"
                )
                
                violations.append(ExpectationViolation(
                    expectation=expectation,
                    violation_reason="Client-only coupon logic without server validation",
                    risk_level="high", 
                    suggested_fix="Add server validation: fetch('/validate-coupon', {coupon}) before applying discount"
                ))
                
        return violations

    def _find_success_state_transition(self, intent: Any, workflow_states: List[Any], ast: Any, source: str) -> bool:
        """Check if there's a state transition to success state near the payment intent."""
        intent_line = getattr(intent, 'line', 0)
        
        # Check workflow states first
        for state in workflow_states:
            state_line = getattr(state, 'line', 0)
            if abs(state_line - intent_line) <= 10:  # Within 10 lines
                state_value = str(getattr(state, 'to_state', '')).lower()
                if any(success_word in state_value for success_word in self._PAYMENT_SUCCESS_STATES):
                    return True
        
        # Fallback: basic AST check for assignments to success states
        if ast:
            for node in self._parser.walk(ast):
                if node.type == 'AssignmentExpression' and abs(node.line - intent_line) <= 10:
                    assignment_text = (node.text or '').lower()
                    if any(success_word in assignment_text for success_word in self._PAYMENT_SUCCESS_STATES):
                        return True
                        
        return False
        
    def _find_auth_persistence(self, intent: Any, ast: Any, source: str) -> bool:
        """Check for token persistence patterns near auth intent."""
        intent_line = getattr(intent, 'line', 0)
        
        if ast:
            for node in self._parser.walk(ast):
                if (node.type == 'CallExpression' and 
                    abs(node.line - intent_line) <= 15):  # Within 15 lines
                    callee = self._parser.get_callee_name(node) or ''
                    if any(pattern in callee for pattern in self._AUTH_PERSISTENCE_PATTERNS):
                        return True
                        
        return False
        
    def _find_server_validation(self, intent: Any, ast: Any, source: str) -> bool:
        """Check for server validation calls near coupon intent."""
        intent_line = getattr(intent, 'line', 0)
        
        if ast:
            for node in self._parser.walk(ast):
                if (node.type == 'CallExpression' and
                    abs(node.line - intent_line) <= 20):  # Within 20 lines
                    callee = self._parser.get_callee_name(node) or ''
                    if any(pattern in callee.lower() for pattern in self._VALIDATION_PATTERNS):
                        return True
                        
        return False
        
    def _find_client_only_coupon_logic(self, intent: Any, facts: List[BusinessLogicFact]) -> bool:
        """Check if coupon logic is client-only based on existing facts."""
        intent_line = getattr(intent, 'line', 0)
        
        for fact in facts:
            if (fact.fact_type == FactType.DECISION_CLIENT_ONLY and
                abs(fact.line - intent_line) <= 10):
                return True
                
        return False

    # =====================================================================
    # PATCH #1 — Strict Paid Gating (v2 REWRITE — highest ROI)
    # =====================================================================
    
    # Expanded payment success tokens for strict paid gating
    _PAID_TOKENS = frozenset({
        'paid', 'success', 'completed', 'confirmed', 'approved',
        'processed', 'finalized', 'charged', 'succeeded', 'accepted',
    })

    _SERVER_RESPONSE_CHECKS = frozenset({
        'response.ok', 'res.ok', 'r.ok',
        'response.status', 'res.status', 'r.status',
        'result.success', 'result.status', 'data.success',
        'data.status', 'response.data', 'res.data',
        '.paymentStatus', '.payment_status',
    })

    def _find_payment_state_assignments(self, func_node) -> List[Dict[str, Any]]:
        """AST walk: find every `x = "PAID"` / `x = "SUCCESS"` / etc."""
        assignments = []
        if func_node is None:
            return assignments
        node = func_node if not hasattr(func_node, 'node') else func_node.node
        for child in self._parser.walk(node):
            if child.type in ('assignment_expression', 'AssignmentExpression'):
                left = child.child_by_field_name('left')
                right = child.child_by_field_name('right')
                if not left or not right:
                    continue
                right_text = (self._parser.get_node_text(right) or '').strip('\'"` ')
                if right_text.lower() in self._PAID_TOKENS:
                    assignments.append({
                        'variable': self._parser.get_node_text(left) or '',
                        'value': right_text,
                        'line': child.start_point[0] + 1,
                    })
        return assignments

    def _check_server_response_dependency(self, func_node, assignment_line: int = 0,
                                          assignment_var: str = '') -> bool:
        """
        Return True ONLY if we find a real server-response guard.
        
        Covers the three edge cases:
        A) Missing await:     fetch("/charge"); order.status = "PAID"  → False
        B) Await but no check: await fetch("/charge"); order.status = "PAID" → False
        C) Proper guard:      if(res.ok) { order.status = "PAID" } → True
        """
        if func_node is None:
            return False
        node = func_node if not hasattr(func_node, 'node') else func_node.node

        # Strategy 1: Is the assignment inside an if-statement whose condition
        # checks a server response AND actually verifies SUCCESS?
        target = self._find_node_at_line(node, assignment_line)
        if target:
            parent = target.parent
            while parent and parent != node:
                if parent.type in ('if_statement', 'IfStatement'):
                    cond = parent.child_by_field_name('condition')
                    if cond and self._is_strict_success_check(cond):
                        return True
                parent = parent.parent

        # Strategy 2: Is there an awaited-AND-checked server call before this line?
        # Just having `await fetch()` is NOT enough — the result must be tested
        # AND must verify a success condition (not just any response property).
        for child in self._parser.walk(node):
            child_line = child.start_point[0] + 1
            if child_line >= assignment_line:
                continue
            if child.type in ('if_statement', 'IfStatement'):
                cond = child.child_by_field_name('condition')
                if cond and self._is_strict_success_check(cond):
                    conseq = child.child_by_field_name('consequence')
                    if conseq:
                        conseq_text = self._parser.get_node_text(conseq) or ''
                        if assignment_var and assignment_var in conseq_text:
                            return True
        return False

    def _condition_checks_server_response(self, condition_node) -> bool:
        """Check if condition validates server response (pure AST, no text heuristics)."""
        # Walk the condition sub-tree for member_expression nodes that
        # reference server-response properties: res.ok, res.status, data.success, etc.
        _RESPONSE_OBJECTS = frozenset({
            'response', 'res', 'r', 'result', 'data', 'resp',
        })
        _RESPONSE_PROPS = frozenset({
            'ok', 'status', 'success', 'paymentstatus', 'payment_status',
            'statuscode', 'data', 'error', 'paid',
        })
        for node in self._parser.walk(condition_node):
            if node.type in ('member_expression', 'MemberExpression'):
                obj = node.child_by_field_name('object')
                prop = node.child_by_field_name('property')
                if obj and prop:
                    obj_text = (self._parser.get_node_text(obj) or '').lower()
                    prop_text = (self._parser.get_node_text(prop) or '').lower()
                    # Direct match: res.ok, response.status, data.success
                    if obj_text in _RESPONSE_OBJECTS and prop_text in _RESPONSE_PROPS:
                        return True
                    # Chained: response.data.success, result.data.paid
                    if prop_text in _RESPONSE_PROPS:
                        # Check if any ancestor object is a response var
                        inner = obj
                        while inner and inner.type in ('member_expression', 'MemberExpression'):
                            inner_obj = inner.child_by_field_name('object')
                            if inner_obj:
                                if (self._parser.get_node_text(inner_obj) or '').lower() in _RESPONSE_OBJECTS:
                                    return True
                            inner = inner_obj
        return False

    # ------------------------------------------------------------------
    # Strict success-value gating (Flaw #1 fix)
    # ------------------------------------------------------------------

    # Values that indicate a SUCCESS response when compared with ===  / ==
    _SUCCESS_STATUS_CODES = frozenset({'200', '201', '202', '204'})
    _SUCCESS_STRING_VALUES = frozenset({
        'true', "'true'", '"true"',
        "'paid'", '"paid"', "'completed'", '"completed"',
        "'success'", '"success"', "'ok'", '"ok"',
        "'approved'", '"approved"', "'confirmed'", '"confirmed"',
        "'active'", '"active"',
    })
    # Bare boolean properties that are unambiguously truthy-success
    _BARE_SUCCESS_PROPS = frozenset({'ok', 'success', 'paid'})

    def _is_strict_success_check(self, cond_node: ASTNode) -> bool:
        """Only accept clear success semantics as valid."""
        text = (cond_node.text or "").lower()

        allowed_patterns = [
            "res.ok",
            "response.ok",
            "r.ok",
            "status === 200",
            "status == 200",
            "status >= 200 && status < 300",
            "paymentstatus === 'paid'",
            "result.success",
            "success === true",
        ]

        return any(pat in text for pat in allowed_patterns)

    def _is_response_member(self, node, resp_objects: frozenset, resp_props: frozenset) -> bool:
        """Return True if `node` is a MemberExpression matching response.prop."""
        if node.type not in ('member_expression', 'MemberExpression'):
            return False
        obj = node.child_by_field_name('object')
        prop = node.child_by_field_name('property')
        if not obj or not prop:
            return False
        obj_text = (self._parser.get_node_text(obj) or '').lower()
        prop_text = (self._parser.get_node_text(prop) or '').lower()
        if obj_text in resp_objects and prop_text in resp_props:
            return True
        # Chained: response.data.status
        if prop_text in resp_props:
            inner = obj
            while inner and inner.type in ('member_expression', 'MemberExpression'):
                inner_obj = inner.child_by_field_name('object')
                if inner_obj and (self._parser.get_node_text(inner_obj) or '').lower() in resp_objects:
                    return True
                inner = inner_obj
        return False

    def _find_awaited_server_calls_before_line(self, func_node, line: int) -> List[Dict]:
        """Find awaited fetch/axios calls before given line."""
        server_calls = []
        node = func_node if not hasattr(func_node, 'node') else func_node.node
        for child in self._parser.walk(node):
            if child.start_point[0] + 1 >= line:
                continue
            if child.type in ('await_expression', 'AwaitExpression'):
                for inner in (child.children or []):
                    if inner.type in ('call_expression', 'CallExpression'):
                        callee = self._parser.get_callee_name(inner) or ''
                        if any(s in callee.lower() for s in ('fetch', 'axios', 'http')):
                            server_calls.append({
                                'function': callee, 'line': child.start_point[0] + 1,
                            })
        return server_calls

    def _find_node_at_line(self, root_node, line: int):
        """Find deepest AST node starting at specific line."""
        best = None
        for n in self._parser.walk(root_node):
            if n.start_point[0] + 1 == line:
                best = n
        return best

    def get_premature_paid_facts(self, intents, ast, source) -> List[Dict[str, Any]]:
        """
        Public API consumed by reasoning_engine._from_payment_dependency().
        Returns structured facts for every premature PAID assignment.
        """
        facts = []
        for intent in (intents if isinstance(intents, list) else [intents]):
            func_node = getattr(intent, 'node', None)
            if func_node is None:
                continue
            if getattr(intent, 'category', None) != IntentCategory.PAYMENT:
                continue
            for assignment in self._find_payment_state_assignments(func_node):
                has_guard = self._check_server_response_dependency(
                    func_node, assignment['line'], assignment['variable']
                )
                if not has_guard:
                    awaits = self._find_awaited_server_calls_before_line(
                        func_node, assignment['line']
                    )
                    facts.append({
                        'type': 'premature_paid',
                        'severity': 'critical',
                        'variable': assignment['variable'],
                        'value': assignment['value'],
                        'line': assignment['line'],
                        'function': getattr(intent, 'name', 'unknown'),
                        'has_fetch_before': len(awaits) > 0,
                        'has_response_check': False,
                    })
        return facts

    # =====================================================================
    # PATCH #6 — Causal Correctness Methods
    # =====================================================================

    def _check_client_only_payment_logic(self, payment_intents: List[Any], 
                                        ast: Any, source: str) -> List[ExpectationViolation]:
        """
        Detect payment logic that appears entirely client-side without server enforcement.
        
        Rule: If PAYMENT intent + no server calls → flag client-only payment logic
        """
        violations = []
        
        for intent in payment_intents:
            func_node = getattr(intent, 'node', None)
            if not func_node:
                continue
                
            # Check if payment function has any server calls
            has_server_calls = self._has_server_calls_in_function(func_node)
            
            if not has_server_calls:
                expectation = CausalExpectation(
                    expectation_type=ExpectationType.PAYMENT_STATE_UPDATE,
                    intent_category=IntentCategory.PAYMENT,
                    expected_patterns=['fetch()', 'axios()', 'XMLHttpRequest'],
                    confidence=0.80,
                    line=getattr(intent, 'line', 0),
                    evidence=f"Payment function '{getattr(intent, 'name', 'unknown')}' has no server calls"
                )
                
                violations.append(ExpectationViolation(
                    expectation=expectation,
                    violation_reason="Payment logic appears client-only; verify server enforcement",
                    risk_level="high",
                    suggested_fix="Ensure payment processing includes server-side validation and enforcement"
                ))
        
        return violations

    def _check_client_only_auth_logic(self, auth_intents: List[Any], 
                                    ast: Any, source: str) -> List[ExpectationViolation]:
        """
        PATCH #6 v2 — Strengthened client-only auth detection.
        
        Flags CRITICAL when IntentCategory.AUTH exists AND:
        - No token write to localStorage/sessionStorage/cookie
        - OR auth decision is purely client-side (no server call)
        - OR token is stored but never validated against server
        """
        violations = []
        
        for intent in auth_intents:
            func_node = getattr(intent, 'node', None)
            if not func_node:
                continue
            func_name = getattr(intent, 'name', 'unknown')
                
            has_server_calls = self._has_server_calls_in_function(func_node)
            has_token_write = self._has_token_write_in_function(func_node)
            
            # Case 1: No server call AND no token write → purely client-side auth
            if not has_server_calls and not has_token_write:
                violations.append(ExpectationViolation(
                    expectation=CausalExpectation(
                        expectation_type=ExpectationType.AUTH_TOKEN_PERSISTENCE,
                        intent_category=IntentCategory.AUTH,
                        expected_patterns=['fetch()', 'localStorage.setItem'],
                        confidence=0.90,
                        line=getattr(intent, 'line', 0),
                        evidence=f"Auth function '{func_name}' has no server call and no token storage"
                    ),
                    violation_reason="Client-only auth decision — bypass likely",
                    risk_level="critical",
                    suggested_fix="Auth must validate credentials server-side and persist token"
                ))
            
            # Case 2: Server call exists but no token persistence →
            # auth result never stored, likely just a UI gate
            elif has_server_calls and not has_token_write:
                violations.append(ExpectationViolation(
                    expectation=CausalExpectation(
                        expectation_type=ExpectationType.AUTH_TOKEN_PERSISTENCE,
                        intent_category=IntentCategory.AUTH,
                        expected_patterns=['localStorage.setItem', 'sessionStorage.setItem'],
                        confidence=0.75,
                        line=getattr(intent, 'line', 0),
                        evidence=f"Auth function '{func_name}' calls server but never stores token"
                    ),
                    violation_reason="Auth response not persisted — session may be client-only",
                    risk_level="high",
                    suggested_fix="Store authentication token/session after server validation"
                ))

            # Case 3: Token write but no server call → stored fake token
            elif not has_server_calls and has_token_write:
                violations.append(ExpectationViolation(
                    expectation=CausalExpectation(
                        expectation_type=ExpectationType.AUTH_TOKEN_PERSISTENCE,
                        intent_category=IntentCategory.AUTH,
                        expected_patterns=['fetch()', 'axios()'],
                        confidence=0.85,
                        line=getattr(intent, 'line', 0),
                        evidence=f"Auth function '{func_name}' writes token without server validation"
                    ),
                    violation_reason="Token stored client-side without server authentication",
                    risk_level="critical",
                    suggested_fix="Authenticate with server before storing any token"
                ))
        
        return violations

    def _has_server_calls_in_function(self, func_node: Any) -> bool:
        """Check if function contains any server API calls (pure AST walk)."""
        if not func_node:
            return False
        node = func_node if not hasattr(func_node, 'node') else func_node.node
        server_call_patterns = ('fetch', 'axios', 'ajax', 'xmlhttprequest', 'http')
        for child in self._parser.walk(node):
            if child.type in ('CallExpression', 'call_expression'):
                callee = (self._parser.get_callee_name(child) or '').lower()
                if any(p in callee for p in server_call_patterns):
                    return True
        return False

    def _has_token_write_in_function(self, func_node: Any) -> bool:
        """Check if function writes tokens or auth data to storage (pure AST walk)."""
        if not func_node:
            return False
        node = func_node if not hasattr(func_node, 'node') else func_node.node
        token_call_patterns = (
            'localStorage.setItem', 'sessionStorage.setItem', 'document.cookie',
            'setToken', 'saveAuth', 'storeCredentials', 'setAuthToken',
        )
        storage_objects = ('localStorage', 'sessionStorage')
        for child in self._parser.walk(node):
            if child.type in ('CallExpression', 'call_expression'):
                callee = self._parser.get_callee_name(child) or ''
                if any(p in callee for p in token_call_patterns):
                    return True
            elif child.type in ('AssignmentExpression', 'assignment_expression'):
                left = child.child_by_field_name('left')
                if left and left.type in ('member_expression', 'MemberExpression'):
                    obj = left.child_by_field_name('object')
                    if obj:
                        obj_text = self._parser.get_node_text(obj) or ''
                        if any(s in obj_text for s in storage_objects):
                            return True
                        if 'cookie' in obj_text.lower():
                            return True
        return False