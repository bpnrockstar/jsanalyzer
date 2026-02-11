"""
State Machine Modeling — Business Logic Vulnerability Detection
===============================================================

Detects business logic vulnerabilities by modeling application workflows
as formal state machines and checking for:

    1. Illegal transitions: START → PAYMENT (skipped CHECKOUT)
    2. Required condition violations: checkout() without cart_not_empty
    3. Race conditions: CART.update() || CART.checkout() (concurrent access)
    4. IDOR in workflows: editProfile(otherUserId) before verifyOwnership()
    5. Temporal violations: "X must happen before Y within N steps"
    6. Cross-function workflow tracking

Works with predefined workflows (ecommerce, auth) and supports
custom state machine definitions via YAML config.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set, Optional, Tuple
from enum import Enum
import logging
import re

logger = logging.getLogger(__name__)


class WorkflowState(Enum):
    """Common application states."""
    START = "start"
    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"
    
    # E-commerce
    BROWSING = "browsing"
    CART = "cart"
    CHECKOUT = "checkout"
    PAYMENT = "payment"
    PAYMENT_PROCESSING = "payment_processing"
    ORDER_CONFIRMED = "order_confirmed"
    
    # Auth flows
    LOGIN_PAGE = "login_page"
    MFA_CHALLENGE = "mfa_challenge"
    SESSION_ACTIVE = "session_active"
    
    # Profile/Admin
    VIEWING_PROFILE = "viewing_profile"
    EDITING_PROFILE = "editing_profile"
    ADMIN_PANEL = "admin_panel"
    
    # API calls
    API_READY = "api_ready"
    API_CALLED = "api_called"
    API_RESPONSE = "api_response"


@dataclass
class StateTransition:
    """A transition from one state to another."""
    from_state: WorkflowState
    to_state: WorkflowState
    trigger: str  # API call, user action, etc.
    required_conditions: List[str] = field(default_factory=list)
    guards: List[str] = field(default_factory=list)  # Runtime conditions that must be true
    actions: List[str] = field(default_factory=list)  # Side effects of this transition
    line: int = 0
    
    def __str__(self) -> str:
        conditions = f" [requires: {', '.join(self.required_conditions)}]" if self.required_conditions else ""
        return f"{self.from_state.value} --[{self.trigger}]--> {self.to_state.value}{conditions}"


@dataclass
class TemporalRule:
    """A temporal ordering rule: X must happen before Y (within N steps)."""
    precondition: str       # API call/state that must come first
    postcondition: str      # API call/state that requires the precondition
    max_steps: int = -1     # Max steps between them (-1 = anywhere before)
    description: str = ""
    
    def __str__(self) -> str:
        steps = f" within {self.max_steps} steps" if self.max_steps > 0 else ""
        return f"{self.precondition} BEFORE {self.postcondition}{steps}"


@dataclass
class StateMachine:
    """Models the state machine of an application workflow."""
    
    name: str
    initial_state: WorkflowState
    states: Set[WorkflowState] = field(default_factory=set)
    transitions: List[StateTransition] = field(default_factory=list)
    temporal_rules: List[TemporalRule] = field(default_factory=list)
    current_state: WorkflowState = WorkflowState.START
    
    def add_transition(self, transition: StateTransition):
        """Add a state transition."""
        self.transitions.append(transition)
        self.states.add(transition.from_state)
        self.states.add(transition.to_state)
    
    def add_temporal_rule(self, rule: TemporalRule):
        """Add a temporal ordering rule."""
        self.temporal_rules.append(rule)
    
    def is_valid_transition(self, from_state: WorkflowState, to_state: WorkflowState) -> bool:
        """Check if transition is defined in the state machine."""
        for t in self.transitions:
            if t.from_state == from_state and t.to_state == to_state:
                return True
        return False
    
    def get_transition(self, from_state: WorkflowState, to_state: WorkflowState) -> Optional[StateTransition]:
        """Get specific transition object."""
        for t in self.transitions:
            if t.from_state == from_state and t.to_state == to_state:
                return t
        return None
    
    def get_required_conditions(self, from_state: WorkflowState, to_state: WorkflowState) -> List[str]:
        """Get required conditions for a transition."""
        t = self.get_transition(from_state, to_state)
        return t.required_conditions if t else []
    
    def get_illegal_transitions(self) -> List[Tuple[WorkflowState, WorkflowState]]:
        """Find all possible illegal state transitions."""
        illegal = []
        for s1 in self.states:
            for s2 in self.states:
                if s1 != s2 and not self.is_valid_transition(s1, s2):
                    illegal.append((s1, s2))
        return illegal
    
    def check_temporal_rules(self, call_sequence: List[str]) -> List[Dict]:
        """Check temporal ordering rules against an API call sequence."""
        violations = []
        for rule in self.temporal_rules:
            pre_found = False
            pre_index = -1
            post_index = -1
            
            for i, call in enumerate(call_sequence):
                if rule.precondition.lower() in call.lower():
                    pre_found = True
                    pre_index = i
                if rule.postcondition.lower() in call.lower():
                    post_index = i
            
            if post_index >= 0 and not pre_found:
                # Postcondition found without precondition → violation
                violations.append({
                    'type': 'temporal_violation',
                    'severity': 'HIGH',
                    'description': (
                        f"Temporal rule violation: {rule.postcondition} called without "
                        f"prior {rule.precondition}. {rule.description}"
                    ),
                    'rule': str(rule)
                })
            elif post_index >= 0 and pre_index >= 0 and post_index < pre_index:
                # Postcondition found before precondition → wrong order
                violations.append({
                    'type': 'temporal_violation',
                    'severity': 'HIGH',
                    'description': (
                        f"Wrong order: {rule.postcondition} called before "
                        f"{rule.precondition}. {rule.description}"
                    ),
                    'rule': str(rule)
                })
            elif (rule.max_steps > 0 and pre_index >= 0 and post_index >= 0 and
                  (post_index - pre_index) > rule.max_steps):
                # Too many steps between precondition and postcondition
                violations.append({
                    'type': 'temporal_violation',
                    'severity': 'MEDIUM',
                    'description': (
                        f"Temporal gap: {post_index - pre_index} steps between "
                        f"{rule.precondition} and {rule.postcondition} "
                        f"(max allowed: {rule.max_steps}). {rule.description}"
                    ),
                    'rule': str(rule)
                })
        
        return violations


# =====================================================================
# Keyword-to-state mapping (expanded for broader coverage)
# =====================================================================

STATE_KEYWORD_MAP = {
    WorkflowState.PAYMENT: ['payment', 'charge', 'pay', 'stripe', 'paypal', 'billing', 'invoice'],
    WorkflowState.CHECKOUT: ['checkout', 'finalize', 'place_order', 'placeorder', 'submit_order'],
    WorkflowState.CART: ['cart', 'basket', 'add_item', 'additem', 'add_to_cart'],
    WorkflowState.SESSION_ACTIVE: ['login', 'signin', 'sign_in', 'authenticate'],
    WorkflowState.MFA_CHALLENGE: ['mfa', '2fa', 'totp', 'verify_otp', 'two_factor'],
    WorkflowState.ADMIN_PANEL: ['admin', 'dashboard', 'manage'],
    WorkflowState.EDITING_PROFILE: ['edit_profile', 'update_profile', 'editprofile', 'updateuser'],
    WorkflowState.VIEWING_PROFILE: ['get_profile', 'view_profile', 'getprofile', 'userinfo'],
    WorkflowState.BROWSING: ['search', 'browse', 'list', 'catalog', 'products'],
    WorkflowState.ORDER_CONFIRMED: ['confirm', 'receipt', 'order_complete', 'thankyou'],
}


class WorkflowAnalyzer:
    """
    Analyzes code for workflow/business logic bugs.
    
    Uses predefined + inferred state machines to detect:
    - Illegal state transitions (bypass attacks)
    - Missing required conditions
    - Temporal ordering violations
    - Race conditions
    - IDOR in workflows
    """
    
    def __init__(self, parser, custom_workflows: Optional[List[StateMachine]] = None):
        self.parser = parser
        self.state_machines: Dict[str, StateMachine] = {}
        
        # Register predefined workflows
        self._register_predefined_workflows()
        
        # Register custom workflows if provided
        if custom_workflows:
            for sm in custom_workflows:
                self.state_machines[sm.name] = sm
    
    def _register_predefined_workflows(self):
        """Register built-in workflow definitions."""
        # E-commerce workflow
        ecom = StateMachine(name="ecommerce", initial_state=WorkflowState.BROWSING)
        ecom.add_transition(StateTransition(
            from_state=WorkflowState.BROWSING, to_state=WorkflowState.CART,
            trigger="addToCart()", required_conditions=["product_exists"]
        ))
        ecom.add_transition(StateTransition(
            from_state=WorkflowState.CART, to_state=WorkflowState.CHECKOUT,
            trigger="checkout()", required_conditions=["cart_not_empty"]
        ))
        ecom.add_transition(StateTransition(
            from_state=WorkflowState.CHECKOUT, to_state=WorkflowState.PAYMENT,
            trigger="initPayment()", required_conditions=["shipping_address_set", "billing_info_set"]
        ))
        ecom.add_transition(StateTransition(
            from_state=WorkflowState.PAYMENT, to_state=WorkflowState.ORDER_CONFIRMED,
            trigger="confirmPayment()", required_conditions=["payment_success"]
        ))
        ecom.add_temporal_rule(TemporalRule(
            precondition="checkout", postcondition="payment",
            description="Payment must follow checkout to prevent price manipulation"
        ))
        ecom.add_temporal_rule(TemporalRule(
            precondition="addToCart", postcondition="checkout",
            description="Cart must have items before checkout"
        ))
        self.state_machines["ecommerce"] = ecom
        
        # Authentication workflow
        auth = StateMachine(name="authentication", initial_state=WorkflowState.UNAUTHENTICATED)
        auth.add_transition(StateTransition(
            from_state=WorkflowState.UNAUTHENTICATED, to_state=WorkflowState.MFA_CHALLENGE,
            trigger="login()", required_conditions=["credentials_valid"]
        ))
        auth.add_transition(StateTransition(
            from_state=WorkflowState.MFA_CHALLENGE, to_state=WorkflowState.AUTHENTICATED,
            trigger="verifyMFA()", required_conditions=["mfa_code_valid"]
        ))
        auth.add_transition(StateTransition(
            from_state=WorkflowState.UNAUTHENTICATED, to_state=WorkflowState.AUTHENTICATED,
            trigger="login()", required_conditions=["credentials_valid", "mfa_not_required"]
        ))
        auth.add_temporal_rule(TemporalRule(
            precondition="login", postcondition="verifyMFA",
            description="MFA verification requires prior login"
        ))
        auth.add_temporal_rule(TemporalRule(
            precondition="login", postcondition="admin",
            description="Admin access requires authentication"
        ))
        self.state_machines["authentication"] = auth
        
        # Profile/IDOR workflow
        profile = StateMachine(name="profile", initial_state=WorkflowState.AUTHENTICATED)
        profile.add_transition(StateTransition(
            from_state=WorkflowState.AUTHENTICATED, to_state=WorkflowState.VIEWING_PROFILE,
            trigger="viewProfile()", required_conditions=["authenticated"]
        ))
        profile.add_transition(StateTransition(
            from_state=WorkflowState.VIEWING_PROFILE, to_state=WorkflowState.EDITING_PROFILE,
            trigger="editProfile()", required_conditions=["is_owner", "authenticated"]
        ))
        profile.add_temporal_rule(TemporalRule(
            precondition="verify", postcondition="edit",
            description="Profile edit requires ownership verification"
        ))
        self.state_machines["profile"] = profile
    
    @staticmethod
    def from_yaml(yaml_config: Dict) -> 'StateMachine':
        """Create a StateMachine from YAML/dict configuration.
        
        Config format:
            name: "custom_flow"
            initial_state: "start"
            transitions:
              - from: "start"
                to: "checkout"
                trigger: "checkout()"
                requires: ["cart_not_empty"]
            temporal_rules:
              - before: "verify_identity"
                after: "withdraw"
                description: "Must verify identity before withdrawal"
        """
        name = yaml_config.get('name', 'custom')
        initial = yaml_config.get('initial_state', 'start')
        
        # Map string states to WorkflowState enum
        try:
            initial_state = WorkflowState(initial)
        except ValueError:
            initial_state = WorkflowState.START
        
        sm = StateMachine(name=name, initial_state=initial_state)
        
        for t in yaml_config.get('transitions', []):
            try:
                from_s = WorkflowState(t['from'])
                to_s = WorkflowState(t['to'])
                sm.add_transition(StateTransition(
                    from_state=from_s, to_state=to_s,
                    trigger=t.get('trigger', ''),
                    required_conditions=t.get('requires', [])
                ))
            except (ValueError, KeyError):
                continue
        
        for r in yaml_config.get('temporal_rules', []):
            sm.add_temporal_rule(TemporalRule(
                precondition=r.get('before', ''),
                postcondition=r.get('after', ''),
                max_steps=r.get('max_steps', -1),
                description=r.get('description', '')
            ))
        
        return sm
    
    def analyze_file(self, ast, code: str) -> List[Dict]:
        """Analyze code for workflow violations. Returns list of findings."""
        findings = []
        
        # Extract ALL API call sequences (cross-function)
        api_sequences = self._extract_api_sequences(ast)
        global_sequence = self._extract_global_api_sequence(ast)
        
        # Match against all registered state machines
        for sm_name, sm in self.state_machines.items():
            # Check sequences against this state machine
            for seq in api_sequences:
                violations = self._detect_workflow_violations(sm, [seq])
                findings.extend(violations)
            
            # Check global sequence for temporal violations
            if global_sequence:
                call_names = [call[0] for call in global_sequence]
                temporal_violations = sm.check_temporal_rules(call_names)
                for tv in temporal_violations:
                    tv['workflow'] = sm_name
                findings.extend(temporal_violations)
            
            # Check required conditions
            condition_violations = self._check_required_conditions(sm, api_sequences, code)
            findings.extend(condition_violations)
        
        # Check for race conditions (independent of state machines)
        race_conditions = self._detect_race_conditions(ast, code)
        findings.extend(race_conditions)
        
        # Check for IDOR in workflows
        idor_issues = self._detect_workflow_idor(ast, code)
        findings.extend(idor_issues)
        
        return findings
    
    def _extract_global_api_sequence(self, ast) -> List[Tuple[str, int]]:
        """Extract a single global API call sequence across all functions."""
        calls = []
        for node in self.parser.walk(ast):
            if node.type == 'call_expression':
                call_name = self._get_call_name(node)
                if call_name and self._is_api_call(call_name):
                    calls.append((call_name, node.start_point[0] + 1))
        return calls
    
    def _extract_api_sequences(self, ast) -> List[List[Tuple[str, int]]]:
        """Extract sequences of API calls from code."""
        sequences = []
        current_sequence = []
        
        for node in self.parser.walk(ast):
            if node.type == 'function_declaration' or node.type == 'arrow_function':
                if current_sequence:
                    sequences.append(current_sequence)
                current_sequence = []
                
                func_calls = self._extract_calls_from_function(node)
                current_sequence.extend(func_calls)
        
        if current_sequence:
            sequences.append(current_sequence)
        
        return sequences
    
    def _extract_calls_from_function(self, func_node) -> List[Tuple[str, int]]:
        """Extract API calls from a function body."""
        calls = []
        for node in self.parser.walk(func_node):
            if node.type == 'call_expression':
                call_name = self._get_call_name(node)
                if call_name and self._is_api_call(call_name):
                    calls.append((call_name, node.start_point[0] + 1))
        return calls
    
    def _get_call_name(self, call_node) -> Optional[str]:
        """Get the name of a function call."""
        func = call_node.child_by_field_name('function')
        if not func:
            return None
        
        if func.type == 'identifier':
            return func.text.decode() if isinstance(func.text, bytes) else str(func.text)
        
        if func.type == 'member_expression':
            text = func.text.decode() if isinstance(func.text, bytes) else str(func.text)
            return text
        
        return None
    
    def _is_api_call(self, name: str) -> bool:
        """Check if this looks like an API call."""
        api_indicators = [
            'fetch', 'axios', 'http', 'api', 'request', 'post', 'get',
            'checkout', 'payment', 'login', 'verify', 'auth', 'submit',
            'charge', 'pay', 'cart', 'order', 'mfa', '2fa', 'admin',
            'edit', 'update', 'delete', 'create', 'profile', 'transfer',
            'withdraw', 'deposit', 'send', 'confirm'
        ]
        name_lower = name.lower()
        return any(ind in name_lower for ind in api_indicators)
    
    def _infer_target_state(self, call_name: str) -> Optional[WorkflowState]:
        """Infer target state from API call name using expanded keyword map."""
        name_lower = call_name.lower()
        
        for state, keywords in STATE_KEYWORD_MAP.items():
            if any(kw in name_lower for kw in keywords):
                return state
        
        return None
    
    def _detect_workflow_violations(self, sm: StateMachine, sequences: List[List[Tuple[str, int]]]) -> List[Dict]:
        """Detect workflow violations in the code."""
        findings = []
        
        for seq in sequences:
            current = sm.initial_state
            
            for i, (call_name, line) in enumerate(seq):
                target = self._infer_target_state(call_name)
                
                if target and target in sm.states and not sm.is_valid_transition(current, target):
                    findings.append({
                        'type': 'workflow_violation',
                        'severity': 'HIGH',
                        'description': (
                            f"Illegal workflow transition at line {line}: "
                            f"{current.value} → {target.value} via {call_name}(). "
                            f"This may allow bypassing required steps "
                            f"(e.g., {current.value} should go through intermediate states first)."
                        ),
                        'line': line,
                        'transition': f"{current.value} → {target.value}",
                        'trigger': call_name,
                        'workflow': sm.name
                    })
                
                if target:
                    current = target
        
        return findings
    
    def _check_required_conditions(self, sm: StateMachine,
                                    sequences: List[List[Tuple[str, int]]],
                                    code: str) -> List[Dict]:
        """Check if required conditions are met before transitions."""
        findings = []
        code_lower = code.lower()
        
        for seq in sequences:
            current = sm.initial_state
            
            for call_name, line in seq:
                target = self._infer_target_state(call_name)
                
                if target and sm.is_valid_transition(current, target):
                    transition = sm.get_transition(current, target)
                    if transition and transition.required_conditions:
                        # Check if conditions are verified in code before this line
                        code_before = '\n'.join(code.split('\n')[:line-1]).lower()
                        
                        for condition in transition.required_conditions:
                            # Look for condition checks in preceding code
                            condition_patterns = [
                                condition.replace('_', ''),
                                condition.replace('_', ' '),
                                condition,
                            ]
                            found = any(pat in code_before for pat in condition_patterns)
                            
                            if not found:
                                findings.append({
                                    'type': 'missing_condition',
                                    'severity': 'MEDIUM',
                                    'description': (
                                        f"Required condition '{condition}' not verified before "
                                        f"{current.value} → {target.value} transition at line {line}. "
                                        f"This may allow bypassing {condition}."
                                    ),
                                    'line': line,
                                    'condition': condition,
                                    'workflow': sm.name
                                })
                
                if target:
                    current = target
        
        return findings
    
    def _detect_race_conditions(self, ast, code: str) -> List[Dict]:
        """Detect potential race conditions in workflows."""
        findings = []
        
        # Pattern 1: Concurrent mutation (e.g., cart update + checkout)
        # Pattern 2: async operations without locks on shared resources
        # Pattern 3: Multiple fetch/API calls to same endpoint in parallel
        
        api_calls_by_resource = {}  # resource → list of (call_name, line)
        
        for node in self.parser.walk(ast):
            if node.type == 'call_expression':
                call_name = self._get_call_name(node)
                if not call_name:
                    continue
                
                call_lower = call_name.lower()
                line = node.start_point[0] + 1
                
                # Group by resource (cart, payment, profile, etc.)
                for resource in ['cart', 'payment', 'order', 'profile', 'account', 'balance']:
                    if resource in call_lower:
                        if resource not in api_calls_by_resource:
                            api_calls_by_resource[resource] = []
                        api_calls_by_resource[resource].append((call_name, line))
        
        # Check for concurrent mutations on same resource
        for resource, calls in api_calls_by_resource.items():
            mutation_calls = [(c, l) for c, l in calls
                             if any(m in c.lower() for m in ['update', 'set', 'add', 'remove', 'delete', 'modify'])]
            read_calls = [(c, l) for c, l in calls
                         if any(m in c.lower() for m in ['get', 'fetch', 'check', 'verify', 'read'])]
            
            if len(mutation_calls) >= 2:
                findings.append({
                    'type': 'race_condition_risk',
                    'severity': 'HIGH',
                    'description': (
                        f"Multiple mutations on '{resource}' resource detected: "
                        f"{', '.join(c for c, l in mutation_calls)}. "
                        f"This may be vulnerable to TOCTOU race conditions. "
                        f"Consider using atomic operations or locks."
                    ),
                    'line': mutation_calls[0][1],
                    'resource': resource,
                    'calls': [c for c, l in mutation_calls]
                })
            
            if mutation_calls and read_calls:
                # Check if read happens before mutation without locking
                for mc, ml in mutation_calls:
                    for rc, rl in read_calls:
                        if rl < ml and (ml - rl) < 10:  # Within 10 lines
                            findings.append({
                                'type': 'race_condition_risk',
                                'severity': 'MEDIUM',
                                'description': (
                                    f"TOCTOU risk on '{resource}': {rc} at line {rl} "
                                    f"followed by {mc} at line {ml}. "
                                    f"Value may change between check and use."
                                ),
                                'line': rl,
                                'resource': resource
                            })
        
        return findings
    
    def _detect_workflow_idor(self, ast, code: str) -> List[Dict]:
        """Detect IDOR vulnerabilities in workflows."""
        findings = []
        
        # Pattern: API with user/resource ID parameter without ownership check
        id_pattern = re.compile(r'(user_?id|userId|account_?id|profile_?id|order_?id)', re.IGNORECASE)
        verify_pattern = re.compile(r'(verify|check|authorize|validate|isOwner|hasPermission|canAccess)', re.IGNORECASE)
        
        for node in self.parser.walk(ast):
            if node.type == 'call_expression':
                call_name = self._get_call_name(node)
                if not call_name:
                    continue
                
                # Check if this is a mutation/access call
                if not any(kw in call_name.lower() for kw in ['edit', 'update', 'delete', 'modify', 'get', 'view', 'fetch']):
                    continue
                
                # Check arguments for user/resource ID
                args = node.child_by_field_name('arguments')
                if not args:
                    continue
                
                args_text = args.text.decode() if isinstance(args.text, bytes) else str(args.text)
                
                if id_pattern.search(args_text) or id_pattern.search(call_name):
                    line = node.start_point[0] + 1
                    
                    # Check preceding lines for authorization check
                    code_lines = code.split('\n')
                    start_check = max(0, line - 15)
                    lines_before = '\n'.join(code_lines[start_check:line-1])
                    
                    has_verification = bool(verify_pattern.search(lines_before))
                    
                    if not has_verification:
                        findings.append({
                            'type': 'workflow_idor',
                            'severity': 'HIGH',
                            'description': (
                                f"Potential IDOR at line {line}: "
                                f"{call_name}() uses a resource/user ID parameter "
                                f"without prior ownership verification. "
                                f"Users may be able to access/modify other users' resources."
                            ),
                            'line': line,
                            'call': call_name
                        })
        
        return findings
