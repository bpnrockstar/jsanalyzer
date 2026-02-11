"""
Workflow State Model — Flaw #3
===============================

Builds workflow state machines from function INTENTS, not from keywords
like "step" or "stage".

Algorithm:
  1. Take classified FunctionIntents (from IntentClassifier)
  2. Order by line number + category (PAYMENT, AUTH, COUPON, etc.)
  3. Build state machine: Cart → Coupon → Checkout → Payment → Confirmation
  4. For each transition, check if server validation exists between steps
  5. Produce WorkflowFact objects with skip_opportunities

Key distinction from the old WorkflowStateModelBuilder:
  - Old: Searched for "step"/"stage" keywords in code
  - New: Infers workflow from WHAT functions DO, not what they're named
"""

import logging
from enum import Enum
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, field

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


# =====================================================================
# Data structures
# =====================================================================

class WorkflowStepType(Enum):
    """What a step does in a workflow."""
    INIT = "init"                # App initialization, config load
    AUTH = "auth"                # Login, signup, token refresh
    CART = "cart"                # Add to cart, update quantity
    COUPON = "coupon"            # Apply discount, validate coupon
    CHECKOUT = "checkout"        # Checkout page, address entry
    PAYMENT = "payment"          # Payment processing
    CONFIRMATION = "confirmation" # Order confirmation, receipt
    ENTITLEMENT = "entitlement"  # Feature gate, subscription check
    ADMIN = "admin"              # Admin action
    GENERIC = "generic"          # Uncategorized step


@dataclass
class WorkflowStep:
    """A single step in a business workflow."""
    name: str
    step_type: WorkflowStepType
    line: int
    file_path: str
    api_endpoints: List[str] = field(default_factory=list)
    has_server_call: bool = False
    confidence: float = 0.0


@dataclass
class WorkflowTransition:
    """A transition between two workflow steps."""
    from_step: str
    to_step: str
    has_server_validation: bool = False    # Is there a server call between?
    client_only_gap: bool = False          # No server check between steps?
    data_modifiable: bool = False          # Can user modify data between steps?


@dataclass
class WorkflowFact:
    """A structured fact about a workflow — not a finding."""
    workflow_name: str
    steps: List[WorkflowStep]
    transitions: List[WorkflowTransition]
    skip_opportunities: List[str]
    total_steps: int
    steps_without_server_validation: int
    confidence: float
    file_path: str


# Intent category → WorkflowStepType mapping
# (IntentCategory is a string value from reasoning_engine)
_INTENT_TO_STEP: Dict[str, WorkflowStepType] = {
    'auth': WorkflowStepType.AUTH,
    'payment': WorkflowStepType.PAYMENT,
    'coupon': WorkflowStepType.COUPON,
    'entitlement': WorkflowStepType.ENTITLEMENT,
    'admin': WorkflowStepType.ADMIN,
    'data_fetch': WorkflowStepType.GENERIC,
    'routing': WorkflowStepType.GENERIC,
    'tracking': WorkflowStepType.GENERIC,
    'ui': WorkflowStepType.GENERIC,
    'crypto': WorkflowStepType.GENERIC,
}

# Natural ordering of payment workflows
_PAYMENT_WORKFLOW_ORDER = [
    WorkflowStepType.INIT,
    WorkflowStepType.AUTH,
    WorkflowStepType.CART,
    WorkflowStepType.COUPON,
    WorkflowStepType.CHECKOUT,
    WorkflowStepType.PAYMENT,
    WorkflowStepType.CONFIRMATION,
]

# Server-call indicators
_SERVER_CALL_INDICATORS = frozenset([
    'fetch', 'axios', 'ajax', 'XMLHttpRequest', 'http', 'https',
    'superagent', 'got', 'request', 'ky', 'ofetch',
])

# API path → step type inference
_PATH_TO_STEP: List[tuple] = [
    (['/cart', '/basket', '/bag', '/add-to-cart'], WorkflowStepType.CART),
    (['/coupon', '/promo', '/discount', '/voucher', '/redeem'], WorkflowStepType.COUPON),
    (['/checkout', '/shipping', '/address', '/delivery'], WorkflowStepType.CHECKOUT),
    (['/pay', '/payment', '/charge', '/order', '/purchase', '/subscribe', '/billing'],
     WorkflowStepType.PAYMENT),
    (['/confirm', '/success', '/receipt', '/thank'], WorkflowStepType.CONFIRMATION),
    (['/login', '/signin', '/signup', '/auth', '/register', '/token'],
     WorkflowStepType.AUTH),
    (['/admin', '/manage', '/users', '/settings'], WorkflowStepType.ADMIN),
]


class WorkflowStateModelBuilder:
    """
    Builds workflow state machines from function intents.

    Key strategy:
    1. Classify each function by intent (already done by IntentClassifier)
    2. Within each function, detect API endpoints via AST
    3. Infer step type from endpoint paths (not function names)
    4. Order steps naturally: Auth → Cart → Coupon → Checkout → Payment → Confirm
    5. Check for server validation between each step pair
    6. Flag steps that can be skipped or data that can be modified
    """

    def __init__(self, parser: Optional[ASTParser] = None):
        self._parser = parser or ASTParser()

    def build(self, ast: Any, source: str, file_path: str,
              intents: List[Any]) -> WorkflowFact:
        """
        Build workflow model from AST + classified intents.

        Args:
            ast: Parsed AST
            source: Source code
            file_path: File path
            intents: List of FunctionIntent objects from IntentClassifier

        Returns:
            WorkflowFact with steps, transitions, and skip opportunities
        """
        if ast is None or not intents:
            return WorkflowFact(
                workflow_name="empty", steps=[], transitions=[],
                skip_opportunities=[], total_steps=0,
                steps_without_server_validation=0,
                confidence=0.0, file_path=file_path,
            )

        # Step 0: Detect explicit state transitions from AST assignments
        explicit_transitions = self._detect_explicit_state_transitions(ast)

        # Step 1: Convert intents to workflow steps
        steps = self._intents_to_steps(intents, ast, source, file_path)

        # Step 1.5: If we found explicit transitions, inject them as steps
        if explicit_transitions and not steps:
            steps = self._transitions_to_steps(explicit_transitions, file_path)

        # Step 2: Enrich steps with API endpoint info from AST
        self._enrich_steps_from_ast(steps, ast, source)

        # Step 3: Order steps by natural workflow order + line number
        steps = self._order_steps(steps)

        # Step 4: Build transitions between adjacent steps
        transitions = self._build_transitions(steps, ast, source)

        # Step 5: Identify skip opportunities
        skip_ops = self._find_skip_opportunities(steps, transitions)

        # Enhanced: Build state transition graph for illegal jump detection (PATCH #3)
        state_graph, illegal_jumps = self._build_state_transition_graph(explicit_transitions)
        skip_ops.extend(illegal_jumps)

        # Compute overall confidence
        if not steps:
            confidence = 0.0
        else:
            avg_conf = sum(s.confidence for s in steps) / len(steps)
            # Boost if we found real API endpoints
            has_endpoints = any(s.api_endpoints for s in steps)
            confidence = min(0.95, avg_conf + (0.15 if has_endpoints else 0))

        # Determine workflow name
        step_types = [s.step_type for s in steps]
        if WorkflowStepType.PAYMENT in step_types:
            wf_name = "payment_flow"
        elif WorkflowStepType.AUTH in step_types:
            wf_name = "auth_flow"
        elif WorkflowStepType.ENTITLEMENT in step_types:
            wf_name = "entitlement_flow"
        else:
            wf_name = "generic_flow"

        no_server = sum(1 for t in transitions if t.client_only_gap)

        return WorkflowFact(
            workflow_name=wf_name,
            steps=steps,
            transitions=transitions,
            skip_opportunities=skip_ops,
            total_steps=len(steps),
            steps_without_server_validation=no_server,
            confidence=round(confidence, 2),
            file_path=file_path,
        )

    # ------------------------------------------------------------------
    # Step 0: Explicit state transition detection (Flaw #3A)
    # ------------------------------------------------------------------

    # Variable names that typically hold workflow state
    _STATE_VAR_PATTERNS = frozenset([
        'state', 'status', 'phase', 'step', 'stage', 'mode',
        'currentStep', 'currentPhase', 'currentState', 'currentStage',
        'orderStatus', 'paymentStatus', 'flowState', 'workflow',
    ])

    def _detect_explicit_state_transitions(self, ast: Any) -> List[Tuple[str, str, int]]:
        """
        Find explicit state assignments in the AST and build transitions.

        Detects patterns like:
          order.status = "CHECKOUT"
          state = "PAID"
          this.phase = 'CONFIRMED'

        Returns list of (variable_path, assigned_value, line) tuples.
        """
        assignments: List[Tuple[str, str, int]] = []

        for node in self._parser.walk(ast):
            if node.type != 'AssignmentExpression':
                continue

            left = node.child_by_field_name('left')
            right = node.child_by_field_name('right')
            if not left or not right:
                continue

            # Right side must be a string literal
            if right.type not in ('string', 'String', 'Literal', 'template_string'):
                continue
            value_text = (right.text or '').strip()
            if len(value_text) < 3:
                continue
            # Strip quotes
            if value_text[0] in ('"', "'", '`'):
                value_text = value_text[1:-1]
            if not value_text:
                continue

            # Left side: check if it's a state-like variable
            var_path = (left.text or '').strip()

            # Simple identifier: state = "PAID"
            if left.type in ('Identifier', 'identifier'):
                if var_path.lower() in {p.lower() for p in self._STATE_VAR_PATTERNS}:
                    assignments.append((var_path, value_text, node.line))
                continue

            # Member expression: order.status = "CHECKOUT"
            if left.type in ('MemberExpression', 'member_expression'):
                prop = left.child_by_field_name('property')
                prop_name = (prop.text or '') if prop else ''
                if prop_name.lower() in {p.lower() for p in self._STATE_VAR_PATTERNS}:
                    assignments.append((var_path, value_text, node.line))

        if assignments:
            logger.debug(
                f"WorkflowStateModel: Found {len(assignments)} explicit state "
                f"transitions: {[(v, s) for v, s, _ in assignments]}"
            )

        return assignments

    def _transitions_to_steps(self, transitions: List[Tuple[str, str, int]],
                               file_path: str) -> List[WorkflowStep]:
        """
        Convert explicit state transitions into WorkflowStep objects.
        Ordered by line number to preserve code-order semantics.
        """
        steps: List[WorkflowStep] = []
        seen_values: Set[str] = set()

        sorted_trans = sorted(transitions, key=lambda t: t[2])
        for var_path, value, line in sorted_trans:
            if value in seen_values:
                continue
            seen_values.add(value)

            # Infer step type from value
            step_type = self._infer_step_from_state_value(value)

            steps.append(WorkflowStep(
                name=f"{value}",
                step_type=step_type,
                line=line,
                file_path=file_path,
                has_server_call=False,
                confidence=0.65,
            ))

        return steps

    def _infer_step_from_state_value(self, value: str) -> WorkflowStepType:
        """Infer step type from the string value of a state assignment."""
        v = value.lower()
        if any(k in v for k in ('cart', 'basket', 'bag')):
            return WorkflowStepType.CART
        if any(k in v for k in ('checkout', 'shipping', 'address')):
            return WorkflowStepType.CHECKOUT
        if any(k in v for k in ('pay', 'payment', 'charge', 'billing')):
            return WorkflowStepType.PAYMENT
        if any(k in v for k in ('confirm', 'success', 'complete', 'done', 'receipt')):
            return WorkflowStepType.CONFIRMATION
        if any(k in v for k in ('login', 'auth', 'signin', 'signup')):
            return WorkflowStepType.AUTH
        if any(k in v for k in ('coupon', 'promo', 'discount')):
            return WorkflowStepType.COUPON
        if any(k in v for k in ('init', 'start', 'begin', 'idle')):
            return WorkflowStepType.INIT
        return WorkflowStepType.GENERIC

    # ------------------------------------------------------------------
    # Step 1: Intents → Steps
    # ------------------------------------------------------------------

    def _intents_to_steps(self, intents: List[Any], ast: Any,
                          source: str, file_path: str) -> List[WorkflowStep]:
        """Convert FunctionIntent objects to WorkflowStep objects."""
        steps: List[WorkflowStep] = []
        seen_lines: Set[int] = set()

        for intent in intents:
            cat_value = intent.category.value if hasattr(intent.category, 'value') else str(intent.category)
            step_type = _INTENT_TO_STEP.get(cat_value, WorkflowStepType.GENERIC)

            # Skip generic/UI/tracking — not workflow steps
            if step_type == WorkflowStepType.GENERIC and cat_value not in ('data_fetch',):
                continue

            if intent.line in seen_lines:
                continue
            seen_lines.add(intent.line)

            # Check API endpoints for more precise step type
            for call in getattr(intent, 'api_calls', []):
                inferred = self._infer_step_from_path(call)
                if inferred != WorkflowStepType.GENERIC:
                    step_type = inferred
                    break

            steps.append(WorkflowStep(
                name=getattr(intent, 'name', '<unknown>'),
                step_type=step_type,
                line=intent.line,
                file_path=file_path,
                api_endpoints=list(getattr(intent, 'api_calls', [])),
                has_server_call=bool(getattr(intent, 'api_calls', [])),
                confidence=getattr(intent, 'confidence', 0.5),
            ))

        return steps

    def _infer_step_from_path(self, api_path: str) -> WorkflowStepType:
        """Infer step type from API endpoint path."""
        path_lower = api_path.lower()
        for fragments, step_type in _PATH_TO_STEP:
            if any(frag in path_lower for frag in fragments):
                return step_type
        return WorkflowStepType.GENERIC

    # ------------------------------------------------------------------
    # Step 2: Enrich from AST
    # ------------------------------------------------------------------

    def _enrich_steps_from_ast(self, steps: List[WorkflowStep],
                               ast: Any, source: str):
        """Find additional API calls near each step's line range."""
        lines = source.split('\n')
        for step in steps:
            # Look for fetch/axios calls in the function body range
            for node in self._parser.walk(ast):
                if node.type != 'CallExpression':
                    continue
                if abs(node.line - step.line) > 30:
                    continue

                callee = self._parser.get_callee_name(node) or ''
                if not callee:
                    continue

                callee_lower = callee.lower()
                if any(s in callee_lower for s in _SERVER_CALL_INDICATORS):
                    step.has_server_call = True

                    # Try to extract endpoint URL from first string arg
                    url = self._extract_first_string_arg(node)
                    if url and url not in step.api_endpoints:
                        step.api_endpoints.append(url)

                        # Refine step type from discovered endpoint
                        inferred = self._infer_step_from_path(url)
                        if inferred != WorkflowStepType.GENERIC:
                            step.step_type = inferred

    def _extract_first_string_arg(self, call_node: ASTNode) -> Optional[str]:
        """Get the first string literal argument."""
        for child in (call_node.children or []):
            if child.type == 'arguments':
                for arg in (child.children or []):
                    if arg.type in ('string', 'template_string', 'String', 'Literal'):
                        text = (arg.text or '').strip()
                        if len(text) >= 2 and text[0] in ('"', "'", '`'):
                            return text[1:-1]
                        return text
        return None

    # ------------------------------------------------------------------
    # Step 3: Order steps
    # ------------------------------------------------------------------

    def _order_steps(self, steps: List[WorkflowStep]) -> List[WorkflowStep]:
        """
        Order steps by natural workflow order.
        Steps of the same type are ordered by line number.
        """
        def sort_key(step: WorkflowStep):
            try:
                natural_idx = _PAYMENT_WORKFLOW_ORDER.index(step.step_type)
            except ValueError:
                natural_idx = len(_PAYMENT_WORKFLOW_ORDER)
            return (natural_idx, step.line)

        return sorted(steps, key=sort_key)

    # ------------------------------------------------------------------
    # Step 4: Build transitions
    # ------------------------------------------------------------------

    def _build_transitions(self, steps: List[WorkflowStep],
                           ast: Any, source: str) -> List[WorkflowTransition]:
        """Build transitions between adjacent steps."""
        transitions: List[WorkflowTransition] = []

        for i in range(len(steps) - 1):
            from_step = steps[i]
            to_step = steps[i + 1]

            # Check for server validation between these steps
            has_validation = self._has_server_validation_between(
                from_step.line, to_step.line, ast)

            transitions.append(WorkflowTransition(
                from_step=from_step.name,
                to_step=to_step.name,
                has_server_validation=has_validation,
                client_only_gap=not has_validation,
                data_modifiable=not has_validation,
            ))

        return transitions

    def _has_server_validation_between(self, start_line: int, end_line: int,
                                       ast: Any) -> bool:
        """Check if there's a server call between two line ranges."""
        for node in self._parser.walk(ast):
            if node.line <= start_line or node.line >= end_line:
                continue
            if node.type != 'CallExpression':
                continue

            callee = self._parser.get_callee_name(node) or ''
            if any(s in callee.lower() for s in _SERVER_CALL_INDICATORS):
                return True

        return False

    # ------------------------------------------------------------------
    # Step 5: Skip opportunities
    # ------------------------------------------------------------------

    def _find_skip_opportunities(self, steps: List[WorkflowStep],
                                 transitions: List[WorkflowTransition]) -> List[str]:
        """Identify opportunities to skip or reorder steps."""
        opportunities: List[str] = []

        for trans in transitions:
            if trans.client_only_gap:
                opportunities.append(
                    f"No server validation between '{trans.from_step}' and "
                    f"'{trans.to_step}' — step may be skippable"
                )

            if trans.data_modifiable:
                opportunities.append(
                    f"Data can be modified between '{trans.from_step}' and "
                    f"'{trans.to_step}' — intercept and modify request"
                )

        # Check if entire workflow lacks server orchestration
        if len(steps) >= 3:
            server_steps = sum(1 for s in steps if s.has_server_call)
            if server_steps < len(steps) // 2:
                opportunities.append(
                    f"Workflow has {len(steps)} steps but only {server_steps} "
                    f"involve server calls — client-side orchestration may be bypassable"
                )

        # Check for missing intermediate states in expected workflow order
        self._detect_missing_intermediate_states(steps, opportunities)

        # Check for direct-callable final steps
        if len(steps) >= 2:
            final = steps[-1]
            if final.api_endpoints:
                opportunities.append(
                    f"Final step '{final.name}' calls {final.api_endpoints[0]} — "
                    f"test calling this endpoint directly, skipping all prior steps"
                )

        return opportunities

    def _detect_missing_intermediate_states(self, steps: List[WorkflowStep],
                                             opportunities: List[str]):
        """
        Flag when intermediate states in the expected workflow order are missing.

        If detected steps are [CART, PAYMENT] but the natural order is
        CART → CHECKOUT → PAYMENT, the missing CHECKOUT is a skip risk.
        """
        if len(steps) < 2:
            return

        present_types = {s.step_type for s in steps}
        present_ordered = []
        for st in _PAYMENT_WORKFLOW_ORDER:
            if st in present_types:
                present_ordered.append(st)

        if len(present_ordered) < 2:
            return

        for i in range(len(present_ordered) - 1):
            first = present_ordered[i]
            second = present_ordered[i + 1]
            try:
                idx_first = _PAYMENT_WORKFLOW_ORDER.index(first)
                idx_second = _PAYMENT_WORKFLOW_ORDER.index(second)
            except ValueError:
                continue

            # Check for gaps between them in the natural order
            gap_types = []
            for j in range(idx_first + 1, idx_second):
                expected = _PAYMENT_WORKFLOW_ORDER[j]
                if expected not in present_types:
                    gap_types.append(expected.value)

            if gap_types:
                opportunities.append(
                    f"Missing intermediate state(s) {gap_types} between "
                    f"'{first.value}' and '{second.value}' — "
                    f"workflow may allow skipping these steps"
                )

    def _build_state_transition_graph(self, explicit_transitions: List[Tuple[str, str, int]]) -> Tuple[Dict, List[str]]:
        """
        Build state transition graph and detect illegal jumps.
        Returns: (graph_dict, illegal_jump_warnings)
        """
        # Build directed graph from transitions  
        graph = {}
        illegal_jumps = []
        
        # Known valid workflow order
        valid_order = ['CART', 'CHECKOUT', 'PAYMENT', 'CONFIRMED', 'SHIPPED', 'DELIVERED']
        order_indices = {state: i for i, state in enumerate(valid_order)}
        
        # Enhanced: Irreversible states (PATCH #5A)
        irreversible_states = {'PAID', 'COMPLETED', 'CONFIRMED', 'FINALIZED', 'SHIPPED', 'DELIVERED'}
        
        for from_state, to_state, line in explicit_transitions:
            from_clean = from_state.upper()
            to_clean = to_state.upper()
            
            # Add edge to graph
            if from_clean not in graph:
                graph[from_clean] = []
            graph[from_clean].append(to_clean)
            
            # Enhanced: Irreversible state rule (PATCH #5A)
            if from_clean in irreversible_states:
                # Check if transitioning from irreversible state to earlier state
                if (from_clean in order_indices and to_clean in order_indices and
                    order_indices[to_clean] < order_indices[from_clean]):
                    illegal_jumps.append(
                        f"Irreversible state violation: {from_clean} → {to_clean} (line {line}) "
                        f"— {from_clean} should be final state, cannot go back to {to_clean}"
                    )
                elif to_clean in ('CART', 'PENDING', 'DRAFT', 'CHECKOUT'):
                    illegal_jumps.append(
                        f"Irreversible state violation: {from_clean} → {to_clean} (line {line}) "
                        f"— {from_clean} cannot transition to pre-completion state {to_clean}"
                    )
            
            # Check for illegal jumps (skipping required intermediate states)
            if from_clean in order_indices and to_clean in order_indices:
                from_idx = order_indices[from_clean]
                to_idx = order_indices[to_clean]
                
                # Detect backward jumps (e.g., PAYMENT → CART)
                if to_idx < from_idx:
                    risk_level = "HIGH" if from_clean in irreversible_states else "MEDIUM"
                    illegal_jumps.append(
                        f"{risk_level} RISK — Potentially reversible state transition: {from_clean} → {to_clean} "
                        f"(line {line}) may allow workflow backtracking"
                    )
                
                # Enhanced: Large jumps rule with risk scoring (PATCH #5B)
                elif to_idx - from_idx > 1:  # Stricter: any skip is risky
                    skipped = valid_order[from_idx + 1:to_idx]
                    risk_level = "HIGH" if len(skipped) > 2 else "MEDIUM"
                    illegal_jumps.append(
                        f"{risk_level} RISK — Large state jump: {from_clean} → {to_clean} (line {line}) "
                        f"skips critical states {skipped} — increases workflow bypass risk"
                    )
        
        return graph, illegal_jumps

    def merge_cross_file_steps(self, global_graph):
        """
        Merge cross-file workflow steps using global graph transitive callers.
        
        For each step, find all functions that can eventually call it
        and add them as additional workflow steps.
        """
        if not hasattr(self, 'steps'):
            return
            
        for step in list(self.steps):  # Create a copy to avoid modifying during iteration
            callers = global_graph.compute_transitive_callers(step.name)
            for caller in callers:
                self.steps.append(
                    WorkflowStep(
                        name=caller,
                        step_type=step.step_type,
                        line=0,
                        file_path=step.file_path,
                        api_endpoints=[],
                        has_server_call=False,
                        confidence=step.confidence * 0.8  # Lower confidence for inferred steps
                    )
                )
