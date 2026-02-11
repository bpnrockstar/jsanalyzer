"""
Role Inference Engine — Flaws #1, #6, #10
==========================================

Labels variables by ROLE (not name) through pure AST data-flow analysis.
Works on fully minified code where variable names are meaningless.

Roles:
  USER_INPUT, DERIVED_DATA, API_PAYLOAD, AUTH_DECISION,
  PAYMENT_DATA, API_RESPONSE, PRIVILEGE_FLAG, STATE_FLAG,
  CONFIG_VALUE, REDIRECT_TARGET, CRYPTO_KEY, UNKNOWN

Owner labels (Flaw #10):
  CLIENT  — data originates from DOM / URL / localStorage
  SERVER  — data originates from fetch/XHR response
  THIRD_PARTY — data flows through third-party library calls

Algorithm:
  Pass 1   — Function parameters → USER_INPUT (0.55 confidence)
  Pass 2   — Declaration/assignment RHS → source-based role
  Pass 2.5 — Name-based heuristic fallback (isAdmin → PRIVILEGE_FLAG at 0.45)
  Pass 3   — Sink-based upgrade (var used in fetch body → API_PAYLOAD)
  Pass 4   — Multi-hop propagation (x=y, z=x with decay)
  Pass 5   — Owner inference from data origin
"""

import logging
import re
from enum import Enum
from typing import Dict, List, Set, Any, Optional, Tuple
from dataclasses import dataclass, field

from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)


# =====================================================================
# Enums
# =====================================================================

class VariableRole(Enum):
    """Role of a variable inferred from data flow, not name."""
    USER_INPUT = "user_input"
    DERIVED_DATA = "derived_data"
    API_PAYLOAD = "api_payload"
    AUTH_DECISION = "auth_decision"
    PAYMENT_DATA = "payment_data"
    API_RESPONSE = "api_response"
    PRIVILEGE_FLAG = "privilege_flag"
    STATE_FLAG = "state_flag"
    CONFIG_VALUE = "config_value"
    REDIRECT_TARGET = "redirect_target"
    CRYPTO_KEY = "crypto_key"
    UNKNOWN = "unknown"


class OwnerType(Enum):
    """Where the data originates — reduces FPs (Flaw #10)."""
    CLIENT = "client"           # DOM / URL / localStorage / user events
    SERVER = "server"           # fetch/XHR response bodies
    THIRD_PARTY = "third_party" # Data via 3rd-party lib calls
    UNKNOWN = "unknown"


# =====================================================================
# Data structures
# =====================================================================

@dataclass
class InferredRole:
    """Complete role description for a single variable."""
    name: str
    role: VariableRole
    confidence: float
    owner: OwnerType = OwnerType.UNKNOWN
    assigned_from: str = ""             # e.g. "parameter of pay()"
    flows_to: List[str] = field(default_factory=list)
    line_first_seen: int = 0
    propagation_chain: List[str] = field(default_factory=list)  # [a, b, c] = a→b→c
    is_mutable_over_time: bool = False  # PATCH #4: temporal mutation flag


# =====================================================================
# Source / Sink pattern tables (matched against AST callee + member text)
# =====================================================================

# RHS patterns → (role, owner)
_SOURCE_ROLE_MAP: List[Tuple[List[str], VariableRole, OwnerType]] = [
    # Client-side user input
    (['location.search', 'location.hash', 'location.href', 'location.pathname',
      'document.URL', 'document.referrer', 'window.name',
      'URLSearchParams', 'useSearchParams', 'useParams',
      'document.getElementById', 'document.querySelector',
      'req.body', 'req.query', 'req.params', 'request.body',
      'event.data', 'postMessage', '.value'],
     VariableRole.USER_INPUT, OwnerType.CLIENT),

    # Server API response
    (['response.json', 'response.text', 'res.json', 'res.data',
      'response.data', '.json()', 'useQuery', 'useSWR', 'useFetch'],
     VariableRole.API_RESPONSE, OwnerType.SERVER),

    # Auth tokens (client storage)
    (['localStorage.getItem', 'sessionStorage.getItem', 'getCookie',
      'document.cookie'],
     VariableRole.AUTH_DECISION, OwnerType.CLIENT),

    # Crypto keys
    (['crypto.subtle', 'createHash', 'createHmac', 'crypto.randomBytes',
      'publicKey', 'privateKey', 'secretKey'],
     VariableRole.CRYPTO_KEY, OwnerType.CLIENT),

    # Config values (third-party / env)
    (['process.env', 'import.meta.env', 'config.', '__CONFIG__'],
     VariableRole.CONFIG_VALUE, OwnerType.THIRD_PARTY),
]

# Sink patterns: if a variable appears in these contexts, UPGRADE its role
_SINK_UPGRADE_MAP: List[Tuple[List[str], VariableRole]] = [
    # Used in fetch/XHR body → API_PAYLOAD
    (['fetch(', 'axios.post', 'axios.put', 'axios.patch',
      'XMLHttpRequest', '$.ajax', 'http.post', 'http.put'],
     VariableRole.API_PAYLOAD),

    # Used in location redirect → REDIRECT_TARGET
    (['location.href', 'location.assign', 'location.replace',
      'window.open', 'navigate(', 'redirect('],
     VariableRole.REDIRECT_TARGET),

    # Used in auth decision conditionals → AUTH_DECISION
    (['isAdmin', 'isAuthenticated', 'hasPermission', 'role ===',
      'role ==', 'canAccess', 'isPremium'],
     VariableRole.AUTH_DECISION),
]

# Third-party library name prefixes
_THIRD_PARTY_PREFIXES = frozenset([
    'stripe', 'paypal', 'braintree', 'razorpay', 'square',
    'firebase', 'supabase', 'auth0', 'okta', 'clerk',
    'sentry', 'datadog', 'amplitude', 'mixpanel', 'segment',
    'lodash', 'underscore', 'moment', 'dayjs', 'luxon',
])

# Payment-context API path fragments
_PAYMENT_PATH_FRAGMENTS = frozenset([
    '/pay', '/checkout', '/charge', '/order', '/billing',
    '/subscribe', '/invoice', '/refund', '/transfer',
    '/payment', '/purchase', '/cart',
])


# =====================================================================
# Name-based heuristic patterns (Pass 2.5 — low-confidence fallback)
# =====================================================================
# These only fire when source/sink analysis hasn't already assigned a role.
# Confidence is intentionally low so data-flow results always win.

_NAME_HEURISTIC_PATTERNS: List[Tuple[re.Pattern, VariableRole, OwnerType, float]] = [
    # Auth / privilege flags
    (re.compile(
        r'^(?:is|has|can|should|allow|require|need|check)'
        r'(?:Admin|Auth|Authenticated|LoggedIn|Verified|Owner|Paid|Premium|'
        r'Subscribed|Role|Permission|Access|Authorized|Enabled|Active|Valid|'
        r'Moderator|SuperUser|Staff|Manager|Allowed|Approved|Granted)',
        re.IGNORECASE,
    ), VariableRole.PRIVILEGE_FLAG, OwnerType.CLIENT, 0.45),

    # Bare auth-related names
    (re.compile(
        r'^(?:admin|role|permission|authLevel|accessLevel|userRole|'
        r'privilege|clearance|tier|memberType)$',
        re.IGNORECASE,
    ), VariableRole.PRIVILEGE_FLAG, OwnerType.CLIENT, 0.40),

    # State / workflow flags
    (re.compile(
        r'^(?:step|stage|phase|status|state|mode|current(?:Step|Stage|Phase)|'
        r'workflow|progress|flow)$',
        re.IGNORECASE,
    ), VariableRole.STATE_FLAG, OwnerType.CLIENT, 0.40),

    # Payment / price names
    (re.compile(
        r'^(?:price|amount|total|subtotal|discount|balance|cost|fee|'
        r'quantity|qty|tax|shipping|credit|charge|payment|tip)$',
        re.IGNORECASE,
    ), VariableRole.PAYMENT_DATA, OwnerType.CLIENT, 0.40),

    # Redirect target names
    (re.compile(
        r'^(?:redirect(?:Url|Uri|To|Path)?|returnUrl|returnTo|next(?:Url)?|'
        r'callbackUrl|goto|destination|target(?:Url)?)$',
        re.IGNORECASE,
    ), VariableRole.REDIRECT_TARGET, OwnerType.CLIENT, 0.40),
]


class RoleInferenceEngine:
    """
    Infers variable roles from pure AST data flow.

    Works on minified code:
      function f(a){ let b=a; fetch("/api/pay",{body:b}); }
    →  a = USER_INPUT (param, 0.55)
       b = DERIVED_DATA (from a, 0.44)
       b upgraded → API_PAYLOAD (fetch body sink)
       context = PAYMENT (endpoint contains "/pay")
    """

    def __init__(self, parser: Optional[ASTParser] = None):
        self._parser = parser or ASTParser()

    def infer_all(self, ast: Any, source: str, 
                  global_data_graph: Optional[Any] = None,
                  file_path: str = "") -> Dict[str, InferredRole]:
        """
        Full 5.5-pass role inference.
        
        PATCH #2: Enhanced with cross-function mutation tracking.

        Returns dict mapping variable_name → InferredRole.
        """
        if ast is None:
            return {}

        roles: Dict[str, InferredRole] = {}

        # Pass 1: Function parameters → USER_INPUT
        self._pass_function_params(ast, roles)
        
        # Pass 1.5: Process destructured parameter properties  
        self._process_pending_destructured_properties(roles)

        # Pass 2: Declarations + assignments → source-based roles
        self._pass_source_roles(ast, roles)

        # Pass 2.1: Object construction tracking → property-level roles
        self._pass_property_roles(ast, roles)

        # Pass 2.5: Name-based heuristic fallback (low confidence)
        # Only assigns roles to identifiers NOT already covered by Passes 1-2.
        self._pass_name_heuristics(ast, roles)

        # Pass 3: Sink-based upgrade (fetch body, redirect target, etc.)
        self._pass_sink_upgrades(ast, source, roles)

        # Pass 4: Multi-hop propagation with confidence decay
        self._pass_propagation(ast, roles, max_iterations=3)

        # Pass 4.5: Temporal mutation detection (PATCH #4)
        self._pass_temporal_mutation_detection(ast, roles)

        # Pass 5: Infer owner from origin
        self._pass_owner_inference(roles)

        # =====================================================================
        # PATCH #2 — Cross-function mutation tracking integration
        # =====================================================================
        if global_data_graph:
            self._track_cross_function_access(ast, roles, global_data_graph, file_path)

        return roles

    # ------------------------------------------------------------------
    # Pass 1: Function parameters → USER_INPUT
    # ------------------------------------------------------------------

    def _pass_function_params(self, ast: Any, roles: Dict[str, InferredRole]):
        """
        Every function parameter is a potential entry point.
        Label as USER_INPUT with low confidence (0.55).

        AST pattern:
          FunctionDeclaration / ArrowFunctionExpression / FunctionExpression
            └── formal_parameters / params
                └── Identifier / pattern nodes
        """
        _FUNC_TYPES = frozenset([
            'FunctionDeclaration', 'FunctionExpression',
            'ArrowFunctionExpression', 'MethodDefinition',
        ])

        for node in self._parser.walk(ast):
            if node.type not in _FUNC_TYPES:
                continue

            func_name = self._get_func_name(node)
            params = self._extract_params(node)

            for param_name, line in params:
                if param_name and param_name not in roles:
                    roles[param_name] = InferredRole(
                        name=param_name,
                        role=VariableRole.USER_INPUT,
                        confidence=0.55,
                        assigned_from=f"parameter of {func_name}()",
                        line_first_seen=line,
                        propagation_chain=[param_name],
                    )

    def _extract_params(self, func_node: ASTNode) -> List[Tuple[str, int]]:
        """Extract parameter names from a function node."""
        params: List[Tuple[str, int]] = []

        # Tree-sitter: formal_parameters child
        params_node = func_node.child_by_field_name('parameters')
        if params_node is None:
            # Esprima style: node.params list
            if hasattr(func_node.node, 'params'):
                for p in func_node.node.params:
                    wrapped = ASTNode(p, _source_code=func_node._source_code)
                    name = self._extract_param_name(wrapped)
                    if name:
                        params.append((name, wrapped.line))
                return params
            return params

        for child in (params_node.children or []):
            name = self._extract_param_name(child)
            if name:
                params.append((name, child.line))

        return params

    def _extract_param_name(self, node: ASTNode) -> Optional[str]:
        """Extract name from a parameter node (handles destructuring)."""
        if node.type in ('Identifier', 'identifier'):
            return node.text or None

        # Destructured: { a, b } — extract each key
        if node.type in ('ObjectPattern', 'object_pattern'):
            # Enhanced: extract ALL destructured properties and create nested roles
            return self._extract_destructured_properties(node)

        # Use helper for remaining patterns
        return self._continue_extract_param_name(node)

    def _extract_destructured_properties(self, object_pattern_node: ASTNode) -> Optional[str]:
        """
        Enhanced destructuring handler for function pay({ price, userId }) patterns.
        Returns the parameter name and registers nested property roles.
        """
        # For destructured object params, we'll use the pattern text or 'data' as base name
        base_param_name = None
        
        # Look for destructured properties  
        properties = []
        for child in (object_pattern_node.children or []):
            if child.type in ('shorthand_property_identifier_pattern',
                              'Identifier', 'identifier', 
                              'shorthand_property_identifier',
                              'Property', 'property'):
                prop_name = child.text or ''
                if prop_name:
                    properties.append(prop_name)
                    
        # If we have properties, use first one as base or 'data'
        if properties:
            base_param_name = 'data'  # Generic name for destructured object
            
            # Mark the destructured properties for later processing
            if not hasattr(self, '_pending_destructured_props'):
                self._pending_destructured_props = []
            
            self._pending_destructured_props.append({
                'base_name': base_param_name,
                'properties': properties,
                'line': object_pattern_node.line
            })
            
        return base_param_name

    def _process_pending_destructured_properties(self, roles: Dict[str, InferredRole]):
        """
        Process destructured properties after main parameter assignment.
        Called after Pass 1 to create nested property roles.
        """
        if not hasattr(self, '_pending_destructured_props'):
            return
            
        for destructured in self._pending_destructured_props:
            base_name = destructured['base_name']
            properties = destructured['properties']
            line = destructured['line']
            
            for prop in properties:
                nested_name = f"{base_name}.{prop}"
                
                # Infer role based on property name patterns
                prop_role = self._infer_role_from_property_name(prop)
                
                roles[nested_name] = InferredRole(
                    name=nested_name,
                    role=prop_role,
                    confidence=0.65,  # Medium confidence for destructured props
                    owner=OwnerType.CLIENT,  # Destructured params are client-provided
                    assigned_from=f"destructured parameter {prop}",
                    line_first_seen=line,
                    propagation_chain=[nested_name],
                )
                
        # Clear pending properties
        self._pending_destructured_props = []

    def _infer_role_from_property_name(self, prop_name: str) -> VariableRole:
        """Infer role from destructured property name."""
        prop_lower = prop_name.lower()
        
        # Payment-related properties
        if any(keyword in prop_lower for keyword in ['price', 'amount', 'cost', 'total', 'payment']):
            return VariableRole.PAYMENT_DATA
            
        # Identity properties  
        if any(keyword in prop_lower for keyword in ['userid', 'user_id', 'id', 'uuid']):
            return VariableRole.AUTH_DECISION
            
        # Generic user input for other destructured properties
        return VariableRole.USER_INPUT

    def _continue_extract_param_name(self, node: ASTNode) -> Optional[str]:
        """Continue the parameter extraction - handles remaining patterns."""
        # Rest parameter: ...args
        if node.type in ('RestElement', 'rest_pattern'):
            if hasattr(node.node, 'argument'):
                arg_node = ASTNode(node.node.argument, _source_code=node._source_code)
                return self._extract_param_name(arg_node)

        # Assignment pattern: param = defaultValue  
        if node.type in ('AssignmentPattern', 'assignment_pattern'):
            left = node.child_by_field_name('left')
            if left:
                return self._extract_param_name(left)

        # Array pattern: [a, b]
        if node.type in ('ArrayPattern', 'array_pattern'):
            for child in (node.children or []):
                if child.type in ('Identifier', 'identifier'):
                    return child.text or None

        return None

        return None

    # ------------------------------------------------------------------
    # Pass 2: Declarations & assignments → source-based roles
    # ------------------------------------------------------------------

    def _pass_source_roles(self, ast: Any, roles: Dict[str, InferredRole]):
        """
        Walk VariableDeclarator + AssignmentExpression nodes.
        Match RHS text against _SOURCE_ROLE_MAP patterns.
        """
        for node in self._parser.walk(ast):
            if node.type == 'VariableDeclarator':
                name_node = node.child_by_field_name('name')
                init_node = node.child_by_field_name('value')
                if name_node and init_node:
                    var_name = name_node.text or ''
                    rhs_text = init_node.text or ''
                    self._assign_from_source(var_name, rhs_text, node.line, roles)

            elif node.type == 'AssignmentExpression':
                left = node.child_by_field_name('left')
                right = node.child_by_field_name('right')
                if left and right:
                    var_name = left.text or ''
                    # Strip 'this.' prefix
                    if '.' in var_name:
                        var_name = var_name.rsplit('.', 1)[-1]
                    rhs_text = right.text or ''
                    self._assign_from_source(var_name, rhs_text, node.line, roles)

    def _assign_from_source(self, var_name: str, rhs_text: str, line: int,
                            roles: Dict[str, InferredRole]):
        """Match RHS against known source patterns."""
        if not var_name or not rhs_text:
            return

        rhs_lower = rhs_text.lower()

        for patterns, role, owner in _SOURCE_ROLE_MAP:
            for pat in patterns:
                if pat.lower() in rhs_lower:
                    confidence = 0.85 if len(pat) > 8 else 0.70
                    # Don't downgrade existing higher-confidence role
                    existing = roles.get(var_name)
                    if existing and existing.confidence >= confidence:
                        continue
                    roles[var_name] = InferredRole(
                        name=var_name,
                        role=role,
                        confidence=confidence,
                        owner=owner,
                        assigned_from=pat,
                        line_first_seen=line,
                        propagation_chain=[var_name],
                    )
                    return

    # ------------------------------------------------------------------
    # Pass 2.1: Object construction → property-level roles
    # ------------------------------------------------------------------

    def _pass_property_roles(self, ast: Any, roles: Dict[str, InferredRole]):
        """
        Track property-level data flow through object construction.

        For:  const payload = { amount: data.price };
              fetch("/pay", { body: payload });

        This pass:
          1. Finds ObjectExpression on RHS of assignments/declarations
          2. For each Property, resolves the VALUE back to roles
          3. Records "parent.key" as a derived role: payload.amount → from data.price
          4. Also tracks MemberExpression reads: data.price → USER_INPUT if data is
        """
        for node in self._parser.walk(ast):
            # --- Track member-expression reads: data.price ---
            if node.type in ('MemberExpression', 'member_expression'):
                obj = node.child_by_field_name('object')
                prop = node.child_by_field_name('property')
                if obj and prop:
                    obj_name = obj.text or ''
                    prop_name = prop.text or ''
                    dotted = f"{obj_name}.{prop_name}"

                    # If the object has a role, the property inherits it
                    if obj_name in roles and dotted not in roles:
                        parent = roles[obj_name]
                        roles[dotted] = InferredRole(
                            name=dotted,
                            role=parent.role,
                            confidence=round(parent.confidence * 0.90, 2),
                            owner=parent.owner,
                            assigned_from=f"property of {obj_name}",
                            line_first_seen=node.line,
                            propagation_chain=parent.propagation_chain + [dotted],
                        )

            # --- Track object literal construction: { key: value } ---
            if node.type != 'VariableDeclarator':
                continue

            name_node = node.child_by_field_name('name')
            init_node = node.child_by_field_name('value')
            if not name_node or not init_node:
                continue
            if init_node.type not in ('ObjectExpression', 'object'):
                continue

            obj_var = name_node.text or ''
            if not obj_var:
                continue

            for child in (init_node.children or []):
                if child.type not in ('Property', 'property', 'pair'):
                    continue
                key_node = child.child_by_field_name('key')
                val_node = child.child_by_field_name('value')
                if not key_node or not val_node:
                    continue

                key_text = key_node.text or ''
                dotted_key = f"{obj_var}.{key_text}"

                # Resolve value → role
                val_role = self._resolve_value_role(val_node, roles)
                if val_role and dotted_key not in roles:
                    roles[dotted_key] = InferredRole(
                        name=dotted_key,
                        role=val_role.role,
                        confidence=round(val_role.confidence * 0.85, 2),
                        owner=val_role.owner,
                        assigned_from=f"object property {obj_var}.{key_text} ← {val_role.name}",
                        line_first_seen=child.line,
                        propagation_chain=val_role.propagation_chain + [dotted_key],
                    )

    def _resolve_value_role(self, val_node: ASTNode,
                            roles: Dict[str, InferredRole]) -> Optional[InferredRole]:
        """Resolve an expression node to its role, if known."""
        if val_node.type in ('Identifier', 'identifier'):
            return roles.get(val_node.text or '')

        # MemberExpression: data.price
        if val_node.type in ('MemberExpression', 'member_expression'):
            obj = val_node.child_by_field_name('object')
            prop = val_node.child_by_field_name('property')
            if obj and prop:
                dotted = f"{obj.text or ''}.{prop.text or ''}"
                role = roles.get(dotted)
                if role:
                    return role
                # Fall back to the object itself
                return roles.get(obj.text or '')

        # CallExpression: someFunction() — check the callee
        if val_node.type in ('CallExpression', 'call_expression'):
            callee = self._parser.get_callee_name(val_node) or ''
            return roles.get(callee)

        return None

    # ------------------------------------------------------------------
    # Pass 2.5: Name-based heuristic fallback (low confidence)
    # ------------------------------------------------------------------

    def _pass_name_heuristics(self, ast: Any, roles: Dict[str, InferredRole]):
        """
        Scan all Identifier nodes and assign roles based on NAME PATTERNS
        when no higher-confidence role was assigned by Passes 1-2.

        This is deliberately low-confidence (0.40-0.45) so that any data-flow
        based result from Pass 2 or later passes will always override it.

        Purpose: Enable DecisionFlowAnalyzer to produce facts for common
        auth patterns like ``if (isAdmin) { ... }`` even when the variable
        has no prior assignment in the same file (e.g., global/closure vars).
        """
        seen: Set[str] = set()

        for node in self._parser.walk(ast):
            if node.type not in ('Identifier', 'identifier'):
                continue

            name = node.text
            if not name or name in seen:
                continue
            seen.add(name)

            # Skip if already assigned a concrete role by Pass 1 or Pass 2
            if name in roles and roles[name].role != VariableRole.UNKNOWN:
                continue

            for pattern, role, owner, confidence in _NAME_HEURISTIC_PATTERNS:
                if pattern.search(name):
                    roles[name] = InferredRole(
                        name=name,
                        role=role,
                        confidence=confidence,
                        owner=owner,
                        assigned_from=f"name heuristic: {pattern.pattern[:40]}",
                        line_first_seen=node.line,
                        propagation_chain=[name],
                    )
                    break

    # ------------------------------------------------------------------
    # Pass 3: Sink-based role upgrades
    # ------------------------------------------------------------------

    def _pass_sink_upgrades(self, ast: Any, source: str,
                            roles: Dict[str, InferredRole]):
        """
        If a variable appears in a security-relevant SINK, upgrade its role.

        Key pattern: fetch("/api/pay", { body: someVar })
          → someVar gets API_PAYLOAD role
          → if endpoint contains /pay → also PAYMENT_DATA context
        """
        for node in self._parser.walk(ast):
            if node.type != 'CallExpression':
                continue

            callee_name = self._parser.get_callee_name(node) or ''
            if not callee_name:
                continue

            callee_lower = callee_name.lower()

            # --- fetch / axios / XHR body arguments ---
            # Match against known fetch/ajax callee names
            is_fetch_like = any(
                callee_lower == s or callee_lower.endswith('.' + s)
                for s in ('fetch', 'axios', 'ajax', 'xmlhttprequest')
            ) or any(
                s in callee_lower
                for s in ('axios.post', 'axios.put', 'axios.patch',
                          'http.post', 'http.put', 'http.request',
                          '$.ajax', 'http.get')
            )
            if is_fetch_like:
                self._upgrade_fetch_args(node, callee_name, source, roles)

            # --- location redirect ---
            # Match redirect-related callee names precisely
            is_redirect_like = any(
                callee_lower == s or callee_lower.endswith('.' + s)
                for s in ('navigate', 'redirect')
            ) or any(
                s in callee_lower
                for s in ('location.assign', 'location.replace', 'window.open')
            )
            if is_redirect_like:
                self._upgrade_call_args(node, VariableRole.REDIRECT_TARGET, roles)

    def _upgrade_fetch_args(self, call_node: ASTNode, callee_name: str,
                            source: str, roles: Dict[str, InferredRole]):
        """
        For fetch(url, { body: X }) or axios.post(url, data),
        find X and upgrade to API_PAYLOAD.
        Also detect if the URL is a payment endpoint → PAYMENT_DATA.
        """
        args = self._get_call_args(call_node)
        if not args:
            return

        # Detect payment context from URL argument
        is_payment = False
        if args:
            first_arg_text = (args[0].text or '').lower()
            if any(frag in first_arg_text for frag in _PAYMENT_PATH_FRAGMENTS):
                is_payment = True

        # Find body/data argument identifiers
        body_vars: Set[str] = set()
        for arg in args:
            # Object literal: { body: someVar } or { data: someVar }
            if arg.type in ('ObjectExpression', 'object'):
                for child in (arg.children or []):
                    if child.type in ('Property', 'property', 'pair'):
                        key = child.child_by_field_name('key')
                        value = child.child_by_field_name('value')
                        if key and value:
                            key_text = (key.text or '').lower()
                            if key_text in ('body', 'data', 'params', 'payload'):
                                # value could be identifier or object
                                self._collect_identifiers(value, body_vars)
            # Plain identifier: axios.post(url, data)
            elif arg.type in ('Identifier', 'identifier'):
                body_vars.add(arg.text or '')

        # Upgrade found variables
        target_role = VariableRole.PAYMENT_DATA if is_payment else VariableRole.API_PAYLOAD
        for var_name in body_vars:
            if not var_name:
                continue
            existing = roles.get(var_name)
            if existing:
                # Keep existing role but add flow_to + upgrade if payment
                existing.flows_to.append(callee_name)
                if is_payment and existing.role != VariableRole.PAYMENT_DATA:
                    existing.role = target_role
                    existing.confidence = max(existing.confidence, 0.80)
                elif existing.role == VariableRole.USER_INPUT:
                    # USER_INPUT flowing to fetch body → becomes API_PAYLOAD
                    existing.role = VariableRole.API_PAYLOAD
                    existing.confidence = max(existing.confidence, 0.75)
            else:
                roles[var_name] = InferredRole(
                    name=var_name,
                    role=target_role,
                    confidence=0.70,
                    assigned_from=f"passed to {callee_name}",
                    flows_to=[callee_name],
                    line_first_seen=call_node.line,
                    propagation_chain=[var_name],
                )

            # Pass 3.5: Backtrack into object properties
            # If payload is used in fetch body AND endpoint is payment,
            # find payload.amount etc. in roles and upgrade to PAYMENT_DATA
            if is_payment:
                self._backtrack_property_roles(var_name, target_role,
                                              callee_name, call_node.line, roles)

    def _backtrack_property_roles(self, parent_var: str, target_role: VariableRole,
                                  callee_name: str, line: int,
                                  roles: Dict[str, InferredRole]):
        """
        Pass 3.5 — When a variable is used in a payment fetch body,
        backtrack into its object properties and upgrade them.

        For: const payload = { amount: data.price };
             fetch("/pay", { body: payload });

        Upgrades: payload.amount → PAYMENT_DATA (traced from data.price)

        Checks all "parent_var.key" entries in roles and upgrades.
        """
        prefix = f"{parent_var}."
        for key, role_info in list(roles.items()):
            if not key.startswith(prefix):
                continue
            # Only upgrade if the property isn't already PAYMENT_DATA
            if role_info.role == VariableRole.PAYMENT_DATA:
                continue
            role_info.role = target_role
            role_info.confidence = max(role_info.confidence, 0.78)
            role_info.flows_to.append(callee_name)
            logger.debug(
                f"Pass 3.5: {key} upgraded to {target_role.value} "
                f"(backtracked from {parent_var} in {callee_name})"
            )
            
        # Enhanced: Deep nested object propagation for complex structures
        self._propagate_deep_object_nesting(parent_var, target_role, callee_name, line, roles)

    def _propagate_deep_object_nesting(self, parent_var: str, target_role: VariableRole,
                                       callee_name: str, line: int, roles: Dict[str, InferredRole]):
        """Propagate roles through deeply nested object structures like payload.order.total.amount."""
        prefix = f"{parent_var}."
        
        # Find all nested paths that start with parent_var
        nested_paths = []
        for key in roles.keys():
            if key.startswith(prefix) and "." in key[len(prefix):]:
                # This is a nested path like payload.order.total  
                nested_paths.append(key)
                
        # For each nested path, check if any deeper paths exist
        for path in nested_paths:
            deeper_prefix = f"{path}."
            for deeper_key in roles.keys():
                if deeper_key.startswith(deeper_prefix):
                    role_info = roles[deeper_key]
                    if role_info.role != target_role:
                        role_info.role = target_role
                        role_info.confidence = max(role_info.confidence, 0.75)
                        role_info.flows_to.append(callee_name)
                        logger.debug(f"Deep nested backtrack: {deeper_key} → {target_role.value}")

    def _upgrade_call_args(self, call_node: ASTNode, target_role: VariableRole,
                           roles: Dict[str, InferredRole]):
        """Upgrade all identifier arguments of a call to target_role."""
        args = self._get_call_args(call_node)
        for arg in args:
            idents: Set[str] = set()
            self._collect_identifiers(arg, idents)
            for name in idents:
                if name in roles:
                    roles[name].role = target_role
                    roles[name].confidence = max(roles[name].confidence, 0.75)
                else:
                    roles[name] = InferredRole(
                        name=name,
                        role=target_role,
                        confidence=0.65,
                        assigned_from=f"argument in call at line {call_node.line}",
                        line_first_seen=call_node.line,
                        propagation_chain=[name],
                    )

    # ------------------------------------------------------------------
    # Pass 4: Multi-hop propagation
    # ------------------------------------------------------------------

    def _pass_propagation(self, ast: Any, roles: Dict[str, InferredRole],
                          max_iterations: int = 3):
        """
        Propagate roles through assignment chains with confidence decay.

        x = y  → if y has a role, x gets DERIVED_DATA role + same chain.
        Iterates until convergence or max_iterations.

        Handles: let b = a; let c = b;  →  all linked.
        """
        for iteration in range(max_iterations):
            changed = False
            for node in self._parser.walk(ast):
                if node.type == 'VariableDeclarator':
                    name_node = node.child_by_field_name('name')
                    init_node = node.child_by_field_name('value')
                    if name_node and init_node and init_node.type in ('Identifier', 'identifier'):
                        changed |= self._propagate_one(
                            name_node.text or '', init_node.text or '',
                            node.line, roles)

                elif node.type == 'AssignmentExpression':
                    left = node.child_by_field_name('left')
                    right = node.child_by_field_name('right')
                    if (left and right and
                        left.type in ('Identifier', 'identifier') and
                        right.type in ('Identifier', 'identifier')):
                        changed |= self._propagate_one(
                            left.text or '', right.text or '',
                            node.line, roles)

            if not changed:
                break

    def _propagate_one(self, lhs_name: str, rhs_name: str, line: int,
                       roles: Dict[str, InferredRole]) -> bool:
        """Propagate role from rhs to lhs. Returns True if changed."""
        if not lhs_name or not rhs_name:
            return False
        if rhs_name not in roles:
            return False
        if lhs_name in roles:
            return False  # Already has a role

        src = roles[rhs_name]
        new_chain = src.propagation_chain + [lhs_name]
        roles[lhs_name] = InferredRole(
            name=lhs_name,
            role=VariableRole.DERIVED_DATA,
            confidence=round(src.confidence * 0.80, 2),
            owner=src.owner,
            assigned_from=f"derived from {rhs_name}",
            line_first_seen=line,
            propagation_chain=new_chain,
        )
        return True

    # ------------------------------------------------------------------
    # Pass 5: Owner inference
    # ------------------------------------------------------------------

    def _pass_owner_inference(self, roles: Dict[str, InferredRole]):
        """
        Infer owner from data origin and propagation chain.
        Reduces false positives: SERVER-owned data is less risky for XSS.
        """
        for var_name, role_info in roles.items():
            if role_info.owner != OwnerType.UNKNOWN:
                continue  # Already set by source matching

            # Infer from role
            if role_info.role in (VariableRole.USER_INPUT,
                                  VariableRole.REDIRECT_TARGET):
                role_info.owner = OwnerType.CLIENT
            elif role_info.role == VariableRole.API_RESPONSE:
                role_info.owner = OwnerType.SERVER
            elif role_info.role == VariableRole.CONFIG_VALUE:
                role_info.owner = OwnerType.THIRD_PARTY

            # Infer from assigned_from text
            assigned = role_info.assigned_from.lower()
            if any(tp in assigned for tp in _THIRD_PARTY_PREFIXES):
                role_info.owner = OwnerType.THIRD_PARTY

    # ------------------------------------------------------------------
    # Pass 4.5: Temporal mutation detection (PATCH #4)
    # ------------------------------------------------------------------

    def _pass_temporal_mutation_detection(self, ast: Any, roles: Dict[str, InferredRole]):
        """
        Detect variables that are modified inside async callbacks.
        Patterns: setTimeout(() => { price = 0; }), promise.then(() => { price = 0; })
        """
        # Async callback functions that can modify variables over time
        async_callbacks = ['setTimeout', 'setInterval', 'requestAnimationFrame']
        
        for node in self._parser.walk(ast):
            if node.type != 'CallExpression':
                continue
                
            callee_name = self._parser.get_callee_name(node) or ''
            
            # Check for async callback calls
            if (any(callback in callee_name.lower() for callback in async_callbacks) or
                self._is_promise_callback(node)):
                
                # Find assignments inside the callback
                callback_assignments = self._find_assignments_in_callback(node)
                
                for var_name in callback_assignments:
                    if var_name in roles:
                        roles[var_name].is_mutable_over_time = True
                        logger.debug(f"Temporal mutation: {var_name} modified in async callback")

    def _is_promise_callback(self, call_node: ASTNode) -> bool:
        """Check if this is a Promise callback like .then() or .catch()."""
        # Look for member access patterns: promise.then(callback)
        if call_node.parent and call_node.parent.type == 'MemberExpression':
            property_node = call_node.parent.child_by_field_name('property')
            if property_node:
                prop_name = (property_node.text or '').lower()
                return prop_name in ('then', 'catch', 'finally')
        return False
        
    def _find_assignments_in_callback(self, call_node: ASTNode) -> Set[str]:
        """Find all variable assignments inside callback functions."""
        assignments = set()
        
        # Look at call arguments to find callback functions
        args = self._get_call_args(call_node)
        for arg in args:
            if arg.type in ('ArrowFunctionExpression', 'FunctionExpression', 
                          'arrow_function', 'function_expression'):
                # Walk the callback body to find assignments
                for node in self._parser.walk(arg.node):
                    if node.type == 'AssignmentExpression':
                        left = getattr(node, 'left', None)
                        if left and hasattr(left, 'name'):
                            var_name = getattr(left, 'name', None)
                            if var_name:
                                assignments.add(var_name)
                        elif left and left.type == 'Identifier':
                            var_name = left.text
                            if var_name:
                                assignments.add(var_name)
                                
        return assignments

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _get_func_name(self, node: ASTNode) -> str:
        """Best-effort function name extraction."""
        name_child = node.child_by_field_name('name')
        if name_child:
            t = self._parser.get_node_text(name_child) or ''
            if t:
                return t
        if node.type in ('MethodDefinition', 'method_definition'):
            key = node.child_by_field_name('key')
            if key:
                t = self._parser.get_node_text(key) or ''
                if t:
                    return t
        if node.parent and node.parent.type in ('VariableDeclarator', 'variable_declarator'):
            name_child = node.parent.child_by_field_name('name')
            if name_child:
                t = self._parser.get_node_text(name_child) or ''
                if t:
                    return t
        return '<anonymous>'

    def _get_call_args(self, call_node: ASTNode) -> List[ASTNode]:
        """Get argument nodes from a CallExpression."""
        args_node = call_node.child_by_field_name('arguments')
        if args_node is None:
            for child in (call_node.children or []):
                if child.type == 'arguments':
                    args_node = child
                    break
        if args_node is None:
            return []

        result: List[ASTNode] = []
        for child in (args_node.children or []):
            if child.type not in ('(', ')', ',', 'comment'):
                result.append(child)
        return result

    # =====================================================================
    # PATCH #2 — Cross-Function Mutation Tracking
    # =====================================================================

    def _track_cross_function_access(self, ast: Any, roles: Dict[str, InferredRole], 
                                   global_data_graph: Any, file_path: str):
        """Track variable reads/writes AND call edges per function."""
        
        # First pass: collect all declared function names for call-graph matching
        declared_funcs: Set[str] = set()
        _FUNC_TYPES = frozenset({
            'FunctionDeclaration', 'function_declaration',
            'FunctionExpression', 'function_expression', 'function',
            'ArrowFunctionExpression', 'arrow_function',
            'MethodDefinition', 'method_definition',
        })
        for node in self._parser.walk(ast):
            if node.type in _FUNC_TYPES:
                fname = self._get_func_name(node)
                if fname and fname != '<anonymous>':
                    declared_funcs.add(fname)

        # Second pass: per-function variable access + call graph edges
        for node in self._parser.walk(ast):
            if node.type in _FUNC_TYPES:
                func_name = self._get_func_name(node)
                if func_name:
                    reads, writes = self._extract_function_variable_access(node, roles)
                    
                    # Report variable access to global data graph
                    global_data_graph.track_function_variable_access(
                        function_name=func_name,
                        reads=reads,
                        writes=writes, 
                        file_path=file_path
                    )

                    # Extract call edges: which declared functions does this one call?
                    for child in self._parser.walk(node):
                        if child.type in ('CallExpression', 'call_expression'):
                            callee = self._parser.get_callee_name(child) or ''
                            # Strip member-expression prefix (obj.method → method)
                            callee_short = callee.rsplit('.', 1)[-1] if '.' in callee else callee
                            if callee_short in declared_funcs and callee_short != func_name:
                                global_data_graph.track_function_call(
                                    caller=func_name,
                                    callee=callee_short,
                                    file_path=file_path
                                )

    def _extract_function_variable_access(self, func_node: ASTNode, 
                                        roles: Dict[str, InferredRole]) -> Tuple[List[str], List[str]]:
        """Extract variables that are read/written within a function."""
        reads = []
        writes = []
        
        # Walk through function body to find variable accesses
        for node in self._parser.walk(func_node):
            # Skip if this is a nested function
            if (node != func_node and 
                node.type in ('FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression')):
                continue
                
            # Track writes (assignments)
            if node.type in ('AssignmentExpression', 'assignment_expression'):
                left = node.child_by_field_name('left')
                if left and left.type in ('Identifier', 'identifier'):
                    var_name = self._parser.get_node_text(left) or ''
                    if var_name and var_name in roles:
                        writes.append(var_name)
                        
            # Track variable declarations as writes  
            elif node.type in ('VariableDeclarator', 'variable_declarator'):
                name_node = node.child_by_field_name('name')
                if name_node and name_node.type in ('Identifier', 'identifier'):
                    var_name = self._parser.get_node_text(name_node) or ''
                    if var_name and var_name in roles:
                        writes.append(var_name)
                        
            # Track reads (identifier usage)
            elif node.type in ('Identifier', 'identifier'):
                var_name = self._parser.get_node_text(node) or ''
                if var_name and var_name in roles:
                    # Check if this is a read context (not a declaration)
                    if not self._is_declaration_context(node):
                        reads.append(var_name)
        
        return list(set(reads)), list(set(writes))
    
    def _is_declaration_context(self, identifier_node: ASTNode) -> bool:
        """Check if identifier is in a declaration context (not a read)."""
        parent = identifier_node.parent
        if not parent:
            return False
            
        # Check various declaration contexts
        if parent.type in ('VariableDeclarator', 'FunctionDeclaration', 'Parameter'):
            return True
            
        # Check if this is the left side of an assignment
        if (parent.type == 'AssignmentExpression' and
            parent.child_by_field_name('left') == identifier_node):
            return True
            
        return False

    def _collect_identifiers(self, node: ASTNode, out: Set[str]):
        """Recursively collect all Identifier names under a node."""
        if node.type in ('Identifier', 'identifier'):
            text = node.text or ''
            if text and text not in ('undefined', 'null', 'true', 'false'):
                out.add(text)
        for child in (node.children or []):
            self._collect_identifiers(child, out)
