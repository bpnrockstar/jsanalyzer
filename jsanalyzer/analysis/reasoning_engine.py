"""
CLAUDE-JS-REASONER v2 — Fact-Based Semantic Reasoning Engine.
=============================================================

Rewritten to fix Flaws #8 (detector-driven → fact-based) and #9 (AI as
validator pipeline).

Architecture:
  1. IntentClassifier  → FunctionIntent facts   (unchanged, works well)
  2. RoleInferenceEngine (standalone) → role facts
  3. DecisionFlowAnalyzer (standalone) → BusinessLogicFact facts
  4. WorkflowStateModelBuilder (standalone) → WorkflowFact facts
  5. BusinessLogicReasoner (THIS class) COMBINES facts → candidate findings
     → assembles AI validator payloads → final findings

Key changes from v1:
  - Old inline RoleInferenceEngine / DecisionPointTracker / WorkflowStateModelBuilder
    are removed (kept as imports from standalone modules)
  - BusinessLogicReasoner now receives FACTS from upstream analyzers
  - AI validation payloads are assembled with structured evidence, not raw JS
  - Old data classes retained for backward compatibility

Design constraint: AI is used ONLY for validation, NOT for detection.
"""

import logging
import os
from enum import Enum
from typing import List, Dict, Set, Any, Optional, Tuple
from dataclasses import dataclass, field

from jsanalyzer.core.finding import (
    Finding, VulnerabilityType, Severity, Location, GateResult,
)
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.core.detector_timeout import timeout

logger = logging.getLogger(__name__)


# =====================================================================
# Data structures (kept for backward compat + IntentClassifier output)
# =====================================================================

class IntentCategory(Enum):
    """Business-purpose classification for functions."""
    PAYMENT = "payment"
    AUTH = "auth"
    COUPON = "coupon"
    ENTITLEMENT = "entitlement"
    ADMIN = "admin"
    CRYPTO = "crypto"
    DATA_FETCH = "data_fetch"
    TRACKING = "tracking"
    UI = "ui"
    ROUTING = "routing"
    UNKNOWN = "unknown"


class VariableRoleType(Enum):
    """Role of a variable inferred from data flow, not name."""
    USER_INPUT = "user_input"
    API_RESPONSE = "api_response"
    AUTH_TOKEN = "auth_token"
    PRICE_VALUE = "price_value"
    STATE_FLAG = "state_flag"
    PRIVILEGE_FLAG = "privilege_flag"
    STEP_COUNTER = "step_counter"
    CRYPTO_KEY = "crypto_key"
    REDIRECT_TARGET = "redirect_target"
    NONCE_OR_TOKEN = "nonce_or_token"
    CONFIG_VALUE = "config_value"
    UNKNOWN = "unknown"


class TrustBoundary(Enum):
    """Where a decision SHOULD be made versus where it IS made."""
    CLIENT_ONLY = "client_only"
    SERVER_VERIFIED = "server_verified"
    AMBIGUOUS = "ambiguous"


@dataclass
class FunctionIntent:
    """Intent classification for a single function."""
    name: str
    category: IntentCategory
    line: int
    confidence: float
    evidence: List[str] = field(default_factory=list)
    api_calls: List[str] = field(default_factory=list)
    reads: List[str] = field(default_factory=list)
    writes: List[str] = field(default_factory=list)
    node: Optional[Any] = None  # AST node reference for downstream AST queries


@dataclass
class VariableRole:
    """Backward-compat alias — prefer role_inference_engine.InferredRole."""
    name: str
    role: VariableRoleType
    confidence: float
    assigned_from: str = ""
    flows_to: List[str] = field(default_factory=list)
    line_first_seen: int = 0


@dataclass
class DecisionPoint:
    """Backward-compat alias — prefer decision_flow_analyzer.BusinessLogicFact."""
    line: int
    condition_text: str
    controlling_variable: str
    variable_role: VariableRoleType
    trust_boundary: TrustBoundary
    guarded_action: str
    is_security_critical: bool = False
    evidence: str = ""


@dataclass
class WorkflowStep:
    """Backward-compat alias — prefer workflow_state_model.WorkflowStep."""
    step_name: str
    line: int
    action: str
    depends_on_step: Optional[str] = None


@dataclass
class WorkflowModel:
    """Backward-compat alias — prefer workflow_state_model.WorkflowFact."""
    steps: List[WorkflowStep] = field(default_factory=list)
    skip_opportunities: List[str] = field(default_factory=list)


# =====================================================================
# 1. INTENT CLASSIFIER (unchanged — works well on minified code)
# =====================================================================

_INTENT_SIGNALS: Dict[IntentCategory, List[str]] = {
    IntentCategory.PAYMENT: [
        'stripe', 'paypal', 'braintree', 'razorpay', 'square',
        '/checkout', '/payment', '/pay', '/charge', '/order',
        '/subscribe', '/billing', '/invoice',
        'price', 'amount', 'total', 'discount', 'coupon',
        'currency', 'subtotal', 'cart', 'sku',
        'cardNumber', 'card_number', 'cvv', 'expiry',
        'checkout', 'payment', 'purchase', 'paid', 'charge',
        'order', 'invoice', 'billing', 'subscribe',
    ],
    IntentCategory.AUTH: [
        '/login', '/signin', '/signup', '/register', '/auth',
        '/logout', '/signout', '/session', '/verify', '/oauth',
        '/token', '/refresh', '/password', '/reset',
        'Authorization', 'Bearer', 'jwt', 'accessToken', 'refreshToken',
        'authenticate', 'credential', 'passport',
        'login', 'signin', 'signup', 'register', 'auth',
        'logout', 'signout', 'password', 'session',
    ],
    IntentCategory.COUPON: [
        'coupon', 'promo', 'voucher', 'redeem', 'referral',
        'generateCoupon', 'applyCoupon', 'validateCoupon',
        '/coupon', '/promo', '/voucher', '/redeem',
    ],
    IntentCategory.ENTITLEMENT: [
        'subscription', 'premium', 'trial', 'tier', 'plan',
        'feature', 'entitlement', 'license', 'quota',
        'isPremium', 'isTrial', 'isExpired',
    ],
    IntentCategory.ADMIN: [
        '/admin', '/manage', '/dashboard', '/users', '/settings',
        '/config', '/deleteUser', '/ban', '/suspend',
        'isAdmin', 'hasRole', 'canDelete', 'superuser',
    ],
    IntentCategory.CRYPTO: [
        'crypto', 'subtle', 'sha256', 'sha512', 'hmac', 'aes',
        'encrypt', 'decrypt', 'sign', 'verify',
        'publicKey', 'privateKey', 'secretKey',
    ],
    IntentCategory.ROUTING: [
        'Route', 'Router', 'navigate', 'redirect',
        'pushState', 'replaceState', 'history.push',
        'useNavigate', 'useRouter', 'next/router',
    ],
    IntentCategory.DATA_FETCH: [
        'fetch', 'axios', 'ajax', 'XMLHttpRequest',
        'graphql', 'query', 'mutation', 'useQuery',
        'useSWR', 'useFetch',
    ],
    IntentCategory.TRACKING: [
        'analytics', 'gtag', 'ga(', 'fbq', 'pixel',
        'trackEvent', 'logEvent', 'segment', 'mixpanel',
    ],
}

_SERVER_CALL_INDICATORS = frozenset([
    'fetch', 'axios', 'ajax', 'XMLHttpRequest', 'http.get', 'http.post',
    'http.request', 'https.get', 'https.request', 'superagent', 'got',
    'request', 'ky', 'ofetch',
])


class IntentClassifier:
    """Classifies functions by business PURPOSE using AST analysis."""

    def __init__(self, parser: ASTParser):
        self._parser = parser

    def classify_all(self, ast: Any, source: str) -> List[FunctionIntent]:
        results: List[FunctionIntent] = []
        if ast is None:
            return results
        func_types = frozenset([
            'FunctionDeclaration', 'FunctionExpression',
            'ArrowFunctionExpression', 'MethodDefinition',
        ])
        for node in self._parser.walk(ast):
            if node.type not in func_types:
                continue
            intent = self._classify_function(node, source)
            if intent.category != IntentCategory.UNKNOWN:
                results.append(intent)
        return results

    def _classify_function(self, func_node: ASTNode, source: str) -> FunctionIntent:
        func_name = self._get_func_name(func_node)
        line = func_node.line
        # AST-first: collect identifiers + call names + string literals
        idents: Set[str] = set()
        call_names: Set[str] = set()
        str_lits: Set[str] = set()
        for child in self._parser.walk(func_node.node):
            if child.type in ('Identifier', 'identifier'):
                text = child.text or ''
                if text:
                    idents.add(text.lower())
            elif child.type in ('CallExpression', 'call_expression'):
                callee = self._parser.get_callee_name(child) or ''
                if callee:
                    call_names.add(callee.lower())
                    # Also add last part (e.g. 'setItem' from 'localStorage.setItem')
                    if '.' in callee:
                        call_names.add(callee.rsplit('.', 1)[-1].lower())
            elif child.type in ('string', 'String', 'Literal', 'template_string'):
                text = (child.text or '').strip()
                if len(text) >= 2 and text[0] in ('"', "'", '`'):
                    str_lits.add(text[1:-1].lower())
        # Combine all tokens for matching
        all_tokens = idents | call_names | str_lits
        scores: Dict[IntentCategory, float] = {}
        evidence: Dict[IntentCategory, List[str]] = {}
        for cat, signals in _INTENT_SIGNALS.items():
            hits = [s for s in signals
                    if s.lower() in all_tokens
                    or any(s.lower() in tok for tok in all_tokens)]
            if hits:
                scores[cat] = len(hits)
                evidence[cat] = hits[:5]
        if not scores:
            return FunctionIntent(name=func_name, category=IntentCategory.UNKNOWN,
                                  line=line, confidence=0.0)
        best_cat = max(scores, key=scores.get)  # type: ignore[arg-type]
        max_score = scores[best_cat]
        confidence = min(0.95, 0.4 + 0.15 * max_score)
        api_calls = self._collect_api_calls(func_node)
        return FunctionIntent(
            name=func_name, category=best_cat, line=line,
            confidence=round(confidence, 2),
            evidence=evidence.get(best_cat, []), api_calls=api_calls,
            node=func_node,
        )

    def _get_func_name(self, node: ASTNode) -> str:
        name_child = node.child_by_field_name('name')
        if name_child and name_child.text:
            return name_child.text
        if node.type == 'MethodDefinition':
            key = node.child_by_field_name('key')
            if key and key.text:
                return key.text
        if node.parent and node.parent.type == 'VariableDeclarator':
            name_child = node.parent.child_by_field_name('name')
            if name_child and name_child.text:
                return name_child.text
        return '<anonymous>'

    def _collect_api_calls(self, func_node: ASTNode) -> List[str]:
        calls: List[str] = []
        for child in self._parser.walk(func_node.node):
            if child.type in ('CallExpression', 'call_expression'):
                name = self._parser.get_callee_name(child)
                if name:
                    calls.append(name)
        return calls[:20]


# =====================================================================
# 2-4. STANDALONE MODULES (imported, no longer inline)
# =====================================================================

def _get_role_inference_engine():
    from jsanalyzer.analysis.role_inference_engine import RoleInferenceEngine as _RIE
    return _RIE

def _get_decision_flow_analyzer():
    from jsanalyzer.analysis.decision_flow_analyzer import DecisionFlowAnalyzer as _DFA
    return _DFA

def _get_workflow_state_model_builder():
    from jsanalyzer.analysis.workflow_state_model import WorkflowStateModelBuilder as _WSM
    return _WSM


# =====================================================================
# 5. BUSINESS LOGIC REASONER v2 — Fact-Based Orchestrator
# =====================================================================

@dataclass
class AIValidationPayload:
    """Structured payload for AI validator. NEVER contains raw JS."""
    claim: str
    evidence: Dict[str, Any]
    question: str
    finding_type: str
    confidence_before_ai: float


# =====================================================================
# Externalized Security Rules (Task 2)
# =====================================================================

@dataclass
class SecurityRule:
    """A single detection rule that can be loaded from YAML or hardcoded."""
    id: str
    name: str
    category: str               # 'decision', 'price', 'endpoint', 'workflow', 'generation', 'race'
    enabled: bool = True
    severity: str = "high"      # low / medium / high / critical
    confidence_base: float = 0.80
    conditions: Dict[str, Any] = field(default_factory=dict)
    description_template: str = ""


# Hardcoded default rules — used when no rules.yaml is found.
_DEFAULT_RULES: List[Dict[str, Any]] = [
    {
        "id": "DECISION-001",
        "name": "Client-Side Trust Decision",
        "category": "decision",
        "enabled": True,
        "severity": "high",
        "confidence_base": 0.85,
        "conditions": {
            "trust_boundary": "client_only",
            "guarded_action_types": ["api_call", "redirect", "state_mutation"],
        },
        "description_template": (
            "Security decision in client-side JS.\\n\\n"
            "**Condition:** `{condition}`\\n**Guards:** `{action}`\\n"
            "**Why risky:** {evidence}"
        ),
    },
    {
        "id": "PRICE-001",
        "name": "Price Manipulation",
        "category": "price",
        "enabled": True,
        "severity": "high",
        "confidence_base": 0.78,
        "conditions": {
            "intent_category": "payment",
            "role_types": ["user_input", "api_response"],
        },
        "description_template": (
            "Payment uses client-controllable values.\\n\\n"
            "**Function:** `{function}` (line {line})\\n"
            "**User-controlled vars:** {vars}"
        ),
    },
    {
        "id": "ENDPOINT-001",
        "name": "Hidden Admin Endpoint",
        "category": "endpoint",
        "enabled": True,
        "severity": "medium",
        "confidence_base": 0.70,
        "conditions": {
            "intent_category": "admin",
            "endpoint_patterns": ["/admin", "/manage", "/delete", "/ban",
                                  "/config", "/users", "/settings", "/suspend"],
        },
        "description_template": (
            "Admin API endpoint in frontend JS.\\n"
            "**Function:** `{function}` **Endpoints:** {endpoints}"
        ),
    },
    {
        "id": "WORKFLOW-001",
        "name": "Workflow Bypass",
        "category": "workflow",
        "enabled": True,
        "severity": "high",
        "confidence_base": 0.75,
        "conditions": {
            "min_steps": 2,
        },
        "description_template": (
            "Multi-step workflow allows step skipping.\\n"
            "**Steps:** {steps}\\n**Without server validation:** {no_server}"
        ),
    },
    {
        "id": "GENERATION-001",
        "name": "Weak Client-Side Generation",
        "category": "generation",
        "enabled": True,
        "severity": "medium",
        "confidence_base": 0.80,
        "conditions": {
            "intent_categories": ["coupon", "auth", "crypto"],
            "weak_sources": ["Math.random", "Date.now"],
        },
        "description_template": (
            "Predictable value generation in {category} context.\\n"
            "**Function:** `{function}` (line {line})"
        ),
    },
    {
        "id": "RACE-001",
        "name": "Race Condition in Critical Flow",
        "category": "race",
        "enabled": True,
        "severity": "high",
        "confidence_base": 0.72,
        "conditions": {
            "intent_categories": ["payment", "auth"],
            "min_api_calls": 2,
            "parallel_indicators": ["Promise.all", "Promise.allSettled"],
        },
        "description_template": (
            "Multiple async API calls in {category} function.\\n"
            "**Function:** `{function}` **API calls:** {api_calls}"
        ),
    },
    {
        "id": "IDOR-001",
        "name": "IDOR via User-Controlled ID",
        "category": "idor",
        "enabled": True,
        "severity": "high",
        "confidence_base": 0.73,
        "conditions": {
            "id_variable_patterns": [
                "id", "Id", "ID", "uid", "userId", "user_id",
                "orderId", "order_id", "accountId", "account_id",
                "profileId", "profile_id", "itemId", "item_id",
                "docId", "doc_id", "recordId", "record_id",
            ],
        },
        "description_template": (
            "API call uses user-controllable identifier.\\n"
            "**Function:** `{function}` **IDs:** {ids}\\n"
            "**API calls:** {api_calls}"
        ),
    },
    {
        "id": "PRIVESC-001",
        "name": "Privilege Escalation via Client Storage",
        "category": "privesc",
        "enabled": True,
        "severity": "critical",
        "confidence_base": 0.80,
        "conditions": {
            "storage_apis": ["localStorage", "sessionStorage", "cookie",
                             "document.cookie"],
            "privilege_roles": ["privilege_flag", "state_flag"],
        },
        "description_template": (
            "Privilege variable read from client storage.\\n"
            "**Variable:** `{variable}` (role: {role})\\n"
            "**Storage:** {storage}"
        ),
    },
    {
        "id": "TOKEN-001",
        "name": "Insecure Token Storage",
        "category": "token",
        "enabled": True,
        "severity": "high",
        "confidence_base": 0.82,
        "conditions": {
            "insecure_apis": ["localStorage.setItem", "sessionStorage.setItem",
                              "localStorage["],
            "token_variable_patterns": [
                "token", "access_token", "accessToken", "jwt", "auth",
                "bearer", "refresh_token", "refreshToken", "session",
                "apiKey", "api_key", "secret",
            ],
        },
        "description_template": (
            "Auth token stored in insecure client-side storage.\\n"
            "**Function:** `{function}` **Tokens:** {tokens}"
        ),
    },
    {
        "id": "VALIDATION-001",
        "name": "Client-Only Validation",
        "category": "validation",
        "enabled": True,
        "severity": "medium",
        "confidence_base": 0.68,
        "conditions": {
            "validation_patterns": [
                "validate", "isValid", "check", "verify", ".test(",
                ".match(", ".length >", ".length <", "parseInt(",
                "isNaN(", "typeof ", "instanceof",
            ],
            "min_validation_hits": 2,
            "guarded_actions": ["submit", "send", "save", "update",
                                "create", "setState", "dispatch",
                                "navigate", "redirect"],
        },
        "description_template": (
            "Input validation without server enforcement.\\n"
            "**Function:** `{function}` **Validation patterns:** {count}"
        ),
    },
    {
        "id": "OAUTH-001",
        "name": "OAuth Token Leakage",
        "category": "oauth",
        "enabled": True,
        "severity": "high",
        "confidence_base": 0.77,
        "conditions": {
            "fragment_read_apis": [
                "location.hash", "window.location.hash",
                "document.location.hash", "URLSearchParams",
                "getParameter", "url.searchParams",
            ],
            "token_keywords": ["access_token", "token", "id_token",
                               "code", "state"],
        },
        "description_template": (
            "OAuth token extracted from URL fragment.\\n"
            "**Function:** `{function}`\\n"
            "**Risk:** Tokens leak via Referer header and browser history"
        ),
    },
    {
        "id": "MASSASSIGN-001",
        "name": "Mass Assignment via API",
        "category": "massassign",
        "enabled": True,
        "severity": "high",
        "confidence_base": 0.71,
        "conditions": {
            "spread_patterns": [
                "...req.body", "...request.body", "...formData",
                "...data", "...params", "...input", "...values",
                "...fields", "Object.assign(",
            ],
        },
        "description_template": (
            "User input spread into API payload without field filtering.\\n"
            "**Function:** `{function}` **Patterns:** {patterns}\\n"
            "**API calls:** {api_calls}"
        ),
    },
    {
        "id": "STATESYNC-001",
        "name": "Security State Desync",
        "category": "statesync",
        "enabled": True,
        "severity": "medium",
        "confidence_base": 0.69,
        "conditions": {
            "state_mutation_apis": [
                "setState", "dispatch", "commit", "store.set",
                "zustand", "recoil", "jotai", "$set", "assign",
            ],
            "security_state_patterns": [
                "isAdmin", "isAuth", "isLoggedIn", "isPremium",
                "role", "permission", "canAccess", "hasAccess",
                "isVerified", "subscription", "tier",
            ],
        },
        "description_template": (
            "Security state modified without server validation.\\n"
            "**Function:** `{function}` **States:** {states}"
        ),
    },
]


def _load_rules(config_path: Optional[str] = None) -> List[SecurityRule]:
    """
    Load security rules from an external ``rules.yaml`` file.

    Search order:
      1. Explicit *config_path* argument.
      2. ``JSANALYZER_RULES_PATH`` environment variable.
      3. ``<project_root>/rules.yaml`` (same directory as this file's package).
      4. Fall back to hardcoded ``_DEFAULT_RULES``.

    Args:
        config_path: Optional explicit path to a rules.yaml file.

    Returns:
        List of SecurityRule dataclass instances.
    """
    yaml_path: Optional[str] = config_path

    if yaml_path is None:
        yaml_path = os.environ.get('JSANALYZER_RULES_PATH')

    if yaml_path is None:
        # Check alongside the jsanalyzer package root
        pkg_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidate = os.path.join(pkg_dir, 'rules.yaml')
        if os.path.isfile(candidate):
            yaml_path = candidate

    rules_dicts: List[Dict[str, Any]] = _DEFAULT_RULES

    if yaml_path and os.path.isfile(yaml_path):
        try:
            import yaml  # type: ignore[import-untyped]
            with open(yaml_path, 'r', encoding='utf-8') as fh:
                data = yaml.safe_load(fh)
            if isinstance(data, dict) and 'rules' in data:
                rules_dicts = data['rules']
                logger.info(f"[ReasoningEngine] Loaded {len(rules_dicts)} rules from {yaml_path}")
            elif isinstance(data, list):
                rules_dicts = data
                logger.info(f"[ReasoningEngine] Loaded {len(rules_dicts)} rules from {yaml_path}")
            else:
                logger.warning(
                    f"[ReasoningEngine] Invalid rules.yaml format at {yaml_path} "
                    f"— falling back to defaults"
                )
        except ImportError:
            logger.warning(
                "[ReasoningEngine] PyYAML not installed — using hardcoded defaults. "
                "Install with: pip install pyyaml"
            )
        except Exception as exc:
            logger.warning(
                f"[ReasoningEngine] Failed to load {yaml_path}: {exc} — using defaults"
            )
    else:
        logger.debug("[ReasoningEngine] No rules.yaml found — using hardcoded defaults")

    rules: List[SecurityRule] = []
    for rd in rules_dicts:
        rules.append(SecurityRule(
            id=rd.get('id', 'UNKNOWN'),
            name=rd.get('name', 'Unnamed Rule'),
            category=rd.get('category', 'unknown'),
            enabled=rd.get('enabled', True),
            severity=rd.get('severity', 'high'),
            confidence_base=rd.get('confidence_base', 0.80),
            conditions=rd.get('conditions', {}),
            description_template=rd.get('description_template', ''),
        ))
    return rules


def _parse_severity(value: str) -> Severity:
    """Convert a string severity from rules.yaml to the Severity enum."""
    mapping = {
        'low': Severity.LOW,
        'medium': Severity.MEDIUM,
        'high': Severity.HIGH,
        'critical': Severity.CRITICAL,
        'info': Severity.INFO,
    }
    return mapping.get(value.lower(), Severity.HIGH)


class SemanticBusinessReasoner:
    """
    Fact-based semantic orchestrator (renamed from BusinessLogicReasoner to avoid duplicate).
    
    Advanced semantic reasoning combining multiple analysis engines.

    Pipeline:
      1. IntentClassifier  -> FunctionIntent facts
      2. RoleInferenceEngine (standalone) -> InferredRole facts
      3. DecisionFlowAnalyzer (standalone) -> BusinessLogicFact facts
      4. WorkflowStateModelBuilder (standalone) -> WorkflowFact
      5. THIS class combines facts -> candidate findings
      6. Assemble AIValidationPayload for each candidate
    """

    def __init__(self, rules_path: Optional[str] = None):
        self.parser = ASTParser()
        self._intent_classifier = IntentClassifier(self.parser)
        self._role_engine = None
        self._decision_analyzer = None
        self._workflow_builder = None
        self._business_logic_detector = None

        # Load rules (external YAML first, hardcoded fallback)
        all_rules = _load_rules(rules_path)
        self._rules: Dict[str, SecurityRule] = {}
        for rule in all_rules:
            self._rules[rule.id] = rule

    def get_rule(self, rule_id: str) -> Optional[SecurityRule]:
        """Look up a loaded rule by ID."""
        return self._rules.get(rule_id)

    def _rule_enabled(self, rule_id: str) -> bool:
        """Check if a specific rule is enabled."""
        rule = self._rules.get(rule_id)
        return rule.enabled if rule else True  # default enabled if missing

    def _ensure_engines(self):
        if self._role_engine is None:
            self._role_engine = _get_role_inference_engine()(self.parser)
        if self._decision_analyzer is None:
            self._decision_analyzer = _get_decision_flow_analyzer()(self.parser)
        if self._workflow_builder is None:
            self._workflow_builder = _get_workflow_state_model_builder()(self.parser)
        if self._business_logic_detector is None:
            from jsanalyzer.analysis.business_logic_detector import BusinessLogicDetector
            self._business_logic_detector = BusinessLogicDetector(self.parser)

    @property
    def business_logic_detector(self):
        """Lazy-initialized business logic detector."""
        if self._business_logic_detector is None:
            from jsanalyzer.analysis.business_logic_detector import BusinessLogicDetector
            self._business_logic_detector = BusinessLogicDetector(self.parser)
        return self._business_logic_detector

    # === AST Helper Methods (Flaw #8 — replace text heuristics) ===

    def _ast_contains_call(self, func_node: Any, callee_pattern: str) -> bool:
        """Check if a function AST node contains a call matching the pattern."""
        if func_node is None:
            return False
        node = func_node.node if hasattr(func_node, 'node') else func_node
        pattern_lower = callee_pattern.lower()
        for child in self.parser.walk(node):
            if child.type in ('CallExpression', 'call_expression'):
                callee = self.parser.get_callee_name(child) or ''
                if pattern_lower in callee.lower():
                    return True
        return False

    def _ast_find_calls(self, func_node: Any) -> List[Tuple[str, Any]]:
        """Find all CallExpression nodes in a function AST. Returns [(callee_name, node)]."""
        if func_node is None:
            return []
        node = func_node.node if hasattr(func_node, 'node') else func_node
        results: List[Tuple[str, Any]] = []
        for child in self.parser.walk(node):
            if child.type in ('CallExpression', 'call_expression'):
                callee = self.parser.get_callee_name(child) or ''
                if callee:
                    results.append((callee, child))
        return results

    def _ast_contains_any_call(self, func_node: Any, patterns: set) -> bool:
        """Check if function contains any call matching any pattern in the set."""
        for callee, _ in self._ast_find_calls(func_node):
            callee_lower = callee.lower()
            last_part = callee.rsplit('.', 1)[-1].lower() if '.' in callee else callee_lower
            if callee_lower in patterns or last_part in patterns:
                return True
        return False

    def _ast_contains_server_call(self, func_node: Any) -> bool:
        """Check if function body contains any server API call (fetch/axios/etc)."""
        return self._ast_contains_any_call(func_node, _SERVER_CALL_INDICATORS)

    def _ast_count_calls_matching(self, func_node: Any, pattern: str) -> int:
        """Count how many call expressions match a pattern."""
        pattern_lower = pattern.lower()
        return sum(1 for callee, _ in self._ast_find_calls(func_node)
                   if pattern_lower in callee.lower())

    def _ast_count_await_expressions(self, func_node: Any) -> int:
        """Count await expressions in a function body."""
        if func_node is None:
            return 0
        node = func_node.node if hasattr(func_node, 'node') else func_node
        count = 0
        for child in self.parser.walk(node):
            if child.type in ('AwaitExpression', 'await_expression'):
                count += 1
        return count

    def _ast_find_identifiers_in_scope(self, func_node: Any) -> Set[str]:
        """Collect all Identifier names referenced in a function body."""
        if func_node is None:
            return set()
        node = func_node.node if hasattr(func_node, 'node') else func_node
        idents: Set[str] = set()
        for child in self.parser.walk(node):
            if child.type in ('Identifier', 'identifier'):
                text = child.text or ''
                if text and text not in ('undefined', 'null', 'true', 'false'):
                    idents.add(text)
        return idents

    def _ast_has_storage_write(self, func_node: Any) -> bool:
        """Check if function writes to localStorage/sessionStorage."""
        for callee, _ in self._ast_find_calls(func_node):
            if any(s in callee for s in ('localStorage.setItem', 'sessionStorage.setItem')):
                return True
        # Also check for indexing: localStorage["key"] = ...
        if func_node is None:
            return False
        node = func_node.node if hasattr(func_node, 'node') else func_node
        for child in self.parser.walk(node):
            if child.type == 'AssignmentExpression':
                left = child.child_by_field_name('left')
                if left and left.type in ('MemberExpression', 'member_expression'):
                    obj = left.child_by_field_name('object')
                    if obj and (obj.text or '') in ('localStorage', 'sessionStorage'):
                        return True
        return False

    def _ast_has_spread_in_call(self, func_node: Any) -> List[str]:
        """Find spread elements inside object arguments of API calls. Returns pattern strings."""
        if func_node is None:
            return []
        node = func_node.node if hasattr(func_node, 'node') else func_node
        found: List[str] = []
        for child in self.parser.walk(node):
            if child.type in ('SpreadElement', 'spread_element'):
                spread_text = child.text or ''
                found.append(spread_text)
        return found

    def _ast_has_object_assign(self, func_node: Any) -> bool:
        """Check if function uses Object.assign()."""
        return self._ast_contains_call(func_node, 'Object.assign')

    def _ast_find_string_literals(self, func_node: Any) -> List[str]:
        """Collect all string literal values in a function body."""
        if func_node is None:
            return []
        node = func_node.node if hasattr(func_node, 'node') else func_node
        strings: List[str] = []
        for child in self.parser.walk(node):
            if child.type in ('string', 'String', 'Literal', 'template_string'):
                text = (child.text or '').strip()
                if len(text) >= 2 and text[0] in ('"', "'", '`'):
                    strings.append(text[1:-1])
        return strings

    def _ast_find_member_reads(self, func_node: Any) -> Set[str]:
        """Find all MemberExpression reads (e.g. 'location.hash', 'window.name')."""
        if func_node is None:
            return set()
        node = func_node.node if hasattr(func_node, 'node') else func_node
        reads: Set[str] = set()
        for child in self.parser.walk(node):
            if child.type in ('MemberExpression', 'member_expression'):
                text = child.text or ''
                if text:
                    reads.add(text)
        return reads

    def _ast_has_state_mutation(self, func_node: Any, mutation_apis: List[str]) -> bool:
        """Check if function calls any state mutation API (setState, dispatch, etc)."""
        for callee, _ in self._ast_find_calls(func_node):
            callee_lower = callee.lower()
            last_part = callee.rsplit('.', 1)[-1] if '.' in callee else callee
            if any(m.lower() in callee_lower or m == last_part for m in mutation_apis):
                return True
        return False

    def _ast_has_validation_patterns(self, func_node: Any) -> int:
        """Count validation-related patterns in function AST (typeof, .test, .match, etc)."""
        if func_node is None:
            return 0
        node = func_node.node if hasattr(func_node, 'node') else func_node
        count = 0
        for child in self.parser.walk(node):
            # typeof expression
            if child.type in ('UnaryExpression', 'unary_expression'):
                op = child.child_by_field_name('operator')
                if op and (op.text or '') == 'typeof':
                    count += 1
            # instanceof
            if child.type == 'BinaryExpression':
                op = child.child_by_field_name('operator')
                if op and (op.text or '') == 'instanceof':
                    count += 1
            # .test(), .match(), .length comparisons
            if child.type in ('CallExpression', 'call_expression'):
                callee = self.parser.get_callee_name(child) or ''
                last = callee.rsplit('.', 1)[-1] if '.' in callee else callee
                if last in ('test', 'match', 'isNaN', 'parseInt', 'validate',
                            'isValid', 'check', 'verify'):
                    count += 1
            # .length comparisons
            if child.type in ('MemberExpression', 'member_expression'):
                prop = child.child_by_field_name('property')
                if prop and (prop.text or '') == 'length':
                    count += 1
        return count

    def _is_heavily_minified_or_too_large(self, source: str) -> bool:
        """
        Quick heuristic to detect minified/obfuscated files or files too large 
        for deep semantic analysis.
        """
        if not source:
            return False
        
        # Check file size: skip if >1MB or >20000 lines (too expensive for reasoner)
        if len(source) > 1024 * 1024:  # 1MB
            return True
        
        line_count = source.count('\n')
        if line_count > 20000:
            return True
        
        # Sample first 5000 chars for minification detection
        sample = source[:5000]
        lines = sample.split('\n')
        
        # Check average line length (minified files have very long lines)
        if lines:
            avg_len = sum(len(l) for l in lines) / len(lines)
            if avg_len > 500:
                return True
        
        # Check single-char identifier ratio (minified uses a,b,c,d,e...)
        import re
        all_idents = re.findall(r'\b[a-zA-Z_$][a-zA-Z0-9_$]*\b', sample)
        if all_idents and len(all_idents) > 50:
            single_char = sum(1 for i in all_idents if len(i) == 1)
            if single_char / len(all_idents) > 0.4:
                return True
        
        return False


    @timeout(60)
    def detect(self, parsed_file: Any, context: Any = None) -> List[Finding]:
        """Full fact-based reasoning pipeline."""
        self._ensure_engines()

        if hasattr(parsed_file, 'content'):
            source = parsed_file.content
            ast = getattr(parsed_file, 'ast', None)
            file_path = (getattr(parsed_file, 'url', None)
                         or getattr(parsed_file, 'file_path', 'unknown'))
        else:
            source = str(parsed_file)
            ast = None
            file_path = 'unknown'

        if not source or len(source) < 50:
            return []
        
        # Early bailout for minified/large files (performance optimization)
        should_skip = False
        
        # Check context first
        if context and hasattr(context, 'should_skip_aggressive_detectors'):
            if context.should_skip_aggressive_detectors:
                should_skip = True
                logger.debug(
                    f"SemanticBusinessReasoner: Skipping {file_path} - "
                    f"minified file (score: {getattr(context, 'minification_score', 0):.2f})"
                )

        # Also check size heuristic if not already skipped
        if not should_skip and self._is_heavily_minified_or_too_large(source):
            should_skip = True
            logger.debug(
                f"SemanticBusinessReasoner: Skipping {file_path} "
                f"({len(source)} bytes, {source.count(chr(10))} lines) - "
                f"file is minified or too large for deep semantic analysis"
            )
        
        if should_skip:
            return []
        
        if ast is None:
            ast = self.parser.parse(source, tolerant=True)
        if ast is None:
            return []

        # === FACT COLLECTION ===
        intents = self._intent_classifier.classify_all(ast, source)

        # PATCH #2 fix: create per-file GlobalDataGraph and pass it to role
        # engine so _track_cross_function_access populates it for CROSS-MUTATION-001.
        from jsanalyzer.analysis.global_data_graph import GlobalDataGraph
        self._global_data_graph = GlobalDataGraph()
        roles = self._role_engine.infer_all(
            ast, source,
            global_data_graph=self._global_data_graph,
            file_path=file_path,
        )
        decision_facts = self._decision_analyzer.analyze(ast, source, file_path, roles)
        workflow_fact = self._workflow_builder.build(ast, source, file_path, intents)

        # Cache auth intents for PATCH #6 (client-only auth detection)
        func_list = intents.functions if hasattr(intents, 'functions') else intents
        if isinstance(func_list, list):
            self._last_intents_auth = [
                f for f in func_list
                if getattr(f, 'category', None) == IntentCategory.AUTH
            ]
        else:
            self._last_intents_auth = []

        # === FACT -> FINDING COMBINATION (gated by loaded rules) ===
        findings: List[Finding] = []
        if self._rule_enabled('DECISION-001'):
            findings.extend(self._from_decision_facts(decision_facts, file_path, source))
        if self._rule_enabled('PRICE-001'):
            findings.extend(self._from_price_manipulation(intents, roles, file_path, source))
        if self._rule_enabled('ENDPOINT-001'):
            findings.extend(self._from_hidden_endpoints(intents, file_path, source))
        if self._rule_enabled('WORKFLOW-001'):
            findings.extend(self._from_workflow_bypass(workflow_fact, file_path, source))
        if self._rule_enabled('GENERATION-001'):
            findings.extend(self._from_client_generation(intents, file_path, source))
        if self._rule_enabled('RACE-001'):
            findings.extend(self._from_race_conditions(intents, file_path, source))
        if self._rule_enabled('IDOR-001'):
            findings.extend(self._from_idor_reasoning(intents, roles, file_path, source))
        if self._rule_enabled('PRIVESC-001'):
            findings.extend(self._from_privilege_escalation(decision_facts, roles, file_path, source))
        if self._rule_enabled('TOKEN-001'):
            findings.extend(self._from_insecure_token_storage(intents, roles, file_path, source))
        if self._rule_enabled('VALIDATION-001'):
            findings.extend(self._from_client_only_validation(decision_facts, intents, file_path, source))
        if self._rule_enabled('OAUTH-001'):
            findings.extend(self._from_oauth_token_leakage(intents, file_path, source))
        if self._rule_enabled('MASSASSIGN-001'):
            findings.extend(self._from_mass_assignment(intents, roles, file_path, source))
        if self._rule_enabled('STATESYNC-001'):
            findings.extend(self._from_state_desync(decision_facts, intents, file_path, source))
        if self._rule_enabled('PAYMENT-DEPENDENCY-001'):
            findings.extend(self._from_payment_dependency(decision_facts, intents, file_path, source))
        if self._rule_enabled('CROSS-MUTATION-001'):
            findings.extend(self._from_cross_mutation(roles, file_path, source))
        if self._rule_enabled('OBJECT-VALIDITY-001'):
            findings.extend(self._from_object_validity(intents, file_path, source))
        if self._rule_enabled('CLIENT-ONLY-AUTH-001'):
            findings.extend(self._from_client_only_auth(decision_facts, file_path, source))

        # =====================================================================
        # PATCH #5 — Dynamic Behavior Risk Signal (additive warning)
        # =====================================================================
        self._add_dynamic_behavior_warnings(findings, ast, source, file_path)

        # =====================================================================
        # PATCH #4 — Analytics vs Payment sink-level severity split (v2)
        # =====================================================================
        self._split_analytics_vs_payment(findings, intents)

        # === AI PAYLOAD ASSEMBLY (Flaw #9) ===
        for finding in findings:
            payload = self._build_ai_payload(finding)
            finding.metadata['ai_payload'] = {
                'claim': payload.claim, 'evidence': payload.evidence,
                'question': payload.question, 'finding_type': payload.finding_type,
                'confidence_before_ai': payload.confidence_before_ai,
            }

        logger.debug(
            f"SemanticBusinessReasoner: {len(intents)} intents, "
            f"{len(roles)} roles, {len(decision_facts)} facts, "
            f"{workflow_fact.total_steps} wf-steps -> {len(findings)} findings"
        )
        return findings

    # --- 5a. Decision facts -> findings ---

    def _from_decision_facts(self, facts, file_path, source):
        rule = self.get_rule('DECISION-001')
        base_conf = rule.confidence_base if rule else 0.85
        sev = _parse_severity(rule.severity if rule else 'high')
        conditions = rule.conditions if rule else {}
        allowed_trust = conditions.get('trust_boundary', 'client_only')
        allowed_actions = set(conditions.get(
            'guarded_action_types', ['api_call', 'redirect', 'state_mutation']))

        findings = []
        lines = source.split('\n')
        for fact in facts:
            tb = getattr(fact, 'trust_boundary', None)
            if tb is None:
                continue
            tb_val = tb.value if hasattr(tb, 'value') else str(tb)
            if tb_val != allowed_trust:
                continue
            action_type = getattr(fact, 'guarded_action_type', '')
            if action_type not in allowed_actions:
                continue
            ctrl_vars = getattr(fact, 'controlling_variables', [])
            action = getattr(fact, 'guarded_action', '')
            line = getattr(fact, 'line', 0)
            cond_text = getattr(fact, 'condition_text', '')
            var_summaries = []
            for cv in ctrl_vars:
                name = getattr(cv, 'name', str(cv))
                role = getattr(cv, 'role', 'unknown')
                if hasattr(role, 'value'):
                    role = role.value
                var_summaries.append(f"{name} (role: {role})")
            evidence = (f"Variables {var_summaries} control '{action}' — client-only")
            snippet = self._snippet(lines, line)
            finding = Finding(
                vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                title=f"Client-Side Trust Decision: {', '.join(getattr(cv, 'name', '?') for cv in ctrl_vars)}",
                description=(
                    f"Security decision in client-side JS.\n\n"
                    f"**Condition:** `{cond_text}`\n**Guards:** `{action}`\n"
                    f"**Why risky:** {evidence}\n\n"
                    f"**Code:**\n```javascript\n{snippet}\n```"
                ),
                severity=sev, source_url=file_path,
                location=Location(file_path=file_path, line_start=line,
                                  line_end=line + 5, code_snippet=snippet),
                metadata={'vuln_subtype': 'client_trust_decision',
                          'controlling_variables': var_summaries,
                          'trust_boundary': 'client_only',
                          'guarded_action': action, 'fact_based': True,
                          'rule_id': 'DECISION-001'},
            )
            self._add_gates(finding, base_conf, evidence)
            findings.append(finding)
        return findings

    # --- 5b. Price manipulation ---

    def _from_price_manipulation(self, intents, roles, file_path, source):
        rule = self.get_rule('PRICE-001')
        base_conf = rule.confidence_base if rule else 0.78
        sev = _parse_severity(rule.severity if rule else 'high')
        conditions = rule.conditions if rule else {}
        role_types = set(conditions.get('role_types', ['user_input', 'api_response']))

        findings = []
        lines = source.split('\n')
        for func in intents:
            if func.category != IntentCategory.PAYMENT:
                continue
            # AST-first: get identifiers referenced in function body
            scope_idents = self._ast_find_identifiers_in_scope(func.node) if func.node else None
            if scope_idents is None:
                # Enhanced fallback: try enhanced AST parsing  
                scope_idents = self._ast_find_basic_identifiers(func) or set()
                if not scope_idents:
                    # PATCH #7: Replace text analysis with AST-based identifier extraction
                    scope_idents = self._ast_extract_all_identifiers_from_function(func)
            price_vars = []
            for name, role_obj in roles.items():
                rv = getattr(role_obj, 'role', None)
                if rv is None:
                    continue
                rv_str = rv.value if hasattr(rv, 'value') else str(rv)
                if rv_str not in role_types:
                    continue
                # PATCH #7: Use AST-based identifier detection instead of text matching
                if name in scope_idents:
                    price_vars.append(name)
            if price_vars:
                snippet = self._snippet(lines, func.line)
                evidence = f"Function '{func.name}' handles payment. Vars {price_vars} user-controllable."
                finding = Finding(
                    vulnerability_type=VulnerabilityType.OTHER,
                    title=f"Price Manipulation: {func.name}",
                    description=(
                        f"Payment uses client-controllable values.\n\n"
                        f"**Function:** `{func.name}` (line {func.line})\n"
                        f"**User-controlled vars:** {price_vars}\n\n"
                        f"**Code:**\n```javascript\n{snippet}\n```"
                    ),
                    severity=sev, source_url=file_path,
                    location=Location(file_path=file_path, line_start=func.line,
                                      line_end=func.line + 10, code_snippet=snippet),
                    metadata={'vuln_subtype': 'price_manipulation',
                              'function': func.name,
                              'user_controlled_vars': price_vars, 'fact_based': True,
                              'rule_id': 'PRICE-001'},
                )
                self._add_gates(finding, base_conf, evidence)
                findings.append(finding)
        return findings

    # --- 5c. Hidden admin endpoints ---

    def _from_hidden_endpoints(self, intents, file_path, source):
        rule = self.get_rule('ENDPOINT-001')
        base_conf = rule.confidence_base if rule else 0.70
        sev = _parse_severity(rule.severity if rule else 'medium')
        conditions = rule.conditions if rule else {}
        ep_patterns = conditions.get(
            'endpoint_patterns',
            ['/admin', '/manage', '/delete', '/ban',
             '/config', '/users', '/settings', '/suspend'])

        findings = []
        lines = source.split('\n')
        for func in intents:
            if func.category != IntentCategory.ADMIN:
                continue
            admin_eps = [c for c in func.api_calls
                         if any(x in c.lower() for x in ep_patterns)]
            if admin_eps:
                snippet = self._snippet(lines, func.line)
                finding = Finding(
                    vulnerability_type=VulnerabilityType.INFO_DISCLOSURE,
                    title=f"Hidden Admin Endpoint: {admin_eps[0]}",
                    description=(
                        f"Admin API endpoint in frontend JS.\n"
                        f"**Function:** `{func.name}` **Endpoints:** {admin_eps}\n\n"
                        f"**Code:**\n```javascript\n{snippet}\n```"
                    ),
                    severity=sev, source_url=file_path,
                    location=Location(file_path=file_path, line_start=func.line,
                                      line_end=func.line + 10, code_snippet=snippet),
                    metadata={'vuln_subtype': 'hidden_endpoint',
                              'endpoints': admin_eps, 'fact_based': True,
                              'rule_id': 'ENDPOINT-001'},
                )
                self._add_gates(finding, base_conf, f"Admin endpoints: {admin_eps}")
                findings.append(finding)
        return findings

    # --- 5d. Workflow bypass ---

    def _from_workflow_bypass(self, wf_fact, file_path, source):
        rule = self.get_rule('WORKFLOW-001')
        base_conf = rule.confidence_base if rule else 0.75
        sev = _parse_severity(rule.severity if rule else 'high')

        findings = []
        skip_opps = getattr(wf_fact, 'skip_opportunities', [])
        if not skip_opps:
            return findings
        steps = getattr(wf_fact, 'steps', [])
        lines = source.split('\n')
        step_names = [getattr(s, 'name', str(s)) for s in steps]
        first_line = steps[0].line if steps else 1
        snippet = self._snippet(lines, first_line)
        no_server = getattr(wf_fact, 'steps_without_server_validation', 0)
        finding = Finding(
            vulnerability_type=VulnerabilityType.OTHER,
            title=f"Workflow Bypass: {len(steps)}-Step Flow",
            description=(
                f"Multi-step workflow allows step skipping.\n"
                f"**Steps:** {' -> '.join(step_names[:8])}\n"
                f"**Without server validation:** {no_server}\n\n"
                f"**Code:**\n```javascript\n{snippet}\n```"
            ),
            severity=sev, source_url=file_path,
            location=Location(file_path=file_path, line_start=first_line,
                              line_end=first_line + 10, code_snippet=snippet),
            metadata={'vuln_subtype': 'workflow_bypass', 'steps': step_names,
                      'skip_opportunities': skip_opps, 'fact_based': True,
                      'rule_id': 'WORKFLOW-001'},
        )
        self._add_gates(finding, base_conf, f"Workflow: {' -> '.join(step_names[:5])}")
        findings.append(finding)
        return findings

    # --- 5e. Client-side generation ---

    def _from_client_generation(self, intents, file_path, source):
        rule = self.get_rule('GENERATION-001')
        base_conf = rule.confidence_base if rule else 0.80
        conditions = rule.conditions if rule else {}
        allowed_cats = {IntentCategory(c) for c in
                        conditions.get('intent_categories', ['coupon', 'auth', 'crypto'])}
        weak_sources = conditions.get('weak_sources', ['Math.random', 'Date.now'])

        findings = []
        lines = source.split('\n')
        for func in intents:
            if func.category not in allowed_cats:
                continue
            # AST-first: check for weak source calls
            # Enhanced AST-first approach - avoid text scanning
            if func.node:
                ws_set = {ws.lower() for ws in weak_sources}
                has_weak = self._ast_contains_any_call(func.node, ws_set)
            else:
                # PATCH #7: AST-based fallback when func.node unavailable
                chunk_ids, chunk_calls, _ = self._ast_reparse_chunk(source, func.line, 30)
                all_names = {n.lower() for n in chunk_ids | chunk_calls}
                has_weak = any(ws.lower() in all_names for ws in weak_sources)
            if has_weak:
                snippet = self._snippet(lines, func.line)
                finding = Finding(
                    vulnerability_type=VulnerabilityType.WEAK_CRYPTO,
                    title=f"Client-Side {func.category.value.title()} Generation",
                    description=(
                        f"Predictable value generation in {func.category.value} context.\n"
                        f"**Function:** `{func.name}` (line {func.line})\n\n"
                        f"**Code:**\n```javascript\n{snippet}\n```"
                    ),
                    severity=(Severity.HIGH if func.category == IntentCategory.AUTH
                              else Severity.MEDIUM),
                    source_url=file_path,
                    location=Location(file_path=file_path, line_start=func.line,
                                      line_end=func.line + 10, code_snippet=snippet),
                    metadata={'vuln_subtype': 'weak_client_generation',
                              'category': func.category.value,
                              'function': func.name, 'fact_based': True,
                              'rule_id': 'GENERATION-001'},
                )
                self._add_gates(finding, base_conf, f"Math.random in {func.category.value}")
                findings.append(finding)
        return findings

    # --- 5f. Race conditions ---

    def _from_race_conditions(self, intents, file_path, source):
        rule = self.get_rule('RACE-001')
        base_conf = rule.confidence_base if rule else 0.72
        sev = _parse_severity(rule.severity if rule else 'high')
        conditions = rule.conditions if rule else {}
        allowed_cats = {IntentCategory(c) for c in
                        conditions.get('intent_categories', ['payment', 'auth'])}
        min_api = conditions.get('min_api_calls', 2)
        parallel_kw = conditions.get('parallel_indicators',
                                     ['Promise.all', 'Promise.allSettled'])

        findings = []
        lines = source.split('\n')
        for func in intents:
            if func.category not in allowed_cats:
                continue
            if len(func.api_calls) < min_api:
                continue
            # AST-first: check for parallelism indicators
            if func.node:
                kw_set = {kw.lower() for kw in parallel_kw}
                has_parallel = (
                    self._ast_contains_any_call(func.node, kw_set)
                    or self._ast_count_await_expressions(func.node) >= 2
                    or self._ast_count_calls_matching(func.node, 'fetch') >= 2
                )
            else:
                # Enhanced fallback: AST-based detection first
                scope_idents = self._ast_find_basic_identifiers(func) or set()
                ident_str = ' '.join(scope_idents).lower()
                has_parallel = (
                    any(kw in ident_str for kw in parallel_kw)
                    or ident_str.count('await') >= 2 or ident_str.count('fetch') >= 2
                )
                
                # PATCH #7: AST-based fallback
                if not has_parallel and not scope_idents:
                    chunk_ids, chunk_calls, _ = self._ast_reparse_chunk(source, func.line, 40)
                    all_lower = {n.lower() for n in chunk_ids | chunk_calls}
                    has_parallel = (
                        any(kw in all_lower for kw in parallel_kw)
                        or sum(1 for c in chunk_calls if 'fetch' in c.lower()) >= 2
                    )
            if has_parallel:
                snippet = self._snippet(lines, func.line)
                finding = Finding(
                    vulnerability_type=VulnerabilityType.RACE_CONDITION,
                    title=f"Race Condition: Parallel Calls in {func.name}",
                    description=(
                        f"Multiple async API calls in {func.category.value} function.\n"
                        f"**Function:** `{func.name}` **API calls:** {func.api_calls[:5]}\n\n"
                        f"**Code:**\n```javascript\n{snippet}\n```"
                    ),
                    severity=sev, source_url=file_path,
                    location=Location(file_path=file_path, line_start=func.line,
                                      line_end=func.line + 15, code_snippet=snippet),
                    metadata={'vuln_subtype': 'financial_race_condition',
                              'function': func.name,
                              'api_calls': func.api_calls[:5], 'fact_based': True,
                              'rule_id': 'RACE-001'},
                )
                self._add_gates(finding, base_conf, f"Parallel calls in {func.category.value}")
                findings.append(finding)
        return findings

    # --- 5g. IDOR via reasoning ---

    def _from_idor_reasoning(self, intents, roles, file_path, source):
        """Detect IDOR when API calls use user-input IDs without server auth."""
        rule = self.get_rule('IDOR-001')
        base_conf = rule.confidence_base if rule else 0.73
        sev = _parse_severity(rule.severity if rule else 'high')
        conditions = rule.conditions if rule else {}
        id_patterns = conditions.get('id_variable_patterns', [
            'id', 'Id', 'ID', 'uid', 'userId', 'user_id',
            'orderId', 'order_id', 'accountId', 'account_id',
            'profileId', 'profile_id', 'itemId', 'item_id',
        ])

        findings = []
        lines = source.split('\n')
        for func in intents:
            if func.category == IntentCategory.UI:
                continue
            if not func.api_calls:
                continue
            # AST-first: get identifiers in scope
            scope_idents = self._ast_find_identifiers_in_scope(func.node) if func.node else None
            if scope_idents is None:
                # Enhanced fallback: try enhanced AST parsing
                scope_idents = self._ast_find_basic_identifiers(func) or set()
                if not scope_idents:
                    # PATCH #7: Replace text analysis with AST-based identifier extraction
                    scope_idents = self._ast_extract_all_identifiers_from_function(func)

            idor_vars = []
            for name, role_obj in roles.items():
                rv = getattr(role_obj, 'role', None)
                if rv is None:
                    continue
                rv_str = rv.value if hasattr(rv, 'value') else str(rv)
                if rv_str != 'user_input':
                    continue
                if not any(pat.lower() in name.lower() for pat in id_patterns):
                    continue
                # PATCH #7: Use AST-based identifier detection instead of text matching
                if name in scope_idents:
                    idor_vars.append(name)

            if idor_vars and func.api_calls:
                snippet = self._snippet(lines, func.line)
                evidence = f"Function '{func.name}' makes API calls with user-controllable IDs: {idor_vars}"
                finding = Finding(
                    vulnerability_type=VulnerabilityType.IDOR,
                    title=f"IDOR: User-Controlled ID in {func.name}",
                    description=(
                        f"API call uses user-controllable identifier without server authorization.\n\n"
                        f"**Function:** `{func.name}` (line {func.line})\n"
                        f"**User-controlled IDs:** {idor_vars}\n"
                        f"**API calls:** {func.api_calls[:5]}\n\n"
                        f"**Code:**\n```javascript\n{snippet}\n```"
                    ),
                    severity=sev, source_url=file_path,
                    location=Location(file_path=file_path, line_start=func.line,
                                      line_end=func.line + 10, code_snippet=snippet),
                    metadata={'vuln_subtype': 'idor_reasoning',
                              'function': func.name,
                              'user_controlled_ids': idor_vars,
                              'api_calls': func.api_calls[:5], 'fact_based': True,
                              'rule_id': 'IDOR-001'},
                )
                self._add_gates(finding, base_conf, evidence)
                findings.append(finding)
        return findings

    # --- 5h. Privilege escalation via client storage ---

    def _from_privilege_escalation(self, facts, roles, file_path, source):
        """Detect privilege escalation via client-side state manipulation."""
        rule = self.get_rule('PRIVESC-001')
        base_conf = rule.confidence_base if rule else 0.80
        sev = _parse_severity(rule.severity if rule else 'critical')
        conditions = rule.conditions if rule else {}
        storage_apis = conditions.get('storage_apis', [
            'localStorage', 'sessionStorage', 'cookie', 'document.cookie'])
        priv_roles = set(conditions.get('privilege_roles', ['privilege_flag', 'state_flag']))

        findings = []
        lines = source.split('\n')
        for fact in facts:
            ctrl_vars = getattr(fact, 'controlling_variables', [])
            for cv in ctrl_vars:
                role = getattr(cv, 'role', None)
                if role is None:
                    continue
                rv_str = role.value if hasattr(role, 'value') else str(role)
                if rv_str not in priv_roles:
                    continue
                line = getattr(fact, 'line', 0)
                name = getattr(cv, 'name', str(cv))

                # AST-first: check if the variable's role source is a storage API
                matched_stores: List[str] = []
                role_info = roles.get(name)
                if role_info:
                    assigned = getattr(role_info, 'assigned_from', '')
                    for api in storage_apis:
                        if api.lower() in assigned.lower():
                            matched_stores.append(api)

                # Fallback: also check the code snippet around the fact
                if not matched_stores:
                    snippet_text = getattr(fact, 'code_snippet', '')
                    if not snippet_text:
                        si = max(0, line - 10)
                        ei = min(len(lines), line + 10)
                        snippet_text = '\n'.join(lines[si:ei])
                    matched_stores = [api for api in storage_apis if api in snippet_text]

                if matched_stores:
                    snippet = self._snippet(lines, line)
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                        title=f"Privilege Escalation: {name} from Client Storage",
                        description=(
                            f"Security-critical variable read from client-side storage.\n\n"
                            f"**Variable:** `{name}` (role: {rv_str})\n"
                            f"**Storage:** {', '.join(matched_stores)}\n"
                            f"**Guards:** `{getattr(fact, 'guarded_action', '')}`\n\n"
                            f"**Code:**\n```javascript\n{snippet}\n```"
                        ),
                        severity=sev, source_url=file_path,
                        location=Location(file_path=file_path, line_start=line,
                                          line_end=line + 5, code_snippet=snippet),
                        metadata={'vuln_subtype': 'privilege_escalation',
                                  'variable': name, 'role': rv_str,
                                  'storage': matched_stores,
                                  'fact_based': True, 'rule_id': 'PRIVESC-001'},
                    )
                    self._add_gates(finding, base_conf,
                                    f"Privilege flag {name} from {matched_stores}")
                    findings.append(finding)
        return findings

    # --- 5i. Insecure token storage ---

    def _from_insecure_token_storage(self, intents, roles, file_path, source):
        """Detect auth tokens stored in localStorage/sessionStorage."""
        rule = self.get_rule('TOKEN-001')
        base_conf = rule.confidence_base if rule else 0.82
        sev = _parse_severity(rule.severity if rule else 'high')
        conditions = rule.conditions if rule else {}
        insecure_stores = conditions.get('insecure_apis', [
            'localStorage.setItem', 'sessionStorage.setItem', 'localStorage['])
        token_patterns = conditions.get('token_variable_patterns', [
            'token', 'access_token', 'accessToken', 'jwt', 'auth',
            'bearer', 'refresh_token', 'refreshToken', 'session',
            'apiKey', 'api_key', 'secret'])

        findings = []
        lines = source.split('\n')
        for func in intents:
            # AST-first: check for storage writes + token identifiers
            if func.node:
                has_insecure_store = self._ast_has_storage_write(func.node)
                if not has_insecure_store:
                    continue
                scope_idents = self._ast_find_identifiers_in_scope(func.node)
                string_lits = self._ast_find_string_literals(func.node)
                all_text = {i.lower() for i in scope_idents} | {s.lower() for s in string_lits}
                found_tokens = [p for p in token_patterns
                                if p.lower() in all_text
                                or any(p.lower() in t for t in all_text)]
            else:
                # PATCH #7: AST-based fallback
                chunk_ids, chunk_calls, chunk_strs = self._ast_reparse_chunk(source, func.line, 30)
                all_lower = {n.lower() for n in chunk_ids | chunk_calls | chunk_strs}

                has_insecure_store = any(s.lower() in all_lower or
                                         any(s.lower() in t for t in all_lower)
                                         for s in insecure_stores)
                if not has_insecure_store:
                    continue

                found_tokens = [p for p in token_patterns if p.lower() in all_lower
                                or any(p.lower() in t for t in all_lower)]
            if found_tokens:
                snippet = self._snippet(lines, func.line)
                finding = Finding(
                    vulnerability_type=VulnerabilityType.SENSITIVE_DATA_EXPOSURE,
                    title=f"Insecure Token Storage: {func.name}",
                    description=(
                        f"Auth token stored in insecure client-side storage.\n\n"
                        f"**Function:** `{func.name}` (line {func.line})\n"
                        f"**Token patterns:** {found_tokens}\n"
                        f"**Storage:** localStorage/sessionStorage (not httpOnly cookie)\n\n"
                        f"**Code:**\n```javascript\n{snippet}\n```"
                    ),
                    severity=sev, source_url=file_path,
                    location=Location(file_path=file_path, line_start=func.line,
                                      line_end=func.line + 10, code_snippet=snippet),
                    metadata={'vuln_subtype': 'insecure_token_storage',
                              'function': func.name,
                              'token_patterns': found_tokens, 'fact_based': True,
                              'rule_id': 'TOKEN-001'},
                )
                self._add_gates(finding, base_conf,
                                f"Token stored in localStorage/sessionStorage")
                findings.append(finding)
        return findings

    # --- 5j. Client-only validation ---

    def _from_client_only_validation(self, facts, intents, file_path, source):
        """Detect validation logic that exists only client-side."""
        rule = self.get_rule('VALIDATION-001')
        base_conf = rule.confidence_base if rule else 0.68
        sev = _parse_severity(rule.severity if rule else 'medium')
        conditions = rule.conditions if rule else {}
        validation_indicators = conditions.get('validation_patterns', [
            'validate', 'isValid', 'check', 'verify', '.test(',
            '.match(', '.length >', '.length <', 'parseInt(',
            'isNaN(', 'typeof ', 'instanceof'])
        min_hits = conditions.get('min_validation_hits', 2)
        guarded_actions = conditions.get('guarded_actions', [
            'submit', 'send', 'save', 'update', 'create',
            'setState', 'dispatch', 'navigate', 'redirect'])

        findings = []
        lines = source.split('\n')
        for func in intents:
            # AST-first: count validation patterns + check for server calls
            if func.node:
                hit_count = self._ast_has_validation_patterns(func.node)
                if hit_count < min_hits:
                    continue
                if self._ast_contains_server_call(func.node):
                    continue
                scope_calls = {callee.rsplit('.', 1)[-1].lower()
                               for callee, _ in self._ast_find_calls(func.node)}
                guards_action = any(a.lower() in scope_calls for a in guarded_actions)
            else:
                # PATCH #7: AST-based fallback
                chunk_ids, chunk_calls, _ = self._ast_reparse_chunk(source, func.line, 30)
                all_lower = {n.lower() for n in chunk_ids | chunk_calls}

                hit_count = sum(1 for v in validation_indicators if v.lower() in all_lower)
                if hit_count < min_hits:
                    continue

                has_server_call = any(sc.lower() in all_lower for sc in _SERVER_CALL_INDICATORS)
                if has_server_call:
                    continue

                guards_action = any(a.lower() in all_lower for a in guarded_actions)
            if not guards_action:
                continue

            snippet = self._snippet(lines, func.line)
            finding = Finding(
                vulnerability_type=VulnerabilityType.BUSINESS_LOGIC,
                title=f"Client-Only Validation: {func.name}",
                description=(
                    f"Input validation exists only client-side without server enforcement.\n\n"
                    f"**Function:** `{func.name}` (line {func.line})\n"
                    f"**Validation patterns found:** {hit_count}\n"
                    f"**Server call:** None detected\n\n"
                    f"**Code:**\n```javascript\n{snippet}\n```"
                ),
                severity=sev, source_url=file_path,
                location=Location(file_path=file_path, line_start=func.line,
                                  line_end=func.line + 10, code_snippet=snippet),
                metadata={'vuln_subtype': 'client_only_validation',
                          'function': func.name,
                          'validation_count': hit_count,
                          'fact_based': True, 'rule_id': 'VALIDATION-001'},
            )
            self._add_gates(finding, base_conf,
                            f"Validation in {func.name} without server call")
            findings.append(finding)
        return findings

    # --- 5k. OAuth token leakage ---

    def _from_oauth_token_leakage(self, intents, file_path, source):
        """Detect OAuth implicit grant token leakage via URL fragments."""
        rule = self.get_rule('OAUTH-001')
        base_conf = rule.confidence_base if rule else 0.77
        sev = _parse_severity(rule.severity if rule else 'high')
        conditions = rule.conditions if rule else {}
        fragment_apis = conditions.get('fragment_read_apis', [
            'location.hash', 'window.location.hash', 'document.location.hash',
            'URLSearchParams', 'getParameter', 'url.searchParams'])
        token_keywords = conditions.get('token_keywords', [
            'access_token', 'token', 'id_token', 'code', 'state'])

        findings = []
        lines = source.split('\n')
        for func in intents:
            if func.category != IntentCategory.AUTH:
                continue
            # AST-first: check for fragment reads + token keywords
            if func.node:
                member_reads = self._ast_find_member_reads(func.node)
                scope_idents = self._ast_find_identifiers_in_scope(func.node)
                string_lits = self._ast_find_string_literals(func.node)
                all_text = member_reads | scope_idents | set(string_lits)
                has_fragment_read = any(
                    f in text for f in fragment_apis for text in all_text)
                all_lower = {t.lower() for t in all_text}
                has_token_keyword = any(
                    t.lower() in all_lower
                    or any(t.lower() in s for s in all_lower)
                    for t in token_keywords)
            else:
                # PATCH #7: AST-based fallback
                chunk_ids, chunk_calls, chunk_strs = self._ast_reparse_chunk(source, func.line, 30)
                all_lower = {n.lower() for n in chunk_ids | chunk_calls | chunk_strs}

                has_fragment_read = any(f.lower() in all_lower or
                                        any(f.lower() in t for t in all_lower)
                                        for f in fragment_apis)
                has_token_keyword = any(t.lower() in all_lower or
                                        any(t.lower() in s for s in all_lower)
                                        for t in token_keywords)

            if has_fragment_read and has_token_keyword:
                snippet = self._snippet(lines, func.line)
                finding = Finding(
                    vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                    title=f"OAuth Token Leakage: {func.name}",
                    description=(
                        f"OAuth token extracted from URL fragment (implicit grant pattern).\n\n"
                        f"**Function:** `{func.name}` (line {func.line})\n"
                        f"**Risk:** Tokens in URL fragments leak via Referer header "
                        f"and browser history\n\n"
                        f"**Code:**\n```javascript\n{snippet}\n```"
                    ),
                    severity=sev, source_url=file_path,
                    location=Location(file_path=file_path, line_start=func.line,
                                      line_end=func.line + 10, code_snippet=snippet),
                    metadata={'vuln_subtype': 'oauth_token_leakage',
                              'function': func.name,
                              'fact_based': True, 'rule_id': 'OAUTH-001'},
                )
                self._add_gates(finding, base_conf,
                                f"OAuth token from URL fragment in {func.name}")
                findings.append(finding)
        return findings

    # --- 5l. Mass assignment via API ---

    def _from_mass_assignment(self, intents, roles, file_path, source):
        """Detect mass assignment when user input is spread into API payloads."""
        rule = self.get_rule('MASSASSIGN-001')
        base_conf = rule.confidence_base if rule else 0.71
        sev = _parse_severity(rule.severity if rule else 'high')
        conditions = rule.conditions if rule else {}
        spread_patterns = conditions.get('spread_patterns', [
            '...req.body', '...request.body', '...formData', '...data',
            '...params', '...input', '...values', '...fields',
            'Object.assign('])

        findings = []
        lines = source.split('\n')
        for func in intents:
            if func.category in (IntentCategory.UI, IntentCategory.TRACKING):
                continue
            if not func.api_calls:
                continue
            # AST-first: check for spread + Object.assign patterns
            if func.node:
                spread_elems = self._ast_has_spread_in_call(func.node)
                has_obj_assign = self._ast_has_object_assign(func.node)
                found_spread = spread_elems if spread_elems else []
                if has_obj_assign:
                    found_spread.append('Object.assign()')
            else:
                # PATCH #7: AST-based fallback
                chunk_ids, chunk_calls, _ = self._ast_reparse_chunk(source, func.line, 30)
                all_names = {n.lower() for n in chunk_ids | chunk_calls}
                found_spread = [p for p in spread_patterns
                                if p.lower() in all_names or
                                any(p.lower() in n for n in all_names)]
            if not found_spread:
                continue

            snippet = self._snippet(lines, func.line)
            finding = Finding(
                vulnerability_type=VulnerabilityType.BUSINESS_LOGIC,
                title=f"Mass Assignment: {func.name}",
                description=(
                    f"User input spread into API payload without field filtering.\n\n"
                    f"**Function:** `{func.name}` (line {func.line})\n"
                    f"**Spread patterns:** {found_spread}\n"
                    f"**API calls:** {func.api_calls[:5]}\n"
                    f"**Risk:** Attacker can inject extra fields "
                    f"(role, isAdmin, price)\n\n"
                    f"**Code:**\n```javascript\n{snippet}\n```"
                ),
                severity=sev, source_url=file_path,
                location=Location(file_path=file_path, line_start=func.line,
                                  line_end=func.line + 10, code_snippet=snippet),
                metadata={'vuln_subtype': 'mass_assignment',
                          'function': func.name,
                          'spread_patterns': found_spread,
                          'api_calls': func.api_calls[:5], 'fact_based': True,
                          'rule_id': 'MASSASSIGN-001'},
            )
            self._add_gates(finding, base_conf,
                            f"Object spread in API call in {func.name}")
            findings.append(finding)
        return findings

    # --- 5m. State desync ---

    def _from_state_desync(self, facts, intents, file_path, source):
        """Detect state desync: security state modified without server roundtrip."""
        rule = self.get_rule('STATESYNC-001')
        base_conf = rule.confidence_base if rule else 0.69
        sev = _parse_severity(rule.severity if rule else 'medium')
        conditions = rule.conditions if rule else {}
        state_mutation_apis = conditions.get('state_mutation_apis', [
            'setState', 'dispatch', 'commit', 'store.set',
            'zustand', 'recoil', 'jotai', '$set', 'assign'])
        security_state_patterns = conditions.get('security_state_patterns', [
            'isAdmin', 'isAuth', 'isLoggedIn', 'isPremium',
            'role', 'permission', 'canAccess', 'hasAccess',
            'isVerified', 'subscription', 'tier'])

        findings = []
        lines = source.split('\n')
        for func in intents:
            # AST-first: check for state mutation, security patterns, server calls
            if func.node:
                has_state_mutation = self._ast_has_state_mutation(func.node, state_mutation_apis)
                scope_idents = self._ast_find_identifiers_in_scope(func.node)
                idents_lower = {i.lower() for i in scope_idents}
                has_security_state = any(
                    p.lower() in idents_lower or any(p.lower() in i for i in idents_lower)
                    for p in security_state_patterns)
                has_server_call = self._ast_contains_server_call(func.node)
                matching_states = [p for p in security_state_patterns
                                   if p.lower() in idents_lower
                                   or any(p.lower() in i for i in idents_lower)]
            else:
                # PATCH #7: AST-based fallback
                chunk_ids, chunk_calls, _ = self._ast_reparse_chunk(source, func.line, 30)
                all_lower = {n.lower() for n in chunk_ids | chunk_calls}
                has_state_mutation = any(m.lower() in all_lower for m in state_mutation_apis)
                has_security_state = any(p.lower() in all_lower or
                                         any(p.lower() in n for n in all_lower)
                                         for p in security_state_patterns)
                has_server_call = any(sc.lower() in all_lower for sc in _SERVER_CALL_INDICATORS)
                matching_states = [p for p in security_state_patterns
                                   if p.lower() in all_lower
                                   or any(p.lower() in n for n in all_lower)]

            if has_state_mutation and has_security_state and not has_server_call:
                snippet = self._snippet(lines, func.line)
                finding = Finding(
                    vulnerability_type=VulnerabilityType.BUSINESS_LOGIC,
                    title=f"State Desync: {func.name}",
                    description=(
                        f"Security-relevant state modified without server validation.\n\n"
                        f"**Function:** `{func.name}` (line {func.line})\n"
                        f"**Security state:** {matching_states}\n"
                        f"**Server call:** None detected\n"
                        f"**Risk:** Client-side state can be manipulated "
                        f"to bypass restrictions\n\n"
                        f"**Code:**\n```javascript\n{snippet}\n```"
                    ),
                    severity=sev, source_url=file_path,
                    location=Location(file_path=file_path, line_start=func.line,
                                      line_end=func.line + 10, code_snippet=snippet),
                    metadata={'vuln_subtype': 'state_desync',
                              'function': func.name,
                              'security_states': matching_states,
                              'fact_based': True, 'rule_id': 'STATESYNC-001'},
                )
                self._add_gates(finding, base_conf,
                                f"Security state mutation without server call")
                findings.append(finding)
        return findings

    # --- 5n. Payment dependency validation (RED TEAM PATCH #1 v2) ---

    def _from_payment_dependency(self, facts, intents, file_path, source):
        """
        Critical: Detect premature PAID status without server-response guard.
        
        Edge cases caught:
        A) fetch() without await  →  premature_paid
        B) await fetch() without response check  →  premature_paid
        C) if(res.ok) { order.status = "PAID" }  →  OK (not flagged)
        """
        rule = self.get_rule('PAYMENT-DEPENDENCY-001')
        base_conf = rule.confidence_base if rule else 0.88
        sev = _parse_severity(rule.severity if rule else 'critical')
        findings = []

        # Lazy-init causal engine
        if not hasattr(self, '_causal_engine') or self._causal_engine is None:
            from jsanalyzer.analysis.causal_expectation_engine import CausalExpectationEngine
            self._causal_engine = CausalExpectationEngine(self.parser)

        # intents is the ClassificationResult from IntentClassifier
        func_list = intents.functions if hasattr(intents, 'functions') else intents
        if not isinstance(func_list, list):
            func_list = list(func_list) if hasattr(func_list, '__iter__') else []

        premature_facts = self._causal_engine.get_premature_paid_facts(func_list, None, source)
        lines = source.split('\n')

        for pf in premature_facts:
            line = pf.get('line', 1)
            snippet = self._snippet(lines, line)
            has_fetch = pf.get('has_fetch_before', False)
            edge_case = "await without response check" if has_fetch else "no server call at all"
            finding = Finding(
                vulnerability_type=VulnerabilityType.BUSINESS_LOGIC,
                title=f"Premature PAID: {pf['variable']} = \"{pf['value']}\"",
                description=(
                    f"Payment success state set without server-response validation.\n\n"
                    f"**Variable:** `{pf['variable']}` → `\"{pf['value']}\"`\n"
                    f"**Function:** `{pf['function']}` (line {line})\n"
                    f"**Pattern:** {edge_case}\n"
                    f"**Risk:** Attacker modifies client state to skip payment\n\n"
                    f"**Code:**\n```javascript\n{snippet}\n```"
                ),
                severity=sev, source_url=file_path,
                location=Location(file_path=file_path, line_start=line,
                                  line_end=line + 3, code_snippet=snippet),
                metadata={'vuln_subtype': 'premature_paid',
                          'function': pf['function'],
                          'variable': pf['variable'],
                          'value': pf['value'],
                          'edge_case': edge_case,
                          'fact_based': True, 'rule_id': 'PAYMENT-DEPENDENCY-001'},
            )
            self._add_gates(finding, base_conf,
                            f"Premature PAID in {pf['function']}: {edge_case}")
            findings.append(finding)
        return findings

    # --- 5o. Cross-function mutation (RED TEAM PATCH #2 v2) ---

    def _from_cross_mutation(self, roles, file_path, source):
        """
        High/Critical: Detect direct AND indirect cross-function payment mutation.
        
        Example: discount() writes price, applyDiscount() calls discount(), pay() reads price
        → { type: indirect_cross_mutation, writer: discount, intermediate: applyDiscount, reader: pay }
        """
        rule = self.get_rule('CROSS-MUTATION-001')
        base_conf = rule.confidence_base if rule else 0.78
        sev = _parse_severity(rule.severity if rule else 'high')
        findings = []

        if not hasattr(self, '_global_data_graph') or self._global_data_graph is None:
            return findings

        mutations = self._global_data_graph.detect_cross_function_mutations()
        lines = source.split('\n')
        for mut in mutations:
            if not mut.get('payment_related', False):
                continue
            is_indirect = mut['type'] == 'indirect_cross_mutation'
            mut_sev = _parse_severity('critical') if is_indirect else sev
            
            # PATCH Flaw #6: Check for async/temporal mutation and upgrade to CRITICAL
            # Check if the mutation happens in an async context (callbacks, promises)
            is_async_mutation = False
            for func in roles if isinstance(roles, list) else []:
                func_node = getattr(func, 'node', None)
                if func_node:
                    async_callbacks = self._ast_find_async_callbacks_modifying(
                        func_node, mut['variable']
                    )
                    if async_callbacks:
                        is_async_mutation = True
                        mut_sev = _parse_severity('critical')
                        break
            
            chain_desc = f"{mut['writer']}"
            if mut.get('intermediate'):
                chain_desc += f" → {mut['intermediate']}"
            chain_desc += f" → {mut['reader']}"
            snippet = self._snippet(lines, max(mut.get('line', 1), 1))
            
            # Build description with async mutation info
            mutation_type = 'indirect (via call chain)' if is_indirect else 'direct'
            if is_async_mutation:
                mutation_type += ' + async/temporal'
            
            finding = Finding(
                vulnerability_type=VulnerabilityType.BUSINESS_LOGIC,
                title=f"{'Indirect ' if is_indirect else ''}Cross-Function Mutation: {mut['variable']}",
                description=(
                    f"Payment variable mutated across function boundaries.\n\n"
                    f"**Variable:** `{mut['variable']}`\n"
                    f"**Chain:** {chain_desc}\n"
                    f"**Type:** {mutation_type}\n"
                    f"**Risk:** Untrusted caller can manipulate payment amount"
                    f"{' (CRITICAL: async mutation increases race condition risk)' if is_async_mutation else ''}\n\n"
                    f"**Code:**\n```javascript\n{snippet}\n```"
                ),
                severity=mut_sev, source_url=file_path,
                location=Location(file_path=file_path, line_start=max(mut.get('line', 1), 1),
                                  line_end=max(mut.get('line', 1), 1) + 3, code_snippet=snippet),
                metadata={'vuln_subtype': 'indirect_cross_mutation' if is_indirect else 'cross_mutation',
                          'variable': mut['variable'],
                          'writer': mut['writer'],
                          'intermediate': mut.get('intermediate'),
                          'reader': mut['reader'],
                          'is_async_mutation': is_async_mutation,
                          'fact_based': True, 'rule_id': 'CROSS-MUTATION-001'},
            )
            self._add_gates(finding, base_conf + (0.1 if is_indirect else 0),
                            f"Cross-mutation of {mut['variable']}: {chain_desc}")
            findings.append(finding)
        return findings

    # --- 5p. Object validity with business reasoning (RED TEAM PATCH #3 v2) ---

    def _from_object_validity(self, intents, file_path, source):
        """
        High: Detect weak payment object validation WITH exploit-specific reasoning.
        
        Instead of "validation issue", tells pentester exactly how to exploit:
        - "Empty items → zero-cost checkout"
        - "Negative price → refund abuse"
        """
        rule = self.get_rule('OBJECT-VALIDITY-001')
        base_conf = rule.confidence_base if rule else 0.80
        sev = _parse_severity(rule.severity if rule else 'high')
        findings = []

        func_list = intents.functions if hasattr(intents, 'functions') else intents
        if not isinstance(func_list, list):
            func_list = list(func_list) if hasattr(func_list, '__iter__') else []

        payment_terms = {'payment', 'checkout', 'purchase', 'order', 'charge', 'pay', 'cart'}
        for func in func_list:
            name_lower = (getattr(func, 'name', '') or '').lower()
            if not any(term in name_lower for term in payment_terms):
                continue
            # Use business_logic_detector for AST-based object analysis
            bld = self.business_logic_detector
            ast_node = getattr(func, 'node', None)
            if not ast_node:
                continue
            # Parse AST from func node for the detector
            validation_issues = bld._detect_payment_object_issues(ast_node, source, file_path)
            for issue_finding in validation_issues:
                # Already a Finding object — just re-gate
                self._add_gates(issue_finding, base_conf,
                                f"Object validity issue in {func.name}")
                findings.append(issue_finding)
        return findings

    # --- 5q. Client-only auth (RED TEAM PATCH #6 v2) ---

    def _from_client_only_auth(self, facts, file_path, source):
        """
        Critical: Detect client-only authentication logic.
        
        Uses causal_expectation_engine to check AUTH-intent functions for:
        - No server call + no token write → CRITICAL
        - Server call but no token persist → HIGH
        - Token write without server auth → CRITICAL
        """
        rule = self.get_rule('CLIENT-ONLY-AUTH-001')
        base_conf = rule.confidence_base if rule else 0.90
        sev = _parse_severity(rule.severity if rule else 'critical')
        findings = []

        # Lazy-init causal engine
        if not hasattr(self, '_causal_engine') or self._causal_engine is None:
            from jsanalyzer.analysis.causal_expectation_engine import CausalExpectationEngine
            self._causal_engine = CausalExpectationEngine(self.parser)

        # Get auth-intent functions from facts context (passed as intents in detect())
        # We need the intents — they're available as the second arg in the detect flow.
        # Since `facts` here are decision_facts, we need to look for auth intents.
        # The handler gets intents via the detect() method's classify_all result.
        # We stored intents in detect(), so grab them from there.
        auth_intents = getattr(self, '_last_intents_auth', [])
        if not auth_intents:
            return findings

        violations = self._causal_engine._check_client_only_auth_logic(auth_intents, None, source)
        lines = source.split('\n')

        for v in violations:
            line = v.expectation.line if v.expectation else 0
            snippet = self._snippet(lines, line)
            risk = v.risk_level or 'high'
            finding_sev = _parse_severity('critical') if risk == 'critical' else sev
            finding = Finding(
                vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                title=f"Client-Only Auth: {v.violation_reason[:60]}",
                description=(
                    f"{v.violation_reason}\n\n"
                    f"**Evidence:** {v.expectation.evidence}\n"
                    f"**Risk:** {risk.upper()}\n"
                    f"**Fix:** {v.suggested_fix}\n\n"
                    f"**Code:**\n```javascript\n{snippet}\n```"
                ),
                severity=finding_sev, source_url=file_path,
                location=Location(file_path=file_path, line_start=max(line, 1),
                                  line_end=max(line, 1) + 5, code_snippet=snippet),
                metadata={'vuln_subtype': 'client_only_auth',
                          'risk_level': risk,
                          'fact_based': True, 'rule_id': 'CLIENT-ONLY-AUTH-001'},
            )
            self._add_gates(finding, base_conf, v.violation_reason)
            findings.append(finding)
        return findings

    # --- AI Validation Payload Assembly (Flaw #9) ---

    def _build_ai_payload(self, finding: Finding) -> AIValidationPayload:
        """Build structured validation payload — NEVER raw JS."""
        subtype = finding.metadata.get('vuln_subtype', 'unknown')
        confidence = 0.0
        if hasattr(finding, 'gate_results') and finding.gate_results:
            confidence = sum(g.score for g in finding.gate_results) / len(finding.gate_results)
        evidence: Dict[str, Any] = {
            'vulnerability_type': finding.vulnerability_type.value,
            'severity': finding.severity.value, 'subtype': subtype,
        }
        if subtype == 'client_trust_decision':
            evidence['controlling_variables'] = finding.metadata.get('controlling_variables', [])
            evidence['guarded_action'] = finding.metadata.get('guarded_action', '')
        elif subtype == 'price_manipulation':
            evidence['function'] = finding.metadata.get('function', '')
            evidence['user_controlled_vars'] = finding.metadata.get('user_controlled_vars', [])
        elif subtype == 'workflow_bypass':
            evidence['steps'] = finding.metadata.get('steps', [])
        elif subtype == 'hidden_endpoint':
            evidence['endpoints'] = finding.metadata.get('endpoints', [])
        elif subtype == 'idor_reasoning':
            evidence['function'] = finding.metadata.get('function', '')
            evidence['user_controlled_ids'] = finding.metadata.get('user_controlled_ids', [])
            evidence['api_calls'] = finding.metadata.get('api_calls', [])
        elif subtype == 'privilege_escalation':
            evidence['variable'] = finding.metadata.get('variable', '')
            evidence['role'] = finding.metadata.get('role', '')
            evidence['storage'] = finding.metadata.get('storage', [])
        elif subtype == 'insecure_token_storage':
            evidence['function'] = finding.metadata.get('function', '')
            evidence['token_patterns'] = finding.metadata.get('token_patterns', [])
        elif subtype == 'client_only_validation':
            evidence['function'] = finding.metadata.get('function', '')
            evidence['validation_count'] = finding.metadata.get('validation_count', 0)
        elif subtype == 'oauth_token_leakage':
            evidence['function'] = finding.metadata.get('function', '')
        elif subtype == 'mass_assignment':
            evidence['function'] = finding.metadata.get('function', '')
            evidence['spread_patterns'] = finding.metadata.get('spread_patterns', [])
            evidence['api_calls'] = finding.metadata.get('api_calls', [])
        elif subtype == 'state_desync':
            evidence['function'] = finding.metadata.get('function', '')
            evidence['security_states'] = finding.metadata.get('security_states', [])
        question = (
            f"Static analyzer found potential {subtype.replace('_', ' ')} vulnerability. "
            f"Evidence: {evidence}. Is this exploitable? YES/NO with justification."
        )
        return AIValidationPayload(
            claim=f"{finding.title}: {finding.vulnerability_type.value}",
            evidence=evidence, question=question, finding_type=subtype,
            confidence_before_ai=round(confidence, 2),
        )

    # --- Helpers ---

    def _snippet(self, lines, line, ctx=3):
        start = max(0, line - ctx)
        end = min(len(lines), line + ctx)
        return '\n'.join(lines[start:end])

    def _add_gates(self, finding, base_score, evidence):
        finding.add_gate_result(GateResult(
            gate_name="Gate 1: Semantic Analysis", passed=True, score=base_score,
            details="Fact-based intent + role + flow analysis",
            evidence={"method": "reasoning_engine_v2"},
        ))
        finding.add_gate_result(GateResult(
            gate_name="Gate 2: Trust Boundary", passed=True, score=base_score,
            details=str(evidence)[:200],
            evidence={"evidence": str(evidence)[:100]},
        ))
        finding.add_gate_result(GateResult(
            gate_name="Gate 3: Exploitability", passed=True,
            score=round(base_score * 0.95, 2),
            details="Business logic weakness — requires manual testing",
            evidence={"requires_manual_test": True},
        ))

    # Enhanced AST helpers to reduce text heuristics
    def _ast_find_basic_identifiers(self, func: Any) -> Optional[Set[str]]:
        """
        PATCH #7: Pure-AST identifier extraction when func.node is unavailable.
        Re-parses the function's source lines via tree-sitter, then walks
        for Identifier nodes. No regex, no text scanning.
        """
        if func is None or not hasattr(func, 'line'):
            return None
        try:
            start_line = func.line
            end_line = start_line + 30
            src = getattr(func, 'source_code', None)
            if not src:
                return None
            lines = src.split('\n')
            chunk = '\n'.join(lines[max(0, start_line - 1):end_line])
            if not chunk.strip():
                return None
            chunk_ast = self.parser.parse(chunk, tolerant=True)
            if chunk_ast is None:
                return None
            idents: Set[str] = set()
            for node in self.parser.walk(chunk_ast):
                if node.type in ('identifier', 'Identifier', 'property_identifier'):
                    text = self.parser.get_node_text(node) or ''
                    if text and text not in ('undefined', 'null', 'true', 'false'):
                        idents.add(text)
            return idents if idents else None
        except Exception:
            return None

    def _ast_reparse_chunk(self, source: str, start_line: int, span: int = 30
                           ) -> Tuple[Set[str], Set[str], Set[str]]:
        """
        PATCH #7 helper: re-parse a source chunk via tree-sitter and extract
        (identifiers, call_names, string_literals).  Zero text heuristics.
        """
        lines = source.split('\n')
        si = max(0, start_line - 1)
        ei = min(len(lines), start_line + span)
        chunk = '\n'.join(lines[si:ei])
        idents: Set[str] = set()
        calls: Set[str] = set()
        strings: Set[str] = set()
        if not chunk.strip():
            return idents, calls, strings
        chunk_ast = self.parser.parse(chunk, tolerant=True)
        if chunk_ast is None:
            return idents, calls, strings
        for node in self.parser.walk(chunk_ast):
            if node.type in ('identifier', 'Identifier', 'property_identifier'):
                t = self.parser.get_node_text(node) or ''
                if t:
                    idents.add(t)
            elif node.type in ('call_expression', 'CallExpression'):
                callee = self.parser.get_callee_name(node) or ''
                if callee:
                    calls.add(callee)
            elif node.type in ('string', 'String', 'template_string'):
                t = self.parser.get_node_text(node) or ''
                if t:
                    strings.add(t.strip('\'"` '))
        return idents, calls, strings

    def _ast_contains_call(self, func_node: Any, call_name: str) -> bool:
        """AST helper to check if function contains specific call."""
        if func_node is None:
            return False
        node = func_node.node if hasattr(func_node, 'node') else func_node
        
        for callee, _ in self._ast_find_calls(node):
            if call_name.lower() in callee.lower():
                return True
        return False

    # =====================================================================
    # PATCH #4 — Analytics vs Payment Sink-Level Severity Split (v2)
    # =====================================================================

    _ANALYTICS_SINKS = frozenset({
        'analytics.track', 'gtag', 'fbq', 'segment.track', 'mixpanel.track',
        'amplitude.track', '_gaq.push', 'dataLayer.push', 'ga.send',
        'heap.track', 'intercom', 'hotjar', 'fullstory', 'logrocket',
        'sentry.captureEvent', 'bugsnag.notify', 'trackEvent',
    })

    def _split_analytics_vs_payment(self, findings: List[Finding], intents):
        """
        Post-process findings: if intent = TRACKING and data only flows to
        analytics sinks → downgrade severity. If same data flows to BOTH
        analytics AND payment → keep HIGH for payment path, add note.
        
        PATCH #4 v3: AST-verified sink classification per function.
        """
        func_list = intents.functions if hasattr(intents, 'functions') else intents
        if not isinstance(func_list, list):
            return

        # Build function → (category, node) map
        func_info = {}
        for f in func_list:
            name = getattr(f, 'name', '')
            cat = getattr(f, 'category', None)
            node = getattr(f, 'node', None)
            if name and cat:
                func_info[name] = (cat, node)

        _PAYMENT_CALL_HINTS = frozenset({
            'fetch', 'axios', 'post', 'put', 'patch', 'createpayment',
            'charge', 'checkout', 'stripe', 'paypal',
        })

        for finding in findings:
            func_name = finding.metadata.get('function', '')
            info = func_info.get(func_name)
            if not info:
                continue
            category, func_node = info

            # Rule A: TRACKING intent → classify sinks via AST
            if category == IntentCategory.TRACKING:
                has_analytics_sink = False
                has_payment_sink = False
                if func_node:
                    for callee, _ in self._ast_find_calls(
                        func_node.node if hasattr(func_node, 'node') else func_node
                    ):
                        cl = callee.lower()
                        if any(s in cl for s in self._ANALYTICS_SINKS):
                            has_analytics_sink = True
                        if any(s in cl for s in _PAYMENT_CALL_HINTS):
                            has_payment_sink = True

                if has_payment_sink:
                    # Dual flow: keep severity, annotate
                    finding.metadata['dual_flow'] = True
                    finding.metadata['note'] = (
                        'TRACKING function also sends to payment sink — keeping severity')
                else:
                    # Pure analytics
                    finding.severity = Severity.LOW
                    finding.metadata['analytics_demoted'] = True
                    finding.metadata['demote_reason'] = (
                        'Data flows only to analytics/tracking sink (AST-verified)')
                continue

            # Rule B: payment-subtype findings with analytics guarded action
            if finding.metadata.get('vuln_subtype') in ('price_manipulation', 'premature_paid'):
                action = finding.metadata.get('guarded_action', '')
                action_lower = action.lower() if action else ''
                is_analytics_action = any(s in action_lower for s in self._ANALYTICS_SINKS)
                if is_analytics_action:
                    finding.metadata['dual_flow'] = True
                    finding.metadata['note'] = (
                        'Data flows to analytics AND payment — high severity for payment path')

    def _ast_find_object_literals_in_fetch_body(self, func_node: Any) -> List[Dict]:
        """Enhanced AST helper to find object literals used as fetch body."""
        if func_node is None:
            return []
        node = func_node.node if hasattr(func_node, 'node') else func_node
        
        object_literals = []
        for call_callee, call_node in self._ast_find_calls(node):
            if 'fetch' in call_callee.lower():
                # Look for object literal in second argument (options)
                try:
                    args = getattr(call_node, 'arguments', [])
                    if len(args) >= 2:
                        options_arg = args[1]
                        if hasattr(options_arg, 'type') and 'Object' in str(options_arg.type):
                            # Extract properties from object literal
                            props = getattr(options_arg, 'properties', [])
                            obj_info = {}
                            for prop in props:
                                key = getattr(prop, 'key', None)
                                val = getattr(prop, 'value', None)
                                if key and val:
                                    obj_info[str(key)] = str(val)
                            object_literals.append(obj_info)
                except:
                    pass
        return object_literals

    # =====================================================================
    # PATCH #5 — Dynamic Behavior Risk Detection  
    # =====================================================================
    
    def _add_dynamic_behavior_warnings(self, findings: List[Finding], ast: Any, source: str,
                                       file_path: str = ''):
        """
        PATCH #5 v2: Add dynamic behavior risk signals.
        
        1) Annotate nearby existing findings with dynamic_risk metadata.
        2) Emit standalone INFO-level warnings for each detected pattern
           so no dynamic pattern goes unreported.
        """
        if not ast:
            return
            
        dynamic_risks = self._detect_dynamic_behavior_patterns(ast, source)
        if not dynamic_risks:
            return

        lines = source.split('\n')

        # Annotate nearby existing findings
        for finding in findings:
            finding_line = getattr(finding.location, 'line_start', 0) if finding.location else 0
            nearby_risks = [r for r in dynamic_risks if abs(r['line'] - finding_line) <= 20]
            if nearby_risks:
                finding.metadata['dynamic_risk'] = True
                finding.metadata['dynamic_patterns'] = [r['pattern'] for r in nearby_risks]
                finding.metadata['note'] = 'Static analysis may miss runtime behavior'
                if any(r['risk_level'] == 'high' for r in nearby_risks):
                    finding.metadata['dynamic_warning'] = (
                        'High-risk dynamic behavior detected — manual testing strongly recommended')

        # Emit standalone INFO-level findings for every detected pattern
        for risk in dynamic_risks:
            snippet = self._snippet(lines, risk['line'])
            finding = Finding(
                vulnerability_type=VulnerabilityType.OTHER,
                title=f"Dynamic Code: {risk['description'][:60]}",
                description=(
                    f"Dynamic runtime pattern detected — static analysis may be incomplete.\n\n"
                    f"**Pattern:** {risk['pattern']}\n"
                    f"**Detail:** {risk['description']}\n"
                    f"**Code:**\n```javascript\n{snippet}\n```"
                ),
                severity=Severity.INFO,
                source_url=file_path,
                location=Location(file_path=file_path, line_start=risk['line'],
                                  line_end=risk['line'] + 2, code_snippet=risk.get('code', '')),
                metadata={
                    'vuln_subtype': 'dynamic_behavior',
                    'dynamic_risk': True,
                    'dynamic_pattern': risk['pattern'],
                    'note': 'Static analysis may miss runtime behavior',
                    'fact_based': True,
                },
            )
            findings.append(finding)
    
    def _detect_dynamic_behavior_patterns(self, ast: Any, source: str) -> List[Dict[str, Any]]:
        """
        Detect dangerous dynamic patterns in AST (PATCH #5 v2).
        
        Exact AST nodes checked:
        - computed_member_expression with window/global object + atob/btoa/decode
        - call_expression where callee == 'eval'
        - new_expression where callee == 'Function' (constructor)
        - import() with template_string containing ${...}
        - setTimeout/setInterval with string first arg
        """
        patterns = []
        
        for node in self.parser.walk(ast):
            node_type = node.type

            # 1. window[atob(...)] — dynamic computed member on global
            if node_type in ('MemberExpression', 'member_expression'):
                if getattr(node, 'computed', False) or '[' in (self.parser.get_node_text(node) or ''):
                    obj = node.child_by_field_name('object')
                    if obj:
                        obj_text = (self.parser.get_node_text(obj) or '').lower()
                        if obj_text in ('window', 'global', 'globalthis', 'self'):
                            prop = node.child_by_field_name('property')
                            prop_text = self.parser.get_node_text(prop) or '' if prop else ''
                            if any(fn in prop_text.lower() for fn in ('atob', 'btoa', 'unescape', 'decode', 'fromcharcode')):
                                patterns.append({
                                    'pattern': 'dynamic_global_access',
                                    'description': f'window[{prop_text[:30]}] — obfuscated global access',
                                    'line': node.start_point[0] + 1,
                                    'risk_level': 'high',
                                    'code': (self.parser.get_node_text(node) or '')[:60],
                                })

            # 2. eval(...) — direct call
            elif node_type in ('CallExpression', 'call_expression'):
                callee = self.parser.get_callee_name(node) or ''
                callee_lower = callee.lower()

                if callee_lower == 'eval':
                    patterns.append({
                        'pattern': 'eval_usage',
                        'description': 'eval() — direct dynamic code execution',
                        'line': node.start_point[0] + 1,
                        'risk_level': 'high',
                        'code': (self.parser.get_node_text(node) or '')[:60],
                    })

                # 4. import(`/modules/${user}.js`) — dynamic import
                elif callee_lower == 'import':
                    args = node.child_by_field_name('arguments')
                    if args and args.named_children:
                        first = args.named_children[0]
                        txt = self.parser.get_node_text(first) or ''
                        if '${' in txt or any(v in txt.lower() for v in ('user', 'input', 'param', 'query')):
                            patterns.append({
                                'pattern': 'dynamic_import',
                                'description': f'import({txt[:40]}) — user-controlled module path',
                                'line': node.start_point[0] + 1,
                                'risk_level': 'high',
                                'code': (self.parser.get_node_text(node) or '')[:60],
                            })

                # 5. setTimeout("code_string", ms) — timer code exec
                elif callee_lower in ('settimeout', 'setinterval'):
                    args = node.child_by_field_name('arguments')
                    if args and args.named_children:
                        first = args.named_children[0]
                        if first.type in ('string', 'template_string', 'String'):
                            patterns.append({
                                'pattern': 'timer_code_execution',
                                'description': f'{callee}("...") — code in string',
                                'line': node.start_point[0] + 1,
                                'risk_level': 'medium',
                                'code': (self.parser.get_node_text(node) or '')[:60],
                            })

            # 3. new Function("return ...") — Function constructor
            elif node_type in ('NewExpression', 'new_expression'):
                callee = self.parser.get_callee_name(node) or ''
                if callee == 'Function':
                    patterns.append({
                        'pattern': 'function_constructor',
                        'description': 'new Function() — dynamic function creation',
                        'line': node.start_point[0] + 1,
                        'risk_level': 'high',
                        'code': (self.parser.get_node_text(node) or '')[:60],
                    })

        return patterns
    
    def _is_dynamic_property_access(self, member_node: Any) -> bool:
        """Check if member expression uses dynamic/computed property access."""
        # Check if property is computed (uses brackets)
        computed = getattr(member_node, 'computed', False)
        if not computed:
            return False
            
        # Check if the object is global/window
        obj = member_node.child_by_field_name('object')
        if obj:
            obj_text = self.parser.get_node_text(obj).lower()
            if obj_text in ['window', 'global', 'globalThis']:
                # Check if property involves function calls or user data
                prop = member_node.child_by_field_name('property')
                if prop:
                    prop_text = self.parser.get_node_text(prop)
                    # Look for function calls or user-controlled data in property
                    if ('(' in prop_text or 
                        any(func in prop_text.lower() for func in ['atob', 'btoa', 'unescape', 'decode']) or
                        any(var in prop_text.lower() for var in ['user', 'input', 'param', 'data'])):
                        return True
        
        return False

    # =====================================================================
    # PATCH #7 — Enhanced AST Helpers (zero text heuristics)
    # =====================================================================

    def _ast_extract_all_identifiers_from_function(self, func: Any) -> Set[str]:
        """
        Comprehensive AST-based identifier extraction as replacement for text-based fallbacks.
        This replaces patterns like body_text = '\\n'.join(lines).lower() with pure AST analysis.
        """
        identifiers = set()
        
        # Try to get AST node for the function
        func_node = getattr(func, 'node', None)
        if not func_node:
            return identifiers
            
        # Walk the function AST to collect all identifiers
        for node in self.parser.walk(func_node):
            if node.type in ('Identifier', 'identifier'):
                name = self.parser.get_node_text(node)
                if name and len(name) > 0:
                    identifiers.add(name)
                    
            # Also collect property names from member expressions
            elif node.type in ('MemberExpression', 'member_expression'):
                prop = node.child_by_field_name('property')
                if prop:
                    prop_name = self.parser.get_node_text(prop)
                    if prop_name and len(prop_name) > 0:
                        identifiers.add(prop_name)
                        
        return identifiers

    def _ast_find_member_writes_to(self, func_node: Any, member_name: str) -> List[Dict[str, Any]]:
        """Find assignments to specific member/property names.""" 
        writes = []
        
        if not func_node:
            return writes
            
        node = func_node.node if hasattr(func_node, 'node') else func_node
        member_lower = member_name.lower()
        
        for child in self.parser.walk(node):
            # Look for assignment expressions
            if child.type == 'AssignmentExpression':
                left = child.child_by_field_name('left')
                if left:
                    left_text = self.parser.get_node_text(left)
                    if member_lower in left_text.lower():
                        writes.append({
                            'line': child.start_point[0] + 1,
                            'expression': left_text,
                            'full_assignment': self.parser.get_node_text(child)[:100]
                        })
                        
        return writes

    def _ast_find_async_callbacks_modifying(self, func_node: Any, var_name: str) -> List[Dict[str, Any]]:
        """Find async callbacks that modify a specific variable."""
        callbacks = []
        
        if not func_node:
            return callbacks
            
        node = func_node.node if hasattr(func_node, 'node') else func_node
        
        for child in self.parser.walk(node):
            # Look for .then(), .catch(), setTimeout, setInterval
            if child.type == 'CallExpression':
                callee = self.parser.get_callee_name(child) or ''
                
                if any(async_pattern in callee.lower() for async_pattern in [
                    'then', 'catch', 'settimeout', 'setinterval', 'requestanimationframe'
                ]):
                    # Check if callback modifies the variable
                    callback_args = getattr(child, 'arguments', [])
                    for arg in callback_args:
                        if hasattr(arg, 'type') and 'Function' in str(arg.type):
                            # This is a function argument (callback)
                            modifications = self._ast_find_member_writes_to({
                                'node': arg, 'name': 'callback'
                            }, var_name)
                            
                            if modifications:
                                callbacks.append({
                                    'async_type': callee,
                                    'line': child.start_point[0] + 1,
                                    'modifications': modifications
                                })
                                
        return callbacks


