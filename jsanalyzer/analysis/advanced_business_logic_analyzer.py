"""
Advanced Business Logic Analyzer - Understands business workflows

Detects:
- Business logic flaws
- Workflow bypasses
- State machine vulnerabilities
- Race conditions in business processes
- Transaction integrity issues
"""

from typing import Dict, List, Optional, Set, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum


class BusinessFlowType(Enum):
    """Types of business flows"""
    AUTHENTICATION_FLOW = "authentication"
    PAYMENT_FLOW = "payment"
    REGISTRATION_FLOW = "registration"
    PASSWORD_RESET = "password_reset"
    CHECKOUT_FLOW = "checkout"
    AUTHORIZATION_FLOW = "authorization"
    DATA_MODIFICATION = "data_modification"
    MULTI_STEP_PROCESS = "multi_step_process"


@dataclass
class BusinessStep:
    """Single step in business workflow"""
    step_id: str
    name: str
    required_preconditions: List[str]
    postconditions: List[str]
    security_checks: List[str]
    can_be_repeated: bool
    must_be_ordered: bool


@dataclass
class BusinessFlow:
    """Complete business workflow"""
    flow_type: BusinessFlowType
    steps: List[BusinessStep]
    entry_points: List[str]
    exit_points: List[str]
    critical_steps: List[str]
    state_variables: List[str]


@dataclass
class LogicFlaw:
    """Business logic vulnerability"""
    flaw_type: str
    severity: str
    description: str
    affected_flow: str
    affected_steps: List[str]
    attack_scenario: str
    business_impact: str
    remediation: str
    cwe: Optional[str] = None


class AdvancedBusinessLogicAnalyzer:
    """Expert-level business logic understanding"""
    
    def __init__(self):
        self.known_flows = self._build_flow_templates()
        self.logic_flaw_patterns = self._build_flaw_patterns()
        self.business_rules = self._build_business_rules()
    
    def analyze_business_logic(self, code: str, function_map: Optional[Dict] = None) -> Dict[str, Any]:
        """Comprehensive business logic analysis"""
        results = []
        
        # Detect business flows
        detected_flows = self._detect_business_flows(code)
        
        for flow in detected_flows:
            # Analyze each flow for logic flaws
            flaws = self._analyze_flow(flow, code)
            results.extend(flaws)
        
        # Detect specific logic flaw patterns
        pattern_flaws = self._detect_logic_flaw_patterns(code)
        results.extend(pattern_flaws)
        
        return {
            'detected_flows': [f.flow_type.value for f in detected_flows],
            'logic_flaws': results,
            'critical_flaws': [f for f in results if f.severity == 'critical'],
            'risk_score': self._calculate_logic_risk(results),
            'has_critical_issues': any(f.severity == 'critical' for f in results)
        }
    
    def detect_payment_flow_issues(self, code: str) -> List[LogicFlaw]:
        """Detect payment processing logic flaws"""
        flaws = []
        
        # Price manipulation
        if any(pattern in code for pattern in ['price', 'amount', 'total', 'cost']):
            # Check if price comes from user input
            if any(src in code for src in ['req.body', 'req.params', 'input', 'form']):
                if not any(check in code for check in ['verifyPrice', 'validateAmount', 'getPrice(', 'calculateTotal(']):
                    flaws.append(LogicFlaw(
                        flaw_type='price_manipulation',
                        severity='critical',
                        description='Payment amount controlled by user input without server-side validation',
                        affected_flow='payment',
                        affected_steps=['price_calculation'],
                        attack_scenario=(
                            "1. User modifies price in request (e.g., change $100 to $1)\n"
                            "2. Server processes payment with manipulated price\n"
                            "3. User gets product for fraction of actual cost"
                        ),
                        business_impact='Financial loss, fraud',
                        remediation='Always recalculate price server-side from product database',
                        cwe='CWE-840'
                    ))
        
        # Insufficient payment verification
        if any(pattern in code for pattern in ['payment', 'checkout', 'purchase']):
            if 'paymentConfirmed' in code or 'isPaid' in code:
                # Check if verification is proper
                if not any(verify in code for verify in ['verifyPayment', 'confirmTransaction', 'paymentProvider']):
                    flaws.append(LogicFlaw(
                        flaw_type='insufficient_payment_verification',
                        severity='critical',
                        description='Payment status not properly verified with payment provider',
                        affected_flow='payment',
                        affected_steps=['payment_verification'],
                        attack_scenario=(
                            "1. Bypass payment verification by setting isPaid=true\n"
                            "2. Complete checkout without actual payment\n"
                            "3. Receive goods/services without paying"
                        ),
                        business_impact='Direct financial loss',
                        remediation='Verify payment status with payment provider API before fulfilling order'
                    ))
        
        # Race condition in payment
        if 'async' in code and 'payment' in code.lower():
            if 'lock' not in code.lower() and 'transaction' not in code.lower():
                flaws.append(LogicFlaw(
                    flaw_type='payment_race_condition',
                    severity='high',
                    description='Concurrent payment processing without locking',
                    affected_flow='payment',
                    affected_steps=['payment_processing'],
                    attack_scenario=(
                        "1. Submit multiple payment requests simultaneously\n"
                        "2. Race condition allows double-charging or double-crediting\n"
                        "3. Exploit timing to manipulate balance"
                    ),
                    business_impact='Financial inconsistency, fraud',
                    remediation='Use database transactions and row-level locking',
                    cwe='CWE-362'
                ))
        
        return flaws
    
    def detect_authentication_flow_issues(self, code: str) -> List[LogicFlaw]:
        """Detect authentication logic flaws"""
        flaws = []
        
        # Password reset bypass
        if any(pattern in code for pattern in ['resetPassword', 'forgotPassword', 'passwordReset']):
            # Check for token validation
            if not any(check in code for check in ['verifyToken', 'validateToken', 'token.isValid']):
                flaws.append(LogicFlaw(
                    flaw_type='password_reset_bypass',
                    severity='critical',
                    description='Password reset without proper token validation',
                    affected_flow='password_reset',
                    affected_steps=['token_verification'],
                    attack_scenario=(
                        "1. Request password reset for victim's account\n"
                        "2. Bypass token validation (missing/weak check)\n"
                        "3. Reset victim's password without valid token\n"
                        "4. Gain access to victim's account"
                    ),
                    business_impact='Account takeover',
                    remediation='Validate reset token is valid, not expired, and matches user',
                    cwe='CWE-640'
                ))
            
            # Token in URL
            if 'params.token' in code or 'query.token' in code:
                flaws.append(LogicFlaw(
                    flaw_type='reset_token_in_url',
                    severity='medium',
                    description='Password reset token exposed in URL (logs, referrer)',
                    affected_flow='password_reset',
                    affected_steps=['token_delivery'],
                    attack_scenario=(
                        "1. Token leaked via server logs, browser history, or referrer\n"
                        "2. Attacker obtains token from logs\n"
                        "3. Use token to reset victim's password"
                    ),
                    business_impact='Token leakage, account takeover',
                    remediation='Use POST with token in body, not GET with token in URL',
                    cwe='CWE-598'
                ))
        
        # Multi-factor authentication bypass
        if any(pattern in code for pattern in ['mfa', '2fa', 'totp', 'otpCode']):
            # Check if MFA can be bypassed
            if 'if (mfa)' in code or 'if (user.mfaEnabled)' in code:
                if not any(enforce in code for enforce in ['require', 'enforce', 'must']):
                    flaws.append(LogicFlaw(
                        flaw_type='mfa_bypass',
                        severity='high',
                        description='MFA verification can be skipped',
                        affected_flow='authentication',
                        affected_steps=['mfa_verification'],
                        attack_scenario=(
                            "1. Login with username/password\n"
                            "2. Skip MFA challenge (conditional check weakness)\n"
                            "3. Gain access without second factor"
                        ),
                        business_impact='Authentication bypass, account compromise',
                        remediation='Make MFA mandatory for sensitive accounts, no conditional bypass'
                    ))
        
        # Session fixation
        if any(pattern in code for pattern in ['login', 'signin', 'authenticate']):
            if 'session' in code:
                if not any(regen in code for regen in ['regenerate', 'destroy', 'new']):
                    flaws.append(LogicFlaw(
                        flaw_type='session_fixation',
                        severity='high',
                        description='Session not regenerated after login',
                        affected_flow='authentication',
                        affected_steps=['session_management'],
                        attack_scenario=(
                            "1. Attacker gets victim to use a known session ID\n"
                            "2. Victim logs in (session ID not regenerated)\n"
                            "3. Attacker uses same session ID to access victim's session"
                        ),
                        business_impact='Session hijacking, account takeover',
                        remediation='Call session.regenerate() after successful login',
                        cwe='CWE-384'
                    ))
        
        return flaws
    
    def detect_authorization_flow_issues(self, code: str) -> List[LogicFlaw]:
        """Detect authorization logic flaws"""
        flaws = []
        
        # Horizontal privilege escalation (IDOR)
        if any(pattern in code for pattern in ['getUserById', 'findById', 'getUser']):
            if any(src in code for src in ['req.params.id', 'params.userId', 'query.id']):
                # Check for ownership verification
                if not any(check in code for check in ['if (user.id === req.user.id)', 'verifyOwnership', 'checkAccess']):
                    flaws.append(LogicFlaw(
                        flaw_type='horizontal_privilege_escalation',
                        severity='critical',
                        description='User can access other users\' data (IDOR)',
                        affected_flow='authorization',
                        affected_steps=['access_control'],
                        attack_scenario=(
                            "1. Access own profile: /api/users/123\n"
                            "2. Change ID to access others: /api/users/124\n"
                            "3. Access unauthorized user data"
                        ),
                        business_impact='Data breach, privacy violation',
                        remediation='Verify user owns the requested resource: if (resource.userId !== req.user.id) throw Forbidden',
                        cwe='CWE-639'
                    ))
        
        # Vertical privilege escalation
        if any(pattern in code for pattern in ['isAdmin', 'role', 'permission']):
            # User can set own role
            if 'req.body.role' in code or 'req.body.isAdmin' in code:
                if not any(protect in code for protect in ['delete req.body.role', 'protected', 'readonly']):
                    flaws.append(LogicFlaw(
                        flaw_type='vertical_privilege_escalation',
                        severity='critical',
                        description='User can set their own role/admin status',
                        affected_flow='authorization',
                        affected_steps=['role_assignment'],
                        attack_scenario=(
                            "1. Update profile with isAdmin=true in request\n"
                            "2. Server accepts role from user input\n"
                            "3. User gains admin privileges"
                        ),
                        business_impact='Complete system compromise',
                        remediation='Never accept role/admin status from user input - set server-side only',
                        cwe='CWE-269'
                    ))
        
        # Missing authorization check
        if any(critical in code for critical in ['delete', 'update', 'modify', 'admin']):
            if not any(check in code for check in ['authorize', 'checkPermission', 'requireAdmin', 'if (isAdmin)']):
                flaws.append(LogicFlaw(
                    flaw_type='missing_authorization',
                    severity='high',
                    description='Sensitive operation without authorization check',
                    affected_flow='authorization',
                    affected_steps=['permission_check'],
                    attack_scenario=(
                        "1. Call sensitive endpoint without authorization\n"
                        "2. No permission check performed\n"
                        "3. Unauthorized action succeeds"
                    ),
                    business_impact='Unauthorized access to sensitive functionality',
                    remediation='Add authorization middleware: requireRoles([\'admin\'])',
                    cwe='CWE-862'
                ))
        
        return flaws
    
    def detect_workflow_bypass(self, code: str) -> List[LogicFlaw]:
        """Detect workflow/state machine bypasses"""
        flaws = []
        
        # Step order bypass
        if any(pattern in code for pattern in ['step1', 'step2', 'step3', 'state']):
            # Check if steps can be skipped
            if not any(check in code for check in ['previousStep', 'requiresStep', 'validateState']):
                flaws.append(LogicFlaw(
                    flaw_type='workflow_step_bypass',
                    severity='high',
                    description='Multi-step workflow allows skipping steps',
                    affected_flow='multi_step_process',
                    affected_steps=['step_validation'],
                    attack_scenario=(
                        "1. Multi-step process: verify email → add payment → checkout\n"
                        "2. Skip directly to checkout without email verification\n"
                        "3. Bypass required preconditions"
                    ),
                    business_impact='Business rule violation, fraud',
                    remediation='Validate each step requires previous steps to be completed',
                    cwe='CWE-840'
                ))
        
        # State transition validation
        if 'status' in code or 'state' in code:
            if any(transition in code for transition in ['status =', 'state =', 'setState']):
                if not any(validate in code for validate in ['canTransition', 'isValidTransition', 'allowedStates']):
                    flaws.append(LogicFlaw(
                        flaw_type='invalid_state_transition',
                        severity='medium',
                        description='State can be changed without validating valid transitions',
                        affected_flow='multi_step_process',
                        affected_steps=['state_transition'],
                        attack_scenario=(
                            "1. Order state: pending → processing → shipped → delivered\n"
                            "2. Set status directly to 'delivered' from 'pending'\n"
                            "3. Skip payment/shipping steps"
                        ),
                        business_impact='Business process bypass',
                        remediation='Validate state transitions: only allow valid state changes',
                        cwe='CWE-840'
                    ))
        
        return flaws
    
    def detect_race_conditions(self, code: str) -> List[LogicFlaw]:
        """Detect race condition vulnerabilities"""
        flaws = []
        
        # TOCTOU (Time-of-Check Time-of-Use)
        if 'if (' in code and any(check in code for check in ['balance', 'quantity', 'available', 'stock']):
            if 'async' in code or 'await' in code:
                if not any(lock in code for lock in ['lock', 'transaction', 'FOR UPDATE', 'SELECT FOR UPDATE']):
                    flaws.append(LogicFlaw(
                        flaw_type='toctou_race_condition',
                        severity='high',
                        description='Time-of-Check Time-of-Use race condition',
                        affected_flow='data_modification',
                        affected_steps=['validation', 'modification'],
                        attack_scenario=(
                            "1. Check: if (balance >= amount) ...\n"
                            "2. Submit multiple concurrent requests\n"
                            "3. Race condition: check passes for all requests\n"
                            "4. Use: deduct balance multiple times\n"
                            "5. Result: overdraft/negative balance"
                        ),
                        business_impact='Financial loss, data corruption',
                        remediation='Use database transactions with row-level locking (SELECT FOR UPDATE)',
                        cwe='CWE-367'
                    ))
        
        # Double spending
        if any(pattern in code for pattern in ['balance -=', 'quantity -=', 'credits -=']) and 'async' in code:
            if 'transaction' not in code.lower():
                flaws.append(LogicFlaw(
                    flaw_type='double_spending',
                    severity='critical',
                    description='Concurrent operations without transactional integrity',
                    affected_flow='payment',
                    affected_steps=['balance_update'],
                    attack_scenario=(
                        "1. User has $10 balance\n"
                        "2. Submit two $10 purchases simultaneously\n"
                        "3. Both checks pass (balance >= 10)\n"
                        "4. Balance deducted twice → -$10 balance\n"
                        "5. User gets $20 worth for $10"
                    ),
                    business_impact='Financial loss, fraud',
                    remediation='Wrap in database transaction with isolation level',
                    cwe='CWE-362'
                ))
        
        return flaws
    
    def _detect_business_flows(self, code: str) -> List[BusinessFlow]:
        """Detect business workflows in code"""
        flows = []
        
        # Detect payment flow
        if any(pattern in code for pattern in ['payment', 'checkout', 'purchase', 'stripePayment']):
            flows.append(self.known_flows['payment_flow'])
        
        # Detect authentication flow
        if any(pattern in code for pattern in ['login', 'signin', 'authenticate']):
            flows.append(self.known_flows['authentication_flow'])
        
        # Detect password reset flow
        if any(pattern in code for pattern in ['resetPassword', 'forgotPassword']):
            flows.append(self.known_flows['password_reset_flow'])
        
        return flows
    
    def _analyze_flow(self, flow: BusinessFlow, code: str) -> List[LogicFlaw]:
        """Analyze specific business flow for vulnerabilities"""
        flaws = []
        
        if flow.flow_type == BusinessFlowType.PAYMENT_FLOW:
            flaws.extend(self.detect_payment_flow_issues(code))
        elif flow.flow_type == BusinessFlowType.AUTHENTICATION_FLOW:
            flaws.extend(self.detect_authentication_flow_issues(code))
        elif flow.flow_type == BusinessFlowType.PASSWORD_RESET:
            flaws.extend(self.detect_authentication_flow_issues(code))
        
        return flaws
    
    def _detect_logic_flaw_patterns(self, code: str) -> List[LogicFlaw]:
        """Detect generic logic flaw patterns"""
        flaws = []
        
        flaws.extend(self.detect_authorization_flow_issues(code))
        flaws.extend(self.detect_workflow_bypass(code))
        flaws.extend(self.detect_race_conditions(code))
        
        return flaws
    
    def _calculate_logic_risk(self, flaws: List[LogicFlaw]) -> float:
        """Calculate overall logic flaw risk score"""
        if not flaws:
            return 0.0
        
        severity_weights = {
            'critical': 10.0,
            'high': 7.0,
            'medium': 4.0,
            'low': 2.0
        }
        
        total = sum(severity_weights.get(flaw.severity, 2.0) for flaw in flaws)
        return min(total / 10.0, 10.0)
    
    def _build_flow_templates(self) -> Dict[str, BusinessFlow]:
        """Build templates for common business flows"""
        return {
            'payment_flow': BusinessFlow(
                flow_type=BusinessFlowType.PAYMENT_FLOW,
                steps=[
                    BusinessStep('1', 'Add to cart', [], ['cart_created'], [], True, False),
                    BusinessStep('2', 'Enter shipping', ['cart_created'], ['shipping_set'], [], False, True),
                    BusinessStep('3', 'Select payment', ['shipping_set'], ['payment_method'], [], False, True),
                    BusinessStep('4', 'Process payment', ['payment_method'], ['payment_confirmed'], ['verify_amount', 'verify_with_provider'], False, True),
                    BusinessStep('5', 'Fulfill order', ['payment_confirmed'], ['order_complete'], ['verify_payment'], False, True),
                ],
                entry_points=['add_to_cart'],
                exit_points=['order_complete', 'payment_failed'],
                critical_steps=['process_payment', 'fulfill_order'],
                state_variables=['cart_total', 'payment_status', 'order_status']
            ),
            'authentication_flow': BusinessFlow(
                flow_type=BusinessFlowType.AUTHENTICATION_FLOW,
                steps=[
                    BusinessStep('1', 'Enter credentials', [], ['credentials_entered'], [], True, False),
                    BusinessStep('2', 'Verify credentials', ['credentials_entered'], ['credentials_valid'], ['check_password', 'rate_limit'], False, True),
                    BusinessStep('3', 'MFA challenge', ['credentials_valid'], ['mfa_passed'], ['verify_totp'], False, True),
                    BusinessStep('4', 'Create session', ['mfa_passed'], ['session_created'], ['regenerate_session'], False, True),
                ],
                entry_points=['login_page'],
                exit_points=['session_created', 'login_failed'],
                critical_steps=['verify_credentials', 'mfa_challenge'],
                state_variables=['authenticated', 'session_id', 'user_id']
            ),
            'password_reset_flow': BusinessFlow(
                flow_type=BusinessFlowType.PASSWORD_RESET,
                steps=[
                    BusinessStep('1', 'Request reset', [], ['reset_requested'], [], False, False),
                    BusinessStep('2', 'Generate token', ['reset_requested'], ['token_created'], ['crypto_random'], False, True),
                    BusinessStep('3', 'Send email', ['token_created'], ['email_sent'], [], False, True),
                    BusinessStep('4', 'Verify token', ['email_sent'], ['token_valid'], ['check_expiry', 'check_used'], False, True),
                    BusinessStep('5', 'Reset password', ['token_valid'], ['password_reset'], ['hash_password'], False, True),
                ],
                entry_points=['forgot_password'],
                exit_points=['password_reset', 'token_expired'],
                critical_steps=['verify_token', 'reset_password'],
                state_variables=['reset_token', 'token_expiry', 'token_used']
            ),
        }
    
    def _build_flaw_patterns(self) -> Dict[str, Dict]:
        """Build logic flaw pattern database"""
        return {
            'price_manipulation': {
                'indicators': ['price', 'amount', 'total', 'req.body'],
                'missing': ['calculatePrice', 'verifyAmount'],
                'severity': 'critical'
            },
            'workflow_bypass': {
                'indicators': ['step', 'state', 'status'],
                'missing': ['validateStep', 'checkState'],
                'severity': 'high'
            },
        }
    
    def _build_business_rules(self) -> Dict[str, List[str]]:
        """Build business rule knowledge"""
        return {
            'payment_rules': [
                'Always recalculate price server-side',
                'Verify payment with provider before fulfillment',
                'Use idempotency keys for payment operations',
                'Implement proper refund workflows'
            ],
            'authentication_rules': [
                'Regenerate session after login',
                'Rate limit authentication attempts',
                'Token must expire and be single-use',
                'MFA should be mandatory for sensitive operations'
            ],
            'authorization_rules': [
                'Verify ownership for all resource access',
                'Never accept role/permission from user input',
                'Implement deny-by-default access control',
                'Check authorization on every request'
            ],
        }
