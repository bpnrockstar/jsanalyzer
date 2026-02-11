"""
Business Logic Reasoner - Understands security in business context
Makes scanner think like: "A payment without auth is DANGEROUS" vs "UI color change is SAFE"
"""

import logging
from typing import Dict, List, Set, Optional, Tuple, Any
from dataclasses import dataclass
from enum import Enum
from jsanalyzer.analysis.intent_classifier import IntentClassifier, FunctionIntent
from jsanalyzer.analysis.variable_semantics import VariableSemantics, VariableSemantic

logger = logging.getLogger(__name__)

class VulnerabilityClass(Enum):
    AUTHORIZATION_BYPASS = "authorization_bypass"
    PAYMENT_MANIPULATION = "payment_manipulation" 
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXPOSURE = "data_exposure"
    INJECTION_ATTACK = "injection_attack"
    BUSINESS_LOGIC_FLAW = "business_logic_flaw"
    UNSAFE_REDIRECT = "unsafe_redirect"
    SENSITIVE_DATA_LEAK = "sensitive_data_leak"
    
@dataclass
class BusinessLogicFinding:
    vulnerability_class: VulnerabilityClass
    description: str
    severity: str  # critical, high, medium, low
    confidence: float
    business_impact: str
    exploitation_scenario: str
    evidence: Dict[str, Any]
    
class BusinessLogicReasoner:
    """
    Reasons about code logic in business security context.
    
    Core Business Logic Patterns:
    1. Authorization Gaps: Functions with business impact but no auth checks
    2. Payment Logic Flaws: Financial operations missing validation 
    3. Privilege Bypass: Admin functions accessible without permission checks
    4. Data Flow Violations: Sensitive data crossing security boundaries
    5. Trust Boundary Violations: Untrusted input affecting critical operations
    6. State Management Flaws: Race conditions in business-critical flows
    """
    
    def __init__(self):
        self.intent_classifier = IntentClassifier()
        self.variable_semantics = VariableSemantics()
        self._load_business_rules()
        
    def _load_business_rules(self):
        """Load business security reasoning rules"""
        
        # Authorization patterns 
        self.auth_patterns = {
            'required_for_intents': ['payment', 'admin', 'auth'],
            'auth_keywords': ['authenticate', 'authorize', 'checkAuth', 'verifyToken', 'isLoggedIn', 'isAdmin'],
            'auth_variables': ['isAuthenticated', 'isAuthorized', 'token', 'session', 'user'],
            'bypass_indicators': ['skipAuth', 'bypassAuth', 'noAuth', 'testMode']
        }
        
        # Payment security patterns
        self.payment_patterns = {
            'critical_operations': ['charge', 'payment', 'billing', 'refund', 'withdraw'],
            'amount_variables': ['amount', 'total', 'price', 'cost', 'charge'],
            'validation_keywords': ['validate', 'verify', 'check', 'confirm'],
            'manipulation_risks': ['user_input', 'query_param', 'form_data', 'client_side']
        }
        
        # Privilege patterns
        self.privilege_patterns = {
            'admin_intents': ['admin', 'auth'],
            'privilege_variables': ['isAdmin', 'canEdit', 'hasPermission', 'role'],
            'elevation_risks': ['promote', 'grant', 'elevate', 'upgrade', 'admin']
        }
        
        # Data flow security patterns
        self.dataflow_patterns = {
            'sensitive_semantics': ['session_token', 'secret_data', 'pii_data', 'payment_amount'],
            'untrusted_sources': ['user_input', 'query_param', 'form_data'],
            'dangerous_sinks': ['eval', 'innerHTML', 'document.write', 'location.href'],
            'sanitization_required': True
        }
    
    def analyze_business_logic(self, function_data: Dict, context: Dict) -> List[BusinessLogicFinding]:
        """
        Analyze function for business logic vulnerabilities
        
        Args:
            function_data: {
                'name': str,
                'params': List[str],
                'body': str,
                'ast_node': ASTNode,
                'variables': List[Dict],
                'function_calls': List[str]
            }
            context: {
                'file_path': str,
                'dataflow_analysis': Dict,
                'taint_analysis': Dict
            }
        """
        findings = []
        
        # Classify function intent
        # Create a minimal AST-like object if we only have strings
        if 'ast_node' in function_data and function_data['ast_node']:
            intent = self.intent_classifier.classify_function_intent(
                function_data['ast_node'],
                context={'file_path': context.get('file_path', 'unknown')}
            )
        else:
            # Fallback: create wrapper object with name/params/body
            class FunctionWrapper:
                def __init__(self, name, params, body):
                    self.name = name
                    self.params = params
                    self.body_text = body
                    
                def child_by_field_name(self, field):
                    return None
                    
                @property
                def text(self):
                    return self.body_text.encode('utf-8') if isinstance(self.body_text, str) else b''
            
            wrapper = FunctionWrapper(
                function_data.get('name', ''),
                function_data.get('params', []),
                function_data.get('body', '')
            )
            intent = self.intent_classifier.classify_function_intent(
                wrapper,
                context={'file_path': context.get('file_path', 'unknown')}
            )
        
        # Classify all variables semantic meanings
        variable_semantics = []
        for var_data in function_data.get('variables', []):
            semantic = self.variable_semantics.classify_variable(
                var_data['name'],
                var_data.get('assignment_context'),
                var_data.get('dataflow_context')
            )
            variable_semantics.append(semantic)
        
        # Apply business logic reasoning patterns
        findings.extend(self._check_authorization_logic(intent, variable_semantics, function_data, context))
        findings.extend(self._check_payment_logic(intent, variable_semantics, function_data, context))
        findings.extend(self._check_privilege_logic(intent, variable_semantics, function_data, context))
        findings.extend(self._check_dataflow_violations(intent, variable_semantics, function_data, context))
        findings.extend(self._check_injection_context(intent, variable_semantics, function_data, context))
        findings.extend(self._check_redirect_logic(intent, variable_semantics, function_data, context))
        
        return findings
    
    def _check_authorization_logic(self, intent: FunctionIntent, semantics: List[VariableSemantic], 
                                  function_data: Dict, context: Dict) -> List[BusinessLogicFinding]:
        """Check for authorization bypass vulnerabilities"""
        findings = []
        
        # High-impact functions should have auth checks
        if intent.primary_intent in self.auth_patterns['required_for_intents']:
            
            # Look for auth variables or checks
            has_auth_check = False
            
            # Check for auth variables
            for var_semantic in semantics:
                if var_semantic.semantic_label in ['session_token', 'privilege_flag']:
                    has_auth_check = True
                    break
            
            # Check for auth function calls
            if not has_auth_check:
                for func_call in function_data.get('function_calls', []):
                    for auth_keyword in self.auth_patterns['auth_keywords']:
                        if auth_keyword.lower() in func_call.lower():
                            has_auth_check = True
                            break
            
            # Check for bypass indicators (security anti-pattern)
            has_bypass = False
            for bypass_indicator in self.auth_patterns['bypass_indicators']:
                if bypass_indicator.lower() in function_data['body'].lower():
                    has_bypass = True
                    break
            
            if not has_auth_check or has_bypass:
                severity = "critical" if intent.primary_intent == "payment" else "high"
                
                findings.append(BusinessLogicFinding(
                    vulnerability_class=VulnerabilityClass.AUTHORIZATION_BYPASS,
                    description=f"Function '{function_data['name']}' performs {intent.primary_intent} operations without proper authorization checks",
                    severity=severity,
                    confidence=0.8 if not has_auth_check else 0.9,  # Higher confidence if bypass found
                    business_impact=f"Unauthorized access to {intent.primary_intent} functionality",
                    exploitation_scenario=f"Attacker could invoke {intent.primary_intent} functions without authentication",
                    evidence={
                        'intent': intent.primary_intent,
                        'has_auth_check': has_auth_check,
                        'has_bypass': has_bypass,
                        'function_calls': function_data.get('function_calls', []),
                        'auth_variables': [v.variable_name for v in semantics if v.semantic_label in ['session_token', 'privilege_flag']]
                    }
                ))
                
        return findings
    
    def _check_payment_logic(self, intent: FunctionIntent, semantics: List[VariableSemantic], 
                            function_data: Dict, context: Dict) -> List[BusinessLogicFinding]:
        """Check for payment manipulation vulnerabilities"""
        findings = []
        
        if intent.primary_intent == "payment":
            
            # Find payment amount variables
            payment_vars = [v for v in semantics if v.semantic_label == 'payment_amount']
            user_input_vars = [v for v in semantics if v.semantic_label == 'user_input']
            
            # Check if payment amounts come from untrusted input
            for payment_var in payment_vars:
                # Check dataflow from user input
                taint_analysis = context.get('taint_analysis', {})
                if payment_var.variable_name in taint_analysis.get('tainted_variables', []):
                    
                    # Check for validation
                    has_validation = False
                    for validation_keyword in self.payment_patterns['validation_keywords']:
                        if validation_keyword in function_data['body']:
                            has_validation = True
                            break
                    
                    if not has_validation:
                        findings.append(BusinessLogicFinding(
                            vulnerability_class=VulnerabilityClass.PAYMENT_MANIPULATION,
                            description=f"Payment amount variable '{payment_var.variable_name}' accepts user input without validation",
                            severity="critical",
                            confidence=0.9,
                            business_impact="Financial loss through payment amount manipulation",
                            exploitation_scenario="Attacker could modify payment amounts to pay less or cause financial discrepancies",
                            evidence={
                                'payment_variable': payment_var.variable_name,
                                'tainted_by_user_input': True,
                                'has_validation': has_validation,
                                'user_input_sources': [v.variable_name for v in user_input_vars]
                            }
                        ))
            
            # Check for hardcoded amounts in payment logic (business logic flaw)
            if not payment_vars:
                # Look for hardcoded amounts
                import re
                hardcoded_amounts = re.findall(r'\b\d+\.\d{2}\b|\b\d+\b', function_data['body'])
                if hardcoded_amounts:
                    findings.append(BusinessLogicFinding(
                        vulnerability_class=VulnerabilityClass.BUSINESS_LOGIC_FLAW,
                        description=f"Payment function uses hardcoded amounts: {hardcoded_amounts[:3]}",
                        severity="medium",
                        confidence=0.6,
                        business_impact="Inflexible payment logic, potential for bypass",
                        exploitation_scenario="Payment amounts cannot be properly managed or validated",
                        evidence={
                            'hardcoded_amounts': hardcoded_amounts,
                            'payment_function': function_data['name']
                        }
                    ))
        
        return findings
    
    def _check_privilege_logic(self, intent: FunctionIntent, semantics: List[VariableSemantic], 
                              function_data: Dict, context: Dict) -> List[BusinessLogicFinding]:
        """Check for privilege escalation vulnerabilities"""
        findings = []
        
        # Admin functions should check privileges
        if intent.primary_intent == "admin":
            
            privilege_vars = [v for v in semantics if v.semantic_label == 'privilege_flag']
            user_input_vars = [v for v in semantics if v.semantic_label == 'user_input']
            
            # Check if privilege flags can be set by user input
            for privilege_var in privilege_vars:
                taint_analysis = context.get('taint_analysis', {})
                if privilege_var.variable_name in taint_analysis.get('tainted_variables', []):
                    
                    findings.append(BusinessLogicFinding(
                        vulnerability_class=VulnerabilityClass.PRIVILEGE_ESCALATION,
                        description=f"Privilege flag '{privilege_var.variable_name}' can be influenced by user input",
                        severity="critical",
                        confidence=0.9,
                        business_impact="Users could escalate privileges to admin level",
                        exploitation_scenario="Attacker could manipulate privilege flags to gain unauthorized admin access",
                        evidence={
                            'privilege_variable': privilege_var.variable_name,
                            'tainted_by_user_input': True,
                            'user_input_sources': [v.variable_name for v in user_input_vars]
                        }
                    ))
            
            # Check for privilege elevation keywords
            elevation_found = []
            for elevation_risk in self.privilege_patterns['elevation_risks']:
                if elevation_risk.lower() in function_data['body'].lower():
                    elevation_found.append(elevation_risk)
            
            if elevation_found and not privilege_vars:
                findings.append(BusinessLogicFinding(
                    vulnerability_class=VulnerabilityClass.PRIVILEGE_ESCALATION,
                    description=f"Function contains privilege elevation keywords but no privilege checks: {elevation_found}",
                    severity="high",
                    confidence=0.7,
                    business_impact="Potential unauthorized privilege elevation",
                    exploitation_scenario="Function may grant privileges without proper validation",
                    evidence={
                        'elevation_keywords': elevation_found,
                        'privilege_checks': False
                    }
                ))
        
        return findings
    
    def _check_dataflow_violations(self, intent: FunctionIntent, semantics: List[VariableSemantic], 
                                  function_data: Dict, context: Dict) -> List[BusinessLogicFinding]:
        """Check for sensitive data flow violations"""
        findings = []
        
        sensitive_vars = [v for v in semantics if v.semantic_label in self.dataflow_patterns['sensitive_semantics']]
        
        for sensitive_var in sensitive_vars:
            # Check if sensitive data flows to dangerous sinks
            dataflow_analysis = context.get('dataflow_analysis', {})
            flows = dataflow_analysis.get('flows', [])
            
            for flow in flows:
                if (flow.get('source') == sensitive_var.variable_name and 
                    any(sink in flow.get('sink', '') for sink in self.dataflow_patterns['dangerous_sinks'])):
                    
                    findings.append(BusinessLogicFinding(
                        vulnerability_class=VulnerabilityClass.SENSITIVE_DATA_LEAK,
                        description=f"Sensitive {sensitive_var.semantic_label} flows to dangerous sink: {flow['sink']}",
                        severity="high",
                        confidence=0.8,
                        business_impact="Exposure of sensitive data",
                        exploitation_scenario=f"Sensitive {sensitive_var.semantic_label} could be exposed through {flow['sink']}",
                        evidence={
                            'sensitive_variable': sensitive_var.variable_name,
                            'semantic_type': sensitive_var.semantic_label,
                            'dangerous_sink': flow['sink'],
                            'flow_path': flow
                        }
                    ))
        
        return findings
    
    def _check_injection_context(self, intent: FunctionIntent, semantics: List[VariableSemantic], 
                                function_data: Dict, context: Dict) -> List[BusinessLogicFinding]:
        """Check injection vulnerabilities in business context"""
        findings = []
        
        # User input flowing to dangerous operations in business functions
        if intent.primary_intent in ["payment", "admin", "auth"]:
            
            user_input_vars = [v for v in semantics if v.semantic_label == 'user_input']
            taint_analysis = context.get('taint_analysis', {})
            
            for input_var in user_input_vars:
                flows = taint_analysis.get('flows', [])
                
                for flow in flows:
                    if (flow.get('source') == input_var.variable_name and 
                        any(sink in flow.get('sink', '') for sink in self.dataflow_patterns['dangerous_sinks'])):
                        
                        severity = "critical" if intent.primary_intent == "payment" else "high"
                        
                        findings.append(BusinessLogicFinding(
                            vulnerability_class=VulnerabilityClass.INJECTION_ATTACK,
                            description=f"User input flows to dangerous sink in {intent.primary_intent} function: {flow['sink']}",
                            severity=severity,
                            confidence=0.85,
                            business_impact=f"Code injection in critical {intent.primary_intent} operation",
                            exploitation_scenario=f"Attacker could inject code into {intent.primary_intent} workflow",
                            evidence={
                                'user_input_source': input_var.variable_name,
                                'dangerous_sink': flow['sink'],
                                'business_context': intent.primary_intent,
                                'flow_path': flow
                            }
                        ))
        
        return findings
    
    def _check_redirect_logic(self, intent: FunctionIntent, semantics: List[VariableSemantic], 
                             function_data: Dict, context: Dict) -> List[BusinessLogicFinding]:
        """Check for unsafe redirect vulnerabilities"""
        findings = []
        
        redirect_vars = [v for v in semantics if v.semantic_label == 'redirect_url']
        user_input_vars = [v for v in semantics if v.semantic_label == 'user_input']
        
        for redirect_var in redirect_vars:
            # Check if redirect URL comes from user input
            taint_analysis = context.get('taint_analysis', {})
            if redirect_var.variable_name in taint_analysis.get('tainted_variables', []):
                
                # Higher severity in auth functions
                severity = "high" if intent.primary_intent == "auth" else "medium"
                
                findings.append(BusinessLogicFinding(
                    vulnerability_class=VulnerabilityClass.UNSAFE_REDIRECT,
                    description=f"Redirect URL '{redirect_var.variable_name}' controlled by user input",
                    severity=severity,
                    confidence=0.8,
                    business_impact="Open redirect allowing phishing attacks",
                    exploitation_scenario="Attacker could redirect users to malicious sites after legitimate operations",
                    evidence={
                        'redirect_variable': redirect_var.variable_name,
                        'tainted_by_user_input': True,
                        'business_context': intent.primary_intent
                    }
                ))
        
        return findings