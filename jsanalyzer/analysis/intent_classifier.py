"""
Intent Classifier - Understands what functions are trying to do
Makes scanner think like: "This function handles payments" vs "This is a UI helper"
"""

import re
import logging
from typing import Dict, List, Set, Optional
from dataclasses import dataclass
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

@dataclass
class FunctionIntent:
    primary_intent: str
    confidence: float
    secondary_intents: List[str]
    evidence: Dict[str, any]

class IntentClassifier:
    """
    Classifies function intent using ML-inspired feature extraction.
    
    Intent Categories:
    - payment: Financial operations, billing, transactions
    - auth: Authentication, authorization, session management
    - admin: Administrative functions, user management, system config
    - validation: Input validation, data sanitization, business rules
    - ui: DOM manipulation, user interface, styling
    - analytics: Tracking, logging, metrics collection
    - utility: Helper functions, data transformation
    - api: External API calls, data fetching
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self._load_intent_patterns()
        
    def _load_intent_patterns(self):
        """Load semantic patterns for intent classification"""
        self.intent_keywords = {
            'payment': {
                'names': ['pay', 'charge', 'bill', 'invoice', 'stripe', 'paypal', 'payment', 'checkout', 'purchase', 'buy', 'cart', 'price', 'total', 'amount', 'cost'],
                'apis': ['stripe.charges', 'paypal.payment', 'razorpay', 'square.payments', 'braintree'],
                'params': ['amount', 'price', 'total', 'cost', 'currency', 'cardData', 'paymentMethod'],
                'patterns': [r'charge.*card', r'process.*payment', r'handle.*billing', r'calculate.*total']
            },
            'auth': {
                'names': ['auth', 'login', 'logout', 'signin', 'signup', 'verify', 'validate', 'token', 'session', 'permission', 'access', 'role', 'admin'],
                'apis': ['auth0', 'firebase.auth', 'passport', 'jwt.sign', 'bcrypt.compare'],
                'params': ['password', 'token', 'credentials', 'userId', 'username', 'email', 'role'],
                'patterns': [r'check.*permission', r'verify.*token', r'validate.*user', r'generate.*session']
            },
            'admin': {
                'names': ['admin', 'manage', 'user', 'system', 'config', 'setting', 'control', 'panel', 'dashboard'],
                'apis': ['user.create', 'user.delete', 'config.set', 'system.admin'],
                'params': ['isAdmin', 'adminRole', 'systemConfig', 'userManagement'],
                'patterns': [r'admin.*panel', r'manage.*users', r'system.*config', r'delete.*user']
            },
            'validation': {
                'names': ['validate', 'sanitize', 'clean', 'check', 'verify', 'filter', 'escape', 'encode'],
                'apis': ['validator.isEmail', 'joi.validate', 'yup.schema', 'sanitize-html'],
                'params': ['input', 'userInput', 'formData', 'rawData'],
                'patterns': [r'validate.*input', r'sanitize.*data', r'check.*format', r'filter.*content']
            },
            'ui': {
                'names': ['render', 'display', 'show', 'hide', 'toggle', 'animate', 'style', 'component', 'element'],
                'apis': ['document.createElement', 'element.appendChild', 'classList.add', 'style.setProperty'],
                'params': ['element', 'component', 'style', 'className', 'htmlContent'],
                'patterns': [r'render.*component', r'update.*ui', r'toggle.*visibility', r'animate.*element']
            },
            'analytics': {
                'names': ['track', 'log', 'analytics', 'metric', 'event', 'telemetry', 'monitor'],
                'apis': ['ga', 'gtag', 'mixpanel.track', 'amplitude.logEvent', 'console.log'],
                'params': ['event', 'eventName', 'eventData', 'userId', 'properties'],
                'patterns': [r'track.*event', r'log.*action', r'send.*analytics', r'record.*metric']
            },
            'utility': {
                'names': ['helper', 'util', 'format', 'parse', 'convert', 'transform', 'map', 'filter', 'sort'],
                'apis': ['JSON.parse', 'JSON.stringify', 'Object.assign', 'Array.map'],
                'params': ['data', 'obj', 'array', 'items', 'values'],
                'patterns': [r'format.*data', r'parse.*json', r'convert.*to', r'transform.*object']
            },
            'api': {
                'names': ['fetch', 'request', 'api', 'get', 'post', 'put', 'delete', 'call', 'endpoint'],
                'apis': ['fetch', 'axios.get', 'axios.post', 'XMLHttpRequest', 'http.request'],
                'params': ['url', 'endpoint', 'apiKey', 'headers', 'requestData'],
                'patterns': [r'fetch.*api', r'call.*endpoint', r'request.*data', r'api.*call']
            }
        }
        
    def classify_function_intent(self, func_node: ASTNode, context: Optional[Dict] = None) -> FunctionIntent:
        """
        Classify function intent using multi-factor analysis
        """
        # Extract function features
        features = self._extract_function_features(func_node, context)
        
        # Score each intent category
        intent_scores = {}
        for intent_category in self.intent_keywords:
            score = self._calculate_intent_score(features, intent_category)
            if score > 0:
                intent_scores[intent_category] = score
        
        if not intent_scores:
            return FunctionIntent('utility', 0.3, [], {'reason': 'no_clear_intent'})
        
        # Get primary intent (highest score)
        primary_intent = max(intent_scores, key=intent_scores.get)
        primary_confidence = intent_scores[primary_intent]
        
        # Get secondary intents (scores > 0.3 and not primary)
        secondary_intents = [
            intent for intent, score in intent_scores.items() 
            if intent != primary_intent and score > 0.3
        ]
        
        return FunctionIntent(
            primary_intent=primary_intent,
            confidence=min(primary_confidence, 0.95),
            secondary_intents=secondary_intents,
            evidence=features
        )
    
    def _extract_function_features(self, func_node: ASTNode, context: Optional[Dict] = None) -> Dict:
        """Extract ML-like features from function for intent classification"""
        features = {
            'name': self._get_function_name(func_node),
            'parameters': self._extract_parameter_names(func_node),
            'api_calls': self._extract_api_calls(func_node),
            'dom_operations': self._count_dom_operations(func_node),
            'async_patterns': self._detect_async_patterns(func_node),
            'error_handling': self._count_error_handling(func_node),
            'validation_patterns': self._count_validation_patterns(func_node),
            'external_calls': self._count_external_calls(func_node),
            'state_mutations': self._count_state_mutations(func_node),
            'return_patterns': self._analyze_return_patterns(func_node),
            'conditional_complexity': self._count_conditionals(func_node),
            'variable_usage': self._analyze_variable_usage(func_node)
        }
        
        # Add context if available
        if context:
            features.update({
                'file_context': context.get('file_type', 'unknown'),
                'call_frequency': context.get('call_count', 0),
                'export_status': context.get('is_exported', False)
            })
            
        return features
    
    def _calculate_intent_score(self, features: Dict, intent_category: str) -> float:
        """Calculate confidence score for specific intent category"""
        patterns = self.intent_keywords[intent_category]
        score = 0.0
        
        # Function name scoring (0.0 - 0.4)
        name_score = self._score_name_match(features['name'], patterns['names'])
        score += name_score * 0.4
        
        # Parameter name scoring (0.0 - 0.2)
        param_score = self._score_parameter_match(features['parameters'], patterns['params'])
        score += param_score * 0.2
        
        # API call scoring (0.0 - 0.3)
        api_score = self._score_api_match(features['api_calls'], patterns['apis'])
        score += api_score * 0.3
        
        # Pattern matching scoring (0.0 - 0.1)
        pattern_score = self._score_pattern_match(features, patterns['patterns'])
        score += pattern_score * 0.1
        
        # Intent-specific feature scoring
        score += self._score_intent_specific_features(features, intent_category)
        
        return min(score, 1.0)
    
    def _score_name_match(self, func_name: str, keywords: List[str]) -> float:
        """Score function name against intent keywords"""
        if not func_name:
            return 0.0
            
        func_name_lower = func_name.lower()
        
        # Exact match
        for keyword in keywords:
            if keyword in func_name_lower:
                return 1.0
                
        # Partial match with edit distance
        for keyword in keywords:
            if self._fuzzy_match(func_name_lower, keyword):
                return 0.7
                
        return 0.0
    
    def _score_parameter_match(self, parameters: List[str], param_keywords: List[str]) -> float:
        """Score parameter names against intent keywords"""
        if not parameters:
            return 0.0
            
        matches = 0
        for param in parameters:
            param_lower = param.lower()
            for keyword in param_keywords:
                if keyword in param_lower:
                    matches += 1
                    break
                    
        return min(matches / len(parameters), 1.0) if parameters else 0.0
    
    def _score_api_match(self, api_calls: List[str], api_patterns: List[str]) -> float:
        """Score API calls against intent patterns"""
        if not api_calls:
            return 0.0
            
        matches = 0
        for api_call in api_calls:
            for pattern in api_patterns:
                if pattern in api_call:
                    matches += 1
                    break
                    
        return min(matches / max(len(api_calls), 1), 1.0)
    
    def _score_pattern_match(self, features: Dict, patterns: List[str]) -> float:
        """Score against regex patterns in function content"""
        # This would require function body analysis
        # For now, return basic scoring based on available features
        return 0.0
    
    def _score_intent_specific_features(self, features: Dict, intent_category: str) -> float:
        """Score intent-specific patterns"""
        score = 0.0
        
        if intent_category == 'payment':
            # Payment functions often have validation and external calls
            if features['validation_patterns'] > 0:
                score += 0.1
            if features['external_calls'] > 0:
                score += 0.1
                
        elif intent_category == 'auth':
            # Auth functions often have conditional logic and error handling
            if features['conditional_complexity'] > 2:
                score += 0.1
            if features['error_handling'] > 0:
                score += 0.1
                
        elif intent_category == 'ui':
            # UI functions often manipulate DOM
            if features['dom_operations'] > 0:
                score += 0.2
                
        elif intent_category == 'api':
            # API functions are often async and handle errors
            if features['async_patterns'] > 0:
                score += 0.1
            if features['external_calls'] > 0:
                score += 0.1
                
        return score
    
    def _fuzzy_match(self, text: str, keyword: str, threshold: float = 0.7) -> bool:
        """Simple fuzzy string matching"""
        # Simplified Levenshtein distance approach
        if len(text) == 0 or len(keyword) == 0:
            return False
            
        # Check if keyword is substring
        if keyword in text:
            return True
            
        # Check character overlap
        overlap = len(set(text.lower()) & set(keyword.lower()))
        max_len = max(len(text), len(keyword))
        similarity = overlap / max_len
        
        return similarity >= threshold
    
    # Feature extraction methods (tree_sitter compatible)
    def _get_function_name(self, func_node: ASTNode) -> str:
        """Extract function name from AST node (tree_sitter compatible)"""
        try:
            # tree_sitter approach
            if hasattr(func_node, 'child_by_field_name'):
                name_node = func_node.child_by_field_name('name')
                if name_node and hasattr(name_node, 'text'):
                    return name_node.text.decode('utf-8') if isinstance(name_node.text, bytes) else str(name_node.text)
            
            # Direct attribute access
            if hasattr(func_node, 'id') and func_node.id:
                return func_node.id.name if hasattr(func_node.id, 'name') else str(func_node.id)
            if hasattr(func_node, 'name'):
                return str(func_node.name)
            
            # Legacy approach
            if hasattr(func_node, 'node'):
                if hasattr(func_node.node, 'id') and func_node.node.id:
                    return func_node.node.id.name if hasattr(func_node.node.id, 'name') else str(func_node.node.id)
            return ''
        except Exception:
            return ''
    
    def _extract_parameter_names(self, func_node: ASTNode) -> List[str]:
        """Extract parameter names from function (tree_sitter compatible)"""
        params = []
        try:
            # tree_sitter approach
            if hasattr(func_node, 'child_by_field_name'):
                params_node = func_node.child_by_field_name('parameters')
                if params_node and hasattr(params_node, 'named_children'):
                    for param in params_node.named_children:
                        if hasattr(param, 'text'):
                            param_text = param.text.decode('utf-8') if isinstance(param.text, bytes) else str(param.text)
                            import re
                            identifiers = re.findall(r'[a-zA-Z_$][a-zA-Z0-9_$]*', param_text)
                            if identifiers:
                                params.append(identifiers[0])
            
            # Direct params attribute
            elif hasattr(func_node, 'params'):
                for param in func_node.params:
                    if hasattr(param, 'name'):
                        params.append(param.name)
            
            # Legacy approach
            elif hasattr(func_node, 'node') and hasattr(func_node.node, 'params'):
                for param in func_node.node.params:
                    if hasattr(param, 'name'):
                        params.append(param.name)
        except Exception:
            pass
        return params
    
    def _extract_api_calls(self, func_node: ASTNode) -> List[str]:
        """Extract API call patterns from function body"""
        calls = []
        try:
            # Get function body text
            body_text = ''
            if hasattr(func_node, 'child_by_field_name'):
                body_node = func_node.child_by_field_name('body')
                if body_node and hasattr(body_node, 'text'):
                    body_text = body_node.text.decode('utf-8') if isinstance(body_node.text, bytes) else str(body_node.text)
            elif hasattr(func_node, 'text'):
                body_text = func_node.text.decode('utf-8') if isinstance(func_node.text, bytes) else str(func_node.text)
            
            if body_text:
                # Extract common API patterns
                import re
                # fetch, axios, http, etc.
                api_patterns = [
                    r'(fetch|axios|http|request|api)\.',
                    r'\.(get|post|put|delete|patch)\(',
                    r'(stripe|paypal|auth0|firebase)\.',
                    r'(bcrypt|jwt|crypto)\.',
                ]
                for pattern in api_patterns:
                    calls.extend(re.findall(pattern, body_text, re.IGNORECASE))
        except Exception:
            pass
        return list(set(calls))  # Unique calls
    
    def _count_dom_operations(self, func_node: ASTNode) -> int:
        """Count DOM manipulation operations"""
        count = 0
        try:
            body_text = self._get_body_text(func_node)
            if body_text:
                dom_patterns = ['document.', 'getElementById', 'querySelector', 'innerHTML', 
                               'createElement', 'appendChild', 'removeChild', 'setAttribute']
                for pattern in dom_patterns:
                    count += body_text.count(pattern)
        except Exception:
            pass
        return min(count, 50)  # Cap at 50
    
    def _detect_async_patterns(self, func_node: ASTNode) -> int:
        """Detect async/await patterns"""
        count = 0
        try:
            body_text = self._get_body_text(func_node)
            if body_text:
                count += body_text.count('await ')
                count += body_text.count('.then(')
                count += body_text.count('.catch(')
                count += body_text.count('Promise.')
        except Exception:
            pass
        return min(count, 20)
    
    def _count_error_handling(self, func_node: ASTNode) -> int:
        """Count try/catch blocks and error handling"""
        count = 0
        try:
            body_text = self._get_body_text(func_node)
            if body_text:
                count += body_text.count('try {')
                count += body_text.count('catch')
                count += body_text.count('throw ')
        except Exception:
            pass
        return min(count, 10)
    
    def _count_validation_patterns(self, func_node: ASTNode) -> int:
        """Count validation/sanitization patterns"""
        count = 0
        try:
            body_text = self._get_body_text(func_node)
            if body_text:
                patterns = ['validate', 'sanitize', 'escape', 'encode', 'check', 'verify', 'test(', 'match(']
                for pattern in patterns:
                    count += body_text.lower().count(pattern.lower())
        except Exception:
            pass
        return min(count, 30)
    
    def _count_external_calls(self, func_node: ASTNode) -> int:
        """Count external API calls"""
        return len(self._extract_api_calls(func_node))
    
    def _count_state_mutations(self, func_node: ASTNode) -> int:
        """Count state mutation operations"""
        count = 0
        try:
            body_text = self._get_body_text(func_node)
            if body_text:
                count += body_text.count(' = ')  # Assignments
                count += body_text.count('++')
                count += body_text.count('--')
                count += body_text.count('.push(')
                count += body_text.count('.pop(')
        except Exception:
            pass
        return min(count, 50)
    
    def _analyze_return_patterns(self, func_node: ASTNode) -> str:
        """Analyze function return patterns"""
        try:
            body_text = self._get_body_text(func_node)
            if body_text:
                if 'return {' in body_text or 'return new' in body_text:
                    return 'object'
                elif 'return [' in body_text:
                    return 'array'
                elif 'return true' in body_text or 'return false' in body_text:
                    return 'boolean'
                elif 'return ' in body_text:
                    return 'value'
        except Exception:
            pass
        return 'void'
    
    def _count_conditionals(self, func_node: ASTNode) -> int:
        """Count conditional statements"""
        count = 0
        try:
            body_text = self._get_body_text(func_node)
            if body_text:
                count += body_text.count('if (')
                count += body_text.count('if(')
                count += body_text.count('switch (')
                count += body_text.count('? ')  # Ternary
        except Exception:
            pass
        return min(count, 30)
    
    def _analyze_variable_usage(self, func_node: ASTNode) -> Dict:
        """Analyze how variables are used in function"""
        return {'analyzed': True}
    
    def _get_body_text(self, func_node: ASTNode) -> str:
        """Helper to get function body text"""
        try:
            if hasattr(func_node, 'child_by_field_name'):
                body_node = func_node.child_by_field_name('body')
                if body_node and hasattr(body_node, 'text'):
                    return body_node.text.decode('utf-8') if isinstance(body_node.text, bytes) else str(body_node.text)
            if hasattr(func_node, 'text'):
                return func_node.text.decode('utf-8') if isinstance(func_node.text, bytes) else str(func_node.text)
        except Exception:
            pass
        return ''