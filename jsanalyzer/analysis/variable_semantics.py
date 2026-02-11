"""
Variable Semantics Classifier - Understands what variables represent
Makes scanner think like: "This variable holds payment data" vs "This is just a UI color"
"""

import re
import logging
from typing import Dict, List, Set, Optional, Tuple
from dataclasses import dataclass
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode

logger = logging.getLogger(__name__)

@dataclass 
class VariableSemantic:
    variable_name: str
    semantic_label: str
    confidence: float
    risk_level: str  # critical, high, medium, low
    business_context: str  # financial, auth, pii, ui, system
    evidence: Dict[str, any]

class VariableSemantics:
    """
    Classifies variables by their semantic meaning for security context.
    
    Semantic Labels:
    - payment_amount: Money values, prices, billing amounts
    - privilege_flag: Authorization flags, admin checks, permissions  
    - session_token: Authentication tokens, session IDs, API keys
    - user_identifier: User IDs, usernames, account identifiers
    - user_input: Direct user input, form data, URL parameters
    - file_path: File paths, upload paths, directory names
    - redirect_url: URLs used for redirects, navigation
    - secret_data: API keys, passwords, private keys
    - pii_data: Personal information, sensitive user data
    - system_config: System configuration, environment variables
    - business_data: Domain-specific business logic data
    - ui_data: Display data, styling, cosmetic values
    """
    
    def __init__(self):
        self.parser = ASTParser()
        self._load_semantic_patterns()
        
    def _load_semantic_patterns(self):
        """Load semantic classification patterns"""
        self.semantic_patterns = {
            'payment_amount': {
                'keywords': ['price', 'amount', 'total', 'cost', 'charge', 'fee', 'billing', 'payment', 'money', 'currency', 'cents', 'dollars'],
                'patterns': [
                    r'.*price.*', r'.*amount.*', r'.*total.*', r'.*cost.*',
                    r'.*billing.*', r'.*charge.*', r'.*fee.*', r'.*payment.*'
                ],
                'context_words': ['stripe', 'paypal', 'card', 'checkout', 'purchase', 'buy'],
                'risk_level': 'critical',
                'business_context': 'financial'
            },
            'privilege_flag': {
                'keywords': ['admin', 'isAdmin', 'canEdit', 'canDelete', 'permission', 'role', 'access', 'privilege', 'owner', 'isOwner'],
                'patterns': [
                    r'is[A-Z][a-z]*', r'can[A-Z][a-z]*', r'has[A-Z][a-z]*',
                    r'.*admin.*', r'.*permission.*', r'.*role.*', r'.*access.*'
                ],
                'context_words': ['auth', 'authorize', 'permission', 'role', 'access'],
                'risk_level': 'high',
                'business_context': 'auth'
            },
            'session_token': {
                'keywords': ['token', 'sessionId', 'accessToken', 'authToken', 'jwt', 'bearer', 'apiKey', 'sessionKey'],
                'patterns': [
                    r'.*token.*', r'.*session.*', r'.*auth.*', r'.*jwt.*',
                    r'.*bearer.*', r'.*api.*key.*', r'.*access.*'
                ],
                'context_words': ['auth', 'authenticate', 'authorize', 'login', 'session'],
                'risk_level': 'high', 
                'business_context': 'auth'
            },
            'user_identifier': {
                'keywords': ['userId', 'username', 'email', 'accountId', 'userEmail', 'user', 'account', 'profile'],
                'patterns': [
                    r'.*user.*id.*', r'.*user.*name.*', r'.*user.*email.*',
                    r'.*account.*', r'.*profile.*', r'user[A-Z][a-z]*'
                ],
                'context_words': ['user', 'account', 'profile', 'member', 'customer'],
                'risk_level': 'medium',
                'business_context': 'pii'
            },
            'user_input': {
                'keywords': ['input', 'userInput', 'formData', 'queryParam', 'requestBody', 'postData', 'inputValue'],
                'patterns': [
                    r'.*input.*', r'.*form.*data.*', r'.*query.*', 
                    r'.*request.*', r'.*post.*data.*', r'.*form.*'
                ],
                'context_words': ['form', 'input', 'request', 'query', 'post', 'submit'],
                'risk_level': 'high',
                'business_context': 'input'
            },
            'file_path': {
                'keywords': ['path', 'filePath', 'fileName', 'directory', 'folder', 'uploadPath', 'file'],
                'patterns': [
                    r'.*path.*', r'.*file.*', r'.*dir.*', r'.*folder.*',
                    r'.*upload.*', r'.*download.*'
                ],
                'context_words': ['file', 'upload', 'download', 'path', 'directory'],
                'risk_level': 'high',
                'business_context': 'system'
            },
            'redirect_url': {
                'keywords': ['url', 'redirect', 'returnUrl', 'next', 'callback', 'returnTo', 'goto', 'link'],
                'patterns': [
                    r'.*url.*', r'.*redirect.*', r'.*return.*url.*',
                    r'.*next.*', r'.*goto.*', r'.*link.*'
                ],
                'context_words': ['redirect', 'navigation', 'url', 'link', 'goto'],
                'risk_level': 'high',
                'business_context': 'navigation'
            },
            'secret_data': {
                'keywords': ['secret', 'key', 'password', 'private', 'apiKey', 'secretKey', 'privateKey', 'credential'],
                'patterns': [
                    r'.*secret.*', r'.*key.*', r'.*password.*', r'.*private.*',
                    r'.*credential.*', r'.*config.*key.*'
                ],
                'context_words': ['secret', 'private', 'config', 'env', 'credential'],
                'risk_level': 'critical',
                'business_context': 'security'
            },
            'pii_data': {
                'keywords': ['ssn', 'creditCard', 'phoneNumber', 'address', 'firstName', 'lastName', 'birthDate'],
                'patterns': [
                    r'.*ssn.*', r'.*credit.*card.*', r'.*phone.*', r'.*address.*',
                    r'.*first.*name.*', r'.*last.*name.*', r'.*birth.*'
                ],
                'context_words': ['personal', 'pii', 'sensitive', 'private'],
                'risk_level': 'high',
                'business_context': 'pii'
            },
            'system_config': {
                'keywords': ['config', 'setting', 'env', 'environment', 'option', 'parameter', 'flag'],
                'patterns': [
                    r'.*config.*', r'.*setting.*', r'.*env.*', r'.*option.*',
                    r'.*flag.*', r'.*param.*'
                ],
                'context_words': ['config', 'environment', 'setting', 'system'],
                'risk_level': 'medium',
                'business_context': 'system'
            },
            'ui_data': {
                'keywords': ['color', 'style', 'theme', 'css', 'className', 'display', 'visible', 'hidden'],
                'patterns': [
                    r'.*color.*', r'.*style.*', r'.*theme.*', r'.*css.*',
                    r'.*class.*', r'.*display.*', r'.*visible.*'
                ],
                'context_words': ['ui', 'style', 'css', 'visual', 'display'],
                'risk_level': 'low',
                'business_context': 'ui'
            }
        }
        
    def classify_variable(self, var_name: str, assignment_context: Optional[Dict] = None, 
                         dataflow_context: Optional[Dict] = None) -> VariableSemantic:
        """
        Classify variable semantic meaning using multi-factor analysis
        """
        # Extract semantic signals
        name_signals = self._analyze_variable_name(var_name)
        usage_signals = self._analyze_usage_context(assignment_context) if assignment_context else {}
        flow_signals = self._analyze_dataflow_context(dataflow_context) if dataflow_context else {}
        
        # Score each semantic category
        semantic_scores = {}
        for semantic_label in self.semantic_patterns:
            score = self._calculate_semantic_score(
                var_name, name_signals, usage_signals, flow_signals, semantic_label
            )
            if score > 0.1:  # Minimum threshold
                semantic_scores[semantic_label] = score
        
        # Default to generic classification if no clear semantic
        if not semantic_scores:
            return VariableSemantic(
                variable_name=var_name,
                semantic_label='generic_data',
                confidence=0.3,
                risk_level='low',
                business_context='unknown',
                evidence={'reason': 'no_semantic_signals'}
            )
        
        # Get best match
        best_semantic = max(semantic_scores, key=semantic_scores.get)
        best_confidence = semantic_scores[best_semantic]
        
        patterns = self.semantic_patterns[best_semantic]
        
        return VariableSemantic(
            variable_name=var_name,
            semantic_label=best_semantic,
            confidence=min(best_confidence, 0.95),
            risk_level=patterns['risk_level'],
            business_context=patterns['business_context'],
            evidence={
                'name_signals': name_signals,
                'usage_signals': usage_signals,
                'flow_signals': flow_signals,
                'semantic_scores': semantic_scores
            }
        )
    
    def _analyze_variable_name(self, var_name: str) -> Dict:
        """Analyze variable name for semantic signals"""
        if not var_name:
            return {}
            
        signals = {
            'original_name': var_name,
            'normalized_name': var_name.lower(),
            'camel_case_parts': self._split_camel_case(var_name),
            'contains_keywords': [],
            'name_patterns': [],
            'name_length': len(var_name),
            'is_minified': len(var_name) <= 2 and var_name.isalpha()
        }
        
        # Check for keyword matches across all patterns
        var_name_lower = var_name.lower()
        for semantic_label, patterns in self.semantic_patterns.items():
            for keyword in patterns['keywords']:
                if keyword.lower() in var_name_lower:
                    signals['contains_keywords'].append((semantic_label, keyword))
                    
            for pattern in patterns['patterns']:
                if re.match(pattern, var_name_lower):
                    signals['name_patterns'].append((semantic_label, pattern))
        
        return signals
    
    def _analyze_usage_context(self, usage_context: Dict) -> Dict:
        """Analyze how variable is used for semantic hints"""
        signals = {
            'assignment_type': usage_context.get('assignment_type', 'unknown'),
            'in_function_call': usage_context.get('in_function_call', False),
            'function_names': usage_context.get('function_names', []),
            'operation_context': usage_context.get('operation_context', []),
            'comparison_values': usage_context.get('comparison_values', []),
            'method_calls': usage_context.get('method_calls', [])
        }
        
        # Analyze function context for semantic hints
        semantic_hints = []
        for func_name in signals['function_names']:
            func_lower = func_name.lower()
            for semantic_label, patterns in self.semantic_patterns.items():
                for context_word in patterns['context_words']:
                    if context_word in func_lower:
                        semantic_hints.append((semantic_label, f"function_context_{context_word}"))
        
        signals['semantic_hints'] = semantic_hints
        return signals
    
    def _analyze_dataflow_context(self, dataflow_context: Dict) -> Dict:
        """Analyze dataflow for semantic classification hints"""
        signals = {
            'data_sources': dataflow_context.get('sources', []),
            'data_sinks': dataflow_context.get('sinks', []),
            'taint_types': dataflow_context.get('taint_types', []),
            'sanitizers': dataflow_context.get('sanitizers', []),
            'cross_function': dataflow_context.get('cross_function', False)
        }
        
        # Analyze data sources for semantic hints
        source_hints = []
        for source in signals['data_sources']:
            source_lower = source.lower()
            for semantic_label, patterns in self.semantic_patterns.items():
                for keyword in patterns['keywords']:
                    if keyword in source_lower:
                        source_hints.append((semantic_label, f"source_{keyword}"))
        
        signals['source_hints'] = source_hints
        return signals
    
    def _calculate_semantic_score(self, var_name: str, name_signals: Dict, 
                                 usage_signals: Dict, flow_signals: Dict, 
                                 semantic_label: str) -> float:
        """Calculate confidence score for semantic classification"""
        patterns = self.semantic_patterns[semantic_label]
        score = 0.0
        
        # Name-based scoring (40% weight)
        name_score = self._score_name_match(var_name, patterns)
        score += name_score * 0.4
        
        # Usage context scoring (30% weight)
        if usage_signals:
            usage_score = self._score_usage_match(usage_signals, patterns)
            score += usage_score * 0.3
        
        # Dataflow context scoring (30% weight)  
        if flow_signals:
            flow_score = self._score_flow_match(flow_signals, patterns)
            score += flow_score * 0.3
        
        return min(score, 1.0)
    
    def _score_name_match(self, var_name: str, patterns: Dict) -> float:
        """Score variable name match against semantic patterns"""
        var_name_lower = var_name.lower()
        
        # Exact keyword match
        for keyword in patterns['keywords']:
            if keyword.lower() == var_name_lower:
                return 1.0
            if keyword.lower() in var_name_lower:
                return 0.8
        
        # Pattern match
        for pattern in patterns['patterns']:
            if re.match(pattern, var_name_lower):
                return 0.7
        
        # Partial match with camel case parts
        camel_parts = self._split_camel_case(var_name)
        for part in camel_parts:
            for keyword in patterns['keywords']:
                if keyword.lower() == part.lower():
                    return 0.6
                    
        return 0.0
    
    def _score_usage_match(self, usage_signals: Dict, patterns: Dict) -> float:
        """Score usage context match"""
        score = 0.0
        
        # Function context hints
        semantic_hints = usage_signals.get('semantic_hints', [])
        for hint_label, hint_source in semantic_hints:
            if hint_label == patterns.get('business_context'):
                score += 0.5
                
        # Method calls context
        method_calls = usage_signals.get('method_calls', [])
        for method in method_calls:
            method_lower = method.lower()
            for context_word in patterns['context_words']:
                if context_word in method_lower:
                    score += 0.3
                    
        return min(score, 1.0)
    
    def _score_flow_match(self, flow_signals: Dict, patterns: Dict) -> float:
        """Score dataflow context match"""
        score = 0.0
        
        # Source hints
        source_hints = flow_signals.get('source_hints', [])
        for hint_label, hint_source in source_hints:
            if hint_label == patterns.get('business_context'):
                score += 0.5
                
        # Taint type context
        taint_types = flow_signals.get('taint_types', [])
        for taint_type in taint_types:
            taint_lower = taint_type.lower()
            for context_word in patterns['context_words']:
                if context_word in taint_lower:
                    score += 0.4
                    
        return min(score, 1.0)
    
    def _split_camel_case(self, text: str) -> List[str]:
        """Split camelCase or PascalCase into parts"""
        parts = re.sub('([a-z0-9])([A-Z])', r'\1 \2', text).split()
        return [part.lower() for part in parts]