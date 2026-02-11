"""
Natural Language Analyzer - Extracts semantic intent from code identifiers

This enables Claude-level understanding by analyzing:
- Function/variable names for security intent
- Intent-behavior mismatches (functions named 'validate' that don't validate)
- Security-critical identifier patterns
"""

import re
from typing import Dict, List, Set, Optional, Tuple
from dataclasses import dataclass
from enum import Enum


class SecurityIntent(Enum):
    """Security-related intents extracted from identifier names"""
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    VALIDATION = "validation"
    SANITIZATION = "sanitization"
    ENCRYPTION = "encryption"
    PAYMENT = "payment"
    ADMIN = "admin"
    PRIVILEGE = "privilege"
    SESSION = "session"
    TOKEN = "token"
    PASSWORD = "password"
    SECRET = "secret"
    API_KEY = "api_key"
    NONE = "none"


@dataclass
class IdentifierIntent:
    """Extracted intent from an identifier (function/variable name)"""
    name: str
    intent: SecurityIntent
    confidence: float  # 0.0-1.0
    keywords: List[str]  # Keywords that triggered detection
    risk_level: str  # 'critical', 'high', 'medium', 'low'


class NaturalLanguageAnalyzer:
    """Analyzes code identifiers to extract security intent"""
    
    def __init__(self):
        # Security-critical keyword patterns
        self.intent_patterns = {
            SecurityIntent.AUTHENTICATION: [
                r'\b(auth|login|signin|authenticate|credential)\b',
                r'\bverify(user|login|credential)\b',
                r'\bcheck(auth|login|credential)\b',
            ],
            SecurityIntent.AUTHORIZATION: [
                r'\b(authz|authorize|permission|access|role)\b',
                r'\bcheck(permission|access|role|authz)\b',
                r'\bis(admin|authorized|allowed)\b',
                r'\bhas(permission|access|role)\b',
            ],
            SecurityIntent.VALIDATION: [
                r'\b(valid|validate|check|verify|sanitize)\b',
                r'\bis(valid|safe|clean)\b',
                r'\bensure\w+\b',
            ],
            SecurityIntent.SANITIZATION: [
                r'\b(sanitiz|clean|escape|purify|filter)\b',
                r'\bremove(html|script|tag|special)\b',
                r'\bstrip(html|tag|script)\b',
            ],
            SecurityIntent.ENCRYPTION: [
                r'\b(encrypt|decrypt|hash|crypto|cipher)\b',
                r'\b(aes|rsa|sha|md5|bcrypt|scrypt)\b',
            ],
            SecurityIntent.PAYMENT: [
                r'\b(payment|pay|purchase|transaction|charge|invoice|price|amount)\b',
                r'\b(card|credit|debit|refund)\b',
            ],
            SecurityIntent.ADMIN: [
                r'\b(admin|administrator|root|superuser)\b',
                r'\belevate(privilege)?\b',
            ],
            SecurityIntent.PRIVILEGE: [
                r'\b(privilege|priv|permission|capability)\b',
                r'\b(elevate|escalate|grant|revoke)\b',
            ],
            SecurityIntent.SESSION: [
                r'\b(session|sess|cookie)\b',
                r'\b(login|logout|signout)\b',
            ],
            SecurityIntent.TOKEN: [
                r'\b(token|jwt|csrf|xsrf|nonce)\b',
                r'\b(bearer|access.?token|refresh.?token)\b',
            ],
            SecurityIntent.PASSWORD: [
                r'\b(password|passwd|pwd|pass)\b',
                r'\b(hash|salt|pepper)\b',
            ],
            SecurityIntent.SECRET: [
                r'\b(secret|key|private|confidential)\b',
                r'\b(api.?key|secret.?key)\b',
            ],
            SecurityIntent.API_KEY: [
                r'\b(api.?key|apikey|app.?key)\b',
            ],
        }
        
        # Risk levels by intent
        self.risk_levels = {
            SecurityIntent.ADMIN: 'critical',
            SecurityIntent.PRIVILEGE: 'critical',
            SecurityIntent.PASSWORD: 'critical',
            SecurityIntent.SECRET: 'critical',
            SecurityIntent.API_KEY: 'critical',
            SecurityIntent.PAYMENT: 'high',
            SecurityIntent.AUTHENTICATION: 'high',
            SecurityIntent.AUTHORIZATION: 'high',
            SecurityIntent.TOKEN: 'high',
            SecurityIntent.SESSION: 'high',
            SecurityIntent.ENCRYPTION: 'medium',
            SecurityIntent.VALIDATION: 'medium',
            SecurityIntent.SANITIZATION: 'medium',
            SecurityIntent.NONE: 'low',
        }
    
    def analyze_identifier(self, identifier: str) -> IdentifierIntent:
        """
        Analyze a single identifier (function or variable name) for security intent.
        
        Example:
        - 'checkAdminAccess' → AUTHORIZATION (admin + access)
        - 'validatePaymentAmount' → PAYMENT + VALIDATION
        - 'getUserData' → NONE (generic)
        """
        # Convert camelCase/snake_case to lowercase for matching
        normalized = re.sub(r'([A-Z])', r' \1', identifier).lower()
        
        detected_intents = []
        
        for intent, patterns in self.intent_patterns.items():
            for pattern in patterns:
                if re.search(pattern, normalized, re.IGNORECASE):
                    # Extract matching keywords
                    matches = re.findall(pattern, normalized, re.IGNORECASE)
                    detected_intents.append((intent, matches))
                    break
        
        if not detected_intents:
            return IdentifierIntent(
                name=identifier,
                intent=SecurityIntent.NONE,
                confidence=0.0,
                keywords=[],
                risk_level='low'
            )
        
        # Use most critical intent if multiple detected
        primary_intent = max(detected_intents, key=lambda x: self._intent_priority(x[0]))[0]
        all_keywords = [kw for _, kws in detected_intents for kw in kws]
        
        return IdentifierIntent(
            name=identifier,
            intent=primary_intent,
            confidence=self._calculate_confidence(identifier, primary_intent, all_keywords),
            keywords=all_keywords,
            risk_level=self.risk_levels.get(primary_intent, 'low')
        )
    
    def detect_intent_mismatch(self, function_name: str, function_body: str) -> Optional[Dict[str, any]]:
        """
        Detect when function name implies security action but implementation doesn't match.
        
        Example:
        - Function: 'validateAdminAccess'
        - Body: just returns true (no validation!)
        - Result: INTENT_MISMATCH detected
        """
        intent = self.analyze_identifier(function_name)
        
        if intent.intent == SecurityIntent.NONE:
            return None  # No security intent claimed
        
        # Check if implementation matches intent
        body_lower = function_body.lower()
        
        mismatches = []
        
        # VALIDATION intent but no validation logic
        if intent.intent == SecurityIntent.VALIDATION:
            has_validation = any(pattern in body_lower for pattern in [
                'if ', 'throw', 'assert', 'check', 'valid', '===', '!==', '>', '<'
            ])
            if not has_validation:
                mismatches.append({
                    'type': 'missing_validation',
                    'expected': 'Validation logic (if/throw/assert)',
                    'found': 'No validation detected',
                    'severity': 'high'
                })
        
        # AUTHORIZATION intent but no permission check
        if intent.intent in [SecurityIntent.AUTHORIZATION, SecurityIntent.ADMIN]:
            has_authz = any(pattern in body_lower for pattern in [
                'permission', 'role', 'admin', 'privilege', 'access', 'authz'
            ])
            if not has_authz:
                mismatches.append({
                    'type': 'missing_authorization',
                    'expected': 'Permission/role check',
                    'found': 'No authorization logic detected',
                    'severity': 'critical'
                })
        
        # SANITIZATION intent but no sanitization
        if intent.intent == SecurityIntent.SANITIZATION:
            has_sanitization = any(pattern in body_lower for pattern in [
                'sanitize', 'escape', 'clean', 'purify', 'filter', 'strip', 'replace'
            ])
            if not has_sanitization:
                mismatches.append({
                    'type': 'missing_sanitization',
                    'expected': 'Sanitization logic',
                    'found': 'No sanitization detected',
                    'severity': 'high'
                })
        
        # ENCRYPTION intent but no crypto
        if intent.intent == SecurityIntent.ENCRYPTION:
            has_crypto = any(pattern in body_lower for pattern in [
                'crypto', 'encrypt', 'decrypt', 'cipher', 'aes', 'rsa', 'hash'
            ])
            if not has_crypto:
                mismatches.append({
                    'type': 'missing_encryption',
                    'expected': 'Encryption logic',
                    'found': 'No crypto operations detected',
                    'severity': 'high'
                })
        
        if mismatches:
            return {
                'function': function_name,
                'claimed_intent': intent.intent.value,
                'mismatches': mismatches,
                'risk_level': intent.risk_level
            }
        
        return None
    
    def extract_all_identifiers(self, code: str) -> Dict[str, List[IdentifierIntent]]:
        """Extract and analyze all identifiers from JavaScript code"""
        
        # Extract function names
        func_pattern = r'function\s+([a-zA-Z_$][a-zA-Z0-9_$]*)'
        function_names = re.findall(func_pattern, code)
        
        # Extract arrow function names (const funcName = () =>)
        arrow_pattern = r'(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*(?:\([^)]*\))?\s*=>'
        arrow_names = re.findall(arrow_pattern, code)
        
        # Extract variable names
        var_pattern = r'(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)'
        variable_names = re.findall(var_pattern, code)
        
        results = {
            'functions': [self.analyze_identifier(name) for name in function_names + arrow_names],
            'variables': [self.analyze_identifier(name) for name in variable_names],
        }
        
        # Filter to only security-relevant identifiers
        results['security_critical'] = [
            intent for intent in results['functions'] + results['variables']
            if intent.risk_level in ['critical', 'high']
        ]
        
        return results
    
    def _intent_priority(self, intent: SecurityIntent) -> int:
        """Priority order for intents (higher = more critical)"""
        priority_map = {
            SecurityIntent.ADMIN: 100,
            SecurityIntent.PRIVILEGE: 95,
            SecurityIntent.PASSWORD: 90,
            SecurityIntent.SECRET: 85,
            SecurityIntent.API_KEY: 80,
            SecurityIntent.PAYMENT: 75,
            SecurityIntent.AUTHORIZATION: 70,
            SecurityIntent.AUTHENTICATION: 65,
            SecurityIntent.TOKEN: 60,
            SecurityIntent.SESSION: 55,
            SecurityIntent.ENCRYPTION: 50,
            SecurityIntent.VALIDATION: 45,
            SecurityIntent.SANITIZATION: 40,
            SecurityIntent.NONE: 0,
        }
        return priority_map.get(intent, 0)
    
    def _calculate_confidence(self, identifier: str, intent: SecurityIntent, keywords: List[str]) -> float:
        """Calculate confidence in intent detection"""
        # Base confidence on number of matching keywords
        base_confidence = min(0.5 + (len(keywords) * 0.2), 0.95)
        
        # Boost if identifier is very specific
        if len(identifier) > 15:  # Long, descriptive names
            base_confidence += 0.05
        
        # Boost for multiple keyword types (e.g., 'validateAdminAccess' has validate + admin)
        if len(set(keywords)) > 1:
            base_confidence += 0.1
        
        return min(base_confidence, 1.0)
