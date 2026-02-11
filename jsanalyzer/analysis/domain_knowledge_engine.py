"""
Domain Knowledge Engine - Security domain expertise

Provides expert knowledge about:
- OWASP Top 10 and common vulnerabilities
- Authentication/Authorization patterns
- Cryptography best practices
- API security patterns
- Session management
- Common attack vectors
"""

from typing import Dict, List, Optional, Set, Any, Tuple
from dataclasses import dataclass
from enum import Enum


class SecurityDomain(Enum):
    """Security knowledge domains"""
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    CRYPTOGRAPHY = "cryptography"
    SESSION_MANAGEMENT = "session_management"
    INPUT_VALIDATION = "input_validation"
    OUTPUT_ENCODING = "output_encoding"
    API_SECURITY = "api_security"
    DATA_PROTECTION = "data_protection"
    ERROR_HANDLING = "error_handling"
    LOGGING = "logging"


@dataclass
class SecurityPattern:
    """Known secure/insecure pattern"""
    name: str
    domain: SecurityDomain
    pattern_type: str  # 'secure' or 'insecure'
    code_patterns: List[str]
    description: str
    risk_level: str
    owasp_category: Optional[str]
    cwe_id: Optional[str]
    remediation: str
    example: str


@dataclass
class AttackVector:
    """Known attack technique"""
    name: str
    technique: str
    prerequisites: List[str]
    impact: str
    detection_patterns: List[str]
    mitigation: str


class DomainKnowledgeEngine:
    """Expert-level security domain knowledge"""
    
    def __init__(self):
        self.security_patterns = self._build_pattern_library()
        self.attack_vectors = self._build_attack_vectors()
        self.owasp_knowledge = self._build_owasp_knowledge()
        self.crypto_knowledge = self._build_crypto_knowledge()
        self.auth_patterns = self._build_auth_patterns()
        self.api_patterns = self._build_api_patterns()
    
    def analyze_authentication(self, code: str) -> Dict[str, Any]:
        """Analyze authentication implementation"""
        issues = []
        good_practices = []
        
        # Check for weak password validation
        if any(pattern in code for pattern in ['password', 'pwd', 'passwd']):
            if not any(check in code for check in ['length >', '.length >=', 'regex', 'pattern']):
                issues.append({
                    'type': 'weak_password_policy',
                    'severity': 'high',
                    'description': 'No password strength validation detected',
                    'owasp': 'A07:2021 - Identification and Authentication Failures',
                    'fix': 'Implement password complexity requirements (length, special chars, etc.)'
                })
        
        # Check for hardcoded credentials
        patterns = [
            r'password\s*=\s*["\']',
            r'api[_-]?key\s*=\s*["\']',
            r'secret\s*=\s*["\']',
            r'token\s*=\s*["\'][A-Za-z0-9]{20,}'
        ]
        for pattern in patterns:
            if pattern.replace('\\s*', ' ') in code.lower():
                issues.append({
                    'type': 'hardcoded_credentials',
                    'severity': 'critical',
                    'description': 'Hardcoded credentials found in code',
                    'owasp': 'A07:2021 - Identification and Authentication Failures',
                    'cwe': 'CWE-798',
                    'fix': 'Use environment variables or secure credential storage'
                })
        
        # Check for secure password hashing
        weak_algos = ['md5', 'sha1', 'sha256']  # Not sufficient for passwords
        strong_algos = ['bcrypt', 'scrypt', 'argon2', 'pbkdf2']
        
        has_weak = any(algo in code.lower() for algo in weak_algos)
        has_strong = any(algo in code.lower() for algo in strong_algos)
        
        if has_weak and not has_strong:
            issues.append({
                'type': 'weak_password_hashing',
                'severity': 'critical',
                'description': 'Using weak algorithms for password hashing',
                'owasp': 'A02:2021 - Cryptographic Failures',
                'cwe': 'CWE-327',
                'fix': 'Use bcrypt, scrypt, or Argon2 for password hashing'
            })
        elif has_strong:
            good_practices.append('Using strong password hashing algorithm')
        
        # Check for rate limiting
        if any(pattern in code for pattern in ['login', 'signin', 'authenticate']):
            if not any(limit in code for limit in ['rate', 'throttle', 'limit', 'lockout']):
                issues.append({
                    'type': 'missing_rate_limiting',
                    'severity': 'high',
                    'description': 'No rate limiting on authentication endpoint',
                    'owasp': 'A07:2021 - Identification and Authentication Failures',
                    'fix': 'Implement rate limiting and account lockout'
                })
        
        # Check for MFA
        has_mfa = any(pattern in code for pattern in ['mfa', '2fa', 'totp', 'otp', 'authenticator'])
        if has_mfa:
            good_practices.append('Multi-factor authentication implemented')
        
        return {
            'domain': 'authentication',
            'issues': issues,
            'good_practices': good_practices,
            'risk_score': self._calculate_risk_score(issues),
            'owasp_categories': list(set(i.get('owasp', '') for i in issues if i.get('owasp')))
        }
    
    def analyze_authorization(self, code: str) -> Dict[str, Any]:
        """Analyze authorization/access control"""
        issues = []
        good_practices = []
        
        # Check for IDOR vulnerabilities
        if any(pattern in code for pattern in ['userId', 'user_id', 'id=']):
            if not any(check in code for check in ['req.user', 'currentUser', 'session.user', 'ownership']):
                issues.append({
                    'type': 'missing_authorization',
                    'severity': 'critical',
                    'description': 'Direct object access without ownership verification',
                    'owasp': 'A01:2021 - Broken Access Control',
                    'cwe': 'CWE-639',
                    'fix': 'Verify user owns the resource before access: if (resource.userId !== req.user.id) throw Forbidden'
                })
        
        # Check for role-based access control
        has_rbac = any(pattern in code for pattern in ['role', 'permission', 'can(', 'isAllowed', 'authorize'])
        if has_rbac:
            good_practices.append('Role-based access control (RBAC) implemented')
        
        # Check for privilege escalation risks
        if any(pattern in code for pattern in ['admin', 'superuser', 'root']):
            if 'req.body.role' in code or 'params.role' in code:
                issues.append({
                    'type': 'privilege_escalation',
                    'severity': 'critical',
                    'description': 'User can set their own role/privileges',
                    'owasp': 'A01:2021 - Broken Access Control',
                    'cwe': 'CWE-269',
                    'fix': 'Never allow users to set their own roles - use server-side validation'
                })
        
        # Check for insecure direct references
        if 'req.params' in code or 'req.query' in code:
            if any(dangerous in code for dangerous in ['findById', 'getById', 'getUserById']):
                if not any(check in code for check in ['if (', 'verify', 'check', 'validate']):
                    issues.append({
                        'type': 'insecure_direct_reference',
                        'severity': 'high',
                        'description': 'Accessing objects by user-provided ID without validation',
                        'owasp': 'A01:2021 - Broken Access Control',
                        'fix': 'Validate user has permission to access the requested object'
                    })
        
        return {
            'domain': 'authorization',
            'issues': issues,
            'good_practices': good_practices,
            'risk_score': self._calculate_risk_score(issues),
            'owasp_categories': list(set(i.get('owasp', '') for i in issues if i.get('owasp')))
        }
    
    def analyze_cryptography(self, code: str) -> Dict[str, Any]:
        """Analyze cryptographic implementation"""
        issues = []
        good_practices = []
        
        # Weak algorithms
        weak_algorithms = {
            'md5': 'MD5 is cryptographically broken',
            'sha1': 'SHA-1 is deprecated for security',
            'des': 'DES has insufficient key length',
            'rc4': 'RC4 has known vulnerabilities',
            '3des': 'Triple DES is deprecated',
        }
        
        for algo, reason in weak_algorithms.items():
            if algo in code.lower():
                issues.append({
                    'type': 'weak_cryptography',
                    'severity': 'high',
                    'description': f'{reason}',
                    'algorithm': algo.upper(),
                    'owasp': 'A02:2021 - Cryptographic Failures',
                    'cwe': 'CWE-327',
                    'fix': f'Use SHA-256 or better instead of {algo.upper()}'
                })
        
        # Strong algorithms
        strong_algorithms = ['aes-256', 'sha256', 'sha512', 'rsa-2048', 'ecdsa']
        if any(algo in code.lower() for algo in strong_algorithms):
            good_practices.append('Using strong cryptographic algorithms')
        
        # Hardcoded crypto keys
        if any(pattern in code.lower() for pattern in ['key =', 'secret =', 'iv =']):
            if any(quote in code for quote in ['"', "'"]):
                issues.append({
                    'type': 'hardcoded_crypto_key',
                    'severity': 'critical',
                    'description': 'Hardcoded encryption key or IV',
                    'owasp': 'A02:2021 - Cryptographic Failures',
                    'cwe': 'CWE-321',
                    'fix': 'Store keys in secure key management system (KMS, vault)'
                })
        
        # Insecure random number generation
        if 'Math.random()' in code:
            if any(security in code.lower() for security in ['token', 'session', 'password', 'key', 'secret']):
                issues.append({
                    'type': 'weak_random',
                    'severity': 'high',
                    'description': 'Math.random() is not cryptographically secure',
                    'owasp': 'A02:2021 - Cryptographic Failures',
                    'cwe': 'CWE-338',
                    'fix': 'Use crypto.randomBytes() or crypto.getRandomValues()'
                })
        
        # Good: crypto.randomBytes
        if any(pattern in code for pattern in ['crypto.randomBytes', 'crypto.getRandomValues']):
            good_practices.append('Using cryptographically secure random number generator')
        
        return {
            'domain': 'cryptography',
            'issues': issues,
            'good_practices': good_practices,
            'risk_score': self._calculate_risk_score(issues),
            'owasp_categories': list(set(i.get('owasp', '') for i in issues if i.get('owasp')))
        }
    
    def analyze_api_security(self, code: str) -> Dict[str, Any]:
        """Analyze API security patterns"""
        issues = []
        good_practices = []
        
        # Missing authentication
        if any(pattern in code for pattern in ['app.get', 'app.post', 'app.put', 'app.delete', '@Get', '@Post']):
            if not any(auth in code for auth in ['auth', 'authenticate', 'jwt', 'bearer', 'authorize']):
                issues.append({
                    'type': 'unauthenticated_endpoint',
                    'severity': 'high',
                    'description': 'API endpoint without authentication middleware',
                    'owasp': 'A01:2021 - Broken Access Control',
                    'fix': 'Add authentication middleware to all sensitive endpoints'
                })
        
        # CORS misconfiguration
        if 'cors' in code.lower():
            if any(bad in code for bad in ['*', 'Access-Control-Allow-Origin: *']):
                issues.append({
                    'type': 'cors_misconfiguration',
                    'severity': 'high',
                    'description': 'Overly permissive CORS policy (allows all origins)',
                    'owasp': 'A05:2021 - Security Misconfiguration',
                    'cwe': 'CWE-942',
                    'fix': 'Restrict CORS to specific trusted origins'
                })
        
        # Missing rate limiting
        if any(pattern in code for pattern in ['api', 'endpoint', 'route']):
            if not any(limit in code for limit in ['rate', 'throttle', 'limit']):
                issues.append({
                    'type': 'missing_rate_limiting',
                    'severity': 'medium',
                    'description': 'API without rate limiting',
                    'owasp': 'A04:2021 - Insecure Design',
                    'fix': 'Implement rate limiting (e.g., express-rate-limit)'
                })
        
        # GraphQL introspection in production
        if 'graphql' in code.lower():
            if 'introspection: true' in code:
                issues.append({
                    'type': 'graphql_introspection',
                    'severity': 'medium',
                    'description': 'GraphQL introspection enabled (schema disclosure)',
                    'owasp': 'A05:2021 - Security Misconfiguration',
                    'fix': 'Disable introspection in production'
                })
        
        # Good: Input validation on API
        if any(pattern in code for pattern in ['validate',  'joi', 'yup', 'schema']):
            good_practices.append('API input validation implemented')
        
        # Good: JWT used
        if any(pattern in code for pattern in ['jwt', 'jsonwebtoken']):
            good_practices.append('JWT authentication implemented')
            
            # But check for JWT issues
            if 'algorithm: "none"' in code or '"alg": "none"' in code:
                issues.append({
                    'type': 'jwt_algorithm_none',
                    'severity': 'critical',
                    'description': 'JWT with "none" algorithm allows signature bypass',
                    'owasp': 'A02:2021 - Cryptographic Failures',
                    'cwe': 'CWE-347',
                    'fix': 'Use HS256 or RS256, never "none"'
                })
        
        return {
            'domain': 'api_security',
            'issues': issues,
            'good_practices': good_practices,
            'risk_score': self._calculate_risk_score(issues),
            'owasp_categories': list(set(i.get('owasp', '') for i in issues if i.get('owasp')))
        }
    
    def analyze_session_management(self, code: str) -> Dict[str, Any]:
        """Analyze session management security"""
        issues = []
        good_practices = []
        
        # Session without secure flags
        if 'session' in code.lower():
            if 'secure: true' not in code:
                issues.append({
                    'type': 'insecure_session_cookie',
                    'severity': 'high',
                    'description': 'Session cookie without Secure flag',
                    'owasp': 'A05:2021 - Security Misconfiguration',
                    'cwe': 'CWE-614',
                    'fix': 'Set secure: true for session cookies'
                })
            
            if 'httpOnly: true' not in code:
                issues.append({
                    'type': 'session_accessible_to_js',
                    'severity': 'high',
                    'description': 'Session cookie without HttpOnly flag (XSS can steal it)',
                    'owasp': 'A05:2021 - Security Misconfiguration',
                    'cwe': 'CWE-1004',
                    'fix': 'Set httpOnly: true for session cookies'
                })
            
            if 'sameSite' in code:
                good_practices.append('SameSite cookie attribute set (CSRF protection)')
        
        # Weak session ID generation
        if 'Math.random()' in code and 'sessionId' in code:
            issues.append({
                'type': 'weak_session_id',
                'severity': 'critical',
                'description': 'Session ID generated with Math.random() (predictable)',
                'owasp': 'A02:2021 - Cryptographic Failures',
                'cwe': 'CWE-330',
                'fix': 'Use crypto.randomBytes() for session IDs'
            })
        
        # Session fixation
        if 'login' in code.lower() or 'signin' in code.lower():
            if 'session.regenerate' not in code and 'regenerateSession' not in code:
                issues.append({
                    'type': 'session_fixation',
                    'severity': 'high',
                    'description': 'Session not regenerated after login (session fixation risk)',
                    'owasp': 'A07:2021 - Identification and Authentication Failures',
                    'cwe': 'CWE-384',
                    'fix': 'Call session.regenerate() after successful login'
                })
        
        return {
            'domain': 'session_management',
            'issues': issues,
            'good_practices': good_practices,
            'risk_score': self._calculate_risk_score(issues),
            'owasp_categories': list(set(i.get('owasp', '') for i in issues if i.get('owasp')))
        }
    
    def get_owasp_mapping(self, vulnerability_type: str) -> Optional[Dict[str, str]]:
        """Map vulnerability to OWASP Top 10"""
        return self.owasp_knowledge.get(vulnerability_type)
    
    def get_remediation_guidance(
        self,
        vulnerability_type: str,
        context: Optional[Dict] = None
    ) -> str:
        """Get detailed remediation guidance"""
        remediation_db = {
            'xss': (
                "**XSS Remediation:**\n"
                "1. **Output Encoding**: Encode for context (HTML, JS, URL, CSS)\n"
                "2. **CSP**: Implement Content-Security-Policy header\n"
                "3. **Input Validation**: Validate on server-side\n"
                "4. **Framework Protection**: Use framework's auto-escaping (React {}, Vue {{}})\n"
                "5. **DOMPurify**: Sanitize if you must render HTML\n\n"
                "**Example:**\n"
                "```javascript\n"
                "// Bad:\n"
                "element.innerHTML = userInput;\n\n"
                "// Good:\n"
                "element.textContent = userInput;\n"
                "// or\n"
                "element.innerHTML = DOMPurify.sanitize(userInput);\n"
                "```"
            ),
            'sql_injection': (
                "**SQL Injection Remediation:**\n"
                "1. **Parameterized Queries**: Use prepared statements (NEVER string concatenation)\n"
                "2. **ORM**: Use ORM with parameterized queries\n"
                "3. **Input Validation**: Allowlist validation\n"
                "4. **Least Privilege**: Database user should have minimal permissions\n\n"
                "**Example:**\n"
                "```javascript\n"
                "// Bad:\n"
                "db.query('SELECT * FROM users WHERE id = ' + userId);\n\n"
                "// Good:\n"
                "db.query('SELECT * FROM users WHERE id = ?', [userId]);\n"
                "```"
            ),
            'idor': (
                "**IDOR Remediation:**\n"
                "1. **Ownership Check**: Verify user owns the resource\n"
                "2. **Indirect References**: Use session-mapped IDs\n"
                "3. **UUIDs**: Use non-sequential identifiers\n"
                "4. **Access Control**: Implement proper authorization\n\n"
                "**Example:**\n"
                "```javascript\n"
                "// Bad:\n"
                "const user = await User.findById(req.params.id);\n\n"
                "// Good:\n"
                "const user = await User.findById(req.params.id);\n"
                "if (user.id !== req.user.id) throw new ForbiddenError();\n"
                "```"
            ),
        }
        
        return remediation_db.get(vulnerability_type, "No specific remediation available")
    
    def _calculate_risk_score(self, issues: List[Dict]) -> float:
        """Calculate overall risk score from issues"""
        if not issues:
            return 0.0
        
        severity_weights = {
            'critical': 10.0,
            'high': 7.0,
            'medium': 4.0,
            'low': 2.0,
            'info': 1.0
        }
        
        total_score = sum(severity_weights.get(issue.get('severity', 'low'), 1.0) for issue in issues)
        return min(total_score / 10.0, 10.0)  # Normalize to 0-10
    
    def _build_pattern_library(self) -> List[SecurityPattern]:
        """Build comprehensive security pattern library"""
        return [
            SecurityPattern(
                name="Secure Password Hashing",
                domain=SecurityDomain.CRYPTOGRAPHY,
                pattern_type="secure",
                code_patterns=['bcrypt', 'scrypt', 'argon2', 'pbkdf2'],
                description="Using modern password hashing algorithms",
                risk_level="low",
                owasp_category="A02:2021 - Cryptographic Failures",
                cwe_id="CWE-916",
                remediation="Continue using bcrypt/scrypt/Argon2",
                example="const hash = await bcrypt.hash(password, 10);"
            ),
            # Add more patterns...
        ]
    
    def _build_attack_vectors(self) -> List[AttackVector]:
        """Build attack vector knowledge base"""
        return [
            AttackVector(
                name="JWT Algorithm Confusion",
                technique="Change algorithm from RS256 to HS256, sign with public key",
                prerequisites=["JWT with RS256", "Access to public key", "Server accepts HS256"],
                impact="Authentication bypass, privilege escalation",
                detection_patterns=['jwt', 'verify', 'algorithm'],
                mitigation="Explicitly specify allowed algorithms in jwt.verify()"
            ),
            # Add more attack vectors...
        ]
    
    def _build_owasp_knowledge(self) -> Dict[str, Dict]:
        """Build OWASP Top 10 knowledge base"""
        return {
            'broken_access_control': {
                'owasp_id': 'A01:2021',
                'description': 'Failures related to access control',
                'common_vulns': ['IDOR', 'Path traversal', 'Missing authorization'],
                'impact': 'Unauthorized access to data/functionality',
                'prevention': ['Deny by default', 'Implement access control checks', 'Log access control failures']
            },
            'cryptographic_failures': {
                'owasp_id': 'A02:2021',
                'description': 'Failures related to cryptography',
                'common_vulns': ['Weak algorithms', 'Hardcoded keys', 'Weak random'],
                'impact': 'Data exposure, authentication bypass',
                'prevention': ['Use strong algorithms', 'Proper key management', 'TLS for data in transit']
            },
            # Add more OWASP categories...
        }
    
    def _build_crypto_knowledge(self) -> Dict[str, Dict]:
        """Build cryptography knowledge base"""
        return {
            'strong_algorithms': {
                'hashing': ['SHA-256', 'SHA-512', 'SHA-3', 'BLAKE2'],
                'password_hashing': ['bcrypt', 'scrypt', 'Argon2'],
                'encryption': ['AES-256-GCM', 'ChaCha20-Poly1305'],
                'signing': ['RSA-2048+', 'ECDSA-256+', 'Ed25519']
            },
            'weak_algorithms': {
                'hashing': ['MD5', 'SHA-1'],
                'password_hashing': ['MD5', 'SHA-256', 'plain SHA'],
                'encryption': ['DES', '3DES', 'RC4'],
                'signing': ['RSA-1024', 'DSA']
            }
        }
    
    def _build_auth_patterns(self) -> Dict[str, Dict]:
        """Build authentication pattern knowledge"""
        return {
            'secure_patterns': {
                'password_reset': ['Token-based', 'Time-limited', 'Single-use'],
                'login': ['Rate limiting', 'Account lockout', 'MFA'],
                'session': ['Secure flag', 'HttpOnly', 'SameSite', 'Regenerate after login']
            },
            'insecure_patterns': {
                'password_reset': ['Predictable tokens', 'No expiration', 'Username in URL'],
                'login': ['No rate limiting', 'Verbose error messages', 'No MFA'],
                'session': ['No Secure flag', 'No HttpOnly', 'No regeneration']
            }
        }
    
    def _build_api_patterns(self) -> Dict[str, Dict]:
        """Build API security pattern knowledge"""
        return {
            'rest_api': {
                'authentication': ['JWT', 'OAuth 2.0', 'API keys'],
                'rate_limiting': ['Per-user', 'Per-IP', 'Per-endpoint'],
                'input_validation': ['Schema validation', 'Type checking', 'Sanitization']
            },
            'graphql': {
                'security_issues': ['Introspection', 'Query depth', 'Query complexity', 'Batching attacks'],
                'mitigations': ['Disable introspection', 'Depth limiting', 'Cost analysis', 'Rate limiting']
            }
        }
