"""Context Validator - Heuristic analysis of code context for smart false positive elimination."""

import re
from typing import Dict, Tuple


# Indicators that test code might contain real production secrets/endpoints
PRODUCTION_LEAK_INDICATORS = [
    r'API_KEY\s*[=:]\s*["\'][A-Za-z0-9_\-]{20,}',   # Real API key in test
    r'prod_endpoint|production_url|prod_api',          # Production endpoint reference
    r'sk_live_|pk_live_',                               # Live Stripe keys
    r'AKIA[0-9A-Z]{16}',                               # AWS key pattern
    r'ghp_[A-Za-z0-9]{36}',                            # GitHub PAT
    r'sk-[A-Za-z0-9]{48}',                             # OpenAI key
    r'-----BEGIN[A-Z ]+PRIVATE KEY-----',              # Private keys
    r'mongodb(\+srv)?://[^:]+:[^@]+@',                 # DB connection strings
    r'postgres(ql)?://[^:]+:[^@]+@',
]

# Safe function contexts — if a sensitive variable appears inside these functions,
# it's being validated/processed, not leaked
SAFE_FUNCTION_PATTERNS = [
    r'validate\w*(?:Password|Secret|Token|Key|Credential)',
    r'check\w*(?:Password|Secret|Token|Key|Strength)',
    r'verify\w*(?:Password|Secret|Token|Key|Hash)',
    r'hash\w*(?:Password|Secret)',
    r'encrypt\w*(?:Password|Secret|Data)',
    r'isValid\w*(?:Password|Secret|Token)',
    r'sanitize\w*(?:Input|Data|Password)',
    r'mask\w*(?:Password|Secret|Token|Key)',
    r'redact\w*(?:Password|Secret|Token|Key)',
    r'comparePassword',
    r'bcrypt\.',
    r'argon2\.',
    r'scrypt\.',
]

# Dangerous function contexts — if a sensitive variable appears inside these,
# it IS a leak regardless of variable name
DANGEROUS_FUNCTION_PATTERNS = [
    r'sendAnalytics|trackEvent|logEvent',
    r'console\.(log|info|warn|debug|error)',
    r'localStorage\.setItem|sessionStorage\.setItem',
    r'postMessage\s*\(',
    r'fetch\s*\(|axios\.|XMLHttpRequest',
    r'\.innerHTML\s*=',
    r'document\.write',
    r'eval\s*\(',
    r'window\.open\s*\(',
    r'encodeURIComponent.*url|url.*encodeURIComponent',
]


class ContextValidator:
    """
    Heuristic Context Validator — thinks like a human researcher.
    
    Instead of binary "is_test → reject", this validator scores context
    on a 0.0–1.0 scale considering the CONTENT of the code, not just
    the filename or presence of test keywords.
    """
    
    # Test file patterns
    TEST_FILE_PATTERNS = [
        r'[/\\]tests?[/\\]', r'[/\\]__tests__[/\\]', r'\.test\.js$', r'\.spec\.js$',
        r'_test\.js$', r'_spec\.js$', r'[/\\]fixtures?[/\\]', r'[/\\]mocks?[/\\]'
    ]
    
    # Test function patterns
    TEST_FUNCTION_PATTERNS = [
        r'\b(describe|it|test|expect|assert|mock|spy|stub)\s*\(',
        r'\b(beforeEach|afterEach|beforeAll|afterAll)\s*\(',
        r'\bjest\.|mocha\.|chai\.|sinon\.'
    ]
    
    # Comment patterns
    COMMENT_PATTERNS = [
        r'^\s*//', r'^\s*/\*', r'\*/$', r'^\s*\*\s'
    ]
    
    # Dead code patterns
    DEAD_CODE_PATTERNS = [
        r'^\s*//.*TODO', r'^\s*//.*FIXME', r'^\s*//.*DEPRECATED',
        r'if\s*\(\s*false\s*\)', r'if\s*\(\s*0\s*\)', r'return\s*;\s*[^}]'
    ]
    
    def __init__(self):
        self._test_file_regex = re.compile('|'.join(self.TEST_FILE_PATTERNS), re.IGNORECASE)
        self._test_func_regex = re.compile('|'.join(self.TEST_FUNCTION_PATTERNS))
        self._comment_regex = re.compile('|'.join(self.COMMENT_PATTERNS))
        self._dead_code_regex = re.compile('|'.join(self.DEAD_CODE_PATTERNS), re.IGNORECASE)
        self._production_leak_regex = re.compile('|'.join(PRODUCTION_LEAK_INDICATORS), re.IGNORECASE)
        self._safe_func_regex = re.compile('|'.join(SAFE_FUNCTION_PATTERNS), re.IGNORECASE)
        self._dangerous_func_regex = re.compile('|'.join(DANGEROUS_FUNCTION_PATTERNS), re.IGNORECASE)
    
    def is_test_context(self, code: str, file_path: str = "") -> bool:
        """Check if code is in a test context."""
        if file_path and self._test_file_regex.search(file_path):
            return True
        return bool(self._test_func_regex.search(code))
    
    def is_comment(self, code: str) -> bool:
        """Check if code is a comment."""
        return bool(self._comment_regex.match(code.strip()))
    
    def is_dead_code(self, code: str) -> bool:
        """Check if code appears to be dead/unreachable."""
        return bool(self._dead_code_regex.search(code))
    
    def has_production_leak_indicators(self, code: str) -> bool:
        """Check if test/dead code contains real production secrets."""
        return bool(self._production_leak_regex.search(code))
    
    def get_semantic_context_score(self, code: str, vuln_type: str = "") -> Tuple[float, str]:
        """
        Semantic Context Analysis — understands WHAT the code is doing.
        
        Returns:
            Tuple of (score 0.0-1.0, explanation string)
            1.0 = definitely a real vulnerability in dangerous context
            0.0 = definitely safe (validation/sanitization context)
        """
        # Check if sensitive data is in a SAFE function (validation, hashing, etc.)
        if self._safe_func_regex.search(code):
            # But double-check: if the safe function is ALSO logging/sending, it's still bad
            if self._dangerous_func_regex.search(code):
                return (0.8, "Sensitive data in validation context BUT also in dangerous sink")
            return (0.1, "Sensitive data is being validated/hashed/encrypted (safe context)")
        
        # Check if sensitive data is in a DANGEROUS function (logging, analytics, etc.)
        if self._dangerous_func_regex.search(code):
            return (0.95, "Sensitive data in dangerous context (logging/analytics/postMessage)")
        
        # Neutral context — score based on code characteristics
        return (0.5, "Neutral context — requires further analysis")
    
    def score_test_context(self, code: str, file_path: str = "") -> Tuple[float, str]:
        """
        Heuristic test context scoring instead of binary rejection.
        
        Returns:
            Tuple of (score 0.0-1.0, explanation)
            0.0 = pure test code, reject
            0.9 = test file BUT contains real production leak indicators
        """
        is_test = self.is_test_context(code, file_path)
        
        if not is_test:
            return (1.0, "Production code")
        
        # It IS test code — but check for real secrets leaked into tests
        if self.has_production_leak_indicators(code):
            return (0.9, "Test file contains production secrets/endpoints — ANALYZE")
        
        return (0.0, "Pure test/mock code")
    
    def check_all(self, code: str, file_path: str = "") -> Dict[str, bool]:
        """Run all context checks (backward compatible)."""
        return {
            "is_test": self.is_test_context(code, file_path),
            "is_comment": self.is_comment(code),
            "is_dead_code": self.is_dead_code(code)
        }
    
    def check_all_heuristic(self, code: str, file_path: str = "", vuln_type: str = "") -> Dict:
        """
        Run all context checks with heuristic scoring.
        
        Returns a dict with both boolean flags AND float scores for nuanced filtering.
        """
        test_score, test_reason = self.score_test_context(code, file_path)
        semantic_score, semantic_reason = self.get_semantic_context_score(code, vuln_type)
        
        return {
            # Boolean flags (backward compatible)
            "is_test": self.is_test_context(code, file_path),
            "is_comment": self.is_comment(code),
            "is_dead_code": self.is_dead_code(code),
            # Heuristic scores (new)
            "test_score": test_score,
            "test_reason": test_reason,
            "semantic_score": semantic_score,
            "semantic_reason": semantic_reason,
            "has_production_indicators": self.has_production_leak_indicators(code),
        }
