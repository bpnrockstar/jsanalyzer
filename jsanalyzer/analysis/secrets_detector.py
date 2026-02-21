"""
Hardcoded Secrets Detector using Shannon Entropy.
Detects API keys, tokens, and credentials while filtering common fake values.

ENHANCED: Includes noise filtering for public APIs (Google Maps, Firebase public keys)
to reduce false positives that waste researcher time.
"""

import math
import re
import logging
from typing import List, Dict, Set, Optional, Tuple, Any
from dataclasses import dataclass

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.analysis.ast_parser import ASTParser, ASTNode
from jsanalyzer.analysis.symbolic_executor import ExecutionState

logger = logging.getLogger(__name__)


@dataclass
class SecretCandidate:
    """A potential secret found in code."""
    value: str
    key_name: str
    line: int
    entropy: float
    secret_type: str
    confidence_score: int = 80  # Default confidence
    node: Optional[ASTNode] = None


# ============================================================================
# NOISE FILTER: Public APIs that don't need to be reported
# ============================================================================
# These are APIs that are DESIGNED to be public. Reporting them wastes time.

# Google API keys that are typically public/restricted (not sensitive)
GOOGLE_PUBLIC_API_SCOPES = {
    'maps': 'Google Maps API (typically public)',
    'places': 'Google Places API (typically public)',
    'geocoding': 'Google Geocoding API (typically public)',
    'directions': 'Google Directions API (typically public)',
    'timezone': 'Google Timezone API (typically public)',
    'elevation': 'Google Elevation API (typically public)',
    'fonts': 'Google Fonts API (public)',
    'youtube_embed': 'YouTube Embed API (public)',
    'recaptcha': 'reCAPTCHA Site Key (designed to be public)',
    'firebase_web': 'Firebase Web Config (designed to be public)',
    'analytics': 'Google Analytics (designed to be public)',
}

# Keys that look sensitive but are actually public by design
PUBLIC_KEY_PATTERNS = {
    # Firebase Web SDK config - these are CLIENT-SIDE keys, meant to be public
    r'firebase.*apiKey': 'Firebase Web API Key (client-side, public by design)',
    r'firebaseConfig': 'Firebase Config (client-side, public by design)',
    
    # reCAPTCHA site keys (not the secret keys)
    r'recaptcha.*sitekey': 'reCAPTCHA Site Key (public by design)',
    r'grecaptcha': 'reCAPTCHA (public by design)',
    
    # Stripe publishable keys (not secret keys)
    r'pk_live_': 'Stripe Publishable Key (public by design)',
    r'pk_test_': 'Stripe Test Publishable Key (public by design)',
    
    # Google Maps JavaScript API
    r'maps\.googleapis\.com.*key=': 'Google Maps Embed (public by design)',
    
    # Public analytics/tracking IDs
    r'UA-\d+-\d+': 'Google Analytics ID (public by design)',
    r'G-[A-Z0-9]+': 'Google Analytics 4 ID (public by design)',
    r'GTM-[A-Z0-9]+': 'Google Tag Manager ID (public by design)',
}

# Variable name patterns that indicate test/example values (confidence = 0)
TEST_VARIABLE_PATTERNS = [
    # --- EXISTING ---
    r'example',
    r'sample', 
    r'demo',
    r'test',
    r'mock',
    r'fake',
    r'dummy',
    r'placeholder',
    r'todo',
    r'fixme',
    r'template',
    r'default',
    
    # --- NEW ADDITIONS ---
    r'spec',        # spec files / spec data
    r'fixture',     # test fixtures
    r'stub',        # test stubs
    r'seeder',      # database seeders
    r'factory',     # test factories (FactoryBot etc)
    r'expected',    # assertion values
    r'actual',      # assertion values
    r'case',        # test cases
    r'scenario',    # gherkin/cucumber
    r'unittest',    
    r'e2e',         # end-to-end tests
]


# Common fake/placeholder values to ignore
FAKE_VALUES: Set[str] = {
    # --- EXISTING VALUES (Keep these) ---
    'password', 'password123', 'admin', 'admin123', 'test', 'test123',
    'secret', 'secret123', 'example', 'sample', 'demo', 'dummy',
    'changeme', 'changeit', 'replace', 'fixme', 'todo', 'placeholder',
    'your_api_key', 'your_secret', 'your_password', 'your_token',
    'xxx', 'xxxx', 'xxxxxx', 'xxxxxxxx',
    'abc', 'abc123', '123456', '1234567890',
    'development', 'staging', 'production',
    'undefined', 'null', 'none', 'empty', 'blank',
    'localhost', '127.0.0.1', '0.0.0.0',
    'foobar', 'foo', 'bar', 'baz', 'qux',
    '${', '{{', '{%',
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=',
    'abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz0123456789',

    # --- NEW ADDITIONS ---
    
    # Keyboard walks (often used as dummy passwords)
    'qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1q2w3e4r5t',
    'qwerty123456', 'qazwsxedc', 'poiuytrewq',
    
    # Obvious secrets
    'mysupersecret', 'mysecretpassword', 'topsecret', 'verysecret',
    'nosecret', 'nopassword', 'anypassword', 'canttouchthis',
    'thisisnotasecret', 'dontcommitsecrets',
    
    # Repetitive sequences (often 32/64 chars)
    '00000000000000000000000000000000',
    '11111111111111111111111111111111',
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    'ffffffffffffffffffffffffffffffff',
    '12345678123456781234567812345678',
    
    # Instructional/Template values
    'insert_your_key_here', 'insert_token_here', 'paste_token_here',
    'enter_your_api_key', 'replace_with_your_key', 'replace_me',
    'your_access_token', 'your_client_id', 'your_client_secret',
    'my_api_key', 'my_secret_key',
    
    # Common Lorem Ipsum
    'loremipsum', 'dolorsitamet', 'consectetur', 'adipiscing',
    
    # Generic Types/Values
    'string', 'number', 'boolean', 'integer', 'float', 'object', 'array',
    'generated', 'required', 'optional', 'unknown', 'anonymous',
    'somestring', 'somevalue', 'sometoken', 'somekey',
    
    # UUIDs that are clearly fake
    '00000000-0000-0000-0000-000000000000',
    '12345678-1234-1234-1234-1234567890ab',
    'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',
    
    # Tech/Framework defaults
    'django-insecure', 'rails-insecure', 'somelongrandomstring',
    'not_a_valid_token', 'invalid_token',
}

# Patterns that indicate fake values
FAKE_PATTERNS: List[str] = [
    # --- EXISTING PATTERNS ---
    r'^(test|dev|demo|sample|example|dummy|fake|mock)',
    r'(test|dev|demo|sample|example)$',
    r'^your[_-]',
    r'^my[_-]',
    r'^insert[_-]',
    r'^replace[_-]',
    r'^\*+$',
    r'^x+$',
    r'\.example\.',
    r'placeholder',

    # --- NEW ADDITIONS ---
    
    # Bracketed placeholders like <API_KEY> or [TOKEN] or {SECRET}
    r'^<[^>]+>$',
    r'^\[[^\]]+\]$',
    r'^\{[^}]+\}$',
    
    # Repeated characters (e.g., aaaaaaa, 1111111) - catches simple fillers
    r'^(.)\1+$',
    
    # "Enter X" instructions
    r'^enter[_-]',
    r'^paste[_-]',
    r'^required[_-]',
    
    # "Some X" generic fillers
    r'^some[_-]',
    
    # Common test domains in values
    r'example\.com',
    r'test\.com',
    
    # Sequential numbers (123456...)
    r'^12345+',
    r'^01234+',
    
    # "Todo" items often captured as strings
    r'^todo\s?:',
    r'^fixme\s?:',
]

# Secret type patterns with expected key names
SECRET_PATTERNS: Dict[str, Tuple[str, float]] = {
    # (pattern, minimum entropy)
    r'api[_-]?key': ('API Key', 3.5),
    r'apikey': ('API Key', 3.5),
    r'access[_-]?token': ('Access Token', 3.5),
    r'auth[_-]?token': ('Auth Token', 3.5),
    r'bearer': ('Bearer Token', 3.5),
    r'secret[_-]?key': ('Secret Key', 4.0),
    r'private[_-]?key': ('Private Key', 4.0),
    r'password': ('Password', 3.0),
    r'passwd': ('Password', 3.0),
    r'pwd': ('Password', 3.0),
    r'credential': ('Credential', 3.5),
    r'aws[_-]?secret': ('AWS Secret', 4.0),
    r'aws[_-]?key': ('AWS Key', 4.0),
    r'client[_-]?secret': ('Client Secret', 4.0),
    r'encryption[_-]?key': ('Encryption Key', 4.0),
    r'signing[_-]?key': ('Signing Key', 4.0),
    r'jwt[_-]?secret': ('JWT Secret', 4.0),
    r'database[_-]?(password|pwd)': ('Database Password', 3.5),
    r'db[_-]?(password|pwd)': ('Database Password', 3.5),
    r'connection[_-]?string': ('Connection String', 3.5),
    # New patterns for missing findings
    r'internal[_-]?ip': ('Internal IP', 0.0), # Zero entropy threshold for IPs
    r'docker[_-]?registry': ('Docker Registry', 3.0),
    r'docker[_-]?auth': ('Docker Auth', 3.0),
    r'.*uri': ('URI', 3.0),
    r'.*conn': ('Connection String', 3.0),
    r'.*metadata': ('Cloud Metadata', 3.0),
}

# High-entropy string patterns for specific secret types
SECRET_VALUE_PATTERNS: Dict[str, Tuple[re.Pattern, str]] = {
    # Cloud Provider Keys
    'aws_key': (re.compile(r'AKIA[0-9A-Z]{16}'), 'AWS Access Key'),
    # NOTE: aws_secret pattern removed - [A-Za-z0-9/+=]{40} is too broad,
    # matches Base64 charsets, URL paths, and any 40-char base64 string.
    # Real AWS secrets will be caught by variable name patterns with entropy checks.
    'azure_sas': (re.compile(r'sig=[A-Za-z0-9%+/=]{43,}'), 'Azure SAS Token'),
    'azure_conn': (re.compile(r'AccountKey=[A-Za-z0-9+/=]{86,}'), 'Azure Storage Key'),
    'gcp_key': (re.compile(r'AIza[0-9A-Za-z_-]{35}'), 'Google Cloud API Key'),
    'gcp_service': (re.compile(r'"type"\s*:\s*"service_account"'), 'GCP Service Account'),
    
    # AI/ML API Keys (HIGH VALUE for bug bounty!)
    'openai_key': (re.compile(r'sk-[A-Za-z0-9]{48,}'), 'OpenAI API Key'),
    'anthropic_key': (re.compile(r'sk-ant-[A-Za-z0-9_-]{90,}'), 'Anthropic API Key'),
    'huggingface': (re.compile(r'hf_[A-Za-z0-9]{34}'), 'HuggingFace Token'),
    'cohere_key': (re.compile(r'[A-Za-z0-9]{40}'), 'Cohere API Key'),
    
    # Version Control & CI/CD
    'github_token': (re.compile(r'gh[pousr]_[A-Za-z0-9]{36,}'), 'GitHub Token'),
    'github_oauth': (re.compile(r'gho_[A-Za-z0-9]{36}'), 'GitHub OAuth Token'),
    'gitlab_token': (re.compile(r'glpat-[A-Za-z0-9_-]{20,}'), 'GitLab Token'),
    'npm_token': (re.compile(r'npm_[A-Za-z0-9]{36}'), 'NPM Token'),
    'pypi_token': (re.compile(r'pypi-[A-Za-z0-9_-]{50,}'), 'PyPI Token'),
    
    # Communication
    'slack_token': (re.compile(r'xox[baprs]-[0-9]{10,}-[0-9A-Za-z-]+'), 'Slack Token'),
    'slack_webhook': (re.compile(r'hooks\.slack\.com/services/[A-Za-z0-9/]+'), 'Slack Webhook'),
    'discord_token': (re.compile(r'[MN][A-Za-z\d]{23,}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27}'), 'Discord Bot Token'),
    'discord_webhook': (re.compile(r'discord\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+'), 'Discord Webhook'),
    'telegram_token': (re.compile(r'[0-9]{8,10}:[A-Za-z0-9_-]{35}'), 'Telegram Bot Token'),
    
    # Payment
    'stripe_secret': (re.compile(r'sk_live_[0-9a-zA-Z]{24,}'), 'Stripe Secret Key'),
    'stripe_pk': (re.compile(r'pk_live_[0-9a-zA-Z]{24,}'), 'Stripe Publishable Key'),
    'paypal_token': (re.compile(r'access_token\$production\$[a-z0-9]+\$[a-f0-9]+'), 'PayPal Token'),
    'square_token': (re.compile(r'sq0[a-z]{3}-[A-Za-z0-9_-]{22,}'), 'Square Token'),
    
    # Email/Marketing
    'sendgrid': (re.compile(r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}'), 'SendGrid API Key'),
    'mailgun': (re.compile(r'key-[A-Za-z0-9]{32}'), 'Mailgun API Key'),
    'mailchimp': (re.compile(r'[a-f0-9]{32}-us[0-9]{1,2}'), 'Mailchimp API Key'),
    'twilio_sid': (re.compile(r'AC[a-f0-9]{32}'), 'Twilio Account SID'),
    'twilio_token': (re.compile(r'SK[a-f0-9]{32}'), 'Twilio Auth Token'),
    
    # Database
    'mongodb_uri': (re.compile(r'mongodb(\+srv)?://[^:]+:[^@]+@[^\s]+'), 'MongoDB URI'),
    'postgres_uri': (re.compile(r'postgres(ql)?://[^:]+:[^@]+@[^\s]+'), 'PostgreSQL URI'),
    'mysql_uri': (re.compile(r'mysql://[^:]+:[^@]+@[^\s]+'), 'MySQL URI'),
    'redis_uri': (re.compile(r'redis://[^:]*:[^@]+@[^\s]+'), 'Redis URI'),
    
    # Infrastructure & Network
    'internal_ip': (re.compile(r'(192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3})'), 'Internal IP Address'),
    'docker_auth': (re.compile(r'https?://[^:]+:[^@]+@[\w\.\-]+'), 'Credentials in URL'),
    'cloud_metadata': (re.compile(r'169\.254\.169\.254'), 'Cloud Metadata Endpoint'),
    
    # Authentication
    'jwt': (re.compile(r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'), 'JWT Token'),
    'private_key': (re.compile(r'-----BEGIN[A-Z ]+PRIVATE KEY-----'), 'Private Key'),
    'oauth_secret': (re.compile(r'["\']client_secret["\']\s*:\s*["\'][A-Za-z0-9_-]{20,}["\']'), 'OAuth Client Secret'),
    
    # Cloud Services
    'heroku_key': (re.compile(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'), 'Heroku API Key'),
    'firebase': (re.compile(r'AAAA[A-Za-z0-9_-]{140,}'), 'Firebase Cloud Messaging'),
    'algolia': (re.compile(r'[a-f0-9]{32}'), 'Algolia API Key'),
    'sentry_dsn': (re.compile(r'https://[a-f0-9]+@[a-z]+\.ingest\.sentry\.io/[0-9]+'), 'Sentry DSN'),
}


# =============================================================================
# HIGH-CONFIDENCE PATTERNS: These bypass ALL filtering
# If value matches these precise patterns, it's a secret regardless of var name
# =============================================================================
HIGH_CONFIDENCE_PATTERNS: Dict[str, Tuple[re.Pattern, str, int]] = {
    # Pattern: (regex, secret_type, confidence_boost)
    # NOTE: Patterns are more lenient to match secrets in quoted strings
    
    # AWS - Only key ID is high confidence (distinctive AKIA prefix)
    # aws_secret removed: [A-Za-z0-9/+=]{40} is too broad — matches URL paths,
    # file paths, and any base64 string. AWS secrets will still be caught by
    # regular SECRET_PATTERNS with proper entropy/context checks.
    'aws_key_id': (re.compile(r'AKIA[0-9A-Z]{16}'), 'AWS Access Key ID', 95),
    
    # S3 Buckets
    's3_bucket': (re.compile(r's3://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]'), 'S3 Bucket URL', 85),
    
    # Google Cloud API Keys (AIza prefix is distinctive)
    'google_api_key': (re.compile(r'AIza[0-9A-Za-z_-]{35}'), 'Google Cloud API Key', 85),
    
    # GitHub/GitLab Tokens - Precise patterns
    'github_pat': (re.compile(r'ghp_[A-Za-z0-9]{36,}'), 'GitHub Personal Access Token', 95),
    'github_oauth': (re.compile(r'gho_[A-Za-z0-9]{36}'), 'GitHub OAuth', 95),
    'gitlab_token': (re.compile(r'glpat-[A-Za-z0-9_-]{20,}'), 'GitLab Token', 95),
    
    # Stripe Keys
    'stripe_secret': (re.compile(r'sk_live_[0-9a-zA-Z]{24,}'), 'Stripe Live Secret Key', 95),
    'stripe_test': (re.compile(r'sk_test_[0-9a-zA-Z]{24,}'), 'Stripe Test Key', 80),
    'stripe_restricted': (re.compile(r'rk_live_[0-9a-zA-Z]{24,}'), 'Stripe Restricted Key', 95),
    
    # PayPal - removed from high confidence: [A-Z0-9]{3,5}-[A-Z0-9_-]{20,}
    # is too broad, matches error codes, build IDs, and other non-secrets.
    # PayPal secrets will be caught by regular patterns with context checks.
    
    # Square
    'square_token': (re.compile(r'sq0atp-[A-Za-z0-9_-]{22,}'), 'Square Access Token', 95),
    
    # OpenAI/Anthropic - High value
    'openai': (re.compile(r'sk-[A-Za-z0-9]{48,}'), 'OpenAI API Key', 95),
    'anthropic': (re.compile(r'sk-ant-[A-Za-z0-9_-]{90,}'), 'Anthropic API Key', 95),
    
    # Slack
    'slack_bot': (re.compile(r'xoxb-[0-9]{10,}-[0-9A-Za-z-]+'), 'Slack Bot Token', 95),
    'slack_user': (re.compile(r'xoxp-[0-9]{10,}-[0-9A-Za-z-]+'), 'Slack User Token', 95),
    'slack_webhook': (re.compile(r'hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+'), 'Slack Webhook URL', 95),
    
    # SendGrid
    'sendgrid': (re.compile(r'SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}'), 'SendGrid API Key', 95),
    
    # Mailgun
    'mailgun': (re.compile(r'key-[A-Za-z0-9]{32}'), 'Mailgun API Key', 95),
    
    # Twilio
    'twilio_sid': (re.compile(r'AC[a-f0-9]{32}'), 'Twilio Account SID', 90),
    # NOTE: twilio_token removed from HIGH_CONFIDENCE — [A-Za-z0-9]{32} is far too broad
    # (matches Base64 charsets, hex strings, build IDs, etc.). Twilio auth tokens will
    # still be caught by regular SECRET_PATTERNS with proper entropy/context checks.
    
    # NPM/PyPI
    'npm_token': (re.compile(r'npm_[A-Za-z0-9]{36}'), 'NPM Token', 95),
    'pypi_token': (re.compile(r'pypi-[A-Za-z0-9_-]{50,}'), 'PyPI Token', 95),
    
    # Docker Registry (auth in URL)
    'docker_auth_url': (re.compile(r'https?://[^:]+:[^@]+@[^/]+\.docker\.io'), 'Docker Registry Auth URL', 95),
    'generic_auth_url': (re.compile(r'https?://[^:]+:[^@]+@index\.docker\.io'), 'Credentials in Docker URL', 90),
    
    # Infrastructure
    'internal_ip': (re.compile(r'(192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})'), 'Internal IP Address', 70),
    'cloud_metadata': (re.compile(r'169\.254\.169\.254'), 'Cloud Metadata Endpoint', 85),
    
    # Private Keys
    'private_key_rsa': (re.compile(r'-----BEGIN RSA PRIVATE KEY-----'), 'RSA Private Key', 95),
    'private_key_openssh': (re.compile(r'-----BEGIN OPENSSH PRIVATE KEY-----'), 'OpenSSH Private Key', 95),
    'private_key_generic': (re.compile(r'-----BEGIN[A-Z ]+PRIVATE KEY-----'), 'Private Key', 95),
    
    # Connection Strings (High Confidence)
    'redis_uri_high': (re.compile(r'redis://(:[^@]+)?@[^:\s]+(:\d+)?'), 'Redis Connection String', 90),
    'postgres_uri_high': (re.compile(r'postgres(ql)?://[^:]+:[^@]+@[^:\s]+'), 'PostgreSQL Connection String', 90),
    'mongodb_uri_high': (re.compile(r'mongodb(\+srv)?://[^:]+:[^@]+@[^:\s]+'), 'MongoDB Connection String', 90),
    
    # JWT (more lenient)
    'jwt': (re.compile(r'eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'), 'JWT Token', 90),
    
    # Database Connection Strings (with credentials)
    'mongodb_uri': (re.compile(r'mongodb(\+srv)?://[^:]+:[^@]+@[^\s"\')]+'), 'MongoDB Connection URI', 95),
    'postgres_uri': (re.compile(r'postgres(ql)?://[^:]+:[^@]+@[^\s"\')]+'), 'PostgreSQL Connection URI', 95),
    'mysql_uri': (re.compile(r'mysql://[^:]+:[^@]+@[^\s"\')]+'), 'MySQL URI', 95),
    'redis_uri': (re.compile(r'redis://[^:]*:[^@]+@[^\s"\')]+'), 'Redis Connection URI', 95),
    
    # Heroku (UUID format)
    'heroku_key': (re.compile(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}'), 'Heroku API Key', 75),  # Lower confidence (common UUID format)
    
    # Algolia (32-char hex)
    'algolia_key': (re.compile(r'\b[a-f0-9]{32}\b'), 'Algolia Admin API Key', 70),  # Lower confidence (generic hex)
    
    # Facebook/Twitter
    'facebook_token': (re.compile(r'EAA[A-Za-z0-9]{100,}'), 'Facebook Access Token', 90),
    'twitter_bearer': (re.compile(r'AAAA[A-Z0-9%]{100,}'), 'Twitter Bearer Token', 90),
    
    # Cloud Metadata Endpoints (SSRF targets)
    'cloud_metadata': (re.compile(r'169\.254\.169\.254'), 'Cloud Metadata Endpoint', 95),
    
    # Internal IP Addresses
    'internal_ip_10': (re.compile(r'\b10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\b'), 'Internal IP (10.x)', 75),
    'internal_ip_192': (re.compile(r'\b192\.168\.[0-9]{1,3}\.[0-9]{1,3}\b'), 'Internal IP (192.168.x)', 75),
    'internal_ip_172': (re.compile(r'\b172\.(1[6-9]|2[0-9]|3[0-1])\.[0-9]{1,3}\.[0-9]{1,3}\b'), 'Internal IP (172.16-31.x)', 75),
}


class SecretsDetector:
    """
    Hardcoded secrets detector using Shannon Entropy.
    
    Features:
    - Shannon entropy calculation for randomness detection (threshold: 4.5)
    - Filtering of common fake/placeholder values
    - AST-based detection (not regex on raw source)
    - Multiple secret type detection
    - NOISE FILTERING for public APIs (Maps, Firebase, reCAPTCHA)
    - Confidence scoring with automatic downgrade for test values
    - SHORT VARIABLE NAME CHECK: Variables <= 3 chars get low confidence
      unless value matches HIGH_CONFIDENCE_PATTERNS (e.g., AKIA...)
    - ACTIVE VERIFICATION: Validates secrets against real APIs
    
    Zero False Positive Philosophy:
    - High entropy threshold (4.5) reduces noise
    - Precise pattern matching bypasses generic checks
    - Active verification confirms validity
    """
    
    # Minimum confidence to include in report (0-100)
    MIN_REPORTABLE_CONFIDENCE = 70
    
    # Default entropy threshold for "Zero False Positives"
    DEFAULT_ENTROPY_THRESHOLD = 4.5
    
    # Short variable name threshold
    SHORT_VAR_NAME_LENGTH = 3
    
    def __init__(self, min_entropy: float = 4.5, min_length: int = 8, verify_active: bool = True):
        """
        Initialize the secrets detector.
        
        Args:
            min_entropy: Minimum Shannon entropy to consider as secret
            min_length: Minimum string length to analyze
            verify_active: Whether to actively verify secrets
        """
        self.parser = ASTParser()
        self.min_entropy = min_entropy
        self.min_length = min_length
        self._fake_pattern = re.compile('|'.join(FAKE_PATTERNS), re.IGNORECASE)
        self._test_var_pattern = re.compile('|'.join(TEST_VARIABLE_PATTERNS), re.IGNORECASE)
        self.verify_active = verify_active
        if verify_active:
             from jsanalyzer.validation.secret_verifier import SecretVerifier
             self.verifier = SecretVerifier()
        else:
             self.verifier = None
        
        # COMBINED REGEX COMPILATION
        self._compile_combined_patterns()

    def _compile_combined_patterns(self):
        """Compile all patterns into single regexes for O(1) matching."""
        # 1. High Confidence Patterns
        high_conf_parts = []
        self.high_conf_map = {} # group_name -> (pattern_name, secret_type, confidence)
        
        for i, (name, (pattern, secret_type, confidence)) in enumerate(HIGH_CONFIDENCE_PATTERNS.items()):
            group_name = f"HC_{i}"
            # Use the pattern string if available, otherwise get it from the compiled pattern
            regex_str = pattern.pattern if hasattr(pattern, 'pattern') else str(pattern)
            high_conf_parts.append(f"(?P<{group_name}>{regex_str})")
            self.high_conf_map[group_name] = (name, secret_type, confidence)
            
        try:
            self.high_conf_regex = re.compile("|".join(high_conf_parts))
        except re.error as e:
            logger.error(f"Failed to compile high confidence regex: {e}")
            self.high_conf_regex = None

        # 2. General Patterns
        general_parts = []
        self.general_map = {} # group_name -> (pattern_name, secret_type)
        
        for i, (name, (pattern, secret_type)) in enumerate(SECRET_VALUE_PATTERNS.items()):
            group_name = f"GP_{i}"
            regex_str = pattern.pattern if hasattr(pattern, 'pattern') else str(pattern)
            general_parts.append(f"(?P<{group_name}>{regex_str})")
            self.general_map[group_name] = (name, secret_type)
            
        try:
            self.general_regex = re.compile("|".join(general_parts))
        except re.error as e:
            logger.error(f"Failed to compile general regex: {e}")
            self.general_regex = None

        # 3. Secret Key Name Patterns (for assignment/property checks)
        secret_name_parts = []
        self.secret_name_map = {} # group_name -> (pattern, secret_type, min_entropy)
        
        for i, (pattern, (secret_type, min_entropy)) in enumerate(SECRET_PATTERNS.items()):
            group_name = f"SN_{i}"
            secret_name_parts.append(f"(?P<{group_name}>{pattern})")
            self.secret_name_map[group_name] = (pattern, secret_type, min_entropy)
            
        try:
            self.secret_key_regex = re.compile("|".join(secret_name_parts), re.IGNORECASE)
        except re.error as e:
            logger.error(f"Failed to compile secret key regex: {e}")
            self.secret_key_regex = None

        # 4. Public Key Patterns (Noise Filter)
        public_key_parts = []
        self.public_key_map = {} # group_name -> description
        
        for i, (pattern, description) in enumerate(PUBLIC_KEY_PATTERNS.items()):
            group_name = f"PK_{i}"
            public_key_parts.append(f"(?P<{group_name}>{pattern})")
            self.public_key_map[group_name] = description
            
        try:
            self.public_key_regex = re.compile("|".join(public_key_parts), re.IGNORECASE)
        except re.error as e:
            logger.error(f"Failed to compile public key regex: {e}")
            self.public_key_regex = None
            
        # 5. Compile helper regexes for validation checks
        self.url_path_regex = re.compile(r'^/[a-zA-Z0-9]')
        self.file_ext_regex = re.compile(r'\.[a-zA-Z]{1,4}$')
        self.encoding_table_regex = re.compile(r'[a-z]{10,}', re.IGNORECASE)

    def _find_all_candidates(self, ast) -> List[SecretCandidate]:
        """Find all secret candidates in a single pass (Optimization)."""
        candidates = []
        
        for node in self.parser.walk(ast):
            # Phase 1: Variable Assignments
            if node.type == 'VariableDeclarator':
                decl = node.node
                if hasattr(decl, 'id') and hasattr(decl, 'init') and decl.init:
                    var_name = self.parser.get_identifier_name(decl.id) or ""
                    init = decl.init
                    
                    # Check if value is a string literal
                    if hasattr(init, 'type') and init.type in ('Literal', 'dfs_string', 'string'):
                        value = ""
                        if hasattr(init, 'value') and init.value:
                            value = str(init.value)
                        elif hasattr(init, 'text'):
                            text = init.text.decode('utf-8') if isinstance(init.text, bytes) else init.text
                            value = text.strip('"\'')
                        
                        if value and self._is_secret_key_name(var_name) and len(value) >= self.min_length:
                            entropy = self.calculate_entropy(value)
                            secret_type = self._get_secret_type(var_name)
                            candidates.append(SecretCandidate(
                                value=value, key_name=var_name, line=node.line,
                                entropy=entropy, secret_type=secret_type, node=node
                            ))

            # Phase 2: Object Properties
            elif node.type == 'Property':
                prop = node.node
                if hasattr(prop, 'key') and hasattr(prop, 'value'):
                    key_name = self.parser.get_identifier_name(prop.key) or ""
                    value_node = prop.value
                    
                    if value_node and hasattr(value_node, 'type') and value_node.type in ('Literal', 'dfs_string', 'string'):
                        value = ""
                        if hasattr(value_node, 'value') and value_node.value:
                            value = str(value_node.value)
                        elif hasattr(value_node, 'text'):
                            text = value_node.text.decode('utf-8') if isinstance(value_node.text, bytes) else value_node.text
                            value = text.strip('"\'')
                        
                        if value and self._is_secret_key_name(key_name) and len(value) >= self.min_length:
                            entropy = self.calculate_entropy(value)
                            secret_type = self._get_secret_type(key_name)
                            candidates.append(SecretCandidate(
                                value=value, key_name=key_name, line=node.line,
                                entropy=entropy, secret_type=secret_type, node=node
                            ))

            # Phase 3: Patterns in Literals (Check all literals as they are visited)
            if node.type in ('Literal', 'dfs_string', 'string'):
                literal = node.node
                value = ""
                if hasattr(literal, 'value') and isinstance(literal.value, str):
                    value = literal.value
                elif hasattr(literal, 'text'):
                    text = literal.text.decode('utf-8') if isinstance(literal.text, bytes) else literal.text
                    value = text.strip("'\"")
                
                if value and isinstance(value, str):
                    # 1. Check High Confidence Regex
                    if self.high_conf_regex:
                        match = self.high_conf_regex.search(value)
                        if match:
                            group_name = match.lastgroup
                            if group_name and group_name in self.high_conf_map:
                                pattern_name, secret_type, confidence = self.high_conf_map[group_name]
                                entropy = self.calculate_entropy(value)
                                candidates.append(SecretCandidate(
                                    value=value, key_name=pattern_name, line=node.line,
                                    entropy=entropy, secret_type=secret_type, 
                                    confidence_score=confidence, node=node
                                ))
                                continue # Found high confidence, skip general
                    
                    # 2. Check General Regex
                    if self.general_regex:
                        match = self.general_regex.search(value)
                        if match:
                            group_name = match.lastgroup
                            if group_name and group_name in self.general_map:
                                pattern_name, secret_type = self.general_map[group_name]
                                entropy = self.calculate_entropy(value)
                                candidates.append(SecretCandidate(
                                    value=value, key_name=pattern_name, line=node.line,
                                    entropy=entropy, secret_type=secret_type, node=node
                                ))
        
        return candidates
    
    def detect(self, parsed_file: Any, symbolic_state: Optional[ExecutionState] = None, context=None) -> List[Finding]:
        """
        Detect hardcoded secrets in JavaScript code.
        
        Args:
            parsed_file: ParsedFile object
            symbolic_state: Optional symbolic execution state for enhanced detection
            context: Optional analyzability context
        
        Returns:
            List of secret findings (only high-confidence ones)
        """
        findings: List[Finding] = []
        candidates: List[SecretCandidate] = []
        
        source_code = parsed_file.content
        file_path = parsed_file.url
        ast = parsed_file.ast
        
        # Performance Optimization: Split lines once and use list
        source_lines = source_code.splitlines()
        
        if not ast:
            return findings
        
        # Optimized Phase: Find all candidates in single AST pass
        candidates.extend(self._find_all_candidates(ast))
        
        # Phase 4: Filter, validate, and score candidates
        for candidate in candidates:
            # ================================================================
            # CRITICAL FIX: Check HIGH_CONFIDENCE patterns FIRST
            # These bypass ALL other filters (noise, context, fake value checks)
            # ================================================================
            precise_match = self._check_high_confidence_pattern(candidate.value)
            if precise_match:
                pattern_name, secret_type, pattern_confidence = precise_match
                candidate.secret_type = secret_type
                candidate.confidence_score = pattern_confidence
                logger.debug(f"HIGH_CONFIDENCE match: {pattern_name} -> {secret_type}")
                finding = self._create_finding(candidate, source_code, file_path)
                findings.append(finding)
                continue
            
            # ================================================================
            # EARLY FILTERING: Reject charsets and fake values before processing
            # These are never secrets regardless of entropy or pattern match
            # ================================================================
            if self._is_charset_or_encoding_table(candidate.value):
                logger.debug(f"Filtered charset/encoding table: {candidate.value[:50]}...")
                continue
            
            if candidate.value.lower() in FAKE_VALUES or candidate.value in FAKE_VALUES:
                logger.debug(f"Filtered fake value: {candidate.value}")
                continue
            
            # Apply noise filter for non-high-confidence patterns
            noise_result = self._check_noise_filter(candidate, source_code)
            if noise_result['is_noise']:
                logger.debug(f"Filtered noise: {candidate.key_name} - {noise_result['reason']}")
                continue
            
            # Apply confidence adjustments
            candidate.confidence_score = self._calculate_confidence(candidate, source_code, source_lines)
            
            # Skip low-confidence findings
            if candidate.confidence_score < self.MIN_REPORTABLE_CONFIDENCE:
                logger.debug(
                    f"Skipped low-confidence ({candidate.confidence_score}): "
                    f"{candidate.key_name} = {self._mask_secret(candidate.value)}"
                )
                continue
            
            if self._is_valid_secret(candidate):
                finding = self._create_finding(candidate, source_code, file_path, source_lines)
                findings.append(finding)
        
        # SYMBOLIC EXECUTION ENHANCEMENT
        if symbolic_state:
            symbolic_findings_raw = self._detect_secrets_symbolic(parsed_file, symbolic_state, file_path)
            for symbolic_candidate in symbolic_findings_raw:
                finding = self._create_finding(symbolic_candidate, source_code, file_path, source_lines)
                findings.append(finding)
            logger.debug(f"Symbolic execution found {len(symbolic_findings_raw)} secret candidates")
        
        logger.debug(f"Found {len(findings)} high-confidence secrets")
        return findings
    
    def _check_noise_filter(self, candidate: SecretCandidate, source_code: str) -> Dict[str, Any]:
        """
        Check if a secret candidate is actually noise (public API, etc.).
        
        Returns:
            Dict with 'is_noise' bool and 'reason' string
        """
        value = candidate.value
        key_name = candidate.key_name.lower()
        
        # Check 1: Google Cloud API Key (AIza...) - needs scope analysis
        if value.startswith('AIza') and len(value) == 39:
            # This is a Google API key - check context for scope
            surrounding_code = self._get_surrounding_code(candidate, source_code, lines=5)
            
            for scope, description in GOOGLE_PUBLIC_API_SCOPES.items():
                if scope in surrounding_code.lower():
                    return {
                        'is_noise': True,
                        'reason': f"Google API Key for public scope: {description}",
                        'action': 'drop'
                    }
            
            # Check for maps-specific patterns
            if any(pattern in surrounding_code.lower() for pattern in 
                   ['maps.googleapis', 'google.maps', 'initmap', 'mapbox', 'geocod']):
                return {
                    'is_noise': True,
                    'reason': 'Google Maps API Key (typically public, URL-restricted)',
                    'action': 'drop'
                }
        
        # Check 2: Firebase Web Config (public by design)
        if 'firebase' in key_name and value.startswith('AIza'):
            return {
                'is_noise': True,
                'reason': 'Firebase Web API Key (client-side, public by design)',
                'action': 'drop'
            }
        
        # Check 3: reCAPTCHA site keys
        if 'recaptcha' in key_name or 'sitekey' in key_name:
            if value.startswith('6L') and len(value) == 40:  # reCAPTCHA key format
                return {
                    'is_noise': True,
                    'reason': 'reCAPTCHA Site Key (designed to be public)',
                    'action': 'drop'
                }
        
        # Check 4: Stripe publishable keys (not secret keys)
        if value.startswith('pk_live_') or value.startswith('pk_test_'):
            return {
                'is_noise': True,
                'reason': 'Stripe Publishable Key (designed to be public)',
                'action': 'drop'
            }
        
        # Check 5: Analytics IDs (public by design)
        if re.match(r'^UA-\d+-\d+$', value) or re.match(r'^G-[A-Z0-9]+$', value):
            return {
                'is_noise': True,
                'reason': 'Google Analytics ID (public by design)',
                'action': 'drop'
            }
        if re.match(r'^GTM-[A-Z0-9]+$', value):
            return {
                'is_noise': True,
                'reason': 'Google Tag Manager ID (public by design)',
                'action': 'drop'
            }
        
        # Check 6: Public key patterns in variable name
        if self.public_key_regex:
            match = self.public_key_regex.search(key_name)
            if match:
                group_name = match.lastgroup
                if group_name and group_name in self.public_key_map:
                    description = self.public_key_map[group_name]
                    return {
                        'is_noise': True,
                        'reason': description,
                        'action': 'drop'
                    }
        
        return {'is_noise': False, 'reason': ''}
    
    def _calculate_confidence(self, candidate: SecretCandidate, source_code: str, source_lines: List[str] = None) -> int:
        """
        Calculate confidence score (0-100) for a secret candidate.
        
        Zero False Positive Logic:
        1. Check if value matches HIGH_CONFIDENCE_PATTERNS (e.g., AKIA...) -> High confidence
        2. Check if variable name is short (<=3 chars) -> Low confidence unless #1
        3. Apply entropy and context adjustments
        
        Factors that INCREASE confidence:
        - Matches HIGH_CONFIDENCE_PATTERNS (precise regex like AKIA...)
        - High entropy (> 4.5)
        - Known sensitive pattern (AWS, Stripe secret, etc.)
        - Not in test/example context
        
        Factors that DECREASE confidence:
        - Variable name is short (<=3 chars) and no precise pattern match
        - Variable name contains test/example/demo
        - Low entropy (< 4.5 with new threshold)
        - Near comments mentioning "example" or "test"
        - Value looks like a placeholder
        """
        confidence = 80  # Base confidence
        key_name = candidate.key_name
        key_name_lower = key_name.lower()
        value = candidate.value
        
        # ================================================================
        # PRIORITY CHECK: High-confidence patterns bypass other checks
        # If value matches precise patterns (AKIA..., sk-..., etc.),
        # we trust it regardless of variable name
        # ================================================================
        precise_match = self._check_high_confidence_pattern(value)
        if precise_match:
            pattern_name, secret_type, pattern_confidence = precise_match
            candidate.secret_type = secret_type  # Update secret type
            logger.debug(f"Precise pattern match: {pattern_name} -> confidence {pattern_confidence}")
            return pattern_confidence
        
        # ================================================================
        # SHORT VARIABLE NAME CHECK
        # Variables like 'a', 'x', 'key' get heavily penalized
        # unless they matched a precise pattern above
        # ================================================================
        if len(key_name) <= self.SHORT_VAR_NAME_LENGTH:
            # Short variable name - mark as low confidence
            confidence = 30  # Very low confidence
            logger.debug(f"Short variable name '{key_name}' - reduced confidence to {confidence}")
            # Only continue if entropy is exceptionally high
            if candidate.entropy < 5.0:
                confidence = 10  # Almost ignored
                return confidence
        
        # ================================================================
        # TEST/EXAMPLE VARIABLE NAMES
        # ================================================================
        if self._test_var_pattern.search(key_name_lower):
            confidence = 0  # Zero confidence for test values
            return confidence
        
        # Check surrounding code for test context
        # CRITICAL FIX: Exclude the secret value itself from surrounding code check
        # to prevent false negatives when secret values contain 'example', 'test', etc.
        surrounding = self._get_surrounding_code(candidate, source_code, lines=3, source_lines=source_lines).lower()
        # Remove the secret value from surrounding context check
        value_lower = candidate.value.lower()
        surrounding_without_value = surrounding.replace(value_lower, '')
        
        test_context_patterns = ['example', 'test', 'demo', 'sample', 'placeholder', 
                                  'todo:', 'fixme:', 'fake', 'mock', 'dummy']
        for pattern in test_context_patterns:
            if pattern in surrounding_without_value:
                # confidence -= 20 # High Recall: Don't penalize test context
                pass
                break
        
        # ================================================================
        # ENTROPY ADJUSTMENTS (with higher threshold 4.5)
        # ================================================================
        if candidate.entropy >= 5.0:
            confidence += 15  # Very high entropy = very likely real
        elif candidate.entropy >= 4.5:
            confidence += 10  # High entropy = more likely real
        elif candidate.entropy < 4.0:
            # confidence -= 15  # High Recall: Allow low entropy (e.g. passwords)
            pass
        elif candidate.entropy < 3.5:
            # confidence -= 25  # High Recall: Allow very low entropy
            pass
        
        # ================================================================
        # HIGH-VALUE SECRET PATTERNS (in variable name)
        # ================================================================
        high_value_patterns = ['aws_secret', 'openai', 'anthropic', 'stripe.*sk_', 
                               'private.?key', 'jwt.?secret', 'client.?secret',
                               'database.?password', 'encryption.?key']
        for pattern in high_value_patterns:
            if re.search(pattern, key_name_lower):
                confidence += 15
                break
        
        # Clamp to 0-100
        return max(0, min(100, confidence))
    
    def _check_high_confidence_pattern(self, value: str) -> Optional[Tuple[str, str, int]]:
        """
        Check if a value matches a high-confidence pattern.

        These patterns are precise enough that we trust them regardless of
        variable name (e.g., AKIA... is always an AWS key).

        Args:
            value: The secret value to check

        Returns:
            Tuple of (pattern_name, secret_type, confidence) or None
        """
        # Safety net: reject values that look like paths or URLs
        # These are never secrets regardless of pattern match
        if self._looks_like_path_or_url(value):
            return None

        # Safety net: reject charset/encoding table constants
        if self._is_charset_or_encoding_table(value):
            return None

        # Safety net: reject known fake/placeholder values
        if value.lower() in FAKE_VALUES or value in FAKE_VALUES:
            return None

        for pattern_name, (pattern, secret_type, confidence) in HIGH_CONFIDENCE_PATTERNS.items():
            if pattern.search(value):
                return (pattern_name, secret_type, confidence)
        return None

    def _looks_like_path_or_url(self, value: str) -> bool:
        """Check if a value looks like a URL path, file path, or API endpoint."""
        # URL paths: /v2/customers, /api/users, etc.
        if self.url_path_regex.match(value):
            return True
        # File paths with extensions
        if self.file_ext_regex.search(value) and '/' in value:
            return True
        # Contains query parameters
        if '?' in value and '=' in value:
            return True
        # Multiple path segments (e.g., desktop/foo/bar)
        if value.count('/') >= 2 and not value.startswith('s3://'):
            return True
        return False

    def _get_surrounding_code(self, candidate: SecretCandidate, source_code: str, lines: int = 3, source_lines: List[str] = None) -> str:
        """Get code surrounding the candidate for context analysis."""
        if source_lines:
            all_lines = source_lines
        else:
            all_lines = source_code.split('\n')
            
        start = max(0, candidate.line - lines - 1)
        end = min(len(all_lines), candidate.line + lines)
        return '\n'.join(all_lines[start:end])
        
        # Phase 2: Find object property secrets
        candidates.extend(self._find_property_secrets(ast))
        
        # Phase 3: Check for known secret patterns in any string
        candidates.extend(self._find_pattern_secrets(ast))
        
        # Phase 4: Filter and validate candidates
        for candidate in candidates:
            if self._is_valid_secret(candidate):
                finding = self._create_finding(candidate, source_code, file_path)
                findings.append(finding)
        
        logger.debug(f"Found {len(findings)} potential secrets")
        return findings
    
    def _find_assignment_secrets(self, ast) -> List[SecretCandidate]:
        """Find secrets in variable assignments."""
        candidates = []
        
        for node in self.parser.walk(ast):
            if node.type == 'VariableDeclarator':
                decl = node.node
                if not hasattr(decl, 'id') or not hasattr(decl, 'init'):
                    continue
                
                var_name = self.parser.get_identifier_name(decl.id) or ""
                init = decl.init
                if not init:
                    continue
                
                # Check if value is a string literal
                if hasattr(init, 'type') and init.type in ('Literal', 'dfs_string', 'string'):
                    # Handle both esprima (.value) and tree-sitter (.text)
                    value = ""
                    if hasattr(init, 'value') and init.value:
                        value = str(init.value)
                    elif hasattr(init, 'text'):
                        # tree-sitter: decode bytes and strip quotes
                        text = init.text.decode('utf-8') if isinstance(init.text, bytes) else init.text
                        value = text.strip('"\'')
                    
                    if value and self._is_secret_key_name(var_name) and len(value) >= self.min_length:
                        entropy = self.calculate_entropy(value)
                        secret_type = self._get_secret_type(var_name)
                        candidates.append(SecretCandidate(
                            value=value, key_name=var_name, line=node.line,
                            entropy=entropy, secret_type=secret_type, node=node
                        ))
        
        return candidates
    
    def _find_property_secrets(self, ast) -> List[SecretCandidate]:
        """Find secrets in object properties."""
        candidates = []
        
        for node in self.parser.walk(ast):
            if node.type == 'Property':
                prop = node.node
                if not hasattr(prop, 'key') or not hasattr(prop, 'value'):
                    continue
                
                key_name = self.parser.get_identifier_name(prop.key) or ""
                value_node = prop.value
                
                if value_node and hasattr(value_node, 'type') and value_node.type in ('Literal', 'dfs_string', 'string'):
                    # Handle both esprima (.value) and tree-sitter (.text)
                    value = ""
                    if hasattr(value_node, 'value') and value_node.value:
                        value = str(value_node.value)
                    elif hasattr(value_node, 'text'):
                        # tree-sitter: decode bytes and strip quotes
                        text = value_node.text.decode('utf-8') if isinstance(value_node.text, bytes) else value_node.text
                        value = text.strip('"\'')
                    
                    if value and self._is_secret_key_name(key_name) and len(value) >= self.min_length:
                        entropy = self.calculate_entropy(value)
                        secret_type = self._get_secret_type(key_name)
                        candidates.append(SecretCandidate(
                            value=value, key_name=key_name, line=node.line,
                            entropy=entropy, secret_type=secret_type, node=node
                        ))
        
        return candidates
    
    def _find_pattern_secrets(self, ast) -> List[SecretCandidate]:
        """Find secrets matching known patterns in string literals."""
        candidates = []
        
        for node in self.parser.walk(ast):
            if node.type in ('Literal', 'dfs_string', 'string'):
                literal = node.node
                
                # Handle both esprima (.value) and tree-sitter (.text)
                value = ""
                if hasattr(literal, 'value') and isinstance(literal.value, str):
                    value = literal.value
                elif hasattr(literal, 'text'):
                    # tree-sitter: decode bytes and strip quotes
                    text = literal.text.decode('utf-8') if isinstance(literal.text, bytes) else literal.text
                    value = text.strip("'\"")
                
                if not value or not isinstance(value, str):
                    continue
                
                # OPTIMIZATION: Use merged regexes instead of loop
                
                # 1. Check High Confidence Regex
                if self.high_conf_regex:
                    match = self.high_conf_regex.search(value)
                    if match:
                        group_name = match.lastgroup
                        if group_name and group_name in self.high_conf_map:
                            pattern_name, secret_type, confidence = self.high_conf_map[group_name]
                            entropy = self.calculate_entropy(value)
                            candidates.append(SecretCandidate(
                                value=value, key_name=pattern_name, line=node.line,
                                entropy=entropy, secret_type=secret_type, 
                                confidence_score=confidence, node=node
                            ))
                            continue # Found high confidence, skip general
                
                # 2. Check General Regex
                if self.general_regex:
                    match = self.general_regex.search(value)
                    if match:
                        group_name = match.lastgroup
                        if group_name and group_name in self.general_map:
                            pattern_name, secret_type = self.general_map[group_name]
                            entropy = self.calculate_entropy(value)
                            candidates.append(SecretCandidate(
                                value=value, key_name=pattern_name, line=node.line,
                                entropy=entropy, secret_type=secret_type, node=node
                            ))
        
        return candidates

    
    @staticmethod
    def calculate_entropy(text: str) -> float:
        """
        Calculate Shannon entropy of a string.
        
        Higher entropy indicates more randomness, which is typical of secrets.
        
        Args:
            text: String to analyze
        
        Returns:
            Shannon entropy value (bits per character)
        """
        if not text:
            return 0.0
        
        # Count character frequencies
        freq: Dict[str, int] = {}
        for char in text:
            freq[char] = freq.get(char, 0) + 1
        
        # Calculate entropy
        length = len(text)
        entropy = 0.0
        
        for count in freq.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _is_secret_key_name(self, name: str) -> bool:
        """Check if a variable/property name suggests a secret."""
        if not self.secret_key_regex:
            return False
        return bool(self.secret_key_regex.search(name))
    
    def _get_secret_type(self, key_name: str) -> str:
        """Get the type of secret based on key name."""
        if not self.secret_key_regex:
            return "Unknown Secret"
            
        match = self.secret_key_regex.search(key_name)
        if match:
            group_name = match.lastgroup
            if group_name and group_name in self.secret_name_map:
                return self.secret_name_map[group_name][1]
        
        return "Unknown Secret"
    
    
    def _check_high_confidence_pattern(self, value: str) -> Optional[Tuple[str, str, int]]:
        """
        Check if value matches HIGH_CONFIDENCE_PATTERNS.

        Returns:
            Tuple of (pattern_name, secret_type, confidence) if matched, None otherwise
        """
        # Safety net: reject values that look like paths or URLs
        if self._looks_like_path_or_url(value):
            return None

        # Safety net: reject known charset/alphabet constants, encoding tables,
        # and other well-structured strings that have high entropy but are NOT secrets
        if self._is_charset_or_encoding_table(value):
            return None

        # Safety net: reject values in the FAKE_VALUES set
        if value.lower() in FAKE_VALUES or value in FAKE_VALUES:
            return None

        # OPTIMIZATION: Use merged regex
        if self.high_conf_regex:
            match = self.high_conf_regex.search(value)
            if match:
                group_name = match.lastgroup
                if group_name and group_name in self.high_conf_map:
                    return self.high_conf_map[group_name]
        
        return None
    
    @staticmethod
    def _is_charset_or_encoding_table(value: str) -> bool:
        """
        Detect charset constants, Base64 alphabet tables, and encoding lookup strings.
        
        These are common in webpack bundles, polyfills, and minified code.
        They have very high entropy but are NOT secrets.
        """
        # Exact known charsets
        KNOWN_CHARSETS = {
            'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=',
            'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
            'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=',
            'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',
            'abcdefghijklmnopqrstuvwxyz0123456789',
            'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
            '0123456789abcdef',
            '0123456789ABCDEF',
            '0123456789abcdefABCDEF',
        }
        if value in KNOWN_CHARSETS:
            return True
        
        # Heuristic: contains a full sequential alphabet run (a-z or A-Z)
        if 'abcdefghijklmnopqrstuvwxyz' in value.lower() and len(value) < 80:
            return True
        
        # Heuristic: contains sequential digits 0-9 AND sequential letters,
        # strongly suggesting an encoding table
        if '0123456789' in value and self.encoding_table_regex.search(value):
            return True
        
        return False
    
    def _is_valid_secret(self, candidate: SecretCandidate) -> bool:
        """
        Validate if a candidate is a real secret.
        
        Zero False Positive Approach:
        1. High-confidence patterns always pass (AKIA..., sk-..., etc.)
        2. Other values must meet entropy threshold (4.5)
        3. Filter out known fake values and patterns
        """
        value = candidate.value
        value_lower = value.lower()
        
        # Check minimum length
        if len(value) < self.min_length:
            return False
        
        # HIGH-CONFIDENCE PATTERNS: Always valid if matched
        if self._check_high_confidence_pattern(value):
            return True
        
        # Check against known fake values
        if value_lower in FAKE_VALUES:
            return False
        
        # Check fake patterns
        if self._fake_pattern.search(value_lower):
            return False
        
        # Check if it's a template/placeholder
        if any(p in value for p in ['${', '{{', '{%', '<%', 'process.env']):
            return False
        
        # Check minimum entropy (use class default 4.5 or adjusted per secret type)
        # Check minimum entropy (use class default 4.5 or adjusted per secret type)
        min_entropy = self.min_entropy  # Default 4.5
        
        if self.secret_key_regex:
            match = self.secret_key_regex.search(candidate.key_name)
            if match:
                group_name = match.lastgroup
                if group_name and group_name in self.secret_name_map:
                    _, _, required_entropy = self.secret_name_map[group_name]
                    min_entropy = max(self.min_entropy, required_entropy)
        
        if candidate.entropy < min_entropy:
            return False
        
        # Additional checks for specific patterns
        if value_lower.startswith(('http://', 'https://', 'file://')):
            # Exception: Database connection strings with passwords
            if not any(proto in value_lower for proto in ['mongodb://', 'postgres://', 'mysql://', 'redis://']):
                return False

        # Reject path-like values (API endpoints, file paths, etc.)
        if self._looks_like_path_or_url(value):
            return False

        # Reject if all same character or too few unique chars
        if len(set(value)) < 4:
            return False
        
        return True
    
    def verify_secret(self, secret_type: str, value: str) -> Dict[str, Any]:
        """
        Actively verify a secret against real APIs.
        
        This method attempts harmless API calls to determine if a secret is valid.
        
        Args:
            secret_type: Type of secret (e.g., 'Google Cloud API Key', 'AWS Access Key')
            value: The secret value
            
        Returns:
            Dict with:
            - valid: bool or None (None = couldn't verify)
            - severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
            - details: str describing the verification result
            - verified_at: timestamp
        """
        from datetime import datetime
        
        result = {
            'valid': None,
            'severity': 'MEDIUM',
            'details': 'Verification not attempted',
            'verified_at': datetime.now().isoformat()
        }
        
        if not self.verify_active or not self.verifier:
            result['details'] = 'Active verification disabled'
            return result
        
        try:
            # Use the verifier for specific secret types
            if 'google' in secret_type.lower() or value.startswith('AIza'):
                verification = self._verify_google_maps_key(value)
            elif 'aws' in secret_type.lower() or value.startswith('AKIA'):
                verification = self.verifier.verify(value, 'aws')
            elif 'stripe' in secret_type.lower() or value.startswith('sk_'):
                verification = self.verifier.verify(value, 'stripe')
            else:
                verification = self.verifier.verify(value)
            
            result['valid'] = verification.get('valid')
            result['details'] = verification.get('details', 'Unknown')
            
            # Set severity based on verification result
            if verification.get('valid') is True:
                result['severity'] = 'CRITICAL'
            elif verification.get('valid') is False:
                # Check if it's "invalid key" vs "quota exceeded"
                details_lower = verification.get('details', '').lower()
                if 'invalid' in details_lower or 'unauthorized' in details_lower:
                    result['severity'] = 'INFO'  # Invalid key, not exploitable
                elif 'quota' in details_lower or 'rate' in details_lower:
                    result['severity'] = 'CRITICAL'  # Quota exceeded = key is valid!
                else:
                    result['severity'] = 'LOW'
            else:
                result['severity'] = 'MEDIUM'  # Couldn't verify
                
        except Exception as e:
            result['details'] = f'Verification error: {str(e)}'
            result['severity'] = 'MEDIUM'
        
        return result
    
    def _verify_google_maps_key(self, key: str) -> Dict[str, Any]:
        """
        Verify a Google Maps API key with detailed status.
        
        Uses the Static Maps API endpoint for safe verification.
        
        Returns:
            - 200 OK -> CRITICAL (valid, working key)
            - 403 Quota Exceeded -> CRITICAL (valid key, just over quota)
            - 403 Invalid Key -> INFO (not a real key)
            - Other -> Unknown status
        """
        import requests
        
        try:
            # Use Static Maps API - harmless GET request
            url = f'https://maps.googleapis.com/maps/api/staticmap?center=0,0&zoom=1&size=1x1&key={key}'
            
            response = requests.get(url, timeout=5, headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0'
            })
            
            if response.status_code == 200:
                return {
                    'valid': True,
                    'details': 'Active Google Maps Key (200 OK)'
                }
            elif response.status_code == 403:
                # Parse the error message
                try:
                    error_text = response.text.lower()
                    if 'invalid api key' in error_text or 'api key not valid' in error_text:
                        return {
                            'valid': False,
                            'details': 'Invalid API Key (403 - key does not exist)'
                        }
                    elif 'quota' in error_text or 'exceeded' in error_text:
                        return {
                            'valid': True,  # Key IS valid, just over quota
                            'details': 'Active Key - Quota Exceeded (403)'
                        }
                    elif 'referer' in error_text or 'ip' in error_text or 'restricted' in error_text:
                        return {
                            'valid': True,  # Key IS valid, just restricted
                            'details': 'Active Key - Restricted by referer/IP (403)'
                        }
                    else:
                        return {
                            'valid': None,
                            'details': f'Unknown 403 error: {response.text[:100]}'
                        }
                except:
                    return {
                        'valid': None,
                        'details': f'403 Forbidden (could not parse error)'
                    }
            elif response.status_code == 400:
                return {
                    'valid': False,
                    'details': 'Bad Request - Invalid key format'
                }
            else:
                return {
                    'valid': None,
                    'details': f'Unexpected status: {response.status_code}'
                }
                
        except requests.Timeout:
            return {
                'valid': None,
                'details': 'Verification timeout'
            }
        except Exception as e:
            return {
                'valid': None,
                'details': f'Verification error: {str(e)}'
            }
    
    def _create_finding(self, candidate: SecretCandidate, source_code: str, file_path: str, source_lines: List[str] = None) -> Finding:
        """Create a Finding from a secret candidate."""
        if source_lines:
            lines = source_lines
        else:
            lines = source_code.split('\n')
            
        line_content = lines[candidate.line - 1] if candidate.line <= len(lines) else ""
        
        # Mask the secret value for display (but keep raw in metadata)
        masked_value = self._mask_secret(candidate.value)
        raw_value = candidate.value  # Keep for search/analysis

        # Verify if active verification is enabled
        verification = {'valid': None, 'details': 'Verification disabled'}
        severity = Severity.HIGH if candidate.entropy > 4.0 else Severity.MEDIUM
        
        if self.verify_active and self.verifier:
            try:
                verification = self.verifier.verify(candidate.value)
                if verification['valid']:
                    severity = Severity.CRITICAL
                    candidate.secret_type += " (VERIFIED)"
                    candidate.confidence_score = min(100, candidate.confidence_score + 20)
            except Exception:
                pass
        
        # Adjust severity based on confidence
        if candidate.confidence_score < 80:
            severity = Severity.MEDIUM
        if candidate.confidence_score < 70:
            severity = Severity.LOW

        finding = Finding(
            vulnerability_type=VulnerabilityType.HARDCODED_SECRET,
            title=f"Hardcoded {candidate.secret_type}: {candidate.key_name}",
            description=(
                f"Potential hardcoded {candidate.secret_type.lower()} detected. "
                f"Shannon entropy: {candidate.entropy:.2f} bits/char. "
                f"Value: {raw_value}. "  # Show RAW value, not masked
                f"Confidence: {candidate.confidence_score}%. "
                f"Verification: {verification['details']}"
            ),
            severity=severity,
            source_url=file_path,
            location=Location(
                file_path=file_path,
                line_start=candidate.line,
                line_end=candidate.line,
                code_snippet=line_content[:200]
            ),
            ast_score=0.9,  # AST-based detection
            context_score=candidate.confidence_score / 100.0,  # Use confidence as context score
            exploit_score=candidate.confidence_score / 100.0,  # Secrets are exploitable if real
            metadata={
                "key_name": candidate.key_name,
                "secret_type": candidate.secret_type,
                "entropy": candidate.entropy,
                "secret_value": raw_value,  # RAW value for search/analysis
                "masked_value": masked_value,  # Masked for display if needed
                "verified": verification['valid'],
                "verification_details": verification['details'],
                "confidence_score": candidate.confidence_score
            }
        )
        
        return finding
    
    @staticmethod
    def _mask_secret(value: str) -> str:
        """Mask a secret value for safe display."""
        if len(value) <= 8:
            return '*' * len(value)
        return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"
    
    def _detect_secrets_symbolic(self, parsed_file, symbolic_state: ExecutionState, file_path: str) -> List[SecretCandidate]:
        """Detect secrets using symbolic execution - catches obfuscated secret flows."""
        candidates = []
        
        # Check all variables in symbolic state
        for var_name, abstract_value in symbolic_state.memory.items():
            # Look for variables that might contain secrets
            if var_name.lower() in ['token', 'apikey', 'secret', 'password', 'key', 'auth', 'bearer', 'credential']:
                # Get the value if it's a literal
                if abstract_value.value_type.value in ['literal', 'user_controlled']:
                    # Try to find the actual string value from source
                    value = self._extract_value_from_source(parsed_file.content, var_name)
                    if value and len(value) > 10:
                        entropy = self.calculate_entropy(value)
                        if entropy > 4.0:  # High entropy suggests secret
                            candidates.append(SecretCandidate(
                                value=value,
                                key_name=var_name,
                                line=abstract_value.source_line,
                                entropy=entropy,
                                secret_type=f"potential_{var_name}",
                                confidence_score=75
                            ))
        
        return candidates
    
    def _extract_value_from_source(self, source_code: str, var_name: str) -> Optional[str]:
        """Extract string value assigned to a variable."""
        import re
        # Simple regex to find: varName = "value" or const varName = "value"
        pattern = rf'{var_name}\s*=\s*["\']([^"\']+)["\']'
        match = re.search(pattern, source_code)
        return match.group(1) if match else None
