"""
JSAnalyzer Security Module.

Centralized security controls for production-grade safety:
- Path sanitization and jail enforcement
- SSRF protection with IP/URL validation
- Secret redaction for logging and reports
- Input validation for domains, URLs, and file paths

This module implements defense-in-depth to ensure the scanner
itself cannot be exploited by malicious targets.
"""

import re
import os
import html
import json
import hashlib
import ipaddress
import logging
import tempfile
from pathlib import Path
from typing import Optional, Set, List, Dict, Any, Tuple
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
from functools import wraps
from dataclasses import dataclass

logger = logging.getLogger(__name__)


# =============================================================================
# CONFIGURATION
# =============================================================================

@dataclass
class SecurityConfig:
    """Security configuration with sane defaults."""
    
    # Path security
    max_path_length: int = 255
    max_filename_length: int = 100
    
    # Network security
    max_file_size_mb: int = 50
    request_timeout_seconds: int = 30
    max_response_size_mb: int = 100
    
    # Content security
    max_findings_per_file: int = 1000
    max_ast_nodes: int = 500000
    max_file_lines: int = 100000
    
    # Redaction
    redact_secrets_in_logs: bool = True
    redact_secrets_in_reports: bool = False  # Reports show masked values


# Global config instance
SECURITY_CONFIG = SecurityConfig()


# =============================================================================
# PATH SECURITY
# =============================================================================

class PathSecurityError(Exception):
    """Raised when path security validation fails."""
    pass


class PathJail:
    """
    Enforces filesystem jail to prevent path traversal attacks.
    
    All file operations MUST go through this class to ensure
    files are only created within the allowed output directory.
    """
    
    def __init__(self, base_dir: Path):
        """Initialize with the base directory (jail root)."""
        self.base_dir = Path(base_dir).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)
    
    def safe_path(self, *parts: str) -> Path:
        """
        Construct a safe path within the jail.
        
        Args:
            *parts: Path components to join
            
        Returns:
            Safe absolute path within jail
            
        Raises:
            PathSecurityError: If path would escape jail
        """
        # Sanitize each part
        sanitized_parts = [self._sanitize_component(p) for p in parts]
        
        # Construct path
        candidate = self.base_dir.joinpath(*sanitized_parts)
        
        # Resolve to absolute and verify it's within jail
        resolved = candidate.resolve()
        
        if not self._is_within_jail(resolved):
            raise PathSecurityError(
                f"Path escape attempt blocked: {candidate} -> {resolved}"
            )
        
        return resolved
    
    def safe_write(self, content: str, *parts: str, encoding: str = 'utf-8') -> Path:
        """
        Safely write content to a file within the jail.
        
        Uses O_NOFOLLOW to prevent symlink attacks (TOCTOU protection).
        
        Args:
            content: Content to write
            *parts: Path components
            encoding: File encoding
            
        Returns:
            Path to written file
        """
        path = self.safe_path(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        # SECURITY: Use O_NOFOLLOW to prevent symlink attacks
        # This protects against TOCTOU race conditions where an attacker
        # creates a symlink after safe_path validation but before write
        try:
            # O_NOFOLLOW prevents following symlinks
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
            if hasattr(os, 'O_NOFOLLOW'):
                flags |= os.O_NOFOLLOW
            
            fd = os.open(str(path), flags, 0o644)
            try:
                with os.fdopen(fd, 'w', encoding=encoding) as f:
                    f.write(content)
            except Exception:
                os.close(fd)
                raise
        except OSError as e:
            # If O_NOFOLLOW fails because path is a symlink, this is an attack
            if e.errno == 40:  # ELOOP - too many symlinks
                raise PathSecurityError(f"Symlink attack detected: {path}")
            raise
        
        # Re-verify path didn't escape (belt and suspenders)
        if not self._is_within_jail(path.resolve()):
            path.unlink(missing_ok=True)
            raise PathSecurityError("Path escape detected during write")
        
        return path
    
    def safe_read(self, *parts: str, encoding: str = 'utf-8') -> str:
        """Safely read a file from within the jail."""
        path = self.safe_path(*parts)
        
        if not path.exists():
            raise FileNotFoundError(f"File not found: {path}")
        
        with open(path, 'r', encoding=encoding) as f:
            return f.read()
    
    def _sanitize_component(self, component: str) -> str:
        """Sanitize a single path component."""
        if not component:
            return "_empty_"
        
        # Remove path traversal attempts
        component = component.replace('..', '__')
        component = component.replace('\\', '_')
        component = component.replace('/', '_')
        
        # Remove null bytes
        component = component.replace('\x00', '')
        
        # Remove or replace invalid filename characters
        component = re.sub(r'[<>:"|?*]', '_', component)
        
        # Limit length
        if len(component) > SECURITY_CONFIG.max_filename_length:
            # Keep extension if present
            ext = ''
            if '.' in component:
                ext = component[component.rfind('.'):][:10]  # Max 10 char extension
            base = component[:SECURITY_CONFIG.max_filename_length - len(ext) - 8]
            # SECURITY: Use SHA256 instead of MD5 for collision resistance
            hash_suffix = hashlib.sha256(component.encode()).hexdigest()[:8]
            component = f"{base}_{hash_suffix}{ext}"
        
        return component
    
    def _is_within_jail(self, path: Path) -> bool:
        """Check if path is within the jail directory."""
        try:
            path.relative_to(self.base_dir)
            return True
        except ValueError:
            return False
    
    def get_temp_file(self, suffix: str = '.tmp') -> Path:
        """Create a secure temporary file within the jail."""
        fd, path = tempfile.mkstemp(suffix=suffix, dir=self.base_dir)
        os.close(fd)
        return Path(path)


def sanitize_domain(domain: str) -> str:
    """
    Sanitize domain name for safe use in filenames and commands.
    
    Args:
        domain: Raw domain input
        
    Returns:
        Sanitized domain string
        
    Raises:
        ValueError: If domain format is invalid
    """
    if not domain:
        raise ValueError("Empty domain")
    
    # Remove leading/trailing whitespace
    domain = domain.strip().lower()
    
    # Validate domain format (RFC 1035 compliant)
    # Allows: letters, numbers, hyphens, dots
    if not re.match(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$', domain):
        raise ValueError(f"Invalid domain format: {domain}")
    
    # Check for path traversal attempts
    if '..' in domain:
        raise ValueError(f"Path traversal in domain: {domain}")
    
    # Limit length
    if len(domain) > 253:
        raise ValueError(f"Domain too long: {len(domain)} chars")
    
    return domain


def sanitize_url_for_filename(url: str) -> str:
    """
    Convert URL to safe filename.
    
    Args:
        url: URL to convert
        
    Returns:
        Safe filename string
    """
    # Remove scheme
    url = re.sub(r'^https?://', '', url)
    
    # Replace unsafe characters
    safe = re.sub(r'[^a-zA-Z0-9._-]', '_', url)
    
    # Remove consecutive underscores
    safe = re.sub(r'_+', '_', safe)
    
    # Limit length and add hash for uniqueness
    if len(safe) > 80:
        # SECURITY: Use SHA256 instead of MD5 for collision resistance
        hash_suffix = hashlib.sha256(url.encode()).hexdigest()[:8]
        safe = f"{safe[:70]}_{hash_suffix}"
    
    return safe


# =============================================================================
# NETWORK SECURITY (SSRF Protection)
# =============================================================================

class SSRFProtectionError(Exception):
    """Raised when SSRF protection blocks a request."""
    pass


# Blocked IP ranges (private, loopback, link-local, metadata)
BLOCKED_IP_RANGES = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),  # Link-local
    ipaddress.ip_network('100.64.0.0/10'),   # Carrier-grade NAT
    ipaddress.ip_network('::1/128'),         # IPv6 loopback
    ipaddress.ip_network('fc00::/7'),        # IPv6 private
    ipaddress.ip_network('fe80::/10'),       # IPv6 link-local
]

# Blocked hostnames (cloud metadata endpoints)
BLOCKED_HOSTNAMES = {
    '169.254.169.254',           # AWS/GCP/Azure metadata
    'metadata.google.internal',   # GCP metadata
    'metadata.goog',              # GCP metadata alt
    '100.100.100.200',           # Alibaba metadata
    'fd00:ec2::254',             # AWS IPv6 metadata
    'localhost',
    '0.0.0.0',
}

# Blocked URL schemes
BLOCKED_SCHEMES = {'file', 'ftp', 'gopher', 'data', 'javascript', 'vbscript'}

# Allowed schemes for external requests
ALLOWED_SCHEMES = {'http', 'https'}


def validate_url_for_request(url: str, allow_private: bool = False) -> str:
    """
    Validate URL is safe for making HTTP requests (SSRF protection).
    
    Args:
        url: URL to validate
        allow_private: Allow private IP ranges (for internal tools only)
        
    Returns:
        Validated URL
        
    Raises:
        SSRFProtectionError: If URL fails validation
    """
    try:
        parsed = urlparse(url)
    except Exception as e:
        raise SSRFProtectionError(f"Invalid URL: {url}") from e
    
    # Check scheme
    scheme = parsed.scheme.lower()
    if scheme in BLOCKED_SCHEMES:
        raise SSRFProtectionError(f"Blocked URL scheme: {scheme}")
    
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFProtectionError(f"Unsupported URL scheme: {scheme}")
    
    # Check hostname
    hostname = parsed.hostname
    if not hostname:
        raise SSRFProtectionError(f"Missing hostname in URL: {url}")
    
    hostname_lower = hostname.lower()
    
    # Check blocked hostnames
    if hostname_lower in BLOCKED_HOSTNAMES:
        raise SSRFProtectionError(f"Blocked hostname: {hostname}")
    
    # Check if hostname is an IP address
    try:
        ip = ipaddress.ip_address(hostname)
        
        if not allow_private:
            # Check against blocked ranges
            for network in BLOCKED_IP_RANGES:
                if ip in network:
                    raise SSRFProtectionError(f"Private/internal IP blocked: {hostname}")
            
            # Also check general properties
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise SSRFProtectionError(f"Non-public IP blocked: {hostname}")
    
    except ValueError:
        # Not an IP address, that's fine
        pass
    
    # Check for DNS rebinding patterns
    if _looks_like_dns_rebinding(hostname_lower):
        raise SSRFProtectionError(f"Suspicious hostname pattern: {hostname}")
    
    # SECURITY: Perform actual DNS resolution to catch rebinding attacks
    _validate_dns_resolution(hostname, allow_private)
    
    return url


def _looks_like_dns_rebinding(hostname: str) -> bool:
    """Detect potential DNS rebinding hostnames."""
    suspicious_patterns = [
        r'127\.',
        r'192\.168\.',
        r'10\.',
        r'172\.(1[6-9]|2[0-9]|3[01])\.',
        r'localhost',
        r'internal',
        r'metadata',
        r'169\.254\.',
    ]
    
    for pattern in suspicious_patterns:
        if re.search(pattern, hostname, re.IGNORECASE):
            return True
    
    return False


def _validate_dns_resolution(hostname: str, allow_private: bool = False) -> None:
    """
    Resolve hostname and validate the actual IP addresses.
    
    This prevents DNS rebinding attacks where the initial lookup returns
    a public IP but subsequent lookups return internal IPs.
    
    Args:
        hostname: Hostname to resolve
        allow_private: Allow private IP ranges
        
    Raises:
        SSRFProtectionError: If DNS resolves to a blocked IP
    """
    import socket
    
    try:
        # Get all IP addresses for this hostname
        addr_info = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        
        for family, socktype, proto, canonname, sockaddr in addr_info:
            ip_str = sockaddr[0]
            
            try:
                ip = ipaddress.ip_address(ip_str)
                
                if not allow_private:
                    # Check against blocked ranges
                    for network in BLOCKED_IP_RANGES:
                        if ip in network:
                            raise SSRFProtectionError(
                                f"DNS resolved to blocked IP: {hostname} -> {ip_str}"
                            )
                    
                    # Check general properties
                    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                        raise SSRFProtectionError(
                            f"DNS resolved to non-public IP: {hostname} -> {ip_str}"
                        )
            except ValueError:
                # Not a valid IP (shouldn't happen from getaddrinfo)
                pass
                
    except socket.gaierror as e:
        # DNS resolution failed - this could be a legitimate error
        # or an attempt to cause delay. Log but don't block.
        logger.warning(f"DNS resolution failed for {hostname}: {e}")
        # Allow the request to proceed - the HTTP library will fail if host is unreachable


def sanitize_url_for_logging(url: str) -> str:
    """
    Remove sensitive parameters from URL for safe logging.
    
    Args:
        url: URL that may contain secrets
        
    Returns:
        Sanitized URL safe for logging
    """
    try:
        parsed = urlparse(url)
        
        # Remove query string entirely (may contain tokens)
        sanitized = urlunparse((
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            '',  # params
            '',  # query - removed
            ''   # fragment
        ))
        
        return sanitized
    except Exception:
        # If parsing fails, just return scheme and host
        return url.split('?')[0]


# =============================================================================
# SECRET REDACTION
# =============================================================================

class SecretRedactor:
    """
    Redacts secrets from strings for safe logging and reporting.
    
    Recognizes common secret patterns and replaces them with
    masked versions that preserve just enough for debugging.
    """
    
    # Patterns with named groups for different secret types
    SECRET_PATTERNS = [
        # AWS
        (r'(AKIA[0-9A-Z]{16})', 'AWS_KEY'),
        (r'([A-Za-z0-9/+=]{40})', 'AWS_SECRET'),
        
        # API Keys (generic high-entropy)
        (r'(sk_live_[a-zA-Z0-9]{24,})', 'STRIPE_SECRET'),
        (r'(sk_test_[a-zA-Z0-9]{24,})', 'STRIPE_TEST'),
        (r'(sk-[a-zA-Z0-9]{32,})', 'OPENAI_KEY'),
        (r'(ghp_[a-zA-Z0-9]{36})', 'GITHUB_PAT'),
        (r'(gho_[a-zA-Z0-9]{36})', 'GITHUB_OAUTH'),
        (r'(ghu_[a-zA-Z0-9]{36})', 'GITHUB_USER'),
        (r'(ghs_[a-zA-Z0-9]{36})', 'GITHUB_APP'),
        (r'(glpat-[a-zA-Z0-9\-_]{20,})', 'GITLAB_PAT'),
        (r'(xox[baprs]-[a-zA-Z0-9-]+)', 'SLACK_TOKEN'),
        
        # JWTs
        (r'(eyJ[a-zA-Z0-9_-]+\.eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)', 'JWT'),
        
        # Generic patterns (must be last, less specific)
        (r'([a-f0-9]{32})', 'API_KEY_32'),
        (r'([a-f0-9]{40})', 'API_KEY_40'),
        (r'([a-f0-9]{64})', 'API_KEY_64'),
    ]
    
    def __init__(self, enabled: bool = True):
        self.enabled = enabled
        self._compiled_patterns = [
            (re.compile(p, re.IGNORECASE), name) 
            for p, name in self.SECRET_PATTERNS
        ]
    
    def redact(self, text: str, show_type: bool = True) -> str:
        """
        Redact secrets from text.
        
        Args:
            text: Text that may contain secrets
            show_type: Include secret type in redaction
            
        Returns:
            Text with secrets redacted
        """
        if not self.enabled or not text:
            return text
        
        result = text
        
        for pattern, secret_type in self._compiled_patterns:
            def replacer(match):
                secret = match.group(1)
                masked = self._mask_value(secret)
                if show_type:
                    return f"[REDACTED:{secret_type}:{masked}]"
                return f"[REDACTED:{masked}]"
            
            result = pattern.sub(replacer, result)
        
        return result
    
    def _mask_value(self, value: str) -> str:
        """Create masked version showing only first and last 4 chars."""
        if len(value) <= 8:
            return '*' * len(value)
        return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"
    
    def redact_dict(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Recursively redact secrets from dictionary."""
        if not self.enabled:
            return data
        
        result = {}
        for key, value in data.items():
            if isinstance(value, str):
                result[key] = self.redact(value)
            elif isinstance(value, dict):
                result[key] = self.redact_dict(value)
            elif isinstance(value, list):
                result[key] = [
                    self.redact_dict(v) if isinstance(v, dict) 
                    else self.redact(v) if isinstance(v, str)
                    else v
                    for v in value
                ]
            else:
                result[key] = value
        
        return result


# Global redactor instance
SECRET_REDACTOR = SecretRedactor()


def redact_for_log(message: str) -> str:
    """Redact secrets from log message."""
    if SECURITY_CONFIG.redact_secrets_in_logs:
        return SECRET_REDACTOR.redact(message)
    return message


# =============================================================================
# HTML/JSON ESCAPING
# =============================================================================

def escape_html(text: str) -> str:
    """Escape text for safe HTML embedding."""
    if not text:
        return ""
    return html.escape(str(text))


def escape_for_js(text: str) -> str:
    """Escape text for safe JavaScript string embedding."""
    if not text:
        return ""
    # Use JSON encoding which handles all escaping
    return json.dumps(str(text))[1:-1]  # Remove surrounding quotes


def safe_json_dumps(data: Any, redact: bool = False) -> str:
    """
    Safely serialize data to JSON with optional redaction.
    
    Args:
        data: Data to serialize
        redact: Whether to redact secrets
        
    Returns:
        JSON string
    """
    if redact:
        data = SECRET_REDACTOR.redact_dict(data) if isinstance(data, dict) else data
    
    return json.dumps(data, indent=2, default=str)


# =============================================================================
# INPUT VALIDATION
# =============================================================================

def validate_js_content(content: str) -> Tuple[bool, str]:
    """
    Validate JavaScript content is safe to analyze.
    
    Args:
        content: JavaScript source code
        
    Returns:
        Tuple of (is_valid, reason)
    """
    if not content:
        return False, "Empty content"
    
    # Check size limits
    if len(content) > SECURITY_CONFIG.max_file_size_mb * 1024 * 1024:
        return False, f"File too large: {len(content)} bytes"
    
    # Check line count
    line_count = content.count('\n')
    if line_count > SECURITY_CONFIG.max_file_lines:
        return False, f"Too many lines: {line_count}"
    
    return True, "OK"


def validate_file_path(path: str, must_exist: bool = False) -> Path:
    """
    Validate and normalize file path.
    
    Args:
        path: File path to validate
        must_exist: Require file to exist
        
    Returns:
        Normalized Path object
        
    Raises:
        ValueError: If path is invalid
    """
    if not path:
        raise ValueError("Empty file path")
    
    # Check for null bytes
    if '\x00' in path:
        raise ValueError("Null byte in path")
    
    # Normalize path
    normalized = Path(path).resolve()
    
    # Check length
    if len(str(normalized)) > SECURITY_CONFIG.max_path_length:
        raise ValueError(f"Path too long: {len(str(normalized))} chars")
    
    # Check existence if required
    if must_exist and not normalized.exists():
        raise ValueError(f"Path does not exist: {normalized}")
    
    return normalized


# =============================================================================
# EVIDENCE INTEGRITY
# =============================================================================

def hash_evidence(evidence: str) -> str:
    """
    Create integrity hash for evidence.
    
    Args:
        evidence: Evidence string to hash
        
    Returns:
        SHA256 hash of evidence
    """
    return hashlib.sha256(evidence.encode('utf-8')).hexdigest()


def create_evidence_block(
    code_snippet: str,
    file_path: str,
    line_start: int,
    line_end: int,
    finding_type: str
) -> Dict[str, Any]:
    """
    Create a tamper-evident evidence block.
    
    Args:
        code_snippet: The vulnerable code
        file_path: Source file path
        line_start: Starting line number
        line_end: Ending line number
        finding_type: Type of vulnerability
        
    Returns:
        Evidence block with integrity hash
    """
    evidence_data = {
        "code": code_snippet,
        "file": sanitize_url_for_logging(file_path),
        "lines": f"{line_start}-{line_end}",
        "type": finding_type,
    }
    
    # Create integrity hash
    canonical = json.dumps(evidence_data, sort_keys=True)
    evidence_data["integrity_hash"] = hash_evidence(canonical)
    
    return evidence_data


# =============================================================================
# SECURE LOGGING WRAPPER
# =============================================================================

class SecureLogger:
    """Logger wrapper that automatically redacts secrets."""
    
    def __init__(self, logger: logging.Logger):
        self._logger = logger
    
    def debug(self, msg: str, *args, **kwargs):
        self._logger.debug(redact_for_log(msg), *args, **kwargs)
    
    def info(self, msg: str, *args, **kwargs):
        self._logger.info(redact_for_log(msg), *args, **kwargs)
    
    def warning(self, msg: str, *args, **kwargs):
        self._logger.warning(redact_for_log(msg), *args, **kwargs)
    
    def error(self, msg: str, *args, **kwargs):
        self._logger.error(redact_for_log(msg), *args, **kwargs)
    
    def critical(self, msg: str, *args, **kwargs):
        self._logger.critical(redact_for_log(msg), *args, **kwargs)


def get_secure_logger(name: str) -> SecureLogger:
    """Get a secure logger that redacts secrets."""
    return SecureLogger(logging.getLogger(name))
