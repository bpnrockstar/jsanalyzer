"""
Scope enforcement system for JSAnalyzer.

Ensures scans stay within target domain boundaries:
- URL filtering (in-scope vs out-of-scope)
- Domain/subdomain matching
- Schema validation (http/https only)
- IP address blocking (unless explicitly allowed)
- CDN filtering (optional exclude)

Design:
- ScopeFilter class with allow/deny lists
- URL parsing and normalization
- Subdomain matching (*.example.com)
- Configuration via --scope flag

Prevents:
- Scanning third-party domains
- Following external redirects
- Wasting time on CDN assets
- Violating bug bounty scope rules
"""

import re
from urllib.parse import urlparse, urlunparse
from typing import Optional, List, Set
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ScopeRule:
    """
    Scope rule for URL filtering.
    
    Attributes:
        pattern: Domain pattern (example.com, *.example.com, or regex)
        is_regex: Whether pattern is a regex
        allow: Allow (True) or deny (False) matching URLs
    """
    pattern: str
    is_regex: bool = False
    allow: bool = True


class ScopeFilter:
    """
    URL scope filter for security scanning.
    
    Features:
    - Domain-based filtering (example.com includes *.example.com)
    - Subdomain wildcard matching (*.example.com)
    - Regex pattern support
    - Allow/deny list combination
    - CDN exclusion (Cloudflare, Fastly, etc.)
    - IP address blocking
    
    Usage:
        scope = ScopeFilter(target_domain="example.com")
        scope.is_in_scope("https://api.example.com/endpoint")  # True
        scope.is_in_scope("https://evil.com/phish")  # False
    """
    
    # Common CDN domains (can be filtered out)
    CDN_PATTERNS = [
        r'.*\.cloudflare\.com$',
        r'.*\.fastly\.net$',
        r'.*\.cloudfront\.net$',
        r'.*\.akamaihd\.net$',
        r'.*\.edgekey\.net$',
        r'.*\.googleapis\.com$',
        r'.*\.gstatic\.com$'
    ]
    
    def __init__(
        self,
        target_domain: Optional[str] = None,
        include_subdomains: bool = True,
        exclude_cdn: bool = False,
        allow_ips: bool = False,
        custom_rules: Optional[List[ScopeRule]] = None
    ):
        """
        Initialize scope filter.
        
        Args:
            target_domain: Primary target domain (e.g., "example.com")
            include_subdomains: Whether to include subdomains (*.example.com)
            exclude_cdn: Whether to exclude known CDN domains
            allow_ips: Whether to allow IP addresses (e.g., http://192.168.1.1)
            custom_rules: Additional custom scope rules
        """
        self.target_domain = target_domain
        self.include_subdomains = include_subdomains
        self.exclude_cdn = exclude_cdn
        self.allow_ips = allow_ips
        
        # Build rule list
        self.rules: List[ScopeRule] = []
        
        # Add target domain rule
        if target_domain:
            self.rules.append(ScopeRule(pattern=target_domain, is_regex=False, allow=True))
        
        # Add CDN exclusion rules
        if exclude_cdn:
            for cdn_pattern in self.CDN_PATTERNS:
                self.rules.append(ScopeRule(pattern=cdn_pattern, is_regex=True, allow=False))
        
        # Add custom rules
        if custom_rules:
            self.rules.extend(custom_rules)
        
        # Cache for normalized domains
        self._domain_cache: Set[str] = set()
    
    def set_target_domain(self, domain: str):
        """
        Set or update the target domain.
        
        Args:
            domain: Target domain (e.g., "example.com")
        """
        self.target_domain = domain
        
        # Remove old target rule
        self.rules = [r for r in self.rules if r.pattern != self.target_domain]
        
        # Add new target rule
        self.rules.insert(0, ScopeRule(pattern=domain, is_regex=False, allow=True))
        
        # Clear cache
        self._domain_cache.clear()
    
    def add_rule(self, pattern: str, is_regex: bool = False, allow: bool = True):
        """
        Add a custom scope rule.
        
        Args:
            pattern: Domain pattern or regex
            is_regex: Whether pattern is a regex
            allow: Allow (True) or deny (False) matching URLs
        """
        self.rules.append(ScopeRule(pattern=pattern, is_regex=is_regex, allow=allow))
    
    def is_in_scope(self, url: str) -> bool:
        """
        Check if a URL is in scope.
        
        Args:
            url: URL to check
        
        Returns:
            True if URL is in scope, False otherwise
        
        Examples:
            >>> scope = ScopeFilter(target_domain="example.com")
            >>> scope.is_in_scope("https://example.com/path")
            True
            >>> scope.is_in_scope("https://api.example.com/endpoint")
            True
            >>> scope.is_in_scope("https://evil.com/phish")
            False
        """
        # Parse URL
        try:
            parsed = urlparse(url)
        except Exception:
            return False
        
        # Reject invalid schemes
        if parsed.scheme not in ('http', 'https', ''):
            return False
        
        # Extract domain
        domain = parsed.netloc or parsed.path.split('/')[0]
        
        # Remove port
        if ':' in domain:
            domain = domain.split(':')[0]
        
        # Normalize domain (lowercase)
        domain = domain.lower()
        
        # Check if IP address
        if self._is_ip_address(domain):
            return self.allow_ips
        
        # No rules = allow all (permissive mode)
        if not self.rules:
            return True
        
        # Check against rules (first match wins)
        for rule in self.rules:
            if self._matches_rule(domain, rule):
                return rule.allow
        
        # No match = deny by default (if target_domain is set)
        return not bool(self.target_domain)
    
    def _matches_rule(self, domain: str, rule: ScopeRule) -> bool:
        """
        Check if a domain matches a rule.
        
        Args:
            domain: Domain to check
            rule: Scope rule
        
        Returns:
            True if domain matches rule
        """
        if rule.is_regex:
            # Regex matching
            return bool(re.match(rule.pattern, domain))
        else:
            # Domain matching
            target = rule.pattern.lower()
            
            # Exact match
            if domain == target:
                return True
            
            # Subdomain match (if enabled)
            if self.include_subdomains and domain.endswith('.' + target):
                return True
            
            return False
    
    def _is_ip_address(self, value: str) -> bool:
        """
        Check if a value is an IP address.
        
        Args:
            value: Value to check
        
        Returns:
            True if value is an IP address
        """
        # Simple regex for IPv4
        ipv4_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
        return bool(re.match(ipv4_pattern, value))
    
    def filter_urls(self, urls: List[str]) -> List[str]:
        """
        Filter a list of URLs to only in-scope URLs.
        
        Args:
            urls: List of URLs to filter
        
        Returns:
            List of in-scope URLs
        
        Example:
            >>> scope = ScopeFilter(target_domain="example.com")
            >>> urls = [
            ...     "https://example.com/api",
            ...     "https://evil.com/phish",
            ...     "https://api.example.com/v1"
            ... ]
            >>> scope.filter_urls(urls)
            ['https://example.com/api', 'https://api.example.com/v1']
        """
        return [url for url in urls if self.is_in_scope(url)]
    
    def get_stats(self, urls: List[str]) -> dict:
        """
        Get scope statistics for a list of URLs.
        
        Args:
            urls: List of URLs to analyze
        
        Returns:
            Dictionary with in-scope/out-of-scope counts
        """
        in_scope = sum(1 for url in urls if self.is_in_scope(url))
        out_of_scope = len(urls) - in_scope
        
        return {
            'total': len(urls),
            'in_scope': in_scope,
            'out_of_scope': out_of_scope,
            'in_scope_percentage': (in_scope / len(urls) * 100) if urls else 0
        }
    
    def validate_file_path(self, file_path: str) -> bool:
        """
        Validate a file path is within scope (for local scans).
        
        Args:
            file_path: File path to check
        
        Returns:
            True if file path is allowed
        
        Note:
            For local scans, we're more permissive than URL scans.
            This mainly checks for security issues like path traversal.
        """
        path = Path(file_path)
        
        # Reject path traversal attempts
        try:
            path = path.resolve()
        except (ValueError, OSError):
            return False
        
        # Reject paths with suspicious patterns
        suspicious_patterns = ['..', '~', '${', '\x00']
        file_str = str(path)
        
        if any(pattern in file_str for pattern in suspicious_patterns):
            return False
        
        return True
    
    def __repr__(self) -> str:
        """String representation."""
        if self.target_domain:
            scope_type = "subdomains" if self.include_subdomains else "exact"
            return f"ScopeFilter(target={self.target_domain}, {scope_type}, {len(self.rules)} rules)"
        else:
            return f"ScopeFilter(permissive, {len(self.rules)} rules)"


class ScopeViolationError(Exception):
    """Exception raised when a URL is out of scope."""
    
    def __init__(self, url: str, reason: str = "Out of scope"):
        """
        Initialize scope violation error.
        
        Args:
            url: URL that violated scope
            reason: Reason for violation
        """
        self.url = url
        self.reason = reason
        super().__init__(f"{reason}: {url}")
