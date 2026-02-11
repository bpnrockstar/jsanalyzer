"""
Scope Filtering Module.
Implements intelligent scope filtering with blocklists and smart filtering logic.
"""

import logging
import re
from typing import List, Dict, Set, Tuple
from dataclasses import dataclass, field
from urllib.parse import urlparse
from pathlib import Path

logger = logging.getLogger(__name__)


# Blocklist: Never scan these domains
BLOCKED_DOMAINS = [
    # Analytics
    'google-analytics.com', 'googletagmanager.com', 'hotjar.com',
    'segment.com', 'mixpanel.com', 'amplitude.com', 'heap.io',
    'analytics.google.com', 'analytics.tiktok.com',
    
    # Advertising
    'googlesyndication.com', 'doubleclick.net', 'adservice.google.com',
    'ads.google.com', 'ads.twitter.com', 'adsserver.com',
    
    # Social Media SDKs
    'connect.facebook.net', 'platform.twitter.com', 'platform.linkedin.com',
    'www.instagram.com', 'platform.instagram.com', 'apis.google.com',
    
    # CDNs (unmodified libraries only)
    'code.jquery.com', 'cdn.jsdelivr.net', 'unpkg.com',
    'cdnjs.cloudflare.com', 'stackpath.bootstrapcdn.com',
    
    # Payment Gateways (their code, not integration)
    'js.stripe.com', 'checkout.paypal.com', 'www.paypal.com',
    'js.braintreegateway.com',
    
    # Common Tracking Services
    'www.googletagmanager.com', 'bat.bing.com', 'mc.yandex.ru',
    'static.cloudflareinsights.com', 'rum.hlx.page',
    
    # Captcha
    'www.google.com/recaptcha', 'challenges.cloudflare.com',
    'hcaptcha.com',
]

# Known library patterns (skip from vuln scanning, but still version check)
KNOWN_LIBRARIES = [
    'jquery', 'react', 'angular', 'vue', 'lodash', 'moment',
    'bootstrap', 'axios', 'underscore', 'backbone', 'ember',
    'd3', 'chart', 'highcharts', 'leaflet', 'three',
    'socket.io', 'express', 'webpack', 'babel', 'polyfill'
]


@dataclass
class ScopeDecision:
    """Records scope decision for a URL."""
    url: str
    in_scope: bool
    reason: str
    domain: str
    is_cdn: bool = False
    is_custom_code: bool = False


@dataclass
class ScopeFilter:
    """
    Intelligent Scope Filtering.
    
    Features:
    - Same domain = always in scope
    - Subdomains = in scope
    - Blocklist = out of scope
    - Custom code on CDN = in scope
    - Known libraries = version check only
    """
    
    target_domain: str = ""
    custom_blocklist: Set[str] = field(default_factory=set)
    custom_allowlist: Set[str] = field(default_factory=set)
    decisions: List[ScopeDecision] = field(default_factory=list)
    
    def __post_init__(self):
        self.stats = {
            "total_checked": 0,
            "in_scope": 0,
            "out_of_scope": 0,
            "blocklist_matches": 0,
            "subdomain_matches": 0,
            "custom_on_cdn": 0
        }
    
    def set_target_domain(self, domain: str) -> None:
        """Set the primary target domain."""
        self.target_domain = self._extract_root_domain(domain)
        logger.info(f"Target domain set: {self.target_domain}")
    
    def is_in_scope(self, url: str) -> Tuple[bool, str]:
        """
        Check if URL is in scope.
        
        Args:
            url: URL to check
        
        Returns:
            Tuple of (in_scope, reason)
        """
        self.stats["total_checked"] += 1
        
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        
        # Check custom allowlist first
        if self._matches_list(domain, self.custom_allowlist):
            self.stats["in_scope"] += 1
            return True, "Custom allowlist"
        
        # Check blocklist
        if self._is_blocked(domain):
            self.stats["out_of_scope"] += 1
            self.stats["blocklist_matches"] += 1
            return False, f"Blocklist: {domain}"
        
        # Same domain = in scope
        if self._is_same_domain(domain):
            self.stats["in_scope"] += 1
            return True, "Same domain"
        
        # Subdomain = in scope
        if self._is_subdomain(domain):
            self.stats["in_scope"] += 1
            self.stats["subdomain_matches"] += 1
            return True, "Subdomain"
        
        # Custom code on CDN = in scope
        if self._is_custom_on_cdn(domain, path):
            self.stats["in_scope"] += 1
            self.stats["custom_on_cdn"] += 1
            return True, "Custom code on CDN"
        
        # First-party on 3rd party infrastructure
        if self._is_first_party_infra(domain):
            self.stats["in_scope"] += 1
            return True, "First-party infrastructure"
        
        # Default: out of scope for 3rd party
        self.stats["out_of_scope"] += 1
        return False, f"Third-party: {domain}"
    
    def filter_urls(self, urls: List[str]) -> Dict[str, List[str]]:
        """
        Filter a list of URLs.
        
        Args:
            urls: List of URLs to filter
        
        Returns:
            Dict with 'in_scope' and 'out_of_scope' lists
        """
        in_scope = []
        out_of_scope = []
        
        for url in urls:
            is_in, reason = self.is_in_scope(url)
            decision = ScopeDecision(
                url=url,
                in_scope=is_in,
                reason=reason,
                domain=urlparse(url).netloc
            )
            self.decisions.append(decision)
            
            if is_in:
                in_scope.append(url)
            else:
                out_of_scope.append(url)
        
        logger.info(f"Scope filtering: {len(in_scope)} in, {len(out_of_scope)} out")
        return {
            "in_scope": in_scope,
            "out_of_scope": out_of_scope
        }
    
    def _extract_root_domain(self, domain: str) -> str:
        """Extract root domain from full domain."""
        parts = domain.lower().split('.')
        if len(parts) >= 2:
            # Handle co.uk, com.au, etc.
            if parts[-2] in ['co', 'com', 'org', 'net', 'gov', 'edu']:
                return '.'.join(parts[-3:]) if len(parts) >= 3 else domain
            return '.'.join(parts[-2:])
        return domain
    
    def _is_blocked(self, domain: str) -> bool:
        """Check if domain is in blocklist."""
        for blocked in BLOCKED_DOMAINS:
            if blocked in domain or domain.endswith(blocked):
                return True
        return self._matches_list(domain, self.custom_blocklist)
    
    def _matches_list(self, domain: str, domains: Set[str]) -> bool:
        """Check if domain matches a set of domains."""
        for d in domains:
            if d in domain or domain.endswith(d):
                return True
        return False
    
    def _is_same_domain(self, domain: str) -> bool:
        """Check if domain matches target domain."""
        if not self.target_domain:
            return False
        root = self._extract_root_domain(domain)
        return root == self.target_domain
    
    def _is_subdomain(self, domain: str) -> bool:
        """Check if domain is a subdomain of target."""
        if not self.target_domain:
            return False
        return domain.endswith(f".{self.target_domain}")
    
    def _is_custom_on_cdn(self, domain: str, path: str) -> bool:
        """Check if it's custom code hosted on CDN."""
        cdn_hosts = ['cloudflare', 's3.amazonaws', 'storage.googleapis', 'blob.core.windows']
        
        if not any(cdn in domain for cdn in cdn_hosts):
            return False
        
        # Check if path contains company name
        if self.target_domain:
            company = self.target_domain.split('.')[0]
            if company in path:
                return True
        
        # Check if it's not a known library
        if not any(lib in path.lower() for lib in KNOWN_LIBRARIES):
            return True
        
        return False
    
    def _is_first_party_infra(self, domain: str) -> bool:
        """Check if first-party code on third-party infrastructure."""
        infra_patterns = [
            's3.amazonaws.com', 'storage.googleapis.com',
            'blob.core.windows.net', 'cdn.cloudflare.net'
        ]
        
        if not any(p in domain for p in infra_patterns):
            return False
        
        # Check if domain contains target company name
        if self.target_domain:
            company = self.target_domain.split('.')[0]
            return company in domain
        
        return False
    
    def is_known_library(self, url: str) -> bool:
        """Check if URL points to a known library."""
        path = urlparse(url).path.lower()
        return any(lib in path for lib in KNOWN_LIBRARIES)
    
    def get_stats(self) -> Dict:
        """Get filtering statistics."""
        return self.stats
    
    def export_decisions(self) -> List[Dict]:
        """Export all scope decisions."""
        return [
            {
                "url": d.url,
                "in_scope": d.in_scope,
                "reason": d.reason,
                "domain": d.domain
            }
            for d in self.decisions
        ]
