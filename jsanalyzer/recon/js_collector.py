"""
JavaScript URL Collector.
Collects JS URLs using GAU, waybackurls, and Katana with intelligent deduplication.
"""

import logging
import subprocess
import shutil
import asyncio
import aiohttp
import hashlib
import os
from typing import List, Set, Dict, Optional
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlparse, urljoin
import re

# SECURITY: Import domain validation
try:
    from jsanalyzer.recon.subdomain_enum import validate_domain
    HAS_DOMAIN_VALIDATION = True
except ImportError:
    HAS_DOMAIN_VALIDATION = False
    # Fallback validation
    import re as _re
    _DOMAIN_PATTERN = _re.compile(r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')
    def validate_domain(domain: str) -> bool:
        return bool(domain and len(domain) <= 253 and _DOMAIN_PATTERN.match(domain))

logger = logging.getLogger(__name__)


@dataclass
class JSURLResult:
    """Result of JS URL collection."""
    subdomain: str
    js_urls: Set[str] = field(default_factory=set)
    sources: Dict[str, int] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


@dataclass
class CollectedJS:
    """A collected JavaScript file."""
    url: str
    content: str
    sha256: str
    size: int
    source: str
    saved_path: Optional[str] = None


class JSURLCollector:
    """
    Collects JS URLs from multiple sources.
    
    Tools:
    - GAU: GetAllUrls from Wayback, Common Crawl, etc.
    - waybackurls: Specifically from Wayback Machine
    - Katana: Active crawling for live JS files
    """
    
    def __init__(self, output_dir: str = "./output"):
        self.output_dir = Path(output_dir)
        self.js_dir = self.output_dir / "js_files"
        self.js_dir.mkdir(parents=True, exist_ok=True)
        
        # Check tools (Katana disabled - too slow for recon)
        self.tools = {
            "gau": shutil.which("gau") is not None,
            "waybackurls": shutil.which("waybackurls") is not None,
            # "katana": shutil.which("katana") is not None,  # Disabled - takes 15+ min
            "gospider": shutil.which("gospider") is not None
        }
        
        available = [k for k, v in self.tools.items() if v]
        logger.info(f"Available JS collection tools: {available}")
        
        self.collected_hashes: Set[str] = set()
        self.stats = {
            "total_urls": 0,
            "unique_urls": 0,
            "downloaded": 0,
            "duplicates": 0,
            "errors": 0
        }
    
    def collect_from_subdomains(
        self, 
        subdomains: Set[str],
        use_katana: bool = True
    ) -> Dict[str, JSURLResult]:
        """
        Collect JS URLs from all subdomains.
        
        Args:
            subdomains: Set of subdomains to scan
            use_katana: Whether to use active crawling
        
        Returns:
            Dict mapping subdomain to its JS URLs
        """
        results = {}
        all_urls: Set[str] = set()
        
        for subdomain in subdomains:
            logger.info(f"Collecting JS from: {subdomain}")
            result = self._collect_for_subdomain(subdomain, use_katana)
            results[subdomain] = result
            all_urls.update(result.js_urls)
        
        # Save combined URLs
        self._save_urls(all_urls, "all_js_urls.txt")
        
        self.stats["total_urls"] = len(all_urls)
        logger.info(f"Total JS URLs collected: {len(all_urls)}")
        
        return results
    
    def _collect_for_subdomain(
        self, 
        subdomain: str, 
        use_katana: bool
    ) -> JSURLResult:
        """Collect JS URLs for a single subdomain."""
        result = JSURLResult(subdomain=subdomain)
        
        # Run GAU
        if self.tools["gau"]:
            urls = self._run_gau(subdomain)
            js_urls = self._filter_js_urls(urls)
            result.js_urls.update(js_urls)
            result.sources["gau"] = len(js_urls)
        
        # Run waybackurls
        if self.tools["waybackurls"]:
            urls = self._run_waybackurls(subdomain)
            js_urls = self._filter_js_urls(urls)
            result.js_urls.update(js_urls)
            result.sources["waybackurls"] = len(js_urls)
        
        # Run Katana (active crawling) - DISABLED: too slow
        # if use_katana and self.tools.get("katana"):
        #     js_urls = self._run_katana(subdomain)
        #     result.js_urls.update(js_urls)
        #     result.sources["katana"] = len(js_urls)
        
        return result
    
    def _run_gau(self, domain: str) -> Set[str]:
        """Run GAU to get historical URLs (with domain validation)."""
        # SECURITY: Validate domain to prevent command injection
        if not validate_domain(domain):
            logger.error(f"Invalid domain format rejected: {domain}")
            return set()
        
        try:
            cmd = ["gau", "--threads", "5", "--subs", domain]
            # SECURITY: Use clean environment to prevent secret leakage
            clean_env = {
                'PATH': os.environ.get('PATH', ''),
                'HOME': os.environ.get('HOME', os.environ.get('USERPROFILE', '')),
                'TEMP': os.environ.get('TEMP', '/tmp'),
                'TMP': os.environ.get('TMP', '/tmp'),
            }
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=300, env=clean_env
            )
            return set(line.strip() for line in proc.stdout.splitlines() if line.strip())
        except Exception as e:
            logger.error(f"GAU error: {e}")
            return set()
    
    def _run_waybackurls(self, domain: str) -> Set[str]:
        """Run waybackurls (with domain validation)."""
        # SECURITY: Validate domain to prevent command injection
        if not validate_domain(domain):
            logger.error(f"Invalid domain format rejected: {domain}")
            return set()
        
        try:
            # SECURITY: Use clean environment to prevent secret leakage
            clean_env = {
                'PATH': os.environ.get('PATH', ''),
                'HOME': os.environ.get('HOME', os.environ.get('USERPROFILE', '')),
                'TEMP': os.environ.get('TEMP', '/tmp'),
                'TMP': os.environ.get('TMP', '/tmp'),
            }
            proc = subprocess.run(
                ["waybackurls", domain],
                capture_output=True, text=True, timeout=300, env=clean_env
            )
            return set(line.strip() for line in proc.stdout.splitlines() if line.strip())
        except Exception as e:
            logger.error(f"waybackurls error: {e}")
            return set()
    
    def _run_katana(self, domain: str) -> Set[str]:
        """Run Katana for active JS discovery (with domain validation)."""
        # SECURITY: Validate domain to prevent command injection
        if not validate_domain(domain):
            logger.error(f"Invalid domain format rejected: {domain}")
            return set()
        
        try:
            cmd = [
                "katana", "-u", f"https://{domain}",
                "-jc",  # JavaScript parsing
                "-kf", "all",  # Known files
                "-d", "3",  # Depth
                "-silent",
                "-em", "js"  # Extension match
            ]
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=600
            )
            urls = set()
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line and '.js' in line.lower():
                    urls.add(line)
            return urls
        except Exception as e:
            logger.error(f"Katana error: {e}")
            return set()
    
    def _filter_js_urls(self, urls: Set[str]) -> Set[str]:
        """Filter URLs to only JS files."""
        js_extensions = ['.js', '.mjs', '.jsx']
        filtered = set()
        
        for url in urls:
            parsed = urlparse(url)
            path = parsed.path.lower()
            
            # Check extension
            if any(path.endswith(ext) for ext in js_extensions):
                filtered.add(url)
            # Check for JS in query (some CDNs)
            elif 'javascript' in url.lower() or '.js?' in url.lower():
                filtered.add(url)
        
        return filtered
    
    def _save_urls(self, urls: Set[str], filename: str) -> str:
        """Save URLs to file."""
        filepath = self.output_dir / filename
        with open(filepath, 'w') as f:
            for url in sorted(urls):
                f.write(f"{url}\n")
        return str(filepath)
    
    async def download_all(
        self, 
        urls: Set[str],
        cookies: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
        max_concurrent: int = 20
    ) -> List[CollectedJS]:
        """
        Download all JS files with deduplication.
        
        Args:
            urls: Set of JS URLs to download
            cookies: Optional cookies for authenticated requests
            headers: Optional custom headers
            max_concurrent: Max concurrent downloads
        
        Returns:
            List of unique CollectedJS objects
        """
        collected: List[CollectedJS] = []
        semaphore = asyncio.Semaphore(max_concurrent)
        
        default_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "*/*"
        }
        if headers:
            default_headers.update(headers)
        
        async with aiohttp.ClientSession(
            headers=default_headers,
            cookies=cookies,
            timeout=aiohttp.ClientTimeout(total=30)
        ) as session:
            tasks = [
                self._download_one(session, url, semaphore)
                for url in urls
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for result in results:
                if isinstance(result, CollectedJS):
                    collected.append(result)
                elif isinstance(result, Exception):
                    self.stats["errors"] += 1
        
        self.stats["downloaded"] = len(collected)
        logger.info(f"Downloaded {len(collected)} unique JS files")
        
        return collected
    
    async def _download_one(
        self, 
        session: aiohttp.ClientSession,
        url: str,
        semaphore: asyncio.Semaphore
    ) -> Optional[CollectedJS]:
        """Download a single JS file."""
        async with semaphore:
            try:
                async with session.get(url) as resp:
                    if resp.status != 200:
                        return None
                    
                    content = await resp.text()
                    
                    # Skip empty or too small
                    if len(content) < 50:
                        return None
                    
                    # Calculate hash for dedup
                    sha256 = hashlib.sha256(content.encode()).hexdigest()
                    
                    # Check duplicate
                    if sha256 in self.collected_hashes:
                        self.stats["duplicates"] += 1
                        return None
                    
                    self.collected_hashes.add(sha256)
                    
                    # Save to file
                    filename = self._generate_filename(url, sha256)
                    filepath = self.js_dir / filename
                    
                    with open(filepath, 'w', encoding='utf-8') as f:
                        f.write(content)
                    
                    return CollectedJS(
                        url=url,
                        content=content,
                        sha256=sha256,
                        size=len(content),
                        source="http",
                        saved_path=str(filepath)
                    )
            except Exception as e:
                logger.debug(f"Download error for {url}: {e}")
                return None
    
    def _generate_filename(self, url: str, sha256: str) -> str:
        """Generate unique filename from URL and hash."""
        parsed = urlparse(url)
        domain = parsed.netloc.replace(".", "_")
        path = parsed.path.replace("/", "_").replace(".", "_")
        
        # Truncate if too long
        base = f"{domain}{path}"[:100]
        return f"{base}_{sha256[:8]}.js"
    
    def get_stats(self) -> Dict:
        """Get collection statistics."""
        return self.stats
