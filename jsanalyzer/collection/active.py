"""
Active JavaScript Collection using Katana crawler.
Actively crawls the target to discover JavaScript files.
"""

import asyncio
import logging
import json
import re
from typing import List, Optional, Set, Dict, Any
from urllib.parse import urlparse, urljoin
from datetime import datetime
from pathlib import Path
import aiohttp

from jsanalyzer.collection.deduplication import JSFile, CollectionSource

logger = logging.getLogger(__name__)


class ActiveCollector:
    """
    Active JavaScript collector using Katana for crawling.
    
    Features:
    - Deep crawling with configurable depth
    - Concurrent requests
    - Automatic JS extraction from HTML
    - Form discovery and parameter extraction
    - Respects robots.txt (optional)
    """
    
    def __init__(
        self,
        depth: int = 3,
        concurrent: int = 10,
        timeout: int = 30,
        user_agent: str = "JSAnalyzer/1.0",
        delay: float = 0.0,
        respect_robots: bool = True,
        cookies_file: Optional[Path] = None
    ):
        """
        Initialize the active collector.
        
        Args:
            depth: Maximum crawl depth
            concurrent: Concurrent connections
            timeout: Request timeout in seconds
            user_agent: User agent string
            delay: Delay between requests in seconds
            respect_robots: Whether to respect robots.txt
            cookies_file: Path to cookies file (Netscape format)
        """
        self.depth = depth
        self.concurrent = concurrent
        self.timeout = timeout
        self.user_agent = user_agent
        self.delay = delay
        self.respect_robots = respect_robots
        self.cookies_file = cookies_file
        
        # JS file patterns
        self.js_src_pattern = re.compile(
            r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']',
            re.IGNORECASE
        )
        self.js_inline_import = re.compile(
            r'import\s+.*?from\s+["\']([^"\']+\.js)["\']',
            re.IGNORECASE
        )
        self.dynamic_import = re.compile(
            r'import\(["\']([^"\']+\.js)["\']',
            re.IGNORECASE
        )
        
        # Exclusion patterns for common CDN/library files
        self.exclude_patterns = [
            r'jquery[-.]?\d*\.?(min\.)?js',
            r'bootstrap[-.]?\d*\.?(min\.)?js',
            r'cdn\.jsdelivr\.net',
            r'cdnjs\.cloudflare\.com',
        ]
        self._exclude_regex = re.compile('|'.join(self.exclude_patterns), re.IGNORECASE)
    
    async def collect(self, target: str) -> List[JSFile]:
        """
        Collect JavaScript files by actively crawling the target.
        
        Args:
            target: Target URL to crawl
        
        Returns:
            List of JSFile objects
        """
        # Normalize target URL
        if not target.startswith(('http://', 'https://')):
            target = f"https://{target}"
        
        logger.info(f"Starting active collection with Katana for: {target}")
        
        # Try using katana first
        js_urls = await self._run_katana(target)
        
        # If katana fails or not available, use fallback crawler
        if not js_urls:
            logger.info("Katana not available, using fallback crawler")
            js_urls = await self._fallback_crawler(target)
        
        logger.info(f"Found {len(js_urls)} JavaScript URLs")
        
        # Download and create JSFile objects
        js_files = await self._download_files(js_urls, target)
        
        return js_files
    
    async def _run_katana(self, target: str) -> List[str]:
        """
        Run Katana crawler to discover JS files.
        
        Args:
            target: Target URL
        
        Returns:
            List of JS URLs
        """
        try:
            cmd = [
                "katana",
                "-u", target,
                "-d", str(self.depth),
                "-c", str(self.concurrent),
                "-timeout", str(self.timeout),
                "-silent",
                "-jc",  # Enable JavaScript crawling
                "-kf", "all",  # Extract all known fields
                "-ef", "css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot",  # Exclude non-JS
                "-o", "-",  # Output to stdout
            ]
            
            if self.cookies_file and self.cookies_file.exists():
                cmd.extend(["-H", f"Cookie: {self._load_cookies()}"])
            
            if self.delay > 0:
                cmd.extend(["-rl", str(int(1 / self.delay))])  # Rate limit
            
            if not self.respect_robots:
                cmd.append("-nr")  # No robots.txt
            
            logger.debug(f"Running Katana: {' '.join(cmd)}")
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=self.timeout * 10  # Allow longer for full crawl
            )
            
            if process.returncode != 0:
                logger.warning(f"Katana failed: {stderr.decode()[:200]}")
                return []
            
            # Parse output - one URL per line
            all_urls = stdout.decode().strip().split('\n')
            
            # Filter to JS files only
            js_urls = [
                url for url in all_urls 
                if url and self._is_js_url(url)
            ]
            
            logger.info(f"Katana found {len(js_urls)} JS URLs")
            return js_urls
            
        except FileNotFoundError:
            logger.warning("Katana not installed")
            return []
        except asyncio.TimeoutError:
            logger.warning("Katana timed out")
            return []
        except Exception as e:
            logger.error(f"Katana error: {e}")
            return []
    
    async def _fallback_crawler(self, target: str) -> List[str]:
        """
        Fallback crawler when Katana is not available.
        
        Simple BFS crawler that extracts JS files from HTML.
        
        Args:
            target: Target URL
        
        Returns:
            List of JS URLs
        """
        visited: Set[str] = set()
        js_urls: Set[str] = set()
        queue: List[tuple] = [(target, 0)]  # (url, depth)
        
        base_domain = urlparse(target).netloc
        
        async with aiohttp.ClientSession() as session:
            while queue:
                current_url, current_depth = queue.pop(0)
                
                if current_url in visited:
                    continue
                if current_depth > self.depth:
                    continue
                
                visited.add(current_url)
                
                try:
                    async with session.get(
                        current_url,
                        timeout=aiohttp.ClientTimeout(total=self.timeout),
                        headers={"User-Agent": self.user_agent},
                        allow_redirects=True
                    ) as resp:
                        if resp.status != 200:
                            continue
                        
                        content_type = resp.headers.get('Content-Type', '')
                        
                        # If it's a JS file, add it directly
                        if 'javascript' in content_type:
                            js_urls.add(current_url)
                            continue
                        
                        # If it's HTML, extract JS references and links
                        if 'text/html' not in content_type:
                            continue
                        
                        html = await resp.text()
                        
                        # Extract JS file references
                        for match in self.js_src_pattern.finditer(html):
                            js_url = urljoin(current_url, match.group(1))
                            if self._is_js_url(js_url) and self._is_same_domain(js_url, base_domain):
                                js_urls.add(js_url)
                        
                        # Extract dynamic imports
                        for pattern in [self.js_inline_import, self.dynamic_import]:
                            for match in pattern.finditer(html):
                                js_url = urljoin(current_url, match.group(1))
                                if self._is_js_url(js_url) and self._is_same_domain(js_url, base_domain):
                                    js_urls.add(js_url)
                        
                        # Extract links for further crawling
                        link_pattern = re.compile(r'<a[^>]+href=["\']([^"\']+)["\']', re.IGNORECASE)
                        for match in link_pattern.finditer(html):
                            link = urljoin(current_url, match.group(1))
                            parsed = urlparse(link)
                            if (
                                parsed.netloc == base_domain and
                                link not in visited and
                                not link.endswith(('.css', '.png', '.jpg', '.gif', '.svg', '.ico', '.pdf'))
                            ):
                                queue.append((link, current_depth + 1))
                        
                        if self.delay > 0:
                            await asyncio.sleep(self.delay)
                            
                except Exception as e:
                    logger.debug(f"Failed to crawl {current_url}: {e}")
                    continue
        
        return list(js_urls)
    
    async def _download_files(self, urls: List[str], base_url: str) -> List[JSFile]:
        """
        Download JavaScript files.
        
        Args:
            urls: List of JS URLs
            base_url: Base URL for resolving relative URLs
        
        Returns:
            List of JSFile objects
        """
        semaphore = asyncio.Semaphore(self.concurrent)
        js_files: List[JSFile] = []
        
        async def download_one(url: str) -> Optional[JSFile]:
            async with semaphore:
                try:
                    # Resolve relative URLs
                    full_url = urljoin(base_url, url)
                    
                    async with aiohttp.ClientSession(
                        timeout=aiohttp.ClientTimeout(total=self.timeout, connect=10)
                    ) as session:
                        headers = {"User-Agent": self.user_agent}
                        
                        # SECURITY: Check content-length before downloading
                        async with session.head(full_url, headers=headers) as head_resp:
                            content_length = int(head_resp.headers.get('content-length', 0))
                            max_size = 50 * 1024 * 1024  # 50MB limit
                            if content_length > max_size:
                                logger.warning(f"File too large ({content_length} bytes), skipping: {full_url}")
                                return None
                        
                        async with session.get(
                            full_url,
                            timeout=aiohttp.ClientTimeout(total=self.timeout),
                            headers=headers
                        ) as resp:
                            if resp.status != 200:
                                return None
                            
                            content = await resp.text()
                            content_type = resp.headers.get('Content-Type', 'application/javascript')
                            
                            return JSFile(
                                url=full_url,
                                content=content,
                                source=CollectionSource.KATANA,
                                timestamp=datetime.now(),
                                content_type=content_type,
                                status_code=resp.status,
                                metadata={
                                    "crawl_depth": self.depth,
                                    "base_url": base_url
                                }
                            )
                            
                except Exception as e:
                    logger.debug(f"Failed to download {url}: {e}")
                    return None
        
        tasks = [download_one(url) for url in urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result in results:
            if isinstance(result, JSFile):
                js_files.append(result)
        
        logger.info(f"Successfully downloaded {len(js_files)} JS files")
        return js_files
    
    def _is_js_url(self, url: str) -> bool:
        """Check if URL points to a JavaScript file."""
        if not url:
            return False
        
        # Check for .js extension
        parsed = urlparse(url)
        path = parsed.path.lower()
        
        if not (path.endswith('.js') or '.js?' in path or '.js#' in path):
            return False
        
        # Check exclusion patterns
        if self._exclude_regex.search(url):
            return False
        
        return True
    
    def _is_same_domain(self, url: str, base_domain: str) -> bool:
        """Check if URL is on the same domain."""
        try:
            parsed = urlparse(url)
            return parsed.netloc == base_domain or parsed.netloc.endswith(f'.{base_domain}')
        except:
            return False
    
    def _load_cookies(self) -> str:
        """Load cookies from Netscape format file."""
        if not self.cookies_file or not self.cookies_file.exists():
            return ""
        
        cookies = []
        try:
            with open(self.cookies_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        parts = line.split('\t')
                        if len(parts) >= 7:
                            name, value = parts[5], parts[6]
                            cookies.append(f"{name}={value}")
        except Exception as e:
            logger.warning(f"Failed to load cookies: {e}")
        
        return '; '.join(cookies)
    
    def set_exclusions(self, patterns: List[str]) -> None:
        """Set custom exclusion patterns."""
        self.exclude_patterns = patterns
        self._exclude_regex = re.compile('|'.join(patterns), re.IGNORECASE)
