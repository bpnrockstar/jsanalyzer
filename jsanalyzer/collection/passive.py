"""
Passive JavaScript Collection using Wayback Machine and GAU.
Fetches historical JavaScript URLs without active interaction.
"""

import asyncio
import logging
import subprocess
import re
from typing import List, Optional, Set
from urllib.parse import urlparse, urljoin
from datetime import datetime
from pathlib import Path
import aiohttp

from jsanalyzer.collection.deduplication import JSFile, CollectionSource

logger = logging.getLogger(__name__)


class PassiveCollector:
    """
    Passive JavaScript collector using historical data sources.
    
    Sources:
    - Wayback Machine (web.archive.org)
    - GAU (GetAllUrls) - aggregates multiple sources
    
    These methods don't interact with the target directly, reducing detection risk.
    """
    
    def __init__(
        self,
        timeout: int = 30,
        max_concurrent: int = 10,
        user_agent: str = "JSAnalyzer/1.0"
    ):
        """
        Initialize the passive collector.
        
        Args:
            timeout: Request timeout in seconds
            max_concurrent: Maximum concurrent requests
            user_agent: User agent string for requests
        """
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.user_agent = user_agent
        
        # JS file pattern
        self.js_pattern = re.compile(r'\.js(\?|$|#)', re.IGNORECASE)
        
        # Exclusion patterns (CDNs, libraries we don't need to analyze)
        self.exclude_patterns = [
            r'jquery[-.]?\d*\.?(min\.)?js',
            r'bootstrap[-.]?\d*\.?(min\.)?js',
            r'angular[-.]?\d*\.?(min\.)?js',
            r'react[-.]?\d*\.?(min\.)?js',
            r'vue[-.]?\d*\.?(min\.)?js',
            r'cdn\.jsdelivr\.net',
            r'cdnjs\.cloudflare\.com',
            r'unpkg\.com',
            r'ajax\.googleapis\.com',
        ]
        self._exclude_regex = re.compile('|'.join(self.exclude_patterns), re.IGNORECASE)
    
    async def collect(self, target: str) -> List[JSFile]:
        """
        Collect JavaScript URLs from all passive sources.
        
        Args:
            target: Target domain or URL
        
        Returns:
            List of JSFile objects
        """
        domain = self._extract_domain(target)
        logger.info(f"Starting passive collection for: {domain}")
        
        # Collect URLs from all sources concurrently
        wayback_task = self.collect_wayback(domain)
        gau_task = self.collect_gau(domain)
        
        results = await asyncio.gather(wayback_task, gau_task, return_exceptions=True)
        
        all_urls: Set[str] = set()
        
        for result in results:
            if isinstance(result, Exception):
                logger.error(f"Collection failed: {result}")
            elif result:
                all_urls.update(result)
        
        # Filter to JS files only
        js_urls = [url for url in all_urls if self._is_js_url(url)]
        logger.info(f"Found {len(js_urls)} unique JavaScript URLs")
        
        # Download and create JSFile objects
        js_files = await self._download_files(js_urls)
        
        return js_files
    
    async def collect_wayback(self, domain: str) -> List[str]:
        """
        Collect JavaScript URLs from Wayback Machine CDX API.
        
        Args:
            domain: Target domain
        
        Returns:
            List of JS URLs
        """
        logger.info(f"Querying Wayback Machine for: {domain}")
        
        cdx_url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url=*.{domain}/*"
            f"&output=json"
            f"&fl=original"
            f"&filter=mimetype:application/javascript"
            f"&collapse=urlkey"
        )
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    cdx_url,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers={"User-Agent": self.user_agent}
                ) as response:
                    if response.status != 200:
                        logger.warning(f"Wayback returned status {response.status}")
                        return []
                    
                    data = await response.json()
                    
                    # First row is header, skip it
                    urls = [row[0] for row in data[1:]] if len(data) > 1 else []
                    
                    logger.info(f"Wayback Machine found {len(urls)} JS URLs")
                    return urls
                    
        except asyncio.TimeoutError:
            logger.warning("Wayback Machine request timed out")
            return []
        except Exception as e:
            logger.error(f"Wayback Machine error: {e}")
            return []
    
    async def collect_gau(self, domain: str) -> List[str]:
        """
        Collect JavaScript URLs using GAU (GetAllUrls).
        
        GAU aggregates URLs from:
        - Wayback Machine
        - Common Crawl
        - OTX (AlienVault)
        - URLScan
        
        Args:
            domain: Target domain
        
        Returns:
            List of JS URLs
        """
        logger.info(f"Running GAU for: {domain}")
        
        try:
            # Run gau command
            process = await asyncio.create_subprocess_exec(
                "gau",
                "--threads", "5",
                "--timeout", str(self.timeout),
                "--o", "-",
                domain,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=self.timeout * 2
            )
            
            if process.returncode != 0:
                # GAU might not be installed
                logger.warning(f"GAU failed or not installed: {stderr.decode()[:200]}")
                return await self._fallback_gau_api(domain)
            
            urls = stdout.decode().strip().split('\n')
            urls = [u for u in urls if u and self._is_js_url(u)]
            
            logger.info(f"GAU found {len(urls)} JS URLs")
            return urls
            
        except FileNotFoundError:
            logger.warning("GAU not installed, using fallback API method")
            return await self._fallback_gau_api(domain)
        except asyncio.TimeoutError:
            logger.warning("GAU timed out")
            return []
        except Exception as e:
            logger.error(f"GAU error: {e}")
            return []
    
    async def _fallback_gau_api(self, domain: str) -> List[str]:
        """
        Fallback method using direct API calls when gau is not installed.
        
        Queries:
        - Common Crawl Index
        - URLScan.io
        """
        urls: Set[str] = set()
        
        # Common Crawl
        cc_urls = await self._query_common_crawl(domain)
        urls.update(cc_urls)
        
        # URLScan
        urlscan_urls = await self._query_urlscan(domain)
        urls.update(urlscan_urls)
        
        return list(urls)
    
    async def _query_common_crawl(self, domain: str) -> List[str]:
        """Query Common Crawl index for JS URLs."""
        try:
            # Get latest index
            index_url = "https://index.commoncrawl.org/collinfo.json"
            
            async with aiohttp.ClientSession() as session:
                async with session.get(index_url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    if resp.status != 200:
                        return []
                    indexes = await resp.json()
                
                if not indexes:
                    return []
                
                # Query the latest index
                latest_index = indexes[0]["cdx-api"]
                search_url = f"{latest_index}?url=*.{domain}&output=json&filter=mimetype:application/javascript"
                
                async with session.get(
                    search_url,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers={"User-Agent": self.user_agent}
                ) as resp:
                    if resp.status != 200:
                        return []
                    
                    text = await resp.text()
                    urls = []
                    for line in text.strip().split('\n'):
                        if line:
                            try:
                                import json
                                data = json.loads(line)
                                urls.append(data.get('url', ''))
                            except:
                                pass
                    
                    return [u for u in urls if u]
                    
        except Exception as e:
            logger.debug(f"Common Crawl query failed: {e}")
            return []
    
    async def _query_urlscan(self, domain: str) -> List[str]:
        """Query URLScan.io for JS URLs."""
        try:
            search_url = f"https://urlscan.io/api/v1/search/?q=domain:{domain}"
            
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    search_url,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers={"User-Agent": self.user_agent}
                ) as resp:
                    if resp.status != 200:
                        return []
                    
                    data = await resp.json()
                    
                    urls = []
                    for result in data.get('results', []):
                        page_url = result.get('page', {}).get('url', '')
                        if self._is_js_url(page_url):
                            urls.append(page_url)
                    
                    return urls
                    
        except Exception as e:
            logger.debug(f"URLScan query failed: {e}")
            return []
    
    async def _download_files(self, urls: List[str]) -> List[JSFile]:
        """
        Download JavaScript files from URLs.
        
        Args:
            urls: List of JS URLs
        
        Returns:
            List of JSFile objects with content
        """
        semaphore = asyncio.Semaphore(self.max_concurrent)
        js_files: List[JSFile] = []
        
        async def download_one(url: str) -> Optional[JSFile]:
            async with semaphore:
                try:
                    async with aiohttp.ClientSession(
                        timeout=aiohttp.ClientTimeout(total=self.timeout, connect=10)
                    ) as session:
                        # SECURITY: Check content-length before downloading
                        async with session.head(
                            url,
                            headers={"User-Agent": self.user_agent}
                        ) as head_resp:
                            content_length = int(head_resp.headers.get('content-length', 0))
                            max_size = 50 * 1024 * 1024  # 50MB limit
                            if content_length > max_size:
                                logger.warning(f"File too large ({content_length} bytes), skipping: {url}")
                                return None
                        
                        async with session.get(
                            url,
                            timeout=aiohttp.ClientTimeout(total=self.timeout),
                            headers={"User-Agent": self.user_agent}
                        ) as resp:
                            if resp.status != 200:
                                return None
                            
                            content = await resp.text()
                            content_type = resp.headers.get('Content-Type', 'application/javascript')
                            
                            # Determine source based on URL
                            source = CollectionSource.WAYBACK if 'archive.org' in url else CollectionSource.GAU
                            
                            return JSFile(
                                url=url,
                                content=content,
                                source=source,
                                timestamp=datetime.now(),
                                content_type=content_type,
                                status_code=resp.status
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
    
    def _extract_domain(self, target: str) -> str:
        """Extract domain from URL or return as-is if already a domain."""
        if target.startswith(('http://', 'https://')):
            parsed = urlparse(target)
            return parsed.netloc
        return target.lstrip('www.')
    
    def _is_js_url(self, url: str) -> bool:
        """Check if URL points to a JavaScript file."""
        if not url:
            return False
        
        # Check if it matches JS pattern
        if not self.js_pattern.search(url):
            return False
        
        # Check exclusion patterns
        if self._exclude_regex.search(url):
            return False
        
        return True
    
    def set_exclusions(self, patterns: List[str]) -> None:
        """
        Set custom exclusion patterns.
        
        Args:
            patterns: List of regex patterns to exclude
        """
        self.exclude_patterns = patterns
        self._exclude_regex = re.compile('|'.join(patterns), re.IGNORECASE)
