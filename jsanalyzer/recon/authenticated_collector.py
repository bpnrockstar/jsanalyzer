"""
Authenticated Dynamic JavaScript Collector.
Uses headless browser with cookies to collect JS from authenticated pages.
"""

import logging
import asyncio
import hashlib
import json
from typing import List, Dict, Set, Optional, Any
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime

logger = logging.getLogger(__name__)

try:
    from playwright.async_api import async_playwright, Browser, BrowserContext, Page
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False
    logger.warning("Playwright not available. Install with: pip install playwright && playwright install")


def escape_js_string(s: str) -> str:
    """
    SECURITY: Escape a string for safe injection into JavaScript.
    Prevents XSS/JS injection when setting localStorage values.
    """
    # Replace problematic characters
    escapes = {
        '\\': '\\\\',
        "'": "\\'",
        '"': '\\"',
        '\n': '\\n',
        '\r': '\\r',
        '\t': '\\t',
        '\0': '',
        '<': '\\u003c',  # Prevent </script> injection
        '>': '\\u003e',
        '&': '\\u0026',
    }
    result = s
    for char, replacement in escapes.items():
        result = result.replace(char, replacement)
    return result


@dataclass
class AuthConfig:
    """Authentication configuration."""
    cookies: List[Dict[str, Any]] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    local_storage: Dict[str, str] = field(default_factory=dict)
    session_storage: Dict[str, str] = field(default_factory=dict)


@dataclass
class DynamicJSFile:
    """A dynamically collected JavaScript file."""
    url: str
    content: str
    sha256: str
    size: int
    source_page: str
    is_inline: bool = False
    saved_path: Optional[str] = None


class AuthenticatedCollector:
    """
    Collects JavaScript using authenticated headless browser sessions.
    
    Features:
    - Cookie-based authentication
    - LocalStorage/SessionStorage injection
    - Captures dynamically loaded JS
    - Intercepts XHR/Fetch responses containing JS
    - Handles SPAs (React, Angular, Vue)
    """
    
    def __init__(self, output_dir: str = "./output"):
        self.output_dir = Path(output_dir)
        self.js_dir = self.output_dir / "js_files"
        self.js_dir.mkdir(parents=True, exist_ok=True)
        
        self.collected_hashes: Set[str] = set()
        self.collected_js: List[DynamicJSFile] = []
        
        self.stats = {
            "pages_visited": 0,
            "js_collected": 0,
            "inline_scripts": 0,
            "external_scripts": 0,
            "duplicates": 0
        }
    
    @staticmethod
    def load_cookies_from_file(filepath: str) -> List[Dict[str, Any]]:
        """
        Load cookies from a JSON file (e.g., exported from browser).
        
        Supports formats:
        - Netscape/wget format
        - JSON array format
        - Cookie-Editor extension format
        """
        with open(filepath, 'r') as f:
            data = json.load(f)
        
        cookies = []
        
        if isinstance(data, list):
            for item in data:
                cookie = {
                    "name": item.get("name", ""),
                    "value": item.get("value", ""),
                    "domain": item.get("domain", ""),
                    "path": item.get("path", "/"),
                    "httpOnly": item.get("httpOnly", False),
                    "secure": item.get("secure", False),
                }
                if item.get("expirationDate"):
                    cookie["expires"] = item["expirationDate"]
                cookies.append(cookie)
        
        return cookies
    
    async def collect_authenticated(
        self,
        urls: List[str],
        auth: AuthConfig,
        headless: bool = True,
        wait_time: int = 5000,
        scroll: bool = True
    ) -> List[DynamicJSFile]:
        """
        Collect JS from URLs using authenticated session.
        
        Args:
            urls: List of URLs to visit
            auth: Authentication configuration
            headless: Run browser in headless mode
            wait_time: Time to wait for dynamic content (ms)
            scroll: Scroll page to trigger lazy loading
        
        Returns:
            List of collected JS files
        """
        if not PLAYWRIGHT_AVAILABLE:
            logger.error("Playwright not available!")
            return []
        
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=headless)
            context = await browser.new_context(
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            )
            
            # Inject cookies
            if auth.cookies:
                await context.add_cookies(auth.cookies)
                logger.info(f"Loaded {len(auth.cookies)} cookies")
            
            # Set up response interception
            intercepted_js: List[Dict] = []
            
            async def handle_response(response):
                """Intercept JS responses."""
                content_type = response.headers.get("content-type", "")
                if "javascript" in content_type or response.url.endswith(".js"):
                    try:
                        body = await response.text()
                        if len(body) > 50:
                            intercepted_js.append({
                                "url": response.url,
                                "content": body
                            })
                    except:
                        pass
            
            page = await context.new_page()
            page.on("response", handle_response)
            
            for url in urls:
                try:
                    await self._collect_from_page(
                        page, url, auth, wait_time, scroll
                    )
                    self.stats["pages_visited"] += 1
                except Exception as e:
                    logger.error(f"Error collecting {url}: {e}")
            
            # Process intercepted JS
            for js in intercepted_js:
                self._process_collected(
                    js["url"], js["content"], url, is_inline=False
                )
            
            await browser.close()
        
        return self.collected_js
    
    async def _collect_from_page(
        self,
        page: 'Page',
        url: str,
        auth: AuthConfig,
        wait_time: int,
        scroll: bool
    ) -> None:
        """Collect JS from a single page."""
        logger.info(f"Collecting from: {url}")
        
        await page.goto(url, wait_until="networkidle", timeout=60000)
        
        # Inject localStorage (SECURITY: escape values to prevent JS injection)
        if auth.local_storage:
            for key, value in auth.local_storage.items():
                safe_key = escape_js_string(key)
                safe_value = escape_js_string(value)
                await page.evaluate(f"localStorage.setItem('{safe_key}', '{safe_value}')")
        
        # Inject sessionStorage (SECURITY: escape values to prevent JS injection)
        if auth.session_storage:
            for key, value in auth.session_storage.items():
                safe_key = escape_js_string(key)
                safe_value = escape_js_string(value)
                await page.evaluate(f"sessionStorage.setItem('{safe_key}', '{safe_value}')")
        
        # Wait for dynamic content
        await page.wait_for_timeout(wait_time)
        
        # Scroll to trigger lazy loading
        if scroll:
            await self._scroll_page(page)
        
        # Collect external scripts
        scripts = await page.query_selector_all("script[src]")
        for script in scripts:
            src = await script.get_attribute("src")
            if src:
                full_url = src if src.startswith("http") else f"{url.rstrip('/')}/{src.lstrip('/')}"
                try:
                    content = await page.evaluate(
                        f"""async () => {{
                            const resp = await fetch("{full_url}");
                            return await resp.text();
                        }}"""
                    )
                    if content:
                        self._process_collected(full_url, content, url, is_inline=False)
                        self.stats["external_scripts"] += 1
                except:
                    pass
        
        # Collect inline scripts
        inline_scripts = await page.query_selector_all("script:not([src])")
        for i, script in enumerate(inline_scripts):
            content = await script.inner_text()
            if content and len(content) > 50:
                inline_url = f"{url}#inline_{i}"
                self._process_collected(inline_url, content, url, is_inline=True)
                self.stats["inline_scripts"] += 1
    
    async def _scroll_page(self, page: 'Page') -> None:
        """Scroll page to trigger lazy loading."""
        try:
            await page.evaluate("""
                async () => {
                    await new Promise((resolve) => {
                        let totalHeight = 0;
                        const distance = 500;
                        const timer = setInterval(() => {
                            window.scrollBy(0, distance);
                            totalHeight += distance;
                            if (totalHeight >= document.body.scrollHeight) {
                                clearInterval(timer);
                                window.scrollTo(0, 0);
                                resolve();
                            }
                        }, 100);
                    });
                }
            """)
        except:
            pass
    
    def _process_collected(
        self,
        url: str,
        content: str,
        source_page: str,
        is_inline: bool
    ) -> None:
        """Process and store collected JS with deduplication."""
        sha256 = hashlib.sha256(content.encode()).hexdigest()
        
        # Check duplicate
        if sha256 in self.collected_hashes:
            self.stats["duplicates"] += 1
            return
        
        self.collected_hashes.add(sha256)
        
        # Save to file
        filename = f"{'inline_' if is_inline else ''}{sha256[:16]}.js"
        filepath = self.js_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(f"// Source: {url}\n")
            f.write(f"// Page: {source_page}\n")
            f.write(f"// SHA256: {sha256}\n\n")
            f.write(content)
        
        js_file = DynamicJSFile(
            url=url,
            content=content,
            sha256=sha256,
            size=len(content),
            source_page=source_page,
            is_inline=is_inline,
            saved_path=str(filepath)
        )
        
        self.collected_js.append(js_file)
        self.stats["js_collected"] += 1
    
    def get_stats(self) -> Dict:
        """Get collection statistics."""
        return self.stats
