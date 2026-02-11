"""
Dynamic JavaScript Collection using Playwright.
Uses headless browser to discover dynamically loaded JavaScript.

Enhanced with IAST (Interactive Application Security Testing) capabilities:
- Injects hook scripts to monitor dangerous sinks
- Detects canary tokens in runtime to verify vulnerabilities
- Bridges static analysis findings with dynamic confirmation
"""

import asyncio
import logging
import re
import json
from typing import List, Optional, Set, Dict, Any
from urllib.parse import urlparse
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, field

from jsanalyzer.collection.deduplication import JSFile, CollectionSource

logger = logging.getLogger(__name__)

try:
    from playwright.async_api import async_playwright, Page, BrowserContext, ConsoleMessage
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False
    # Define stubs so type hints don't cause NameError at class definition time
    Page = None
    BrowserContext = None
    ConsoleMessage = None
    logger.warning("Playwright not available. Install: pip install playwright && playwright install")

try:
    from jsanalyzer.poc_generator.hook_generator import IASTHookGenerator, IASTFinding
    IAST_AVAILABLE = True
except ImportError:
    IAST_AVAILABLE = False
    logger.debug("IAST hook generator not available")


class DynamicCollector:
    """
    Dynamic JS collector using Playwright headless browser.
    
    Enhanced with IAST capabilities for Interactive Application Security Testing.
    Injects hooks into page context to monitor dangerous sinks and detect
    canary tokens at runtime, providing dynamic validation of static findings.
    """
    
    # IAST console message prefix to identify hook reports
    IAST_PREFIX = "[IAST_MATCH]"
    IAST_LOG_PREFIX = "[IAST_LOG]"
    
    def __init__(
        self,
        timeout: int = 60,
        scroll_count: int = 5,
        click_interactive: bool = True,
        wait_after_action: float = 1.0,
        headless: bool = True,
        browser_type: str = "chromium",
        user_agent: Optional[str] = None,
        cookies_file: Optional[Path] = None,
        # IAST Configuration
        enable_iast: bool = True,
        iast_canary_tokens: Optional[List[str]] = None,
        iast_beacon_endpoint: Optional[str] = None,
        iast_verbose: bool = False
    ):
        if not PLAYWRIGHT_AVAILABLE:
            raise ImportError("Playwright required. pip install playwright && playwright install")
        
        self.timeout = timeout * 1000
        self.scroll_count = scroll_count
        self.click_interactive = click_interactive
        self.wait_after_action = wait_after_action
        self.headless = headless
        self.browser_type = browser_type
        self.user_agent = user_agent or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0"
        self.cookies_file = cookies_file
        self.viewport = {"width": 1920, "height": 1080}
        
        # Collection state
        self._collected_urls: Set[str] = set()
        self._collected_files: List[JSFile] = []
        
        # IAST Configuration
        self.enable_iast = enable_iast and IAST_AVAILABLE
        self.iast_canary_tokens = iast_canary_tokens
        self.iast_beacon_endpoint = iast_beacon_endpoint
        self.iast_verbose = iast_verbose
        
        # IAST Findings storage - verified dynamic findings
        self._iast_findings: List[IASTFinding] = [] if IAST_AVAILABLE else []
        self._iast_raw_logs: List[Dict[str, Any]] = []
        
        # Initialize IAST hook generator
        self._iast_hook_script: Optional[str] = None
        if self.enable_iast:
            self._initialize_iast_hooks()
        
        self.exclude_patterns = [r'jquery', r'bootstrap', r'google-analytics', r'cdn\.jsdelivr']
        self._exclude_regex = re.compile('|'.join(self.exclude_patterns), re.IGNORECASE)
    
    def _initialize_iast_hooks(self) -> None:
        """Initialize IAST hook generator and create hook script."""
        if not IAST_AVAILABLE:
            logger.warning("IAST not available: IASTHookGenerator not found")
            self.enable_iast = False
            return
        
        try:
            generator = IASTHookGenerator(
                canary_tokens=self.iast_canary_tokens,
                beacon_endpoint=self.iast_beacon_endpoint,
                verbose=self.iast_verbose
            )
            self._iast_hook_script = generator.generate_hook_script()
            logger.info("IAST hooks initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize IAST hooks: {e}")
            self.enable_iast = False
    
    def _parse_iast_message(self, text: str) -> Optional[Dict[str, Any]]:
        """Parse IAST finding from console message."""
        try:
            # Extract JSON after the prefix
            if self.IAST_PREFIX in text:
                json_start = text.find(self.IAST_PREFIX) + len(self.IAST_PREFIX)
                json_str = text[json_start:].strip()
                return json.loads(json_str)
        except json.JSONDecodeError as e:
            logger.debug(f"Failed to parse IAST message: {e}")
        return None
    
    def _create_iast_finding(self, data: Dict[str, Any], page_url: str) -> Optional[Any]:
        """Create IASTFinding from parsed message data."""
        if not IAST_AVAILABLE:
            return None
        
        try:
            return IASTFinding(
                sink_type=data.get("sink_type", "unknown"),
                sink_function=data.get("sink_function", "unknown"),
                payload=data.get("payload", ""),
                canary_matched=data.get("canary_matched", ""),
                timestamp=datetime.fromisoformat(data.get("timestamp", datetime.now().isoformat()).replace('Z', '+00:00')),
                url=data.get("url", page_url),
                stack_trace=data.get("stack_trace", ""),
                request_url=data.get("request_url"),
                request_method=data.get("request_method"),
                severity=self._determine_severity(data.get("sink_type", ""))
            )
        except Exception as e:
            logger.debug(f"Failed to create IAST finding: {e}")
            return None
    
    def _determine_severity(self, sink_type: str) -> str:
        """Determine severity based on sink type."""
        high_severity = ["code_execution", "dom_xss", "ssrf"]
        medium_severity = ["open_redirect", "data_exfil", "postmessage"]
        
        if sink_type in high_severity:
            return "high"
        elif sink_type in medium_severity:
            return "medium"
        return "low"
    
    async def _handle_console_message(self, msg: Any, page_url: str) -> None:
        """Handle console messages from page, looking for IAST findings."""
        try:
            text = msg.text
            
            # Check for IAST match
            if self.IAST_PREFIX in text:
                logger.info(f"IAST Match detected: {text[:200]}...")
                
                finding_data = self._parse_iast_message(text)
                if finding_data:
                    self._iast_raw_logs.append(finding_data)
                    
                    finding = self._create_iast_finding(finding_data, page_url)
                    if finding:
                        self._iast_findings.append(finding)
                        logger.info(
                            f"Verified Dynamic Finding: {finding.sink_type} via {finding.sink_function} "
                            f"(canary: {finding.canary_matched})"
                        )
            
            # Log verbose IAST logs if enabled
            elif self.IAST_LOG_PREFIX in text and self.iast_verbose:
                logger.debug(f"IAST Log: {text}")
                
        except Exception as e:
            logger.debug(f"Error handling console message: {e}")
    
    async def collect(self, target: str, inject_canaries: Optional[List[str]] = None) -> List[JSFile]:
        """
        Collect JavaScript files using headless browser with IAST instrumentation.
        
        Args:
            target: URL to collect JavaScript from
            inject_canaries: Optional list of canary tokens to inject for testing
        
        Returns:
            List of collected JSFile objects
        
        Side Effects:
            Populates self._iast_findings with verified dynamic findings
        """
        if not target.startswith(('http://', 'https://')):
            target = f"https://{target}"
        
        logger.info(f"Starting dynamic collection for: {target}")
        if self.enable_iast:
            logger.info("IAST instrumentation enabled")
        
        self._collected_urls.clear()
        self._collected_files.clear()
        self._iast_findings.clear() if hasattr(self, '_iast_findings') else None
        self._iast_raw_logs.clear() if hasattr(self, '_iast_raw_logs') else None
        
        async with async_playwright() as p:
            browser = await getattr(p, self.browser_type).launch(headless=self.headless)
            context = await browser.new_context(
                user_agent=self.user_agent, viewport=self.viewport, ignore_https_errors=True
            )
            
            if self.cookies_file:
                await self._load_cookies(context)
            
            page = await context.new_page()
            
            # =========================================================
            # IAST: Inject hooks BEFORE navigation
            # =========================================================
            if self.enable_iast and self._iast_hook_script:
                try:
                    await page.add_init_script(self._iast_hook_script)
                    logger.debug("IAST hooks injected via add_init_script")
                except Exception as e:
                    logger.error(f"Failed to inject IAST hooks: {e}")
            
            # =========================================================
            # IAST: Set up console message listener
            # =========================================================
            if self.enable_iast:
                page.on("console", lambda msg: asyncio.create_task(
                    self._handle_console_message(msg, target)
                ))
            
            await self._setup_interception(page, target)
            
            try:
                await page.goto(target, timeout=self.timeout, wait_until="networkidle")
                await asyncio.sleep(self.wait_after_action)
                
                # =====================================================
                # IAST: Inject test canaries if provided
                # =====================================================
                if inject_canaries and self.enable_iast:
                    await self._inject_test_canaries(page, inject_canaries)
                
                await self._extract_inline_scripts(page, target)
                await self._perform_scrolling(page)
                if self.click_interactive:
                    await self._click_interactive_elements(page)
                await asyncio.sleep(self.wait_after_action * 2)
                
                # Wait a bit longer for any async IAST events
                if self.enable_iast:
                    await asyncio.sleep(1.0)
                    
            except Exception as e:
                logger.error(f"Error during dynamic collection: {e}")
            finally:
                await context.close()
                await browser.close()
        
        logger.info(f"Dynamic collection found {len(self._collected_files)} JS files")
        if self.enable_iast:
            logger.info(f"IAST found {len(self._iast_findings)} verified dynamic findings")
        
        return self._collected_files
    
    async def _inject_test_canaries(self, page: Page, canaries: List[str]) -> None:
        """
        Inject test canary tokens into the page to trigger IAST hooks.
        Useful for testing and validation.
        """
        for canary in canaries:
            try:
                # Try various injection methods to trigger sinks
                await page.evaluate(f"""() => {{
                    // Test eval
                    try {{ eval('{canary}'); }} catch(e) {{}}
                    
                    // Test innerHTML
                    try {{
                        const div = document.createElement('div');
                        div.innerHTML = '<span>{canary}</span>';
                    }} catch(e) {{}}
                    
                    // Test fetch
                    try {{
                        fetch('https://example.com/test?q={canary}');
                    }} catch(e) {{}}
                }}""")
                logger.debug(f"Injected test canary: {canary}")
            except Exception as e:
                logger.debug(f"Failed to inject canary {canary}: {e}")
    
    @property
    def iast_findings(self) -> List[Any]:
        """Get list of verified IAST findings."""
        return self._iast_findings
    
    def get_iast_findings_summary(self) -> Dict[str, Any]:
        """Get summary of IAST findings."""
        if not self._iast_findings:
            return {"total": 0, "by_type": {}, "by_severity": {}}
        
        by_type: Dict[str, int] = {}
        by_severity: Dict[str, int] = {}
        
        for finding in self._iast_findings:
            sink_type = finding.sink_type if hasattr(finding, 'sink_type') else 'unknown'
            severity = finding.severity if hasattr(finding, 'severity') else 'unknown'
            
            by_type[sink_type] = by_type.get(sink_type, 0) + 1
            by_severity[severity] = by_severity.get(severity, 0) + 1
        
        return {
            "total": len(self._iast_findings),
            "by_type": by_type,
            "by_severity": by_severity,
            "findings": [f.to_dict() for f in self._iast_findings if hasattr(f, 'to_dict')]
        }
    
    async def _setup_interception(self, page: Page, base_url: str) -> None:
        """Set up network request interception to capture JS files."""
        async def handle_response(response):
            try:
                url = response.url
                content_type = response.headers.get('content-type', '')
                is_js = 'javascript' in content_type or url.endswith('.js') or '.js?' in url
                
                if not is_js or self._exclude_regex.search(url) or url in self._collected_urls:
                    return
                
                self._collected_urls.add(url)
                try:
                    content = await response.text()
                except:
                    content = ""
                
                self._collected_files.append(JSFile(
                    url=url, content=content, source=CollectionSource.PLAYWRIGHT,
                    timestamp=datetime.now(), content_type=content_type, status_code=response.status,
                    metadata={"base_url": base_url, "collected_by": "network_interception"}
                ))
            except Exception as e:
                logger.debug(f"Error handling response: {e}")
        
        page.on("response", handle_response)
    
    async def _extract_inline_scripts(self, page: Page, base_url: str) -> None:
        """Extract inline script tags from the page."""
        try:
            scripts = await page.evaluate("""() => {
                const scripts = [];
                document.querySelectorAll('script').forEach((s, i) => {
                    if (!s.src && s.textContent.trim().length > 50)
                        scripts.push({index: i, content: s.textContent, type: s.type || 'text/javascript'});
                });
                return scripts;
            }""")
            
            for script in scripts:
                self._collected_files.append(JSFile(
                    url=f"{base_url}#inline-script-{script['index']}", content=script['content'],
                    source=CollectionSource.PLAYWRIGHT, timestamp=datetime.now(),
                    metadata={"is_inline": True}
                ))
        except Exception as e:
            logger.debug(f"Error extracting inline scripts: {e}")
    
    async def _perform_scrolling(self, page: Page) -> None:
        """Perform scrolling to trigger lazy-loaded content."""
        try:
            for i in range(self.scroll_count):
                await page.evaluate("window.scrollBy(0, window.innerHeight)")
                await asyncio.sleep(self.wait_after_action)
        except Exception as e:
            logger.debug(f"Error during scrolling: {e}")
    
    async def _click_interactive_elements(self, page: Page) -> None:
        """Click interactive elements to trigger lazy loading."""
        selectors = ['button:not([disabled])', '[role="button"]', '[role="tab"]', '.accordion-header']
        clicked = 0
        
        for selector in selectors:
            if clicked >= 15:
                break
            try:
                elements = await page.query_selector_all(selector)
                for el in elements[:3]:
                    try:
                        if await el.is_visible():
                            await el.click(timeout=2000)
                            clicked += 1
                            await asyncio.sleep(self.wait_after_action * 0.5)
                    except:
                        continue
            except:
                continue
    
    async def _load_cookies(self, context: BrowserContext) -> None:
        """Load cookies into the browser context."""
        if not self.cookies_file or not self.cookies_file.exists():
            return
        try:
            cookies = []
            with open(self.cookies_file, 'r') as f:
                for line in f:
                    if line.strip() and not line.startswith('#'):
                        parts = line.strip().split('\t')
                        if len(parts) >= 7:
                            cookies.append({'domain': parts[0], 'path': parts[2], 'name': parts[5], 'value': parts[6]})
            if cookies:
                await context.add_cookies(cookies)
        except Exception as e:
            logger.warning(f"Failed to load cookies: {e}")
