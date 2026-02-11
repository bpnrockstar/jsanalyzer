"""
Main Recon Pipeline.
Orchestrates the complete recon-to-analysis workflow.
"""

import logging
import asyncio
from typing import List, Dict, Set, Optional, Any
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime

from jsanalyzer.recon.subdomain_enum import SubdomainEnumerator, SubdomainResult
from jsanalyzer.recon.js_collector import JSURLCollector, CollectedJS
from jsanalyzer.recon.authenticated_collector import AuthenticatedCollector, AuthConfig

logger = logging.getLogger(__name__)


@dataclass
class ReconResult:
    """Complete recon result."""
    domain: str
    subdomains: Set[str] = field(default_factory=set)
    js_urls: Set[str] = field(default_factory=set)
    js_files: List[Any] = field(default_factory=list)
    output_dir: str = ""
    stats: Dict = field(default_factory=dict)
    timestamp: str = ""
    
    def __post_init__(self):
        self.timestamp = datetime.now().isoformat()


class ReconPipeline:
    """
    Complete Reconnaissance Pipeline.
    
    Workflow:
    1. Get domain from user
    2. Subdomain enumeration (subfinder + assetfinder)
    3. JS URL collection (GAU + wayback + katana)
    4. Authenticated collection (cookies + headless)
    5. Deduplication and save each file
    6. Ready for analysis
    """
    
    def __init__(self, output_dir: str = "./output"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self.subdomain_enum = SubdomainEnumerator(output_dir)
        self.js_collector = JSURLCollector(output_dir)
        self.auth_collector = AuthenticatedCollector(output_dir)
        
        self.result: Optional[ReconResult] = None
    
    def run(
        self,
        domain: str,
        cookies_file: Optional[str] = None,
        auth_urls: Optional[List[str]] = None,
        use_katana: bool = False,  # Disabled by default - too slow
        filter_alive: bool = True
    ) -> ReconResult:
        """
        Run complete recon pipeline.
        
        Args:
            domain: Target domain (e.g., example.com)
            cookies_file: Path to cookies JSON file for auth
            auth_urls: URLs requiring authentication
            use_katana: Use active crawling
            filter_alive: Only scan alive subdomains
        
        Returns:
            ReconResult with all collected data
        """
        logger.info("=" * 60)
        logger.info(f"JSANALYZER RECON PIPELINE")
        logger.info(f"Target: {domain}")
        logger.info("=" * 60)
        
        self.result = ReconResult(domain=domain, output_dir=str(self.output_dir))
        
        # Phase 1: Subdomain Enumeration
        logger.info("\n[1/5] SUBDOMAIN ENUMERATION")
        logger.info("-" * 40)
        sub_result = self.subdomain_enum.enumerate(domain)
        self.result.subdomains = sub_result.subdomains
        self.result.stats["subdomains"] = len(sub_result.subdomains)
        
        # Filter alive if requested
        if filter_alive and sub_result.subdomains:
            logger.info("Filtering alive subdomains...")
            self.result.subdomains = self.subdomain_enum.filter_alive(sub_result.subdomains)
            self.result.stats["alive_subdomains"] = len(self.result.subdomains)
        
        # Add main domain
        self.result.subdomains.add(domain)
        self.result.subdomains.add(f"www.{domain}")
        
        logger.info(f"Total subdomains: {len(self.result.subdomains)}")
        
        # Phase 2: JS URL Collection
        logger.info("\n[2/5] PASSIVE JS COLLECTION (GAU + Wayback)")
        logger.info("-" * 40)
        url_results = self.js_collector.collect_from_subdomains(
            self.result.subdomains, 
            use_katana=False  # First passive
        )
        
        for sub, result in url_results.items():
            self.result.js_urls.update(result.js_urls)
        
        self.result.stats["passive_js_urls"] = len(self.result.js_urls)
        logger.info(f"Passive JS URLs: {len(self.result.js_urls)}")
        
        # Phase 3: Active Crawling (Disabled - too slow, passive sources are sufficient)
        # Katana was taking 15+ minutes per scan. GAU + Wayback provide good coverage.
        # To re-enable: set use_katana=True in run() call
        if False:  # Disabled: use_katana
            logger.info("\n[3/5] ACTIVE CRAWLING (Katana)")
            logger.info("-" * 40)
            for sub in list(self.result.subdomains)[:20]:  # Limit for speed
                result = self.js_collector._collect_for_subdomain(sub, use_katana=True)
                self.result.js_urls.update(result.js_urls)
            
            self.result.stats["after_katana"] = len(self.result.js_urls)
            logger.info(f"After Katana: {len(self.result.js_urls)}")
        
        # Phase 4: Download and Deduplicate
        logger.info("\n[4/5] DOWNLOADING JS FILES")
        logger.info("-" * 40)
        
        # Async download
        collected = asyncio.get_event_loop().run_until_complete(
            self.js_collector.download_all(self.result.js_urls)
        )
        self.result.js_files.extend(collected)
        self.result.stats["downloaded"] = len(collected)
        self.result.stats.update(self.js_collector.get_stats())
        
        logger.info(f"Downloaded unique JS: {len(collected)}")
        
        # Phase 5: Authenticated Collection (if cookies provided)
        if cookies_file and auth_urls:
            logger.info("\n[5/5] AUTHENTICATED COLLECTION")
            logger.info("-" * 40)
            
            cookies = self.auth_collector.load_cookies_from_file(cookies_file)
            auth_config = AuthConfig(cookies=cookies)
            
            auth_collected = asyncio.get_event_loop().run_until_complete(
                self.auth_collector.collect_authenticated(
                    auth_urls, auth_config, headless=True
                )
            )
            
            # Add to results (already deduplicated)
            for js in auth_collected:
                # Convert to CollectedJS format
                collected_js = CollectedJS(
                    url=js.url,
                    content=js.content,
                    sha256=js.sha256,
                    size=js.size,
                    source="authenticated",
                    saved_path=js.saved_path
                )
                self.result.js_files.append(collected_js)
            
            self.result.stats["authenticated"] = len(auth_collected)
            logger.info(f"Authenticated JS: {len(auth_collected)}")
        
        # Summary
        logger.info("\n" + "=" * 60)
        logger.info("RECON COMPLETE")
        logger.info(f"Subdomains: {len(self.result.subdomains)}")
        logger.info(f"JS URLs found: {len(self.result.js_urls)}")
        logger.info(f"Unique JS files: {len(self.result.js_files)}")
        logger.info(f"Output: {self.output_dir}")
        logger.info("=" * 60)
        
        # Save summary
        self._save_summary()
        
        return self.result
    
    def _save_summary(self) -> None:
        """Save recon summary to file."""
        import json
        
        summary = {
            "domain": self.result.domain,
            "timestamp": self.result.timestamp,
            "subdomains": list(self.result.subdomains),
            "js_url_count": len(self.result.js_urls),
            "js_file_count": len(self.result.js_files),
            "stats": self.result.stats,
            "js_files": [
                {
                    "url": js.url,
                    "sha256": js.sha256,
                    "size": js.size,
                    "path": js.saved_path
                }
                for js in self.result.js_files
            ]
        }
        
        summary_file = self.output_dir / "recon_summary.json"
        with open(summary_file, 'w') as f:
            json.dump(summary, f, indent=2)
        
        logger.info(f"Summary saved: {summary_file}")
    
    def get_js_files(self) -> List[str]:
        """Get list of JS file paths for analysis."""
        if not self.result:
            return []
        return [js.saved_path for js in self.result.js_files if js.saved_path]
