"""
Main Collector orchestrating all collection methods.
Combines Passive, Active, and Dynamic collection with deduplication.

ENHANCED: Now integrates LibraryDetector to filter out known libraries
before passing files to the scanner. This reduces noise significantly.
"""

import asyncio
import logging
from typing import List, Dict, Any, Optional, Set
from pathlib import Path
from datetime import datetime

from jsanalyzer.core.config import CollectionConfig
from jsanalyzer.collection.passive import PassiveCollector
from jsanalyzer.collection.active import ActiveCollector
from jsanalyzer.collection.dynamic import DynamicCollector
from jsanalyzer.collection.deduplication import Deduplicator, JSFile
from jsanalyzer.collection.library_detector import LibraryDetector, DetectedLibrary

logger = logging.getLogger(__name__)


# Known library filename patterns to skip (minified production libraries)
SKIP_LIBRARY_PATTERNS: Set[str] = {
    # Major frameworks - these are NEVER useful to scan
    'jquery', 'jquery-ui', 'jquery.min', 'jquery-migrate',
    'react.production', 'react-dom.production', 'react.min',
    'vue.min', 'vue.runtime.min', 'vue.global.prod',
    'angular.min', 'angular-', 'angular.js',
    'bootstrap.min', 'bootstrap.bundle',
    
    # Utility libraries
    'lodash.min', 'lodash.core', 'underscore-min',
    'moment.min', 'moment-with-locales',
    'axios.min', 'd3.min', 'd3.v',
    
    # UI Libraries
    'tailwind', 'bulma', 'foundation.min',
    'fontawesome', 'font-awesome',
    
    # Analytics & Tracking (MAJOR noise sources)
    'gtag', 'google-analytics', 'ga.js', 'analytics.js',
    'gtm.js', 'googletagmanager',
    'hotjar', 'clarity', 'segment',
    'mixpanel', 'amplitude', 'heap',
    'facebook-pixel', 'fbevents',
    
    # CDN patterns
    'cdnjs.cloudflare.com', 'cdn.jsdelivr.net', 
    'unpkg.com', 'ajax.googleapis.com',
    
    # Polyfills
    'polyfill', 'babel-polyfill', 'core-js',
    'es5-shim', 'es6-shim', 'html5shiv',
    
    # Build artifacts to skip
    'vendor.', 'vendors~', 'vendors.',
    'chunk-vendors', 'runtime.', 'manifest.',
    
    # Maps and sourcemaps
    '.map', 'sourcemap',
}


class Collector:
    """
    Main collector that orchestrates all collection methods.
    
    Combines:
    - Passive: Wayback Machine, GAU (historical)
    - Active: Katana crawling (live)
    - Dynamic: Playwright browser (JavaScript-rendered)
    
    ENHANCED FEATURES:
    - LibraryDetector integration: Skips known libraries (jQuery, React, etc.)
    - Smart filename filtering: Skips vendor bundles, analytics, polyfills
    - SHA256 + SSDeep deduplication across all sources
    
    This mimics a human researcher who filters junk before scanning.
    """
    
    def __init__(self, config: Optional[CollectionConfig] = None):
        """
        Initialize the collector.
        
        Args:
            config: Collection configuration
        """
        self.config = config or CollectionConfig()
        
        # Initialize sub-collectors
        self.passive = PassiveCollector(
            timeout=self.config.request_timeout,
            user_agent=self.config.user_agent
        )
        
        self.active = ActiveCollector(
            depth=self.config.katana_depth,
            concurrent=self.config.katana_concurrent,
            timeout=self.config.request_timeout,
            user_agent=self.config.user_agent,
            cookies_file=self.config.cookies_file
        )
        
        self.dynamic = DynamicCollector(
            timeout=self.config.browser_timeout,
            scroll_count=self.config.scroll_count,
            click_interactive=self.config.click_interactive,
            wait_after_action=self.config.wait_after_action,
            headless=self.config.headless,
            browser_type=self.config.browser_type,
            user_agent=self.config.user_agent,
            cookies_file=self.config.cookies_file
        )
        
        # Deduplicator
        self.deduplicator = Deduplicator(similarity_threshold=80)
        
        # Library Detector - NEW: Filter out known libraries
        self.library_detector = LibraryDetector()
        
        # Ensure output directory exists
        self.config.output_dir.mkdir(parents=True, exist_ok=True)
        
        # Statistics
        self.stats = {
            "passive_collected": 0,
            "active_collected": 0,
            "dynamic_collected": 0,
            "total_collected": 0,
            "unique_files": 0,
            "duplicates_removed": 0,
            "libraries_skipped": 0,
            "skipped_by_filename": 0,
            "skipped_libraries_list": []  # Track which libraries were skipped
        }
    
    def _is_library_filename(self, url: str) -> bool:
        """
        Check if a URL/filename matches known library patterns.
        
        This is a fast pre-filter before content analysis.
        
        Args:
            url: The URL or file path to check
            
        Returns:
            True if this looks like a known library
        """
        url_lower = url.lower()
        
        for pattern in SKIP_LIBRARY_PATTERNS:
            if pattern in url_lower:
                return True
        
        # Additional heuristics
        # Skip very large version numbers in filename (usually CDN libs)
        import re
        if re.search(r'[-._]\d+\.\d+\.\d+[-._]', url_lower):
            # Check if it's a known library pattern
            for lib in ['jquery', 'react', 'vue', 'angular', 'lodash', 'moment', 'bootstrap']:
                if lib in url_lower:
                    return True
        
        return False
    
    def _should_skip_file(self, js_file: JSFile) -> tuple[bool, str]:
        """
        Determine if a JavaScript file should be skipped.
        
        Uses multiple strategies:
        1. Filename pattern matching (fast)
        2. Library detection via content analysis (accurate)
        
        Args:
            js_file: The JSFile to analyze
            
        Returns:
            Tuple of (should_skip, reason)
        """
        # Strategy 1: Fast filename check
        if self._is_library_filename(js_file.url):
            return True, f"Filename pattern match: {js_file.url}"
        
        # Strategy 2: Content-based library detection
        if js_file.content:
            try:
                detected_libs = self.library_detector.detect(
                    js_file.content, 
                    js_file.url
                )
                
                if detected_libs:
                    # Check if ANY detected library is a major framework
                    major_libs = {'jquery', 'react', 'vue', 'angular', 'lodash', 
                                  'moment', 'bootstrap', 'underscore', 'backbone',
                                  'ember', 'axios', 'handlebars'}
                    
                    for lib in detected_libs:
                        if lib.name.lower() in major_libs:
                            lib_info = f"{lib.name}@{lib.version}"
                            return True, f"Detected library: {lib_info}"
                        
                        # Skip if it's marked as unmodified vendor file
                        if not lib.is_modified and lib.detection_method == "header_pattern":
                            lib_info = f"{lib.name}@{lib.version}"
                            return True, f"Unmodified vendor: {lib_info}"
                            
            except Exception as e:
                logger.debug(f"Library detection failed for {js_file.url}: {e}")
        
        # Strategy 3: Size-based heuristic for minified libs
        if js_file.content:
            content_len = len(js_file.content)
            # Very large single-line files are usually minified libraries
            lines = js_file.content.count('\n')
            if content_len > 100000 and lines < 100:
                # Likely a minified library bundle
                avg_line_len = content_len / max(1, lines)
                if avg_line_len > 5000:
                    return True, f"Minified bundle detected ({content_len} bytes, {lines} lines)"
        
        return False, ""
    
    async def collect_all(self, target: str) -> List[JSFile]:
        """
        Collect JavaScript files using all methods.
        
        ENHANCED: Now filters out known libraries before returning.
        
        Args:
            target: Target URL or domain
        
        Returns:
            List of unique, non-library JSFile objects
        """
        logger.info(f"Starting full collection for: {target}")
        start_time = datetime.now()
        
        all_files: List[JSFile] = []
        
        # Run all collectors concurrently
        passive_task = self.collect_passive(target)
        active_task = self.collect_active(target)
        dynamic_task = self.collect_dynamic(target)
        
        results = await asyncio.gather(
            passive_task, active_task, dynamic_task,
            return_exceptions=True
        )
        
        for i, result in enumerate(results):
            source = ["passive", "active", "dynamic"][i]
            if isinstance(result, Exception):
                logger.error(f"{source} collection failed: {result}")
            elif result:
                all_files.extend(result)
                self.stats[f"{source}_collected"] = len(result)
        
        self.stats["total_collected"] = len(all_files)
        
        # NEW: Filter out libraries BEFORE deduplication
        filtered_files = self._filter_libraries(all_files)
        
        # Deduplicate
        unique_files = self.deduplicate(filtered_files)
        
        duration = (datetime.now() - start_time).total_seconds()
        logger.info(
            f"Collection complete in {duration:.1f}s: "
            f"{self.stats['unique_files']} unique files from {self.stats['total_collected']} total "
            f"({self.stats['libraries_skipped']} libraries skipped)"
        )
        
        return unique_files
    
    def _filter_libraries(self, js_files: List[JSFile]) -> List[JSFile]:
        """
        Filter out known JavaScript libraries from the file list.
        
        This is critical for reducing noise in the scanner output.
        
        Args:
            js_files: List of JSFile objects
            
        Returns:
            Filtered list with libraries removed
        """
        filtered: List[JSFile] = []
        skipped_libs: List[str] = []
        
        for js_file in js_files:
            should_skip, reason = self._should_skip_file(js_file)
            
            if should_skip:
                self.stats["libraries_skipped"] += 1
                skipped_libs.append(f"{js_file.url} ({reason})")
                logger.debug(f"Skipped library: {reason}")
            else:
                filtered.append(js_file)
        
        # Store skipped libraries for reporting
        self.stats["skipped_libraries_list"] = skipped_libs[:50]  # Cap at 50 for memory
        
        if skipped_libs:
            logger.info(f"Filtered {len(skipped_libs)} known libraries from collection")
        
        return filtered
    
    async def collect_passive(self, target: str) -> List[JSFile]:
        """
        Collect using passive methods (Wayback, GAU).
        
        Args:
            target: Target domain
        
        Returns:
            List of JSFile objects
        """
        if not self.config.wayback_enabled and not self.config.gau_enabled:
            logger.info("Passive collection disabled")
            return []
        
        logger.info("Starting passive collection...")
        files = await self.passive.collect(target)
        logger.info(f"Passive collection found {len(files)} files")
        return files
    
    async def collect_active(self, target: str) -> List[JSFile]:
        """
        Collect using active crawling (Katana).
        
        Args:
            target: Target URL
        
        Returns:
            List of JSFile objects
        """
        logger.info("Starting active collection...")
        files = await self.active.collect(target)
        logger.info(f"Active collection found {len(files)} files")
        return files
    
    async def collect_dynamic(self, target: str) -> List[JSFile]:
        """
        Collect using dynamic browser (Playwright).
        
        Args:
            target: Target URL
        
        Returns:
            List of JSFile objects
        """
        logger.info("Starting dynamic collection...")
        try:
            files = await self.dynamic.collect(target)
            logger.info(f"Dynamic collection found {len(files)} files")
            return files
        except ImportError as e:
            logger.warning(f"Dynamic collection skipped: {e}")
            return []
    
    def deduplicate(self, js_files: List[JSFile]) -> List[JSFile]:
        """
        Deduplicate JavaScript files using SHA256 and SSDeep.
        
        Args:
            js_files: List of JSFile objects
        
        Returns:
            List of unique JSFile objects
        """
        logger.info(f"Deduplicating {len(js_files)} files...")
        
        # Clear previous state
        self.deduplicator.clear()
        
        # Deduplicate
        unique_files = self.deduplicator.deduplicate(js_files)
        
        # Update stats
        dedup_stats = self.deduplicator.get_stats()
        self.stats["unique_files"] = dedup_stats["unique_files"]
        self.stats["duplicates_removed"] = (
            dedup_stats["exact_duplicates"] + dedup_stats["fuzzy_duplicates"]
        )
        
        logger.info(
            f"Deduplication complete: {self.stats['unique_files']} unique, "
            f"{self.stats['duplicates_removed']} duplicates removed"
        )
        
        return unique_files
    
    async def save_files(self, js_files: List[JSFile]) -> List[Path]:
        """
        Save JavaScript files to disk.
        
        Args:
            js_files: List of JSFile objects to save
        
        Returns:
            List of saved file paths
        """
        saved_paths: List[Path] = []
        
        for js_file in js_files:
            try:
                # Create filename from hash
                filename = f"{js_file.sha256_hash[:16]}.js"
                file_path = self.config.output_dir / filename
                
                # Save content
                with open(file_path, 'w', encoding='utf-8') as f:
                    f.write(js_file.content)
                
                # Update JSFile with path
                js_file.file_path = file_path
                saved_paths.append(file_path)
                
            except Exception as e:
                logger.error(f"Failed to save {js_file.url}: {e}")
        
        logger.info(f"Saved {len(saved_paths)} files to {self.config.output_dir}")
        return saved_paths
    
    def get_stats(self) -> Dict[str, Any]:
        """Get collection statistics."""
        return {
            **self.stats,
            "deduplication": self.deduplicator.get_stats()
        }
    
    def to_dict_list(self, js_files: List[JSFile]) -> List[Dict[str, Any]]:
        """Convert JSFile list to list of dictionaries."""
        return [f.to_dict() for f in js_files]
