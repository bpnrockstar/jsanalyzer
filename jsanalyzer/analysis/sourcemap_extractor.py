"""
Source Map Extractor - Extract original source code from minified JS.

This module provides advanced source map extraction capabilities:
1. Detect sourceMappingURL comments in JS files
2. Fetch source maps from URLs or local files
3. Extract original source code for analysis (crucial for finding secrets in comments)

Usage:
    extractor = SourceMapExtractor()
    original_sources = extractor.extract_from_file("/path/to/bundle.min.js")
    # Returns list of (filename, original_source) tuples
"""

import re
import json
import logging
import hashlib
import base64
from pathlib import Path
from typing import List, Tuple, Optional, Dict, Any
from urllib.parse import urljoin, urlparse
from dataclasses import dataclass
import aiohttp
import asyncio

# SECURITY: Import SSRF protection
try:
    from jsanalyzer.core.security import validate_url_for_request, SSRFProtectionError
    HAS_SSRF_PROTECTION = True
except ImportError:
    HAS_SSRF_PROTECTION = False
    
    class SSRFProtectionError(Exception):
        pass
    
    def validate_url_for_request(url: str, allow_private: bool = False) -> str:
        return url

logger = logging.getLogger(__name__)

# Regex patterns for source map detection
SOURCEMAP_URL_PATTERN = re.compile(
    r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)',
    re.IGNORECASE
)

SOURCEMAP_HEADER_PATTERN = re.compile(
    r'^SourceMap:\s*(.+)$',
    re.MULTILINE | re.IGNORECASE
)

# Data URI pattern for inline source maps
DATA_URI_PATTERN = re.compile(
    r'^data:application/json;(?:charset=[^;]+;)?base64,(.+)$',
    re.IGNORECASE
)


@dataclass
class ExtractedSource:
    """Represents an extracted original source file."""
    filename: str
    content: str
    original_path: str  # Path from source map
    source_map_url: str  # Where the map came from
    has_comments: bool   # True if source contains comments (valuable for secrets)
    
    def __hash__(self):
        return hash(hashlib.md5(self.content.encode()).hexdigest())


class SourceMapExtractor:
    """
    Extract original source code from source maps.
    
    Crucial for finding:
    - Hardcoded secrets in comments
    - TODO/FIXME notes with sensitive info
    - Original variable names
    - Full context for better analysis
    """
    
    def __init__(
        self,
        output_dir: Optional[str] = None,
        timeout: int = 30,
        user_agent: str = "Mozilla/5.0 (Security Research)"
    ):
        """
        Initialize the source map extractor.
        
        Args:
            output_dir: Directory to save extracted sources (optional)
            timeout: HTTP request timeout in seconds
            user_agent: User-Agent header for requests
        """
        self.output_dir = Path(output_dir) if output_dir else None
        if self.output_dir:
            self.output_dir.mkdir(parents=True, exist_ok=True)
        
        self.timeout = timeout
        self.user_agent = user_agent
        self._cache: Dict[str, List[ExtractedSource]] = {}
    
    def extract_from_file(
        self,
        js_file_path: str,
        base_url: Optional[str] = None
    ) -> List[ExtractedSource]:
        """
        Extract original sources from a JS file's source map.
        
        Args:
            js_file_path: Path to the minified JS file
            base_url: Base URL if file was downloaded from web
            
        Returns:
            List of ExtractedSource objects with original code
        """
        js_path = Path(js_file_path)
        
        # Check cache
        cache_key = str(js_path.absolute())
        if cache_key in self._cache:
            return self._cache[cache_key]
        
        try:
            with open(js_path, 'r', encoding='utf-8', errors='ignore') as f:
                js_content = f.read()
        except Exception as e:
            logger.debug(f"Failed to read {js_file_path}: {e}")
            return []
        
        # Extract sources
        sources = self._extract_from_content(js_content, str(js_path), base_url)
        
        # Cache results
        self._cache[cache_key] = sources
        
        # Save to disk if output_dir is set
        if self.output_dir and sources:
            self._save_sources(sources, js_path.stem)
        
        return sources
    
    def _extract_from_content(
        self,
        js_content: str,
        file_path: str,
        base_url: Optional[str] = None
    ) -> List[ExtractedSource]:
        """Extract sources from JS content."""
        sources: List[ExtractedSource] = []
        
        # 1. Find sourceMappingURL comment
        source_map_url = self._find_sourcemap_url(js_content)
        
        if not source_map_url:
            # 2. Try common naming conventions
            source_map_url = self._try_common_map_paths(file_path, base_url)
        
        if not source_map_url:
            return []
        
        # 3. Fetch and parse the source map
        source_map_data = self._fetch_source_map(source_map_url, file_path, base_url)
        
        if source_map_data:
            sources = self._parse_source_map(source_map_data, source_map_url)
        
        return sources
    
    def _find_sourcemap_url(self, js_content: str) -> Optional[str]:
        """Find sourceMappingURL in JS content."""
        # Check last 1000 chars first (optimization - comment is usually at the end)
        search_content = js_content[-1500:] if len(js_content) > 1500 else js_content
        
        match = SOURCEMAP_URL_PATTERN.search(search_content)
        if match:
            return match.group(1).strip()
        
        # Also check the beginning (some tools put it at the top)
        if len(js_content) > 1500:
            match = SOURCEMAP_URL_PATTERN.search(js_content[:500])
            if match:
                return match.group(1).strip()
        
        return None
    
    def _try_common_map_paths(
        self,
        file_path: str,
        base_url: Optional[str] = None
    ) -> Optional[str]:
        """Try common source map naming conventions."""
        path = Path(file_path)
        
        # Common patterns
        potential_maps = [
            path.with_suffix('.js.map'),
            path.with_suffix('.map'),
            Path(str(path) + '.map'),
        ]
        
        # Check local files first
        for map_path in potential_maps:
            if map_path.exists():
                return str(map_path)
        
        # If we have a base URL, try fetching from web
        if base_url:
            for suffix in ['.map', '.js.map']:
                url = base_url.rstrip('/') + suffix
                if self._url_exists(url):
                    return url
        
        return None
    
    def _url_exists(self, url: str) -> bool:
        """Quick check if a URL exists (HEAD request)."""
        try:
            # SECURITY: Validate URL before making request
            validate_url_for_request(url)
            
            import requests
            response = requests.head(
                url,
                timeout=5,
                headers={'User-Agent': self.user_agent},
                allow_redirects=True
            )
            return response.status_code == 200
        except SSRFProtectionError as e:
            logger.warning(f"SSRF protection blocked URL check: {e}")
            return False
        except Exception:
            return False
    
    def _fetch_source_map(
        self,
        source_map_url: str,
        js_file_path: str,
        base_url: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Fetch and parse source map from URL or file."""
        
        # Check if it's a data URI (inline source map)
        data_match = DATA_URI_PATTERN.match(source_map_url)
        if data_match:
            try:
                decoded = base64.b64decode(data_match.group(1))
                
                # SECURITY: Validate decoded size to prevent decompression bombs
                max_decoded_size = 100 * 1024 * 1024  # 100MB limit
                if len(decoded) > max_decoded_size:
                    logger.warning(f"Decoded source map too large ({len(decoded)} bytes), skipping")
                    return None
                
                return json.loads(decoded.decode('utf-8'))
            except Exception as e:
                logger.debug(f"Failed to decode inline source map: {e}")
                return None
        
        # Check if it's a local file path
        if not source_map_url.startswith(('http://', 'https://')):
            # Relative path - resolve against JS file location
            js_dir = Path(js_file_path).parent
            map_path = js_dir / source_map_url
            
            if not map_path.exists():
                # Try without directory traversal
                map_path = js_dir / Path(source_map_url).name
            
            if map_path.exists():
                try:
                    with open(map_path, 'r', encoding='utf-8', errors='ignore') as f:
                        return json.load(f)
                except Exception as e:
                    logger.debug(f"Failed to read local source map {map_path}: {e}")
                    return None
            else:
                logger.debug(f"Source map not found: {map_path}")
                return None
        
        # It's a URL - fetch it
        try:
            import requests
            
            # Resolve relative URL if needed
            if base_url and not source_map_url.startswith(('http://', 'https://')):
                source_map_url = urljoin(base_url, source_map_url)
            
            # SECURITY: Validate URL to prevent SSRF attacks
            try:
                validate_url_for_request(source_map_url)
            except SSRFProtectionError as e:
                logger.warning(f"SSRF protection blocked source map fetch: {e}")
                return None
            
            # SECURITY: Check content-length before downloading
            head_resp = requests.head(
                source_map_url,
                timeout=5,
                headers={'User-Agent': self.user_agent},
                allow_redirects=True
            )
            content_length = int(head_resp.headers.get('content-length', 0))
            max_size = 50 * 1024 * 1024  # 50MB limit
            if content_length > max_size:
                logger.warning(f"Source map too large ({content_length} bytes), skipping: {source_map_url}")
                return None
            
            response = requests.get(
                source_map_url,
                timeout=self.timeout,
                headers={'User-Agent': self.user_agent}
            )
            
            if response.status_code == 200:
                return response.json()
            else:
                logger.debug(f"Source map fetch failed ({response.status_code}): {source_map_url}")
                return None
                
        except Exception as e:
            logger.debug(f"Failed to fetch source map {source_map_url}: {e}")
            return None
    
    def _parse_source_map(
        self,
        source_map: Dict[str, Any],
        source_map_url: str
    ) -> List[ExtractedSource]:
        """Parse source map and extract original sources."""
        sources: List[ExtractedSource] = []
        
        # Get sources list
        source_files = source_map.get('sources', [])
        source_contents = source_map.get('sourcesContent', [])
        
        if not source_contents:
            logger.debug(f"Source map has no embedded sourcesContent: {source_map_url}")
            return []
        
        for i, source_path in enumerate(source_files):
            if i >= len(source_contents):
                break
            
            content = source_contents[i]
            if not content:
                continue
            
            # Determine filename
            filename = self._sanitize_filename(source_path)
            
            # Check if source has comments (valuable for secrets)
            has_comments = self._has_comments(content)
            
            sources.append(ExtractedSource(
                filename=filename,
                content=content,
                original_path=source_path,
                source_map_url=source_map_url,
                has_comments=has_comments
            ))
            
            logger.debug(f"Extracted source: {filename} ({len(content)} bytes, comments: {has_comments})")
        
        logger.info(f"Extracted {len(sources)} original sources from {source_map_url}")
        return sources
    
    def _sanitize_filename(self, source_path: str) -> str:
        """Sanitize source path to safe filename (with path traversal protection)."""
        # Remove webpack:// and similar prefixes
        path = re.sub(r'^webpack://[^/]*/|^file://|^https?://[^/]+/', '', source_path)
        
        # SECURITY FIX: Remove Windows drive letters (e.g., C:, D:)
        path = re.sub(r'^[a-zA-Z]:', '', path)
        
        # SECURITY FIX: Remove UNC paths (e.g., \\server\share or //server/share)
        path = re.sub(r'^[\\/]{2,}[^\\/]+[\\/]?', '', path)
        
        # SECURITY FIX: Remove path traversal sequences
        path = path.replace('..', '')
        path = path.replace('\\', '/')
        
        # Get just the filename (basename only)
        filename = Path(path).name
        
        # SECURITY FIX: Remove null bytes and invalid characters
        filename = re.sub(r'[<>:"/\\|?*\x00]', '_', filename)
        
        # Ensure it has an extension
        if not filename or filename in ('.', '..', ''):
            filename = 'source.js'
        elif not Path(filename).suffix:
            filename += '.js'
        
        # SECURITY FIX: Limit filename length
        if len(filename) > 100:
            import hashlib
            ext = filename[filename.rfind('.'):] if '.' in filename else '.js'
            # SECURITY: Use SHA256 instead of MD5 for collision resistance
            hash_suffix = hashlib.sha256(source_path.encode()).hexdigest()[:8]
            filename = f"{filename[:80]}_{hash_suffix}{ext}"
        
        return filename
    
    def _has_comments(self, content: str) -> bool:
        """Check if source has comments (which may contain secrets)."""
        # Quick heuristics
        if '//' in content or '/*' in content:
            # More rigorous check for actual comments
            single_line = re.search(r'//[^\n]+', content)
            multi_line = re.search(r'/\*[\s\S]*?\*/', content)
            return bool(single_line or multi_line)
        return False
    
    def _save_sources(
        self,
        sources: List[ExtractedSource],
        prefix: str
    ) -> List[str]:
        """Save extracted sources to disk."""
        saved_paths = []
        
        if not self.output_dir:
            return saved_paths
        
        for source in sources:
            # Create unique filename
            filename = f"{prefix}_{source.filename}"
            output_path = self.output_dir / filename
            
            # Handle duplicates
            counter = 1
            while output_path.exists():
                stem = Path(source.filename).stem
                suffix = Path(source.filename).suffix or '.js'
                output_path = self.output_dir / f"{prefix}_{stem}_{counter}{suffix}"
                counter += 1
            
            try:
                # SECURITY: Use atomic write with symlink protection
                import os
                flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                if hasattr(os, 'O_NOFOLLOW'):
                    flags |= os.O_NOFOLLOW
                
                fd = os.open(str(output_path), flags, 0o644)
                try:
                    with os.fdopen(fd, 'w', encoding='utf-8') as f:
                        f.write(source.content)
                except Exception:
                    os.close(fd)
                    raise
                
                saved_paths.append(str(output_path))
                logger.debug(f"Saved: {output_path}")
            except Exception as e:
                logger.debug(f"Failed to save {output_path}: {e}")
        
        return saved_paths
    
    async def extract_from_url(
        self,
        js_url: str,
        session: Optional[aiohttp.ClientSession] = None
    ) -> List[ExtractedSource]:
        """
        Extract original sources from a JS URL.
        
        Args:
            js_url: URL of the minified JS file
            session: Optional aiohttp session for reuse
            
        Returns:
            List of ExtractedSource objects
        """
        close_session = False
        if session is None:
            session = aiohttp.ClientSession()
            close_session = True
        
        try:
            # Fetch the JS file
            async with session.get(
                js_url,
                timeout=aiohttp.ClientTimeout(total=self.timeout),
                headers={'User-Agent': self.user_agent}
            ) as response:
                if response.status != 200:
                    return []
                js_content = await response.text()
            
            # Find source map URL
            source_map_url = self._find_sourcemap_url(js_content)
            
            if not source_map_url:
                # Try appending .map
                map_url = js_url + '.map'
                async with session.head(
                    map_url,
                    timeout=aiohttp.ClientTimeout(total=5)
                ) as response:
                    if response.status == 200:
                        source_map_url = map_url
            
            if not source_map_url:
                return []
            
            # Resolve relative URL
            if not source_map_url.startswith(('http://', 'https://', 'data:')):
                source_map_url = urljoin(js_url, source_map_url)
            
            # Fetch source map
            if source_map_url.startswith('data:'):
                # Inline base64 source map
                data_match = DATA_URI_PATTERN.match(source_map_url)
                if data_match:
                    decoded = base64.b64decode(data_match.group(1)).decode('utf-8')
                    source_map = json.loads(decoded)
                else:
                    return []
            else:
                async with session.get(
                    source_map_url,
                    timeout=aiohttp.ClientTimeout(total=self.timeout),
                    headers={'User-Agent': self.user_agent}
                ) as response:
                    if response.status != 200:
                        return []
                    source_map = await response.json()
            
            return self._parse_source_map(source_map, source_map_url)
            
        except Exception as e:
            logger.debug(f"Failed to extract from URL {js_url}: {e}")
            return []
        finally:
            if close_session:
                await session.close()
    
    def get_scannable_content(
        self,
        js_file_path: str,
        base_url: Optional[str] = None
    ) -> Tuple[str, List[ExtractedSource]]:
        """
        Get the best content to scan - original sources if available, else minified.
        
        This is the main entry point for the scanner. It returns:
        1. Concatenated original sources (if source map found)
        2. Or the original minified content
        
        Args:
            js_file_path: Path to JS file
            base_url: Optional base URL
            
        Returns:
            Tuple of (content_to_scan, list_of_extracted_sources)
        """
        # Try to extract original sources
        sources = self.extract_from_file(js_file_path, base_url)
        
        if sources:
            # Concatenate all sources for scanning
            # Add file markers for better context
            combined = []
            for src in sources:
                combined.append(f"// === SOURCE: {src.original_path} ===\n")
                combined.append(src.content)
                combined.append("\n\n")
            
            return ''.join(combined), sources
        
        # Fall back to original file
        try:
            with open(js_file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read(), []
        except Exception:
            return "", []
    
    def clear_cache(self):
        """Clear the extraction cache."""
        self._cache.clear()


# Convenience function
def extract_sources(js_file: str, output_dir: Optional[str] = None) -> List[ExtractedSource]:
    """
    Extract original sources from a JS file.
    
    Args:
        js_file: Path to minified JS file
        output_dir: Optional directory to save extracted sources
        
    Returns:
        List of ExtractedSource objects
    """
    extractor = SourceMapExtractor(output_dir=output_dir)
    return extractor.extract_from_file(js_file)
