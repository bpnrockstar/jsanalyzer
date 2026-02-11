"""
Advanced Source Map Reconstruction and JavaScript Deobfuscation.

This module provides comprehensive source code recovery capabilities:
1. Source Map Parsing - Extract original sources from .map files
2. Remote Source Map Fetching - Download maps referenced via sourceMappingURL
3. Inline Source Map Decoding - Handle base64-encoded inline maps
4. JavaScript Beautification - Pretty-print minified code
5. Variable Name Recovery - Extract original names from source maps
6. Deobfuscation - Basic pattern recognition for obfuscated code

USE CASES:
- Recover original TypeScript/JSX from compiled bundles
- Analyze minified production code
- Map vulnerability locations to original source lines
- Understand obfuscated malware/exploit code
"""

import base64
import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from urllib.parse import urljoin, urlparse

import requests

# SECURITY: Import SSRF protection
try:
    from jsanalyzer.core.security import validate_url_for_request, SSRFProtectionError
    HAS_SSRF_PROTECTION = True
except ImportError:
    HAS_SSRF_PROTECTION = False

logger = logging.getLogger(__name__)

# Optional dependencies
try:
    import sourcemap
    HAS_SOURCEMAP = True
except ImportError:
    HAS_SOURCEMAP = False
    logger.debug("sourcemap library not installed")

try:
    import jsbeautifier
    HAS_BEAUTIFIER = True
except ImportError:
    HAS_BEAUTIFIER = False
    logger.debug("jsbeautifier library not installed")


@dataclass
class SourceMapping:
    """A single mapping from generated to original source."""
    generated_line: int
    generated_column: int
    original_file: str
    original_line: int
    original_column: int
    original_name: Optional[str] = None


@dataclass
class ReconstructedSource:
    """A reconstructed source file."""
    original_path: str
    content: str
    output_path: str
    is_beautified: bool = False
    is_deobfuscated: bool = False
    variable_mappings: Dict[str, str] = field(default_factory=dict)
    line_count: int = 0


@dataclass
class DeobfuscationResult:
    """Result of deobfuscation analysis."""
    original_code: str
    beautified_code: str
    deobfuscated_code: str
    obfuscation_type: str  # "eval", "packed", "hex_strings", "control_flow", etc.
    confidence: float
    transformations_applied: List[str] = field(default_factory=list)


class EnhancedSourceReconstructor:
    """
    Enhanced source map processor with remote fetching and beautification.
    """
    
    # Common source map URL patterns
    SOURCEMAP_URL_PATTERN = re.compile(
        r'//[#@]\s*sourceMappingURL=(.+?)(?:\s|$|\*/)',
        re.MULTILINE
    )
    
    # Inline source map pattern
    INLINE_SOURCEMAP_PATTERN = re.compile(
        r'//[#@]\s*sourceMappingURL=data:application/json;(?:charset=[^;]+;)?base64,(.+?)(?:\s|$|\*/)'
    )
    
    def __init__(
        self,
        output_dir: str,
        fetch_remote: bool = True,
        beautify: bool = True,
        timeout: float = 10.0
    ):
        self.output_dir = Path(output_dir) / "source_reconstructed"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.fetch_remote = fetch_remote
        self.beautify = beautify
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers['User-Agent'] = 'JSAnalyzer/1.0'
        
        # Stats
        self.stats = {
            'files_processed': 0,
            'sources_recovered': 0,
            'remote_maps_fetched': 0,
            'inline_maps_decoded': 0,
            'beautified_files': 0
        }
    
    def process_file(
        self,
        js_file_path: str,
        source_url: Optional[str] = None
    ) -> List[ReconstructedSource]:
        """
        Process a JavaScript file and reconstruct original sources.
        
        Args:
            js_file_path: Path to the JS file
            source_url: Original URL where the JS was downloaded from
            
        Returns:
            List of reconstructed source files
        """
        self.stats['files_processed'] += 1
        js_path = Path(js_file_path)
        
        if not js_path.exists():
            logger.warning(f"File not found: {js_path}")
            return []
        
        with open(js_path, 'r', encoding='utf-8', errors='ignore') as f:
            js_content = f.read()
        
        results = []
        
        # Try different source map locations
        source_map_data = None
        
        # 1. Check inline source map
        inline_match = self.INLINE_SOURCEMAP_PATTERN.search(js_content)
        if inline_match:
            try:
                map_data = base64.b64decode(inline_match.group(1))
                source_map_data = json.loads(map_data)
                self.stats['inline_maps_decoded'] += 1
                logger.info(f"Decoded inline source map from {js_path.name}")
            except Exception as e:
                logger.debug(f"Failed to decode inline map: {e}")
        
        # 2. Check local .map file
        if not source_map_data:
            map_path = js_path.with_suffix('.js.map')
            if not map_path.exists():
                map_path = Path(str(js_path) + '.map')
            
            if map_path.exists():
                try:
                    with open(map_path, 'r', encoding='utf-8', errors='ignore') as f:
                        source_map_data = json.load(f)
                    logger.info(f"Loaded local source map: {map_path.name}")
                except Exception as e:
                    logger.debug(f"Failed to parse local map: {e}")
        
        # 3. Try to fetch remote source map
        if not source_map_data and self.fetch_remote:
            url_match = self.SOURCEMAP_URL_PATTERN.search(js_content)
            if url_match:
                map_url = url_match.group(1).strip()
                
                # Resolve relative URL
                if source_url and not map_url.startswith(('http://', 'https://', '//')):
                    map_url = urljoin(source_url, map_url)
                elif map_url.startswith('//'):
                    map_url = 'https:' + map_url
                
                source_map_data = self._fetch_source_map(map_url)
        
        # Extract sources from map
        if source_map_data:
            results.extend(self._extract_sources_from_map(source_map_data, js_path))
        
        # If no source map, try to beautify the minified file
        if not results and self.beautify:
            beautified = self._beautify_code(js_content)
            if beautified != js_content:
                output_path = self.output_dir / f"{js_path.stem}_beautified.js"
                with open(output_path, 'w', encoding='utf-8') as f:
                    f.write(beautified)
                
                results.append(ReconstructedSource(
                    original_path=str(js_path),
                    content=beautified,
                    output_path=str(output_path),
                    is_beautified=True,
                    line_count=beautified.count('\n') + 1
                ))
                self.stats['beautified_files'] += 1
        
        return results
    
    def _fetch_source_map(self, url: str) -> Optional[Dict]:
        """Fetch a source map from a remote URL (with SSRF protection)."""
        try:
            # SECURITY: Validate URL to prevent SSRF attacks
            if HAS_SSRF_PROTECTION:
                try:
                    url = validate_url_for_request(url)
                except SSRFProtectionError as e:
                    logger.warning(f"SSRF blocked for source map URL: {url} - {e}")
                    return None
            else:
                # Basic validation if security module not available
                parsed = urlparse(url)
                if parsed.hostname in ('localhost', '127.0.0.1', '169.254.169.254'):
                    logger.warning(f"Blocked internal URL: {url}")
                    return None
            
            response = self.session.get(url, timeout=self.timeout)
            response.raise_for_status()
            self.stats['remote_maps_fetched'] += 1
            return response.json()
        except Exception as e:
            logger.debug(f"Failed to fetch source map from {url}: {e}")
            return None
    
    def _extract_sources_from_map(
        self,
        map_data: Dict,
        original_path: Path
    ) -> List[ReconstructedSource]:
        """Extract source files from a parsed source map."""
        results = []
        
        sources = map_data.get('sources', [])
        sources_content = map_data.get('sourcesContent', [])
        
        if not sources_content:
            logger.debug("Source map has no sourcesContent")
            return results
        
        # Collect name mappings for variable recovery
        names = map_data.get('names', [])
        
        for i, src_path in enumerate(sources):
            if i >= len(sources_content) or not sources_content[i]:
                continue
            
            content = sources_content[i]
            
            # Determine output filename
            safe_name = self._sanitize_filename(src_path, i)
            output_path = self._get_unique_path(self.output_dir / safe_name)
            
            # Optionally beautify
            final_content = content
            is_beautified = False
            if self.beautify and self._looks_minified(content):
                final_content = self._beautify_code(content)
                is_beautified = True
            
            # Write file
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(final_content)
            
            results.append(ReconstructedSource(
                original_path=src_path,
                content=final_content,
                output_path=str(output_path),
                is_beautified=is_beautified,
                line_count=final_content.count('\n') + 1
            ))
            
            self.stats['sources_recovered'] += 1
            logger.info(f"Reconstructed: {output_path.name} ({results[-1].line_count} lines)")
        
        return results
    
    def _sanitize_filename(self, path: str, index: int) -> str:
        """Create a safe filename from a source path (with path traversal protection)."""
        # Remove webpack/vite prefixes
        path = re.sub(r'^webpack://[^/]*/', '', path)
        path = re.sub(r'^/@fs/', '', path)
        path = re.sub(r'^\.\/', '', path)
        
        # SECURITY FIX: Remove all path traversal sequences
        path = path.replace('..', '')
        path = path.replace('\\', '/')
        
        # Extract only the basename to prevent directory traversal
        name = Path(path).name
        if not name or name in ('.', '..', ''):
            name = f"source_{index}.js"
        
        # Remove invalid characters
        name = re.sub(r'[<>:"/\\|?*\x00]', '_', name)
        
        # Limit filename length
        if len(name) > 100:
            import hashlib
            ext = name[name.rfind('.'):] if '.' in name else '.js'
            hash_suffix = hashlib.md5(path.encode()).hexdigest()[:8]
            name = f"{name[:80]}_{hash_suffix}{ext}"
        
        # SECURITY FIX: Final verification - ensure path stays in output_dir
        candidate = self.output_dir / name
        try:
            resolved = candidate.resolve()
            if not str(resolved).startswith(str(self.output_dir.resolve())):
                name = f"source_{index}.js"
        except Exception:
            name = f"source_{index}.js"
        
        return name
    
    def _get_unique_path(self, path: Path) -> Path:
        """Get a unique path to avoid overwriting files."""
        if not path.exists():
            return path
        
        counter = 1
        while True:
            new_path = path.parent / f"{path.stem}_{counter}{path.suffix}"
            if not new_path.exists():
                return new_path
            counter += 1
    
    def _looks_minified(self, code: str) -> bool:
        """Check if code appears to be minified."""
        lines = code.split('\n')
        if not lines:
            return False
        
        # Average line length > 200 suggests minification
        avg_len = sum(len(line) for line in lines) / len(lines)
        if avg_len > 200:
            return True
        
        # Very few lines for lots of code
        if len(code) > 10000 and len(lines) < 50:
            return True
        
        return False
    
    def _beautify_code(self, code: str) -> str:
        """Beautify JavaScript code."""
        if not HAS_BEAUTIFIER:
            return code
        
        try:
            options = {
                'indent_size': 2,
                'indent_char': ' ',
                'preserve_newlines': True,
                'max_preserve_newlines': 2,
                'space_in_paren': False,
                'space_in_empty_paren': False,
                'jslint_happy': False,
                'space_after_anon_function': True,
                'brace_style': 'collapse',
                'break_chained_methods': False,
                'keep_array_indentation': False,
                'unescape_strings': True,
                'wrap_line_length': 120,
            }
            return jsbeautifier.beautify(code, options)
        except Exception as e:
            logger.debug(f"Beautification failed: {e}")
            return code
    
    def map_location(
        self,
        map_data: Dict,
        generated_line: int,
        generated_column: int
    ) -> Optional[SourceMapping]:
        """
        Map a location in generated code to original source.
        
        Args:
            map_data: Parsed source map
            generated_line: Line in generated code (1-based)
            generated_column: Column in generated code (0-based)
            
        Returns:
            SourceMapping or None if not found
        """
        if not HAS_SOURCEMAP:
            return None
        
        try:
            # Create a SourceMapDecoder from the map data
            import io
            decoder = sourcemap.load(io.StringIO(json.dumps(map_data)))
            
            # Look up the token
            token = decoder.lookup(generated_line - 1, generated_column)
            if token:
                return SourceMapping(
                    generated_line=generated_line,
                    generated_column=generated_column,
                    original_file=token.src,
                    original_line=token.src_line + 1,
                    original_column=token.src_col,
                    original_name=token.name
                )
        except Exception as e:
            logger.debug(f"Source map lookup failed: {e}")
        
        return None


class JavaScriptDeobfuscator:
    """
    Basic JavaScript deobfuscation using pattern recognition.
    
    SUPPORTED OBFUSCATION TYPES:
    - Eval-based packing
    - String encoding (hex, unicode, base64)
    - Array-based string hiding
    - Simple control flow flattening
    """
    
    # Patterns for obfuscated code
    EVAL_PATTERN = re.compile(r'eval\s*\(\s*([^)]+)\)')
    HEX_STRING_PATTERN = re.compile(r'\\x([0-9a-fA-F]{2})')
    UNICODE_STRING_PATTERN = re.compile(r'\\u([0-9a-fA-F]{4})')
    BASE64_PATTERN = re.compile(r'atob\s*\(\s*["\']([A-Za-z0-9+/=]+)["\']\s*\)')
    
    # Common obfuscator signatures
    OBFUSCATOR_PATTERNS = {
        'javascript-obfuscator': re.compile(r'_0x[a-f0-9]{4,6}'),
        'jsfuck': re.compile(r'^\s*\[\][\[\]!\+]+'),
        'packed': re.compile(r"eval\(function\(p,a,c,k,e,[dr]\)"),
        'jjencode': re.compile(r'\$=~\[\];'),
        'aaencode': re.compile(r'ﾟωﾟﾉ'),
    }
    
    def __init__(self, max_iterations: int = 10):
        self.max_iterations = max_iterations
    
    def analyze(self, code: str) -> str:
        """Identify what type of obfuscation is used."""
        for name, pattern in self.OBFUSCATOR_PATTERNS.items():
            if pattern.search(code):
                return name
        
        # Check for general obfuscation indicators
        hex_count = len(self.HEX_STRING_PATTERN.findall(code))
        unicode_count = len(self.UNICODE_STRING_PATTERN.findall(code))
        
        if hex_count > 50:
            return 'hex_strings'
        if unicode_count > 50:
            return 'unicode_strings'
        
        return 'unknown'
    
    def deobfuscate(self, code: str) -> DeobfuscationResult:
        """
        Attempt to deobfuscate JavaScript code.
        
        This is a best-effort approach that applies safe transformations.
        It won't execute any code (no eval).
        """
        obfuscation_type = self.analyze(code)
        transformations = []
        current_code = code
        
        # Apply transformations iteratively
        for i in range(self.max_iterations):
            new_code = current_code
            
            # Decode hex strings
            new_code, hex_count = self._decode_hex_strings(new_code)
            if hex_count > 0:
                transformations.append(f"decoded {hex_count} hex strings")
            
            # Decode unicode strings
            new_code, unicode_count = self._decode_unicode_strings(new_code)
            if unicode_count > 0:
                transformations.append(f"decoded {unicode_count} unicode strings")
            
            # Decode base64 strings
            new_code, b64_count = self._decode_base64_strings(new_code)
            if b64_count > 0:
                transformations.append(f"decoded {b64_count} base64 strings")
            
            # Simplify array accessors
            new_code, arr_count = self._simplify_array_access(new_code)
            if arr_count > 0:
                transformations.append(f"simplified {arr_count} array accesses")
            
            # Stop if no changes
            if new_code == current_code:
                break
            
            current_code = new_code
        
        # Beautify result
        beautified = current_code
        if HAS_BEAUTIFIER:
            try:
                beautified = jsbeautifier.beautify(current_code)
            except Exception:
                pass
        
        # Calculate confidence based on how much we transformed
        confidence = min(len(transformations) * 0.1, 0.9) if transformations else 0.1
        
        return DeobfuscationResult(
            original_code=code,
            beautified_code=beautified,
            deobfuscated_code=current_code,
            obfuscation_type=obfuscation_type,
            confidence=confidence,
            transformations_applied=transformations
        )
    
    def _decode_hex_strings(self, code: str) -> Tuple[str, int]:
        r"""Convert \\xNN hex escapes to characters."""
        count = 0
        
        def replace_hex(match):
            nonlocal count
            count += 1
            try:
                return chr(int(match.group(1), 16))
            except ValueError:
                return match.group(0)
        
        result = self.HEX_STRING_PATTERN.sub(replace_hex, code)
        return result, count
    
    def _decode_unicode_strings(self, code: str) -> Tuple[str, int]:
        r"""Convert \\uNNNN unicode escapes to characters."""
        count = 0
        
        def replace_unicode(match):
            nonlocal count
            count += 1
            try:
                return chr(int(match.group(1), 16))
            except ValueError:
                return match.group(0)
        
        result = self.UNICODE_STRING_PATTERN.sub(replace_unicode, code)
        return result, count
    
    def _decode_base64_strings(self, code: str) -> Tuple[str, int]:
        """Replace atob('...') with decoded strings."""
        count = 0
        
        def replace_b64(match):
            nonlocal count
            count += 1
            try:
                decoded = base64.b64decode(match.group(1)).decode('utf-8')
                return f'"{decoded}"'
            except Exception:
                return match.group(0)
        
        result = self.BASE64_PATTERN.sub(replace_b64, code)
        return result, count
    
    def _simplify_array_access(self, code: str) -> Tuple[str, int]:
        """
        Simplify obvious array-based string access.
        
        e.g., _0x1234[0] where _0x1234 = ['string1', 'string2']
        """
        # Find array definitions
        array_pattern = re.compile(
            r'(var|let|const)\s+(_0x[a-f0-9]+|\w+)\s*=\s*\[([^\]]+)\];'
        )
        
        arrays = {}
        for match in array_pattern.finditer(code):
            name = match.group(2)
            try:
                items_str = match.group(3)
                # Parse items (simplified - only handles string literals)
                items = re.findall(r'["\']([^"\']*)["\']', items_str)
                if items:
                    arrays[name] = items
            except Exception:
                pass
        
        if not arrays:
            return code, 0
        
        # Replace array accesses
        count = 0
        result = code
        
        for arr_name, items in arrays.items():
            access_pattern = re.compile(rf'{re.escape(arr_name)}\[(\d+)\]')
            
            def replace_access(match):
                nonlocal count
                try:
                    idx = int(match.group(1))
                    if 0 <= idx < len(items):
                        count += 1
                        return f'"{items[idx]}"'
                except Exception:
                    pass
                return match.group(0)
            
            result = access_pattern.sub(replace_access, result)
        
        return result, count


# Convenience functions
def reconstruct_sources(
    js_dir: str,
    output_dir: str,
    fetch_remote: bool = True,
    beautify: bool = True
) -> Dict[str, List[ReconstructedSource]]:
    """
    Reconstruct sources from all JS files in a directory.
    
    Args:
        js_dir: Directory containing JS files
        output_dir: Where to write reconstructed sources
        fetch_remote: Whether to fetch remote source maps
        beautify: Whether to beautify output
        
    Returns:
        Dict mapping original file paths to reconstructed sources
    """
    reconstructor = EnhancedSourceReconstructor(
        output_dir=output_dir,
        fetch_remote=fetch_remote,
        beautify=beautify
    )
    
    results = {}
    js_path = Path(js_dir)
    
    for js_file in js_path.glob('**/*.js'):
        if 'node_modules' in str(js_file):
            continue
        if '_beautified' in js_file.name or '_deobfuscated' in js_file.name:
            continue
        
        sources = reconstructor.process_file(str(js_file))
        if sources:
            results[str(js_file)] = sources
    
    logger.info(f"Reconstruction stats: {reconstructor.stats}")
    return results


def deobfuscate_file(js_path: str, output_path: Optional[str] = None) -> DeobfuscationResult:
    """
    Deobfuscate a JavaScript file.
    
    Args:
        js_path: Path to the obfuscated JS file
        output_path: Optional path to write deobfuscated output
        
    Returns:
        DeobfuscationResult
    """
    with open(js_path, 'r', encoding='utf-8', errors='ignore') as f:
        code = f.read()
    
    deobfuscator = JavaScriptDeobfuscator()
    result = deobfuscator.deobfuscate(code)
    
    if output_path:
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(result.beautified_code)
        logger.info(f"Deobfuscated output written to {output_path}")
    
    return result
