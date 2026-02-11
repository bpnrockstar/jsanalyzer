"""
File Classifier.
Identifies file types (App Code, Vendor, Minified) for smart skipping.
Enhanced with webpack bundle detection, minification scoring, and module boundary detection.
"""
import re
import logging
from enum import Enum, auto
from typing import Dict, List, Set, Tuple, Optional
from dataclasses import dataclass, field
from jsanalyzer.collection.library_detector import LibraryDetector

logger = logging.getLogger(__name__)


class FileCategory(Enum):
    APP_CODE = auto()
    VENDOR = auto()
    MINIFIED = auto()
    MODIFIED_VENDOR = auto()  # Backdoored/Patched library


@dataclass
class AnalyzabilityContext:
    """Rich context about a file's analyzability, passed to all detectors."""
    file_category: FileCategory = FileCategory.APP_CODE
    is_minified: bool = False
    is_webpack: bool = False
    is_rollup: bool = False
    is_parcel: bool = False
    is_esbuild: bool = False
    bundler_type: str = "none"  # webpack|rollup|parcel|esbuild|none
    minification_score: float = 0.0  # 0-1, how minified
    single_letter_var_ratio: float = 0.0
    avg_line_length: float = 0.0
    webpack_runtime_lines: Tuple[int, int] = (0, 0)  # start, end of runtime
    module_boundaries: List[Tuple[int, int]] = field(default_factory=list)
    vendor_module_ids: Set[str] = field(default_factory=set)
    app_module_ids: Set[str] = field(default_factory=set)
    detected_libraries: List[str] = field(default_factory=list)
    total_lines: int = 0
    file_size: int = 0

    @property
    def is_bundle(self) -> bool:
        return self.bundler_type != "none"

    @property
    def should_skip_aggressive_detectors(self) -> bool:
        """Whether to skip detectors with high FP rates on this file."""
        return self.is_minified and self.minification_score >= 0.5

    @property
    def should_limit_taint_sources(self) -> bool:
        """Whether to use entry-point-only taint sourcing."""
        return self.is_minified or self.is_bundle


class FileClassifier:
    """Classifies JavaScript files to determine scan strategy."""

    VENDOR_INDICATORS = [
        'node_modules', 'bower_components', 'vendor',
        'jquery', 'bootstrap', 'react', 'vue', 'angular',
        'moment', 'lodash', 'underscore', 'backbone'
    ]

    # Known vendor library fingerprints (first 100 chars of module body)
    VENDOR_FINGERPRINTS = {
        'react': [
            'React', 'createElement', 'Component', '__SECRET_INTERNALS',
            'ReactDOM', 'jsx', 'jsxs', 'Fragment',
        ],
        'lodash': [
            'lodash', '_.template', '_.merge', '_.assign',
            'isArray', 'isObject', 'isFunction', 'isString',
        ],
        'moment': ['moment', 'locale', 'utc', 'isMoment'],
        'jquery': ['jQuery', 'Sizzle', 'fn.jquery'],
        'vue': ['Vue', '__vue__', 'createApp', 'defineComponent'],
        'angular': ['angular', 'ng-', '@angular', 'ngModule'],
        'axios': ['axios', 'Axios', 'interceptors'],
        'redux': ['Redux', 'createStore', 'combineReducers'],
        'rxjs': ['Observable', 'Subject', 'BehaviorSubject', 'pipe'],
        'd3': ['d3', 'select', 'scaleLinear', 'axisBottom'],
    }

    # Webpack signatures
    WEBPACK_SIGNATURES = [
        re.compile(r'window\.webpackJsonp\s*='),
        re.compile(r'window\.webpackChunk'),
        re.compile(r'__webpack_require__'),
        re.compile(r'webpackChunk\w*\.push'),
        re.compile(r'self\.webpackChunk'),
        re.compile(r'this\.webpackChunk'),
    ]

    # Webpack runtime patterns
    WEBPACK_RUNTIME_START = re.compile(
        r'(?:!function\s*\(\s*\w+\s*\)\s*\{|'
        r'\(function\s*\(\s*\w+\s*\)\s*\{|'
        r'\(\s*\(\)\s*=>\s*\{)'
        r'[^}]*__webpack_require__',
        re.DOTALL
    )

    WEBPACK_MODULE_MAP = re.compile(
        r'(?:var\s+\w+\s*=\s*)?'
        r'\{(?:\s*(?:\d+|"[^"]+"|\'[^\']+\')\s*:\s*(?:function|\()'
        r'[^}]*\})',
        re.DOTALL
    )

    def __init__(self):
        self.lib_detector = LibraryDetector()

    def classify(self, file_path: str, content: str) -> FileCategory:
        """
        Classify file based on path and content.
        Backward-compatible method.
        """
        ctx = self.analyze(file_path, content)
        return ctx.file_category

    def analyze(self, file_path: str, content: str) -> AnalyzabilityContext:
        """
        Full analysis of a file producing AnalyzabilityContext.
        This is the enhanced entry point used by the scan pipeline.
        """
        ctx = AnalyzabilityContext()
        ctx.file_size = len(content)
        lines = content.split('\n')
        ctx.total_lines = len(lines)

        # 1. Detect minification
        is_minified, min_score, avg_line_length, single_letter_ratio = self._detect_minification(content, lines)
        ctx.is_minified = is_minified
        ctx.minification_score = min_score
        ctx.avg_line_length = avg_line_length
        ctx.single_letter_var_ratio = single_letter_ratio

        # 2. Detect bundler
        bundler_type, bundler_info = self._detect_bundler(content)
        ctx.bundler_type = bundler_type
        ctx.is_webpack = bundler_type == "webpack"
        ctx.is_rollup = bundler_type == "rollup"
        ctx.is_parcel = bundler_type == "parcel"
        ctx.is_esbuild = bundler_type == "esbuild"

        # 2.5: Webpack bundle as minification evidence
        # Production webpack bundles > 100KB are always minified
        if ctx.is_webpack and ctx.file_size > 100000 and not ctx.is_minified:
            ctx.minification_score += 0.15
            if ctx.minification_score > 0.3:
                ctx.is_minified = True

        # 3. Find webpack boundaries if applicable
        if ctx.is_webpack:
            boundaries = self._find_webpack_boundaries(content, lines)
            ctx.webpack_runtime_lines = boundaries.get('runtime', (0, 0))
            ctx.module_boundaries = boundaries.get('modules', [])

        # 4. Detect vendor modules
        if ctx.is_bundle:
            ctx.vendor_module_ids, ctx.app_module_ids = self._identify_vendor_modules(
                content, ctx.module_boundaries
            )

        # 5. Library detection
        libs = self.lib_detector.detect(content, file_path)
        ctx.detected_libraries = [lib.name for lib in libs]

        # Check for modified vendor (integrity check)
        if any(lib.is_modified for lib in libs):
            logger.warning(f"File {file_path} classified as MODIFIED_VENDOR (Integrity Check Failed)")
            ctx.file_category = FileCategory.MODIFIED_VENDOR
            return ctx

        # 6. Classify
        lower_path = file_path.lower()

        if '.min.js' in lower_path:
            ctx.file_category = FileCategory.MINIFIED
            ctx.is_minified = True
        elif is_minified:
            ctx.file_category = FileCategory.MINIFIED
        elif any(ind in lower_path for ind in self.VENDOR_INDICATORS):
            ctx.file_category = FileCategory.VENDOR
        else:
            ctx.file_category = FileCategory.APP_CODE

        return ctx

    def _detect_minification(self, content: str, lines: List[str]) -> Tuple[bool, float, float, float]:
        """
        Detect if code is minified using multiple heuristics.

        Handles both "classic" minification (one giant line) and "pretty-printed
        minified" code (line breaks but single-letter variables like e,t,r,n).

        Returns:
            (is_minified, minification_score 0.0-1.0, avg_line_length, single_letter_ratio)
        """
        if not content or not lines:
            return False, 0.0, 0.0, 0.0

        score = 0.0
        avg_len = 0.0
        ratio = 0.0

        # Check 1: Average line length (minified = very long lines)
        non_empty = [l for l in lines if l.strip()]
        if non_empty:
            avg_len = sum(len(l) for l in non_empty) / len(non_empty)
            if avg_len > 1000:
                score += 0.35
            elif avg_len > 500:
                score += 0.25
            elif avg_len > 200:
                score += 0.1

        # Check 2: Single-letter variable ratio
        # CRITICAL: Sample from MULTIPLE positions, not just first 10K.
        # First 10K of webpack bundles is bootstrap with readable names;
        # the minified module bodies are in the middle/end of the file.
        all_idents = []
        content_len = len(content)
        if content_len > 20000:
            positions = [0, content_len // 4, content_len // 2, 3 * content_len // 4]
            for pos in positions:
                sample = content[pos:pos + 5000]
                all_idents.extend(re.findall(r'\b[a-zA-Z_$][a-zA-Z0-9_$]*\b', sample))
        else:
            all_idents = re.findall(r'\b[a-zA-Z_$][a-zA-Z0-9_$]*\b', content[:10000])

        if all_idents:
            single_letter = sum(1 for i in all_idents if len(i) == 1)
            ratio = single_letter / len(all_idents)
            if ratio > 0.4:
                score += 0.3
            elif ratio > 0.25:
                score += 0.15

        # Check 3: Semicolons per line (minified = many per line)
        if non_empty:
            sample_lines = non_empty[:20]
            avg_semicolons = sum(l.count(';') for l in sample_lines) / len(sample_lines)
            if avg_semicolons > 10:
                score += 0.2
            elif avg_semicolons > 5:
                score += 0.1

        # Check 4: Very few lines for large content (classic single-line minification)
        if len(content) > 50000 and len(non_empty) < 100:
            score += 0.15

        # Check 5: Minified function signatures — definitive minification fingerprint
        # Patterns like function(e,t,r){ or (e,t,r)=> are produced by UglifyJS/Terser
        # and are extremely rare in hand-written code.
        func_sample = content[:100000] if content_len > 100000 else content
        minified_func_count = len(re.findall(
            r'function\s*\(\s*[a-z]\s*(?:,\s*[a-z]\s*){1,5}\)',
            func_sample
        ))
        # Also count arrow functions: (e,t,r)=>
        minified_func_count += len(re.findall(
            r'\(\s*[a-z]\s*(?:,\s*[a-z]\s*){1,5}\)\s*=>',
            func_sample
        ))
        if minified_func_count > 20:
            score += 0.35
        elif minified_func_count > 5:
            score += 0.2

        # Clamp
        score = min(score, 1.0)
        is_minified = score > 0.3

        return is_minified, score, avg_len, ratio

    def _detect_bundler(self, content: str) -> Tuple[str, Dict]:
        """
        Detect which bundler produced this file.

        Returns:
            (bundler_type, info_dict)
        """
        info = {}

        # Webpack
        for sig in self.WEBPACK_SIGNATURES:
            if sig.search(content):
                info['matched_signature'] = sig.pattern
                return "webpack", info

        # Rollup
        if re.search(r'System\.register\s*\(', content):
            return "rollup", info
        if re.search(r'_rollupPluginBabelHelpers', content):
            return "rollup", info

        # Parcel
        if re.search(r'parcelRequire\s*[=(]', content):
            return "parcel", info

        # esbuild
        if re.search(r'__esModule.*exports', content) and re.search(r'var __defProp', content):
            return "esbuild", info

        return "none", info

    def _find_webpack_boundaries(self, content: str, lines: List[str]) -> Dict:
        """
        Find webpack runtime, module map, and chunk boundaries.
        """
        boundaries = {
            'runtime': (0, 0),
            'modules': [],
        }

        # Find runtime section by looking for __webpack_require__ definition
        runtime_start = None
        runtime_end = None
        for i, line in enumerate(lines):
            if '__webpack_require__' in line and runtime_start is None:
                # Walk backwards to find the enclosing function
                runtime_start = max(0, i - 5)
            if runtime_start is not None and runtime_end is None:
                # Runtime typically ends with first module map or installedModules
                if re.search(r'(?:installedModules|__webpack_modules__|modules\[)', line):
                    runtime_end = i
                    break

        if runtime_start is not None:
            if runtime_end is None:
                runtime_end = min(runtime_start + 100, len(lines))
            boundaries['runtime'] = (runtime_start, runtime_end)

        # Find module boundaries (numeric keys in module map)
        # Pattern: number: function(module, exports, require) { ... }
        module_pattern = re.compile(
            r'(?:^|\s)(\d+)\s*:\s*(?:function\s*\(|(?:\([^)]*\)|\w+)\s*=>)',
        )
        for i, line in enumerate(lines):
            match = module_pattern.search(line)
            if match:
                # Look for next module boundary or end
                end = i + 1
                while end < len(lines):
                    if module_pattern.search(lines[end]):
                        break
                    end += 1
                boundaries['modules'].append((i, end))

        return boundaries

    def _identify_vendor_modules(
        self, content: str, module_boundaries: List[Tuple[int, int]]
    ) -> Tuple[Set[str], Set[str]]:
        """
        Identify which modules are vendor libs vs app code.
        """
        vendor_ids = set()
        app_ids = set()
        lines = content.split('\n')

        for start, end in module_boundaries:
            # Get first 300 chars of module body
            module_text = '\n'.join(lines[start:min(start + 5, end)])[:300]

            is_vendor = False
            for lib_name, fingerprints in self.VENDOR_FINGERPRINTS.items():
                if any(fp in module_text for fp in fingerprints):
                    vendor_ids.add(str(start))
                    is_vendor = True
                    break

            if not is_vendor:
                app_ids.add(str(start))

        return vendor_ids, app_ids
