"""
TASK 2: False Positive Filter — Scoring-Based Engine (0–100)

Instead of binary keep/drop, every finding gets a quality score 0–100
based on multiple signals:

  Signal                             Weight
  ────────────────────────────────── ──────
  Known-safe pattern match           −40
  Webpack bundle noise               −35
  Inside webpack runtime section     −30
  Low base confidence                −20
  High taint depth (source→sink)     +20
  Framework-specific sink            +15
  Multiple independent flows         +10
  Cross-function taint path          +10

Thresholds (configurable):
  DROP           < 30   → excluded, not reported
  NEEDS_REVIEW   30–69  → included, flagged for triage
  AUTO_CONFIRM  ≥ 70    → high-quality, report directly
"""

import re
import logging
from typing import List, Dict, Set, Optional, Tuple
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# ── Threshold constants (overridable via env or config) ───────────────
DROP_THRESHOLD = 30
REVIEW_THRESHOLD = 70


@dataclass
class WebpackSignature:
    """Detected webpack bundle metadata."""
    is_webpack: bool
    bootstrap_start_line: Optional[int] = None
    bootstrap_end_line: Optional[int] = None
    module_loader_func: Optional[str] = None  # Usually 'n', 'r', etc.
    chunk_loading: bool = False


class KnownSafePatterns:
    """
    Library of patterns that LOOK dangerous but are actually safe.
    Used to eliminate false positives from minified/bundled code.
    """

    # Webpack module loading: n(42), r("0jOF"), __webpack_require__(id)
    WEBPACK_REQUIRE = re.compile(
        r'^[a-z]\(\d+\)$|'
        r'^[a-z]\(["\'][a-zA-Z0-9./_+-]+["\']\)$|'
        r'^[a-z]\.\w\(\d+\)$|'
        r'__webpack_require__\s*\('
    )

    # Webpack internal references
    WEBPACK_INTERNALS = re.compile(
        r'__webpack_require__|__webpack_exports__|__webpack_modules__|'
        r'__webpack_module_cache__|webpackJsonp|webpackChunk|'
        r'installedModules|moduleFactory|modules\['
    )

    # Safe Function constructors (used by bundlers for scope isolation)
    SAFE_FUNCTION_PATTERNS = [
        re.compile(r'new\s+Function\s*\(\s*["\']return\s+this["\']\s*\)'),
        re.compile(r'Function\s*\(\s*["\']return\s+this["\']\s*\)'),
        re.compile(r'new\s+Function\s*\(\s*["\']["\']\s*\)'),  # Empty function
        re.compile(r'Function\s*\(\s*["\']\s*return\s+arguments["\']\s*\)'),
    ]

    # Safe Object.assign (to empty object or with spread)
    SAFE_OBJECT_ASSIGN = re.compile(
        r'Object\.assign\s*\(\s*\{\s*\}\s*,|'
        r'Object\.assign\s*\(\s*\{\},|'
        r'Object\.assign\s*\(\s*Object\.create\s*\('
    )

    # Type checking patterns (comparing, not data flow)
    TYPE_CHECKS = re.compile(
        r'["\']\s*(?:Map|Set|Arguments|String|Number|Boolean|Array|Object|Function|'
        r'Symbol|RegExp|Date|Error|Promise|WeakMap|WeakSet|Uint8Array|'
        r'Int8Array|Int16Array|Int32Array|Uint16Array|Uint32Array|Float32Array|'
        r'Float64Array|Uint8ClampedArray)\s*["\']\s*===?\s*\w|'
        r'typeof\s+\w+\s*===?\s*["\']|'
        r'\btypeof\b'
    )

    # FormData API operations (NOT DOM manipulation, always safe)
    FORMDATA_OPS = re.compile(
        r'(?:new\s+FormData|[Ff]ormData)\s*(?:\(\))?\s*\.\s*(?:append|set|get|delete|has|entries|keys|values)\s*\('
    )

    # URLSearchParams operations (safe)
    URL_SEARCH_PARAMS_OPS = re.compile(
        r'(?:new\s+URLSearchParams|[Ss]earchParams|urlParams)\s*(?:\([^)]*\))?\s*\.\s*(?:append|set|get|getAll|delete|has|entries|keys|values|toString)\s*\('
    )

    # Array operations (safe, not injection)
    ARRAY_SAFE_OPS = re.compile(
        r'Array\.from\s*\(|'
        r'Array\.isArray\s*\(|'
        r'\.(?:map|filter|reduce|forEach|find|findIndex|some|every|includes|indexOf|'
        r'slice|concat|flat|flatMap|entries|keys|values|join|sort|reverse|fill)\s*\('
    )

    # Safe built-in operations
    SAFE_BUILTINS = re.compile(
        r'Object\.(?:keys|values|entries|freeze|seal|create|defineProperty|'
        r'getOwnPropertyNames|getPrototypeOf|is|assign\s*\(\s*\{\}\s*\))\s*\(|'
        r'JSON\.(?:parse|stringify)\s*\(|'
        r'Math\.(?:min|max|floor|ceil|round|random|abs|pow|sqrt|log)\s*\(|'
        r'Number\.(?:isNaN|isFinite|parseInt|parseFloat)\s*\(|'
        r'String\.(?:fromCharCode|fromCodePoint)\s*\('
    )

    # Conditional/comparison patterns with single-letter vars (not data flow)
    COMPARISON_PATTERNS = re.compile(
        r'\w\s*===?\s*["\']|["\'].*===?\s*\w|'
        r'\w\s*!==?\s*["\']|["\'].*!==?\s*\w|'
        r'\w\s*instanceof\s+\w|'
        r'\w\s*in\s+\w'
    )

    # Headers API operations (safe)
    HEADERS_OPS = re.compile(
        r'(?:new\s+Headers|[Hh]eaders)\s*(?:\([^)]*\))?\s*\.\s*(?:append|set|get|delete|has|entries|keys|values)\s*\('
    )

    @classmethod
    def is_safe(cls, code_snippet: str, finding_type: str = "") -> Tuple[bool, str]:
        """
        Check if a code snippet matches a known-safe pattern.

        Args:
            code_snippet: The code context around the finding
            finding_type: The vulnerability type for context-specific checks

        Returns:
            (is_safe, reason_string)
        """
        if not code_snippet:
            return False, ""

        snippet = code_snippet.strip()

        # Webpack module loading
        if cls.WEBPACK_REQUIRE.search(snippet):
            return True, "Webpack module loading call"

        # Webpack internals
        if cls.WEBPACK_INTERNALS.search(snippet):
            return True, "Webpack internal reference"

        # Safe Function constructors
        for pattern in cls.SAFE_FUNCTION_PATTERNS:
            if pattern.search(snippet):
                return True, "Safe Function constructor (bundler scope)"

        # Safe Object.assign
        if finding_type in ('prototype_pollution', '') and cls.SAFE_OBJECT_ASSIGN.search(snippet):
            return True, "Safe Object.assign to empty target"

        # Type checking (not data flow)
        if cls.TYPE_CHECKS.search(snippet) and not any(
            sink in snippet for sink in ('innerHTML', 'eval', 'document.write')
        ):
            return True, "Type checking pattern, not data flow"

        # FormData operations - NOT DOM XSS
        if finding_type in ('dom_xss', 'xss', '') and cls.FORMDATA_OPS.search(snippet):
            return True, "FormData API operation, not DOM manipulation"

        # URLSearchParams - safe
        if cls.URL_SEARCH_PARAMS_OPS.search(snippet):
            return True, "URLSearchParams API operation"

        # Headers API - safe
        if cls.HEADERS_OPS.search(snippet):
            return True, "Headers API operation"

        # Array safe operations
        if finding_type in ('dom_xss', 'xss', 'prototype_pollution', '') and cls.ARRAY_SAFE_OPS.search(snippet):
            # Only safe if no dangerous sink in same snippet
            if not any(sink in snippet for sink in ('innerHTML', 'outerHTML', 'eval', 'document.write')):
                return True, "Safe array operation"

        return False, ""

    @classmethod
    def is_safe_receiver_for_method(cls, receiver_text: str, method_name: str) -> bool:
        """
        Check if a receiver object makes a method call safe.
        E.g., FormData.append() is safe, but Element.append() is dangerous.
        """
        safe_receivers = {
            'append': {'FormData', 'formData', 'fd', 'URLSearchParams', 'searchParams', 'Headers', 'headers'},
            'set': {'FormData', 'formData', 'fd', 'URLSearchParams', 'searchParams', 'Map', 'map', 'Headers', 'headers'},
            'get': {'FormData', 'formData', 'fd', 'URLSearchParams', 'searchParams', 'Map', 'map', 'Headers', 'headers'},
            'delete': {'FormData', 'formData', 'fd', 'URLSearchParams', 'searchParams', 'Map', 'map', 'Set', 'Headers'},
            'has': {'FormData', 'formData', 'URLSearchParams', 'Map', 'Set', 'Headers'},
            'push': {'Array', 'array', 'arr', 'list', 'items', 'results', 'stack', 'queue'},
            'pop': {'Array', 'array', 'arr', 'list', 'stack'},
            'add': {'Set', 'set'},
        }

        if method_name in safe_receivers:
            if any(safe in receiver_text for safe in safe_receivers[method_name]):
                return True

        # Check for new Constructor patterns
        if re.search(rf'new\s+(?:FormData|URLSearchParams|Headers|Map|Set|WeakMap|WeakSet)', receiver_text):
            return True

        return False


class FalsePositiveFilter:
    """
    Filters false positives in minified/bundled code.

    KEY INSIGHT: Webpack bundles contain lots of noise that looks like security issues:
    - require(40) looks like require(user_input)
    - Function() constructors are just for module loading
    - Object.assign() is just state management

    This filter identifies these patterns and marks them as low-confidence.

    Also provides the backward-compatible API used by ultimate.py:
    - filter(findings) -> filtered findings
    - get_excluded() -> excluded findings
    """

    def __init__(self, min_confidence: int = 0):
        self.webpack_signature = WebpackSignature(is_webpack=False)
        self.module_loader_calls: Set[str] = set()
        self.bundler_patterns: Set[str] = set()
        # Backward-compatible: min_confidence threshold for filtering
        self.min_confidence = min_confidence
        self._excluded: List = []
        self._analyzability_context = None

    def set_context(self, context) -> None:
        """Set the AnalyzabilityContext for enhanced filtering."""
        self._analyzability_context = context

    def analyze_code(self, code: str) -> WebpackSignature:
        """Analyze code for webpack/bundler signatures."""
        self.webpack_signature = WebpackSignature(is_webpack=False)

        if self._detect_webpack(code):
            self.webpack_signature.is_webpack = True
            logger.debug("Webpack bundle detected")

        return self.webpack_signature

    def _detect_webpack(self, code: str) -> bool:
        """Detect if code is a webpack bundle."""
        webpack_patterns = [
            r'window\.webpackJsonp\s*=',
            r'window\.webpackChunk\s*=',
            r'__webpack_require__\s*=',
            r'\(window\.webpackJsonp',
            r'webpackChunk\.push',
            r'function webpackRequire',
        ]

        for pattern in webpack_patterns:
            if re.search(pattern, code):
                logger.debug(f"Webpack pattern matched: {pattern}")
                return True

        return False

    def is_webpack_module_call(self, call_node_text: str, context: str = "") -> bool:
        """Check if a function call is webpack module loader."""
        if re.match(r'^[a-z]\(\d+\)$', call_node_text.strip()):
            return True

        if re.search(r'\b[a-z]\.t\s*\.bind\(', call_node_text):
            return True
        if re.search(r'\b[a-z]\.e\s*\(', call_node_text):
            return True

        if '__webpack' in context or '__webpack' in call_node_text:
            return True

        if 'moduleFactory' in call_node_text or 'modules[' in call_node_text:
            return True

        return False

    def is_safe_object_assign(self, assign_node: Dict, context: str = "") -> bool:
        """Check if Object.assign() is likely safe."""
        if assign_node.get('target') == '{}' or assign_node.get('target') == '{...}':
            return True

        if 'reducer' in context or 'reducer' in assign_node.get('context', ''):
            return True
        if 'state' in assign_node.get('target', ''):
            return True

        if 'const ' in context or 'let ' in context:
            return True

        return False

    def is_safe_function_constructor(self, func_text: str, args: List[str]) -> bool:
        """Check if Function() constructor is likely safe."""
        if len(args) == 0:
            return True

        if 'require' in func_text or '__webpack' in func_text:
            return True

        if all(arg.strip().isdigit() or arg.strip().startswith('"') for arg in args):
            return True

        return False

    def filter_finding(self, finding: Dict) -> Tuple[bool, str]:
        """Determine if a finding should be filtered."""
        finding_type = finding.get('type', '')
        node_text = finding.get('node_text', '')
        context = finding.get('context', '')

        if finding_type == 'command_injection':
            if self.is_webpack_module_call(node_text, context):
                return (True, "Webpack module loading call, not RCE")

        if finding_type == 'prototype_pollution':
            assign_node = finding.get('node_details', {})
            if self.is_safe_object_assign(assign_node, context):
                return (True, "Safe Object.assign() initialization, not pollution")

        if finding_type in ['code_injection', 'eval']:
            if self.is_safe_function_constructor(node_text, finding.get('args', [])):
                return (True, "Safe Function() for module loading, not injection")

        return (False, "")

    def classify_bundle_type(self, code: str) -> str:
        """Classify the type of bundler used."""
        if re.search(r'window\.webpackJsonp|__webpack_require__|webpackChunk', code):
            return "webpack"
        elif re.search(r'System\.register', code):
            return "rollup"
        elif re.search(r'parcelRequire', code):
            return "parcel"
        elif re.search(r'__esModule.*exports', code):
            return "esbuild"
        else:
            return "unknown"

    def get_minification_metrics(self, code: str) -> Dict[str, float]:
        """Calculate metrics indicating minification."""
        lines = code.split('\n')

        single_letter_count = len(re.findall(r'\b[a-z]\b', code[:10000]))
        total_identifiers = len(re.findall(r'\b[a-zA-Z_$][a-zA-Z0-9_$]*\b', code[:10000]))

        single_letter_ratio = (single_letter_count / total_identifiers * 100) if total_identifiers > 0 else 0

        avg_line_length = sum(len(line) for line in lines) / len(lines) if lines else 0

        minification_score = 0
        if single_letter_ratio > 80:
            minification_score += 40
        if avg_line_length > 1000:
            minification_score += 30
        if len(lines) < 100 and len(code) > 100000:
            minification_score += 30

        return {
            'single_letter_vars': single_letter_ratio,
            'avg_line_length': avg_line_length,
            'minification_score': min(minification_score, 100)
        }

    def filter(self, findings: List) -> List:
        """
        Score-based filtering.  Every finding receives a quality score
        (0–100).  Findings below DROP_THRESHOLD are excluded.  Findings
        between DROP and REVIEW thresholds are included but flagged
        ``needs_review``.  Everything ≥ REVIEW_THRESHOLD is auto-confirmed.

        Args:
            findings: List of Finding objects

        Returns:
            List of findings that score ≥ DROP_THRESHOLD
        """
        self._excluded = []
        passed = []

        for finding in findings:
            score = self._score_finding(finding)

            # Annotate with score + tier
            if hasattr(finding, 'metadata') and isinstance(finding.metadata, dict):
                finding.metadata['fp_score'] = score
                if score < DROP_THRESHOLD:
                    finding.metadata['fp_tier'] = 'DROP'
                elif score < REVIEW_THRESHOLD:
                    finding.metadata['fp_tier'] = 'NEEDS_REVIEW'
                else:
                    finding.metadata['fp_tier'] = 'AUTO_CONFIRM'

            if score < DROP_THRESHOLD:
                if hasattr(finding, 'metadata') and isinstance(finding.metadata, dict):
                    finding.metadata['excluded_reason'] = f'Score {score} < {DROP_THRESHOLD}'
                self._excluded.append(finding)
                continue

            passed.append(finding)

        logger.debug(
            "FP filter: %d kept, %d dropped (threshold=%d)",
            len(passed), len(self._excluded), DROP_THRESHOLD,
        )
        return passed

    # ── Scoring engine ─────────────────────────────────────────────────

    def _score_finding(self, finding) -> int:
        """
        Compute quality score 0–100 for a single finding.

        Starts at the finding's own confidence, then applies bonuses
        and penalties from contextual signals.
        """
        # ── Base score from finding confidence ─────────────────────
        base = 50
        if hasattr(finding, 'confidence'):
            base = finding.confidence
        elif hasattr(finding, 'calculate_confidence'):
            base = finding.calculate_confidence()
        elif hasattr(finding, 'metadata') and isinstance(finding.metadata, dict):
            base = finding.metadata.get('confidence', 50)

        score = base

        # ── Extract snippet + type ─────────────────────────────────
        snippet = ""
        if hasattr(finding, 'location') and finding.location:
            snippet = getattr(finding.location, 'code_snippet', '') or ''

        finding_type = ""
        if hasattr(finding, 'vulnerability_type'):
            vt = finding.vulnerability_type
            finding_type = vt.value if hasattr(vt, 'value') else str(vt)

        # ── Penalties ──────────────────────────────────────────────

        # Known-safe patterns
        if snippet:
            is_safe, reason = KnownSafePatterns.is_safe(snippet, finding_type)
            if is_safe:
                score -= 40
                if hasattr(finding, 'metadata') and isinstance(finding.metadata, dict):
                    finding.metadata['known_safe'] = True
                    finding.metadata['safe_reason'] = reason

        # Webpack module-loading noise
        if snippet:
            stripped = snippet.strip()
            if re.match(r'^[a-z]\(\d+\)$', stripped):
                score -= 35
            elif '__webpack' in snippet:
                score -= 35
            elif finding_type in ('dom_xss',) and KnownSafePatterns.TYPE_CHECKS.search(snippet):
                score -= 30

        # Inside webpack runtime section
        if self._analyzability_context and hasattr(self._analyzability_context, 'webpack_runtime_lines'):
            rt_start, rt_end = self._analyzability_context.webpack_runtime_lines
            if rt_start > 0 and hasattr(finding, 'location') and finding.location:
                line = finding.location.line_start or 0
                if rt_start <= line <= rt_end:
                    score -= 30

        # ── Bonuses ────────────────────────────────────────────────

        meta = {}
        if hasattr(finding, 'metadata') and isinstance(finding.metadata, dict):
            meta = finding.metadata

        # Taint depth (source→sink hops > 1 means real data flow)
        taint_depth = meta.get('taint_depth', 0)
        if taint_depth >= 2:
            score += 20
        elif taint_depth == 1:
            score += 10

        # Cross-function taint flow
        if meta.get('cross_function', False):
            score += 10

        # Multiple independent flows converge on same sink
        flow_count = meta.get('flow_count', 0)
        if flow_count >= 2:
            score += 10

        # Framework-specific high-confidence sinks
        high_confidence_sinks = {
            'dangerouslySetInnerHTML', 'v-html', 'bypassSecurityTrustHtml',
            '@html', 'child_process.exec', 'eval',
        }
        sink_name = meta.get('sink_name', '')
        if sink_name in high_confidence_sinks:
            score += 15

        # Clamp to [0, 100]
        return max(0, min(100, score))

    def get_excluded(self) -> List:
        """Get findings that were excluded by the filter."""
        return self._excluded


def filter_findings(findings: List[Dict], code: str = "") -> List[Dict]:
    """
    Top-level function to filter false positives from a list of findings.

    This is the main entry point used by the scanner to post-process findings.
    It applies webpack detection, minification metrics, and pattern-based filtering.

    Args:
        findings: List of finding dicts
        code: The JavaScript source code (for context)

    Returns:
        Filtered list of findings with low-confidence ones removed or downgraded
    """
    fp_filter = FalsePositiveFilter()

    # Analyze code for bundler signatures
    if code:
        fp_filter.analyze_code(code)

    filtered = []
    for finding in findings:
        should_filter, reason = fp_filter.filter_finding(finding)
        if should_filter:
            # Downgrade instead of removing: mark as low confidence
            finding['confidence'] = max(finding.get('confidence', 50) - 40, 5)
            finding['filter_reason'] = reason
            finding['filtered'] = True
        filtered.append(finding)

    return filtered
