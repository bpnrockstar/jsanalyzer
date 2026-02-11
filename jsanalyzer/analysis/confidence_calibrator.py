"""
Confidence Calibration Engine.
Dynamically adjusts finding confidence based on multiple signals.

This is critical for achieving <0.1% false positive rate while maintaining 
high detection coverage.
"""

import logging
import re
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity

logger = logging.getLogger(__name__)


class ConfidenceSignal(Enum):
    """Signals that affect confidence scoring."""
    # Positive signals (increase confidence)
    TAINT_FLOW_COMPLETE = "taint_flow_complete"
    USER_INPUT_CONFIRMED = "user_input_confirmed"
    NO_SANITIZATION = "no_sanitization"
    DANGEROUS_SINK = "dangerous_sink"
    DYNAMIC_CONFIRMED = "dynamic_confirmed"
    AI_VALIDATED = "ai_validated"
    PRECISE_PATTERN_MATCH = "precise_pattern_match"

    # Negative signals (decrease confidence)
    TEST_FILE = "test_file"
    MINIFIED_CODE = "minified_code"
    FRAMEWORK_INTERNAL = "framework_internal"
    SANITIZER_PRESENT = "sanitizer_present"
    BUILD_TIME_VALUE = "build_time_value"
    LOW_ENTROPY = "low_entropy"
    GENERIC_PATTERN = "generic_pattern"
    # Stronger minification/bundler signals
    WEBPACK_BUNDLE = "webpack_bundle"
    SINGLE_LETTER_VARS_ONLY = "single_letter_vars_only"
    NO_USER_INPUT_EVIDENCE = "no_user_input_evidence"
    # NEW: Even stronger signals for intelligence upgrade
    SINGLE_LETTER_SOURCE = "single_letter_source"               # Source is a single-letter var
    NO_CALL_CHAIN_DISTANT = "no_call_chain_distant"             # Source/sink >500 lines apart, no chain
    WEBPACK_REQUIRE_SOURCE = "webpack_require_source"           # Source from webpack require
    SAFE_RECEIVER = "safe_receiver"                             # Sink on FormData/Array/etc
    IN_WEBPACK_RUNTIME = "in_webpack_runtime"                   # Finding inside webpack bootstrap


@dataclass
class ConfidenceFactors:
    """Tracks all factors affecting confidence."""
    base_score: float = 50.0
    positive_signals: List[Tuple[ConfidenceSignal, float]] = field(default_factory=list)
    negative_signals: List[Tuple[ConfidenceSignal, float]] = field(default_factory=list)
    final_score: float = 50.0
    explanation: str = ""


# Signal weights
SIGNAL_WEIGHTS: Dict[ConfidenceSignal, float] = {
    # Positive (add to confidence)
    ConfidenceSignal.TAINT_FLOW_COMPLETE: 25.0,
    ConfidenceSignal.USER_INPUT_CONFIRMED: 20.0,
    ConfidenceSignal.NO_SANITIZATION: 10.0,
    ConfidenceSignal.DANGEROUS_SINK: 15.0,
    ConfidenceSignal.DYNAMIC_CONFIRMED: 30.0,
    ConfidenceSignal.AI_VALIDATED: 15.0,
    ConfidenceSignal.PRECISE_PATTERN_MATCH: 20.0,

    # Negative (subtract from confidence)
    ConfidenceSignal.TEST_FILE: -40.0,
    ConfidenceSignal.MINIFIED_CODE: -35.0,             # Increased from -25
    ConfidenceSignal.FRAMEWORK_INTERNAL: -35.0,
    ConfidenceSignal.SANITIZER_PRESENT: -45.0,
    ConfidenceSignal.BUILD_TIME_VALUE: -30.0,
    ConfidenceSignal.LOW_ENTROPY: -20.0,
    ConfidenceSignal.GENERIC_PATTERN: -25.0,
    # Stronger penalties for minified/bundled code
    ConfidenceSignal.WEBPACK_BUNDLE: -40.0,            # Increased from -30
    ConfidenceSignal.SINGLE_LETTER_VARS_ONLY: -25.0,  # Increased from -20
    ConfidenceSignal.NO_USER_INPUT_EVIDENCE: -20.0,   # Increased from -15
    # NEW: Intelligence upgrade signals
    ConfidenceSignal.SINGLE_LETTER_SOURCE: -30.0,     # Single-letter var as taint source
    ConfidenceSignal.NO_CALL_CHAIN_DISTANT: -35.0,    # Source/sink >500 lines apart, no chain
    ConfidenceSignal.WEBPACK_REQUIRE_SOURCE: -50.0,    # Source from webpack require call
    ConfidenceSignal.SAFE_RECEIVER: -50.0,             # Sink on FormData/Array/Map/etc
    ConfidenceSignal.IN_WEBPACK_RUNTIME: -45.0,        # Finding inside webpack bootstrap
}


class ConfidenceCalibrator:
    """
    Calibrates finding confidence based on multiple signals.
    
    This is a sophisticated scoring system that:
    1. Starts with a base confidence from the detector
    2. Applies positive signals (increases confidence)
    3. Applies negative signals (decreases confidence)
    4. Clamps to valid range [0, 100]
    5. Provides explanation for the final score
    """
    
    # Minified code indicators
    MINIFIED_PATTERNS = [
        r'^[a-z]$',                    # Single-letter variables
        r'\w{50,}',                    # Very long identifiers
        r';\w=\w;',                    # Minified assignments
        r'function\(\w,\w,\w,\w\)',   # Many short params
    ]
    
    # Framework internals
    FRAMEWORK_INTERNALS = [
        '__webpack_', '__REDUX_', '__NEXT_', '__NUXT_',
        '_reactRootContainer', '__vue__', 'ng-', 
        '__zone_symbol__', '_angular_',
    ]
    
    # Build-time patterns
    BUILD_TIME_PATTERNS = [
        'process.env.', 'import.meta.env.',
        'NEXT_PUBLIC_', 'REACT_APP_', 'VITE_',
        '__DEV__', '__PROD__', 'NODE_ENV',
    ]
    
    # Precise patterns (high confidence)
    PRECISE_PATTERNS = {
        VulnerabilityType.HARDCODED_SECRET: [
            r'AKIA[A-Z0-9]{16}',           # AWS Access Key
            r'sk-[a-zA-Z0-9]{48}',         # OpenAI
            r'ghp_[a-zA-Z0-9]{36}',        # GitHub PAT
            r'sk_live_[a-zA-Z0-9]{24,}',   # Stripe Secret
            r'xox[baprs]-[a-zA-Z0-9-]+',   # Slack Token
        ],
        VulnerabilityType.DOM_XSS: [
            r'\.innerHTML\s*=\s*(location|document\.URL|window\.name)',
            r'document\.write\s*\(\s*(location|document\.URL)',
            r'eval\s*\(\s*(location|document\.URL)',
        ],
    }
    
    def __init__(self):
        self.compiled_minified = [re.compile(p) for p in self.MINIFIED_PATTERNS]
        self._analyzability_context = None

    def set_context(self, context) -> None:
        """Set the AnalyzabilityContext for enhanced confidence scoring."""
        self._analyzability_context = context

    def calibrate(self, finding: Finding, context=None) -> Finding:
        """
        Calibrate the confidence score for a finding.

        Args:
            finding: The finding to calibrate
            context: Optional AnalyzabilityContext for enhanced scoring

        Returns:
            Finding with calibrated confidence (via adjusted scores)
        """
        if context:
            self._analyzability_context = context

        # Get base confidence from the Finding's calculation
        base_confidence = finding.calculate_confidence()
        factors = ConfidenceFactors(base_score=base_confidence)

        # Get code snippet
        snippet = ""
        if finding.location and finding.location.code_snippet:
            snippet = finding.location.code_snippet

        file_path = finding.source_url or (finding.location.file_path if finding.location else "")

        # Check positive signals
        self._check_positive_signals(finding, snippet, factors)

        # Check negative signals
        self._check_negative_signals(finding, snippet, file_path, factors)

        # Check new intelligence-upgrade signals
        self._check_intelligence_signals(finding, snippet, factors)

        # Calculate adjustment
        total_adjustment = 0.0
        for signal, weight in factors.positive_signals:
            total_adjustment += weight
        for signal, weight in factors.negative_signals:
            total_adjustment += weight  # weights are already negative

        # Calculate final score
        factors.final_score = max(0.0, min(100.0, factors.base_score + total_adjustment))

        # Apply adjustment to the exploit_score (the most flexible score)
        # This will affect calculate_confidence() result
        adjustment_ratio = total_adjustment / 100.0  # Convert to 0-1 scale
        finding.exploit_score = max(0.0, min(1.0, finding.exploit_score + adjustment_ratio))

        # Generate explanation
        factors.explanation = self._generate_explanation(factors)

        # Store in metadata
        finding.metadata['confidence_factors'] = {
            'base': factors.base_score,
            'positive': [(s.value, w) for s, w in factors.positive_signals],
            'negative': [(s.value, w) for s, w in factors.negative_signals],
            'final': factors.final_score,
            'explanation': factors.explanation
        }

        return finding
    
    def _check_positive_signals(
        self, 
        finding: Finding, 
        snippet: str, 
        factors: ConfidenceFactors
    ) -> None:
        """Check for positive confidence signals."""
        
        # Check for complete taint flow (check metadata)
        if finding.metadata.get('taint_flow') or finding.metadata.get('has_taint_flow'):
            factors.positive_signals.append((
                ConfidenceSignal.TAINT_FLOW_COMPLETE,
                SIGNAL_WEIGHTS[ConfidenceSignal.TAINT_FLOW_COMPLETE]
            ))
        
        # Check for confirmed user input
        user_input_indicators = [
            'location.hash', 'location.search', 'document.URL',
            'req.body', 'req.query', 'useParams', 'useSearchParams'
        ]
        if any(ind in snippet for ind in user_input_indicators):
            factors.positive_signals.append((
                ConfidenceSignal.USER_INPUT_CONFIRMED,
                SIGNAL_WEIGHTS[ConfidenceSignal.USER_INPUT_CONFIRMED]
            ))
        
        # Check for dangerous sinks
        dangerous_sinks = [
            'eval(', 'innerHTML', 'document.write', 'Function(',
            'dangerouslySetInnerHTML', 'v-html', '[innerHTML]'
        ]
        if any(sink in snippet for sink in dangerous_sinks):
            factors.positive_signals.append((
                ConfidenceSignal.DANGEROUS_SINK,
                SIGNAL_WEIGHTS[ConfidenceSignal.DANGEROUS_SINK]
            ))
        
        # Check for precise pattern match
        vuln_type = finding.vulnerability_type
        if vuln_type in self.PRECISE_PATTERNS:
            for pattern in self.PRECISE_PATTERNS[vuln_type]:
                if re.search(pattern, snippet):
                    factors.positive_signals.append((
                        ConfidenceSignal.PRECISE_PATTERN_MATCH,
                        SIGNAL_WEIGHTS[ConfidenceSignal.PRECISE_PATTERN_MATCH]
                    ))
                    break
        
        # Check AI validation
        if finding.ai_score and finding.ai_score > 0.7:
            factors.positive_signals.append((
                ConfidenceSignal.AI_VALIDATED,
                SIGNAL_WEIGHTS[ConfidenceSignal.AI_VALIDATED]
            ))
        
        # Check dynamic confirmation (IAST)
        if finding.metadata.get('iast_confirmed'):
            factors.positive_signals.append((
                ConfidenceSignal.DYNAMIC_CONFIRMED,
                SIGNAL_WEIGHTS[ConfidenceSignal.DYNAMIC_CONFIRMED]
            ))
    
    def _check_negative_signals(
        self,
        finding: Finding,
        snippet: str,
        file_path: str,
        factors: ConfidenceFactors
    ) -> None:
        """Check for negative confidence signals."""

        # Check for test file
        test_indicators = [
            '/test/', '/tests/', '/__tests__/', '.test.', '.spec.',
            'jest', 'mocha', 'cypress', 'playwright'
        ]
        if any(ind in file_path.lower() for ind in test_indicators):
            factors.negative_signals.append((
                ConfidenceSignal.TEST_FILE,
                SIGNAL_WEIGHTS[ConfidenceSignal.TEST_FILE]
            ))

        # Check for minified code
        is_minified = False
        for pattern in self.compiled_minified:
            if pattern.search(snippet):
                is_minified = True
                factors.negative_signals.append((
                    ConfidenceSignal.MINIFIED_CODE,
                    SIGNAL_WEIGHTS[ConfidenceSignal.MINIFIED_CODE]
                ))
                break

        # PHASE 1: Check for webpack bundle patterns
        webpack_indicators = [
            '__webpack_', 'webpackJsonp', 'webpackChunk',
            '__webpack_require__', 'webpackRequire',
        ]
        if any(ind in snippet for ind in webpack_indicators):
            factors.negative_signals.append((
                ConfidenceSignal.WEBPACK_BUNDLE,
                SIGNAL_WEIGHTS[ConfidenceSignal.WEBPACK_BUNDLE]
            ))

        # PHASE 1: Check for single-letter-only variables in snippet
        if snippet and is_minified:
            idents = re.findall(r'\b[a-zA-Z_$][a-zA-Z0-9_$]*\b', snippet)
            if idents:
                single_letter = sum(1 for i in idents if len(i) == 1)
                if len(idents) > 3 and (single_letter / len(idents)) > 0.6:
                    factors.negative_signals.append((
                        ConfidenceSignal.SINGLE_LETTER_VARS_ONLY,
                        SIGNAL_WEIGHTS[ConfidenceSignal.SINGLE_LETTER_VARS_ONLY]
                    ))

        # PHASE 1: Check for no user input evidence in minified code
        user_input_indicators = [
            'location.hash', 'location.search', 'document.URL',
            'req.body', 'req.query', 'req.params', 'useParams',
            'useSearchParams', 'event.data', 'URLSearchParams',
            'JSON.parse', 'request.body', 'ctx.query',
        ]
        has_user_input = any(ind in snippet for ind in user_input_indicators)
        if not has_user_input and is_minified:
            factors.negative_signals.append((
                ConfidenceSignal.NO_USER_INPUT_EVIDENCE,
                SIGNAL_WEIGHTS[ConfidenceSignal.NO_USER_INPUT_EVIDENCE]
            ))

        # Check for framework internals
        if any(internal in snippet for internal in self.FRAMEWORK_INTERNALS):
            factors.negative_signals.append((
                ConfidenceSignal.FRAMEWORK_INTERNAL,
                SIGNAL_WEIGHTS[ConfidenceSignal.FRAMEWORK_INTERNAL]
            ))

        # Check for sanitizer present
        sanitizers = [
            'DOMPurify', 'sanitize', 'escape', 'encodeURIComponent',
            'textContent', 'createTextNode', 'he.encode'
        ]
        if any(san in snippet for san in sanitizers):
            factors.negative_signals.append((
                ConfidenceSignal.SANITIZER_PRESENT,
                SIGNAL_WEIGHTS[ConfidenceSignal.SANITIZER_PRESENT]
            ))

        # Check for build-time values
        if any(bt in snippet for bt in self.BUILD_TIME_PATTERNS):
            factors.negative_signals.append((
                ConfidenceSignal.BUILD_TIME_VALUE,
                SIGNAL_WEIGHTS[ConfidenceSignal.BUILD_TIME_VALUE]
            ))

        # Check for low entropy (secrets only)
        if finding.vulnerability_type == VulnerabilityType.HARDCODED_SECRET:
            if finding.metadata.get('entropy', 5.0) < 3.5:
                factors.negative_signals.append((
                    ConfidenceSignal.LOW_ENTROPY,
                    SIGNAL_WEIGHTS[ConfidenceSignal.LOW_ENTROPY]
                ))

    def _check_intelligence_signals(
        self,
        finding: Finding,
        snippet: str,
        factors: ConfidenceFactors
    ) -> None:
        """Check for intelligence-upgrade signals using AnalyzabilityContext and metadata."""

        metadata = finding.metadata or {}
        ctx = self._analyzability_context

        # Signal: Single-letter source variable (very weak evidence in minified code)
        source_name = metadata.get('source', '')
        if source_name and len(source_name) <= 1:
            factors.negative_signals.append((
                ConfidenceSignal.SINGLE_LETTER_SOURCE,
                SIGNAL_WEIGHTS[ConfidenceSignal.SINGLE_LETTER_SOURCE]
            ))

        # Signal: Source and sink far apart with no call chain
        if metadata.get('source') and metadata.get('sink'):
            # Check gate evidence for line distance
            for gate_result in (finding.gate_results if hasattr(finding, 'gate_results') else []):
                if hasattr(gate_result, 'evidence') and gate_result.evidence:
                    line_dist = gate_result.evidence.get('line_distance', 0)
                    if line_dist > 500:
                        call_chain = gate_result.evidence.get('call_chain', [])
                        if not call_chain:
                            factors.negative_signals.append((
                                ConfidenceSignal.NO_CALL_CHAIN_DISTANT,
                                SIGNAL_WEIGHTS[ConfidenceSignal.NO_CALL_CHAIN_DISTANT]
                            ))
                            break

        # Signal: Source from webpack require pattern
        if source_name and re.match(r'^[a-z]\(\d+\)$', source_name):
            factors.negative_signals.append((
                ConfidenceSignal.WEBPACK_REQUIRE_SOURCE,
                SIGNAL_WEIGHTS[ConfidenceSignal.WEBPACK_REQUIRE_SOURCE]
            ))
        elif '__webpack_require__' in source_name:
            factors.negative_signals.append((
                ConfidenceSignal.WEBPACK_REQUIRE_SOURCE,
                SIGNAL_WEIGHTS[ConfidenceSignal.WEBPACK_REQUIRE_SOURCE]
            ))

        # Signal: Safe receiver (FormData.append, Array.push, etc.)
        for gate_result in (finding.gate_results if hasattr(finding, 'gate_results') else []):
            if hasattr(gate_result, 'evidence') and gate_result.evidence:
                if gate_result.evidence.get('is_safe_receiver'):
                    factors.negative_signals.append((
                        ConfidenceSignal.SAFE_RECEIVER,
                        SIGNAL_WEIGHTS[ConfidenceSignal.SAFE_RECEIVER]
                    ))
                    break

        # Signal: Inside webpack runtime section
        if ctx and hasattr(ctx, 'webpack_runtime_lines'):
            rt_start, rt_end = ctx.webpack_runtime_lines
            if rt_start > 0 and finding.location:
                line = finding.location.line_start or 0
                if rt_start <= line <= rt_end:
                    factors.negative_signals.append((
                        ConfidenceSignal.IN_WEBPACK_RUNTIME,
                        SIGNAL_WEIGHTS[ConfidenceSignal.IN_WEBPACK_RUNTIME]
                    ))

        # Additional context-based signals
        if ctx:
            # If file is heavily minified and we haven't already applied the minified signal
            if ctx.is_minified and ctx.minification_score > 0.5:
                already_penalized = any(
                    s == ConfidenceSignal.MINIFIED_CODE
                    for s, _ in factors.negative_signals
                )
                if not already_penalized:
                    factors.negative_signals.append((
                        ConfidenceSignal.MINIFIED_CODE,
                        SIGNAL_WEIGHTS[ConfidenceSignal.MINIFIED_CODE]
                    ))

            # If file is webpack bundle and we haven't already applied
            if ctx.is_webpack:
                already_penalized = any(
                    s == ConfidenceSignal.WEBPACK_BUNDLE
                    for s, _ in factors.negative_signals
                )
                if not already_penalized:
                    factors.negative_signals.append((
                        ConfidenceSignal.WEBPACK_BUNDLE,
                        SIGNAL_WEIGHTS[ConfidenceSignal.WEBPACK_BUNDLE]
                    ))
    
    def _generate_explanation(self, factors: ConfidenceFactors) -> str:
        """Generate human-readable explanation of confidence score."""
        parts = [f"Base confidence: {factors.base_score:.0f}%"]
        
        if factors.positive_signals:
            positive_names = [s.value for s, _ in factors.positive_signals]
            positive_total = sum(w for _, w in factors.positive_signals)
            parts.append(f"Positive signals (+{positive_total:.0f}): {', '.join(positive_names)}")
        
        if factors.negative_signals:
            negative_names = [s.value for s, _ in factors.negative_signals]
            negative_total = sum(w for _, w in factors.negative_signals)
            parts.append(f"Negative signals ({negative_total:.0f}): {', '.join(negative_names)}")
        
        parts.append(f"Final confidence: {factors.final_score:.0f}%")
        
        return " | ".join(parts)


def calibrate_findings(findings: List[Finding]) -> List[Finding]:
    """Convenience function to calibrate a list of findings."""
    calibrator = ConfidenceCalibrator()
    return [calibrator.calibrate(f) for f in findings]
