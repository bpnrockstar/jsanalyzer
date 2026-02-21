"""
Universal Sink Validator - Centralized service for validating if sinks are user-controlled.

This replaces scattered validation logic across detectors with a single, consistent system.
Every detector can use this to check: "Is this sink actually reachable from user input?"

Usage in any detector:
    validator = UniversalSinkValidator(parsed_file, context)
    if validator.is_sink_user_controlled(line_number, sink_name):
        # This is a real vulnerability
    else:
        # This is likely a false positive
"""

import logging
import re
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass
from enum import Enum, auto

from jsanalyzer.analysis.taint_validator import TaintValidator
from jsanalyzer.analysis.taint_engine import TaintFlow, TaintType

logger = logging.getLogger(__name__)


class ValidationStrength(Enum):
    """How strict should the validation be?"""
    LENIENT = auto()      # Normal code - accept weak indicators  
    STRICT = auto()       # Minified code - require strong evidence
    VERY_STRICT = auto()  # Heavy bundles - require taint flows


@dataclass 
class SinkValidationResult:
    """Result of sink validation with evidence."""
    is_user_controlled: bool
    confidence: float  # 0.0-1.0
    evidence_type: str  # 'taint_flow', 'strong_pattern', 'weak_pattern', 'none'
    evidence_details: str
    user_input_source: Optional[str] = None
    sanitization_found: Optional[str] = None
    explanation: str = ""


class UniversalSinkValidator:
    """
    Universal service for validating if sinks receive user-controlled input.
    
    This centralizes all the scattered validation logic from different detectors
    into a single, consistent system that adapts based on code characteristics.
    """
    
    # Real user input sources (high confidence)
    STRONG_USER_INPUT_SOURCES = {
        # URL-based
        'location.search', 'location.hash', 'location.href', 'location.pathname',
        'window.location.search', 'document.URL', 'document.referrer', 'document.documentURI',
        'URLSearchParams', 'new URLSearchParams', 'searchParams.get',
        
        # PostMessage
        'postMessage', 'onmessage', 'addEventListener("message"', 'event.data', 'e.data',
        
        # Storage
        'localStorage.getItem', 'sessionStorage.getItem', 'localStorage[', 'sessionStorage[',
        
        # Form inputs  
        'input.value', 'element.value', 'e.target.value', 'event.target.value',
        'form.elements', 'querySelector("input")', 'getElementById', 'getElementsByName',
        
        # Server-side inputs
        'req.body', 'req.query', 'req.params', 'request.body', 'request.query', 'request.params',
        'ctx.request', 'ctx.query', 'ctx.params', 'express.', 'fastify.',
        
        # Framework inputs
        'useParams', 'useSearchParams', 'router.query', '$route.params', 'props.',
        '$props', '$store', 'vuex.', 'redux.',
    }
    
    # Generic patterns (lower confidence, avoid in minified code)
    WEAK_USER_INPUT_PATTERNS = {
        'JSON.parse', 'eval(', 'Function(',
        '.value', '.data', '.params', '.query', '.body',
        'user.', 'input.', 'request.', 'query.', 'body.',
    }
    
    # Known sanitization patterns
    KNOWN_SANITIZERS = {
        'DOMPurify.sanitize', 'sanitizeHtml', 'validator.escape',
        'encodeURIComponent', 'encodeURI', 'escape', 'escapeHtml',
        'textContent', 'innerText', 'setAttribute', 'createTextNode',
        '.replace(/[<>]/g', '.replace(/script/gi', 'htmlspecialchars',
        'filter(', 'whitelist(', 'blacklist(', 'validate(',
    }

    def __init__(self, parsed_file: Any, analyzability_context: Any = None):
        """
        Initialize with parsed file and context.
        
        Args:
            parsed_file: Contains code, AST, and potentially pre-computed taint flows
            analyzability_context: AnalyzabilityContext with minification info
        """
        self.parsed_file = parsed_file
        self.context = analyzability_context
        self.source_code = getattr(parsed_file, 'content', '') or str(parsed_file)
        
        # Initialize taint validator for flow-based validation
        self.taint_validator = TaintValidator(parsed_file)
        
        # Determine validation strength based on code characteristics
        self.validation_strength = self._determine_validation_strength()
        
        logger.debug(f"UniversalSinkValidator initialized with strength: {self.validation_strength}")

    def _determine_validation_strength(self) -> ValidationStrength:
        """Determine how strict validation should be based on code characteristics."""
        if not self.context:
            return ValidationStrength.LENIENT
            
        # Very strict for heavily minified large bundles
        if (self.context.is_minified and 
            self.context.minification_score > 0.7 and 
            self.context.file_size > 500_000):
            return ValidationStrength.VERY_STRICT
            
        # Strict for any minified code
        if self.context.is_minified or self.context.is_bundle:
            return ValidationStrength.STRICT
            
        return ValidationStrength.LENIENT

    def is_sink_user_controlled(
        self, 
        line_number: int, 
        sink_name: Optional[str] = None,
        variable_names: Optional[List[str]] = None,
        code_context: Optional[str] = None
    ) -> SinkValidationResult:
        """
        Main entry point: Check if a sink at given line is user-controlled.
        
        Args:
            line_number: Line number of the potential vulnerability
            sink_name: Name of the sink function (e.g., 'innerHTML', 'eval')
            variable_names: Variable names being passed to the sink
            code_context: Code context around the sink (optional)
            
        Returns:
            SinkValidationResult with validation results and evidence
        """
        # Strategy 1: Taint flow validation (highest confidence)
        taint_result = self._validate_via_taint_flows(line_number, sink_name)
        if taint_result.is_user_controlled:
            return taint_result
            
        # Strategy 2: Pattern-based validation (medium confidence)  
        if code_context or self.source_code:
            pattern_result = self._validate_via_patterns(
                line_number, variable_names, code_context
            )
            if pattern_result.is_user_controlled:
                return pattern_result
                
        # Strategy 3: Variable name heuristics (low confidence)
        if variable_names:
            heuristic_result = self._validate_via_heuristics(variable_names)
            if heuristic_result.is_user_controlled:
                return heuristic_result
        
        # No evidence found
        return SinkValidationResult(
            is_user_controlled=False,
            confidence=0.0,
            evidence_type='none',
            evidence_details='No user input evidence found',
            explanation="No taint flows, patterns, or heuristics indicate user input"
        )

    def _validate_via_taint_flows(self, line_number: int, sink_name: Optional[str]) -> SinkValidationResult:
        """Validate using pre-computed taint flow analysis."""
        if not self.taint_validator.has_flows:
            return SinkValidationResult(
                is_user_controlled=False, confidence=0.0, evidence_type='none',
                evidence_details='No taint analysis available'
            )
            
        # Check for taint flows near this line
        flows = self.taint_validator.get_flows_near_line(line_number, tolerance=3)
        if flows:
            # Found confirming taint flow
            flow = flows[0]  # Take first match
            source_desc = f"{flow.source.name} ({flow.source.taint_type.value})"
            
            return SinkValidationResult(
                is_user_controlled=True,
                confidence=0.95,  # Very high confidence for taint flows
                evidence_type='taint_flow',
                evidence_details=f'Taint flow: {source_desc} → {flow.sink.name}',
                user_input_source=flow.source.name,
                explanation=f"Taint analysis confirms user input from {source_desc} reaches line {line_number}"
            )
            
        # Check by sink name if provided
        if sink_name and self.taint_validator.has_flow_to_sink(sink_name):
            return SinkValidationResult(
                is_user_controlled=True,
                confidence=0.85,
                evidence_type='taint_flow', 
                evidence_details=f'Taint flow to sink: {sink_name}',
                explanation=f"Taint analysis confirms user input reaches {sink_name} sink"
            )
            
        return SinkValidationResult(
            is_user_controlled=False, confidence=0.0, evidence_type='none',
            evidence_details='No taint flows found for this location'
        )

    def _validate_via_patterns(
        self, 
        line_number: int, 
        variable_names: Optional[List[str]], 
        code_context: Optional[str]
    ) -> SinkValidationResult:
        """Validate using pattern matching on code context."""
        # Get code context if not provided
        if not code_context:
            code_context = self._get_code_context_around_line(line_number, context_lines=10)
            
        if not code_context:
            return SinkValidationResult(
                is_user_controlled=False, confidence=0.0, evidence_type='none',
                evidence_details='No code context available'
            )
            
        # Check for sanitization first (reduces confidence)
        sanitization = self._check_sanitization(code_context)
        
        # Check for strong user input patterns
        strong_matches = []
        for source in self.STRONG_USER_INPUT_SOURCES:
            if source in code_context:
                strong_matches.append(source)
                
        if strong_matches:
            confidence = 0.8 if not sanitization else 0.4
            return SinkValidationResult(
                is_user_controlled=True,
                confidence=confidence,
                evidence_type='strong_pattern',
                evidence_details=f'Strong user input patterns: {", ".join(strong_matches[:3])}',
                user_input_source=strong_matches[0],
                sanitization_found=sanitization,
                explanation=f"Strong user input patterns found: {', '.join(strong_matches[:3])}"
            )
            
        # Check weak patterns only if validation strength allows it
        if self.validation_strength == ValidationStrength.LENIENT:
            weak_matches = []
            for pattern in self.WEAK_USER_INPUT_PATTERNS:
                if pattern in code_context:
                    weak_matches.append(pattern)
                    
            if weak_matches:
                confidence = 0.3 if not sanitization else 0.1
                return SinkValidationResult(
                    is_user_controlled=True,
                    confidence=confidence,
                    evidence_type='weak_pattern',
                    evidence_details=f'Weak indicators: {", ".join(weak_matches[:3])}',
                    sanitization_found=sanitization,
                    explanation=f"Weak user input indicators found (lenient mode): {', '.join(weak_matches[:3])}"
                )
                
        return SinkValidationResult(
            is_user_controlled=False, confidence=0.0, evidence_type='none',
            evidence_details='No matching patterns found',
            sanitization_found=sanitization
        )

    def _validate_via_heuristics(self, variable_names: List[str]) -> SinkValidationResult:
        """Validate using variable name heuristics (lowest confidence)."""
        # Only use heuristics in lenient mode
        if self.validation_strength != ValidationStrength.LENIENT:
            return SinkValidationResult(
                is_user_controlled=False, confidence=0.0, evidence_type='none',
                evidence_details='Heuristics disabled in strict mode'
            )
            
        suspicious_vars = []
        for var in variable_names:
            if any(keyword in var.lower() for keyword in [
                'user', 'input', 'param', 'query', 'data', 'body', 'form', 'url'
            ]):
                suspicious_vars.append(var)
                
        if suspicious_vars:
            return SinkValidationResult(
                is_user_controlled=True,
                confidence=0.2,  # Very low confidence
                evidence_type='heuristic',
                evidence_details=f'Suspicious variable names: {", ".join(suspicious_vars)}',
                explanation=f"Variable names suggest user input: {', '.join(suspicious_vars)} (low confidence)"
            )
            
        return SinkValidationResult(
            is_user_controlled=False, confidence=0.0, evidence_type='none',
            evidence_details='No suspicious variable names'
        )

    def _check_sanitization(self, code_context: str) -> Optional[str]:
        """Check for sanitization patterns in code context."""
        for sanitizer in self.KNOWN_SANITIZERS:
            if sanitizer in code_context:
                return sanitizer
        return None

    def _get_code_context_around_line(self, line_number: int, context_lines: int = 5) -> str:
        """Get code context around a specific line."""
        if not self.source_code:
            return ""
            
        lines = self.source_code.split('\n')
        start = max(0, line_number - context_lines - 1)
        end = min(len(lines), line_number + context_lines)
        
        return '\n'.join(lines[start:end])

    def validate_multiple_sinks(
        self, 
        sink_locations: List[Tuple[int, str]]  # (line, sink_name) pairs
    ) -> Dict[int, SinkValidationResult]:
        """Validate multiple sinks at once for efficiency."""
        results = {}
        for line_number, sink_name in sink_locations:
            results[line_number] = self.is_sink_user_controlled(line_number, sink_name)
        return results

    def get_validation_summary(self) -> Dict[str, Any]:
        """Get summary of validation context and capabilities."""
        return {
            'validation_strength': self.validation_strength.name,
            'has_taint_flows': self.taint_validator.has_flows,
            'num_taint_flows': len(self.taint_validator.flows),
            'is_minified': getattr(self.context, 'is_minified', False),
            'file_size': getattr(self.context, 'file_size', 0),
            'minification_score': getattr(self.context, 'minification_score', 0.0),
        }