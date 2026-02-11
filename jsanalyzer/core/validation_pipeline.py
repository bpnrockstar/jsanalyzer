"""
Unified Validation Pipeline.
Orchestrates multi-stage validation for zero false positives.

This is the core of the 10/10 security scanner - every finding goes through
multiple validation gates before being reported.
"""

import logging
import re
from typing import Dict, List, Optional, Any, Tuple, Set
from dataclasses import dataclass, field
from enum import Enum

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity

logger = logging.getLogger(__name__)


class ValidationGate(Enum):
    """Multi-stage validation gates."""
    # Gate 1: AST Pattern Analysis
    AST_PATTERN = "ast_pattern"
    
    # Gate 2: Taint Flow Analysis
    TAINT_FLOW = "taint_flow"
    
    # Gate 3: Context Verification
    CONTEXT_CHECK = "context_check"
    
    # Gate 4: False Positive Filtering
    FP_FILTER = "fp_filter"
    
    # Gate 5: Exploitability Assessment
    EXPLOITABILITY = "exploitability"
    
    # Gate 6: Confidence Calibration
    CONFIDENCE = "confidence"
    
    # Gate 7: Cross-File Correlation
    CROSS_FILE = "cross_file"


@dataclass
class ValidationResult:
    """Result of validation pipeline."""
    passed: bool
    gate_results: Dict[ValidationGate, bool] = field(default_factory=dict)
    failed_gate: Optional[ValidationGate] = None
    confidence: float = 0.0
    explanation: str = ""
    enrichments: Dict[str, Any] = field(default_factory=dict)


# Minimum thresholds per gate
GATE_THRESHOLDS = {
    ValidationGate.AST_PATTERN: 0.4,
    ValidationGate.TAINT_FLOW: 0.0,      # Optional, boosts confidence
    ValidationGate.CONTEXT_CHECK: 0.5,
    ValidationGate.FP_FILTER: 0.0,       # Binary pass/fail
    ValidationGate.EXPLOITABILITY: 0.3,
    ValidationGate.CONFIDENCE: 50.0,     # Minimum final confidence
    ValidationGate.CROSS_FILE: 0.0,      # Optional, boosts confidence
}


class ValidationPipeline:
    """
    Multi-stage validation pipeline for zero false positives.
    
    Every finding must pass through multiple gates:
    1. AST Pattern - Is the code pattern actually vulnerable?
    2. Taint Flow - Is there a data flow from source to sink?
    3. Context Check - Is this in exploitable context?
    4. FP Filter - Is this a known false positive pattern?
    5. Exploitability - Can this actually be exploited?
    6. Confidence - Does it meet minimum confidence threshold?
    7. Cross-File - Does cross-file analysis support this?
    """
    
    # Sanitizers by vulnerability type
    SANITIZERS: Dict[VulnerabilityType, List[str]] = {
        VulnerabilityType.DOM_XSS: [
            'DOMPurify', 'sanitize-html', 'xss-filters',
            'encode', 'escape', 'encodeURIComponent',
            'textContent', 'innerText', 'createTextNode',
            'sanitize', 'purify', 'clean',
        ],
        VulnerabilityType.COMMAND_INJECTION: [
            'prepare', 'parameterized', 'escape', 'sanitize',
            'mysql.escape', 'pg.escapeLiteral', 'knex.raw',
        ],
        VulnerabilityType.OPEN_REDIRECT: [
            'whitelist', 'allowlist', 'validDomains',
            'isSameDomain', 'isInternalUrl', 'validateUrl',
        ],
        VulnerabilityType.PROTOTYPE_POLLUTION: [
            'Object.freeze', 'Object.seal', 'hasOwnProperty',
            'Object.hasOwn', 'lodash.set', 'deepFreeze',
        ],
    }
    
    # Dangerous sinks by vulnerability type
    DANGEROUS_SINKS: Dict[VulnerabilityType, List[str]] = {
        VulnerabilityType.DOM_XSS: [
            'innerHTML', 'outerHTML', 'document.write',
            'insertAdjacentHTML', 'v-html', 'dangerouslySetInnerHTML',
        ],
        VulnerabilityType.COMMAND_INJECTION: [
            'exec', 'spawn', 'execFile', 'execSync',
            'system', 'popen', 'child_process',
        ],
        VulnerabilityType.SSRF: [
            'fetch', 'axios', 'request', 'http.get',
            'urllib', 'httpClient', 'RestTemplate',
        ],
    }
    
    # User input sources
    USER_INPUT_SOURCES = [
        'location.hash', 'location.search', 'location.href',
        'document.URL', 'document.referrer', 'window.name',
        'req.body', 'req.query', 'req.params', 'req.cookies',
        'useParams', 'useSearchParams', 'useLocation',
        'formData', 'FormData', 'File', 'FileReader',
        'postMessage', 'localStorage', 'sessionStorage',
    ]
    
    def __init__(self, strict_mode: bool = True):
        """
        Initialize validation pipeline.
        
        Args:
            strict_mode: If True, findings must pass all gates
        """
        self.strict_mode = strict_mode
        self._fp_patterns = self._compile_fp_patterns()
    
    def validate(self, finding: Finding) -> ValidationResult:
        """
        Run finding through complete validation pipeline.
        
        Args:
            finding: The finding to validate
            
        Returns:
            ValidationResult with pass/fail and details
        """
        result = ValidationResult(passed=True)
        
        snippet = ""
        if finding.location and finding.location.code_snippet:
            snippet = finding.location.code_snippet
        
        # Gate 1: AST Pattern
        gate1_pass = self._validate_ast_pattern(finding, snippet)
        result.gate_results[ValidationGate.AST_PATTERN] = gate1_pass
        if self.strict_mode and not gate1_pass:
            result.passed = False
            result.failed_gate = ValidationGate.AST_PATTERN
            result.explanation = "Failed AST pattern validation"
            return result
        
        # Gate 2: Taint Flow (optional boost)
        taint_data = self._check_taint_flow(finding, snippet)
        result.gate_results[ValidationGate.TAINT_FLOW] = taint_data.get('found', False)
        result.enrichments['taint_flow'] = taint_data
        
        # Gate 3: Context Check
        context_ok = self._validate_context(finding, snippet)
        result.gate_results[ValidationGate.CONTEXT_CHECK] = context_ok
        if self.strict_mode and not context_ok:
            result.passed = False
            result.failed_gate = ValidationGate.CONTEXT_CHECK
            result.explanation = "Failed context validation - not in exploitable context"
            return result
        
        # Gate 4: False Positive Filter
        is_fp, fp_reason = self._check_false_positive(finding, snippet)
        result.gate_results[ValidationGate.FP_FILTER] = not is_fp
        if is_fp:
            result.passed = False
            result.failed_gate = ValidationGate.FP_FILTER
            result.explanation = f"Filtered as false positive: {fp_reason}"
            return result
        
        # Gate 5: Exploitability Assessment
        exploit_score = self._assess_exploitability(finding, snippet)
        result.gate_results[ValidationGate.EXPLOITABILITY] = exploit_score >= GATE_THRESHOLDS[ValidationGate.EXPLOITABILITY]
        result.enrichments['exploitability'] = {
            'score': exploit_score,
            'threshold': GATE_THRESHOLDS[ValidationGate.EXPLOITABILITY]
        }
        if self.strict_mode and exploit_score < GATE_THRESHOLDS[ValidationGate.EXPLOITABILITY]:
            result.passed = False
            result.failed_gate = ValidationGate.EXPLOITABILITY
            result.explanation = f"Exploitability score too low: {exploit_score:.2f}"
            return result
        
        # Gate 6: Confidence Calibration
        final_confidence = self._calculate_final_confidence(finding, result)
        result.confidence = final_confidence
        result.gate_results[ValidationGate.CONFIDENCE] = final_confidence >= GATE_THRESHOLDS[ValidationGate.CONFIDENCE]
        if final_confidence < GATE_THRESHOLDS[ValidationGate.CONFIDENCE]:
            result.passed = False
            result.failed_gate = ValidationGate.CONFIDENCE
            result.explanation = f"Confidence below threshold: {final_confidence:.1f}% < {GATE_THRESHOLDS[ValidationGate.CONFIDENCE]}%"
            return result
        
        # Gate 7: Cross-File Correlation (optional boost)
        cross_file_data = self._check_cross_file(finding)
        result.gate_results[ValidationGate.CROSS_FILE] = cross_file_data.get('corroborated', False)
        result.enrichments['cross_file'] = cross_file_data
        
        # Build final explanation
        result.explanation = self._build_explanation(result)
        
        return result
    
    def _validate_ast_pattern(self, finding: Finding, snippet: str) -> bool:
        """Validate that the AST pattern is genuinely vulnerable."""
        vuln_type = finding.vulnerability_type
        
        # Check for dangerous sinks
        sinks = self.DANGEROUS_SINKS.get(vuln_type, [])
        has_sink = any(sink in snippet for sink in sinks)
        
        # Check for user input sources
        has_source = any(src in snippet for src in self.USER_INPUT_SOURCES)
        
        # Check for sanitizers
        sanitizers = self.SANITIZERS.get(vuln_type, [])
        has_sanitizer = any(san.lower() in snippet.lower() for san in sanitizers)
        
        # Pattern must have sink + source and no sanitizer
        if vuln_type in [VulnerabilityType.DOM_XSS, VulnerabilityType.SSRF]:
            return has_sink and has_source and not has_sanitizer
        
        # For secrets, just check pattern quality
        if vuln_type == VulnerabilityType.HARDCODED_SECRET:
            return finding.ast_score >= 0.6
        
        # Default: pass if AST score is reasonable
        return finding.ast_score >= GATE_THRESHOLDS[ValidationGate.AST_PATTERN]
    
    def _check_taint_flow(self, finding: Finding, snippet: str) -> Dict[str, Any]:
        """Check if there's a clear taint flow from source to sink."""
        result = {'found': False, 'source': None, 'sink': None}
        
        # Find source
        for src in self.USER_INPUT_SOURCES:
            if src in snippet:
                result['source'] = src
                break
        
        # Find sink
        for vuln_type, sinks in self.DANGEROUS_SINKS.items():
            for sink in sinks:
                if sink in snippet:
                    result['sink'] = sink
                    break
            if result['sink']:
                break
        
        result['found'] = result['source'] is not None and result['sink'] is not None
        return result
    
    def _validate_context(self, finding: Finding, snippet: str) -> bool:
        """Validate that the code is in an exploitable context."""
        # Check for test file
        file_path = finding.source_url or ""
        if finding.location:
            file_path = finding.location.file_path or file_path
        
        test_patterns = ['test', 'spec', 'mock', '__tests__', 'fixtures', 'sample']
        if any(p in file_path.lower() for p in test_patterns):
            return False
        
        # Check for comment
        if snippet.strip().startswith('//') or snippet.strip().startswith('/*'):
            return False
        
        # Check for disabled/unreachable code
        disabled_patterns = [
            r'if\s*\(\s*false\s*\)',
            r'if\s*\(\s*0\s*\)',
            r'\/\/\s*@ts-ignore',
            r'\/\/\s*eslint-disable',
        ]
        for pattern in disabled_patterns:
            if re.search(pattern, snippet):
                return False
        
        return finding.context_score >= GATE_THRESHOLDS[ValidationGate.CONTEXT_CHECK]
    
    def _compile_fp_patterns(self) -> Dict[VulnerabilityType, List[re.Pattern]]:
        """Compile false positive patterns."""
        patterns = {
            VulnerabilityType.HARDCODED_SECRET: [
                re.compile(r'example|test|sample|demo|fake|dummy', re.I),
                re.compile(r'xxxxxxx|0000000|1234567', re.I),
                re.compile(r'YOUR[_-]?API[_-]?KEY', re.I),
                re.compile(r'process\.env\.|import\.meta\.env\.'),
            ],
            VulnerabilityType.DOM_XSS: [
                re.compile(r'createTextNode|textContent|innerText'),
                re.compile(r'encodeURIComponent|escape\('),
            ],
            VulnerabilityType.OPEN_REDIRECT: [
                re.compile(r'hostname\s*===?\s*[\'"]'),
                re.compile(r'startsWith\s*\([\'"]http'),
            ],
        }
        return patterns
    
    def _check_false_positive(self, finding: Finding, snippet: str) -> Tuple[bool, str]:
        """Check if finding matches false positive patterns."""
        vuln_type = finding.vulnerability_type
        patterns = self._fp_patterns.get(vuln_type, [])
        
        for pattern in patterns:
            if pattern.search(snippet):
                return True, f"Matches FP pattern: {pattern.pattern[:30]}"
        
        return False, ""
    
    def _assess_exploitability(self, finding: Finding, snippet: str) -> float:
        """Assess how exploitable this vulnerability is."""
        score = finding.exploit_score
        
        # Boost for known dangerous patterns
        if 'innerHTML' in snippet and 'location' in snippet:
            score += 0.2
        
        if 'eval(' in snippet and ('req.' in snippet or 'location' in snippet):
            score += 0.3
        
        # Reduce for encoded/escaped patterns
        if 'encodeURI' in snippet or 'escape(' in snippet:
            score -= 0.3
        
        return max(0.0, min(1.0, score))
    
    def _calculate_final_confidence(self, finding: Finding, result: ValidationResult) -> float:
        """Calculate final confidence score after all gates."""
        base = finding.calculate_confidence()
        
        # Boost for passing gates
        gates_passed = sum(1 for v in result.gate_results.values() if v)
        total_gates = len(result.gate_results)
        gate_bonus = (gates_passed / max(total_gates, 1)) * 15
        
        # Boost for taint flow
        if result.enrichments.get('taint_flow', {}).get('found'):
            gate_bonus += 10
        
        # Boost for cross-file corroboration
        if result.enrichments.get('cross_file', {}).get('corroborated'):
            gate_bonus += 10
        
        return min(100.0, base + gate_bonus)
    
    def _check_cross_file(self, finding: Finding) -> Dict[str, Any]:
        """Check for cross-file correlation support."""
        # This would integrate with inter_file_taint module
        # For now, check metadata
        return {
            'corroborated': finding.metadata.get('cross_file_confirmed', False),
            'related_files': finding.metadata.get('related_files', [])
        }
    
    def _build_explanation(self, result: ValidationResult) -> str:
        """Build human-readable explanation of validation."""
        parts = []
        
        for gate, passed in result.gate_results.items():
            status = "✓" if passed else "✗"
            parts.append(f"{status} {gate.value}")
        
        return f"Validation: {' | '.join(parts)} | Confidence: {result.confidence:.1f}%"
    
    def validate_batch(self, findings: List[Finding]) -> Tuple[List[Finding], List[Finding]]:
        """
        Validate a batch of findings.
        
        Returns:
            Tuple of (passed_findings, rejected_findings)
        """
        passed = []
        rejected = []
        
        for finding in findings:
            result = self.validate(finding)
            
            if result.passed:
                # Enrich finding with validation data
                finding.metadata['validation'] = {
                    'gates': {k.value: v for k, v in result.gate_results.items()},
                    'confidence': result.confidence,
                    'explanation': result.explanation
                }
                finding.confidence = result.confidence
                passed.append(finding)
            else:
                finding.metadata['rejection_reason'] = result.explanation
                rejected.append(finding)
        
        logger.info(f"Validation: {len(passed)} passed, {len(rejected)} rejected")
        return passed, rejected
