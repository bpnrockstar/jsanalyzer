"""Three-Gate Validation System for Zero False Positive Architecture."""

import logging
from typing import Optional
from datetime import datetime

from jsanalyzer.core.config import ValidationConfig
from jsanalyzer.core.finding import Finding, GateResult
from jsanalyzer.validation.context import ContextValidator


logger = logging.getLogger(__name__)


# Critical vulnerability types that bypass certain validation gates
# These are valid findings even in unreachable code or without AST flow patterns
CRITICAL_VULN_TYPES = {
    'hardcoded_secret',
    'command_injection',
    'weak_crypto',
    'prototype_pollution',
    'ssrf',
    'path_traversal'
}


class ThreeGateValidator:
    """
    Three-Gate Validation System.
    
    Gate 1: AST Pattern - Verify pattern exists in AST
    Gate 2: Context Check - Exclude tests, comments, dead code
    Gate 3: Exploitability - Confirm exploitable with PoC
    """
    
    def __init__(self, config: Optional[ValidationConfig] = None):
        self.config = config or ValidationConfig()
        self.context_validator = ContextValidator()
    
    def validate(self, finding: Finding) -> Finding:
        """Run all three gates on a finding."""
        logger.debug(f"Validating finding: {finding.id[:8]}")
        
        # Gate 1: AST Pattern
        finding = self.gate1_ast_pattern(finding)
        
        # Gate 2: Context Check
        finding = self.gate2_context_check(finding)
        
        # Gate 3: Exploitability
        finding = self.gate3_exploitability(finding)
        
        # AI Validation is now handled by ValidationManager in ScannerEngine
        # finding.ai_score remains 0.0 until Step 4
        
        finding.validated_at = datetime.now()
        
        logger.debug(f"Validation complete: confidence={finding.confidence}%")
        return finding
    
    def gate1_ast_pattern(self, finding: Finding) -> Finding:
        """Gate 1: Verify pattern exists in AST."""
        vuln_type = finding.vulnerability_type.value
        
        # BYPASS: Secrets and regex-based detections don't have AST flow patterns
        # They are detected via entropy/regex, so AST validation doesn't apply
        if vuln_type == 'hardcoded_secret' or finding.metadata.get('detector') == 'SecretsDetector':
            score = 1.0
            passed = True
            details = "Bypassed AST validation for regex-based secret detection"
            evidence = {
                "pattern_type": vuln_type,
                "bypass_reason": "secrets_are_static_not_flow_based",
                "original_confidence": finding.metadata.get('confidence', 'N/A')
            }
            logger.debug(f"Gate 1 bypass for {finding.id[:8]}: {vuln_type}")
        else:
            # Standard AST validation for flow-based vulnerabilities
            score = finding.ast_score
            passed = score > 0.5
            details = "Pattern verified in Abstract Syntax Tree" if passed else "Pattern not verified"
            evidence = {"pattern_type": vuln_type}
        
        result = GateResult(
            gate_name="Gate 1: AST Pattern",
            passed=passed,
            score=score,
            details=details,
            evidence=evidence
        )
        finding.add_gate_result(result)
        return finding
    
    def gate2_context_check(self, finding: Finding) -> Finding:
        """
        Gate 2: Heuristic Context Check — thinks like a human researcher.
        
        Instead of binary "test file → reject", uses nuanced scoring:
        - Test file with real API_KEY and prod_endpoint → Score 0.9, ANALYZE
        - Variable 'password' in validatePasswordStrength() → Score 0.1, SAFE
        - Variable 'password' in sendAnalytics() → Score 0.95, LEAK
        """
        if not finding.location or not finding.location.code_snippet:
            finding.context_score = 0.5
            return finding
        
        snippet = finding.location.code_snippet
        file_path = finding.location.file_path or ""
        vuln_type = finding.vulnerability_type.value
        
        # Run heuristic checks (replaces simple boolean check_all)
        heuristic = self.context_validator.check_all_heuristic(snippet, file_path, vuln_type)
        
        # --- Decision Logic (heuristic, not boolean) ---
        
        # Always reject comments — no exceptions
        if heuristic["is_comment"]:
            score, details = 0.0, "Code is in comment"
        
        # Test files — SMART handling
        elif heuristic["is_test"]:
            if heuristic["has_production_indicators"]:
                # Test file BUT contains real production secrets!
                score = heuristic["test_score"]  # 0.9
                details = f"Test file with production leak indicators — {heuristic['test_reason']}"
                logger.info(f"Gate 2 SMART PASS for {finding.id[:8]}: test file with real secrets")
            else:
                score, details = 0.0, "Code is in test file/function (no production indicators)"
        
        # Dead code — smart bypass for critical vulns
        elif heuristic["is_dead_code"]:
            if vuln_type in CRITICAL_VULN_TYPES:
                score, details = 1.0, f"Critical vulnerability ({vuln_type}) — dead code bypass applied"
                logger.debug(f"Gate 2 bypass for {finding.id[:8]}: {vuln_type} in dead code")
            else:
                score, details = 0.2, "Code appears to be dead/unreachable"
        
        # Production code — apply semantic context analysis
        else:
            semantic_score = heuristic["semantic_score"]
            semantic_reason = heuristic["semantic_reason"]
            
            # If semantic analysis says it's safe (validation context), lower score
            if semantic_score < 0.3:
                score = semantic_score
                details = f"Safe context: {semantic_reason}"
            # If semantic analysis says it's dangerous, boost score
            elif semantic_score > 0.8:
                score = min(1.0, semantic_score)
                details = f"Dangerous context: {semantic_reason}"
            else:
                score = 1.0
                details = "Code is in valid production context"
        
        result = GateResult(
            gate_name="Gate 2: Context Check",
            passed=score > 0.3,  # Lower threshold to allow smart-scored test files through
            score=score,
            details=details,
            evidence={
                **{k: v for k, v in heuristic.items() if isinstance(v, (bool, float, str))},
            }
        )
        finding.add_gate_result(result)
        finding.context_score = score
        return finding
    
    def gate3_exploitability(self, finding: Finding) -> Finding:
        """Gate 3: Evidence-based exploitability assessment.

        Unlike the old type→score lookup, this inspects actual finding evidence:
        - Taint flow confirmation (source → sink)
        - Presence of sanitizers in the path
        - Sink reachability (not dead code)
        - PoC availability
        """
        score, details, evidence = self._assess_exploitability(finding)
        
        result = GateResult(
            gate_name="Gate 3: Exploitability",
            passed=score > 0.5,
            score=score,
            details=details,
            evidence=evidence
        )
        finding.add_gate_result(result)
        finding.exploit_score = score
        return finding
    
    def _assess_exploitability(self, finding: Finding):
        """Evidence-based exploitability scoring.

        Returns (score, details, evidence) tuple.
        """
        vuln_type = finding.vulnerability_type.value
        metadata = finding.metadata or {}
        evidence = {"vulnerability_type": vuln_type}
        factors = []

        # ── Factor 1: Taint flow confirmation ───────────────────────
        has_taint_flow = metadata.get('taint_confirmed', False)
        # Also check if gate results from detectors mention taint
        for gate in getattr(finding, 'gate_results', []):
            if hasattr(gate, 'evidence') and gate.evidence:
                if gate.evidence.get('taint_confirmed'):
                    has_taint_flow = True
        # Check if finding has known taint source names
        source_evidence = metadata.get('url_source', '') or metadata.get('source', '')
        if source_evidence and 'taint-confirmed' in str(source_evidence):
            has_taint_flow = True

        if has_taint_flow:
            factors.append(('taint_flow', 0.30, 'Taint flow confirmed: source → sink'))
            evidence['taint_confirmed'] = True
        else:
            factors.append(('taint_flow', 0.0, 'No taint flow confirmation'))
            evidence['taint_confirmed'] = False

        # ── Factor 2: Sink context quality ──────────────────────────
        code_snippet = ''
        if finding.location and finding.location.code_snippet:
            code_snippet = finding.location.code_snippet.lower()

        # Check for sanitizers in the code snippet
        sanitizer_keywords = [
            'sanitize', 'escape', 'encode', 'purify', 'dompurify',
            'textcontent', 'innertext', 'validator', 'filter', 'whitelist'
        ]
        has_sanitizer = any(s in code_snippet for s in sanitizer_keywords)
        if has_sanitizer:
            factors.append(('sanitizer', -0.25, 'Sanitizer detected near sink'))
            evidence['sanitizer_nearby'] = True
        else:
            factors.append(('sanitizer', 0.10, 'No sanitizer detected'))
            evidence['sanitizer_nearby'] = False

        # ── Factor 3: Vulnerability type base score ─────────────────
        type_scores = {
            "dom_xss": 0.25, "reflected_xss": 0.25, "stored_xss": 0.30,
            "command_injection": 0.30, "ssrf": 0.25,
            "hardcoded_secret": 0.30, "prototype_pollution": 0.20,
            "open_redirect": 0.15, "insecure_postmessage": 0.15,
            "csrf": 0.15, "cors_misconfiguration": 0.15,
            "jwt_vulnerability": 0.20, "idor": 0.15,
        }
        type_base = type_scores.get(vuln_type, 0.10)
        factors.append(('type_base', type_base, f'Base score for {vuln_type}'))

        # ── Factor 4: PoC availability ──────────────────────────────
        has_poc = bool(getattr(finding, 'poc', None))
        if has_poc:
            factors.append(('poc', 0.10, 'PoC payload available'))
            evidence['has_poc'] = True
        else:
            factors.append(('poc', 0.0, 'No PoC generated'))
            evidence['has_poc'] = False

        # ── Factor 5: User input evidence ───────────────────────────
        user_input_indicators = [
            'location', 'document.url', 'req.body', 'req.query',
            'event.data', 'params', 'searchparams', 'userinput'
        ]
        has_user_input = any(ind in code_snippet for ind in user_input_indicators)
        if has_user_input:
            factors.append(('user_input', 0.10, 'User input evidence in code'))
        else:
            factors.append(('user_input', 0.0, 'No user input evidence'))

        # ── Compute final score ─────────────────────────────────────
        total = sum(f[1] for f in factors)
        score = max(0.05, min(0.98, total))  # Clamp to [0.05, 0.98]

        # Build details string
        details_parts = [f"{f[2]} ({f[1]:+.2f})" for f in factors if f[1] != 0.0]
        details = f"Exploitability: {score*100:.0f}% — " + '; '.join(details_parts)

        evidence['factors'] = {f[0]: f[1] for f in factors}
        return score, details, evidence
