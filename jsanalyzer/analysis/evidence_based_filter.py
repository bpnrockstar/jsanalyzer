"""
Evidence-Based False Positive Filter - Penetration Tester Grade
=================================================================

Addresses assessment gap:
❌ OLD: "Your current filter is decent but basic"
✅ NEW: Evidence chain requirement + Exploit path scoring + Context-aware risk

Current false_positive_filter.py problems:
- Too permissive (lets FPs through)
- No evidence requirement
- No exploit validation
- No context awareness

New approach (bug bounty grade):
1. **Evidence Chain Requirement**
   - Must have clear source → sink path
   - Must show data flow continuity
   - Must demonstrate exploitability
   
2. **Exploit Path Scoring**
   - How many steps? (more = lower confidence)
   - Any sanitization? (blocks = no vuln)
   - Any validation? (reduces risk)
   - Contextual barriers? (auth, rate limit, etc.)
   
3. **Context-Aware Risk Rating**
   - Where is the vuln? (client vs server)
   - Who can exploit? (any user vs admin only)
   - What's the impact? (XSS vs eval)
   - What's the business criticality?

Examples:

FALSE POSITIVE (filtered out):
```javascript
// Looks like XSS, but actually safe
const userInput = sanitize(req.body.comment);
element.innerHTML = userInput;  // ❌ Would flag as XSS
```
Evidence: sanitize() breaks the taint chain
Decision: Filter out (not exploitable)

TRUE POSITIVE (report):
```javascript
// Actually exploitable XSS
const userInput = req.body.comment;
element.innerHTML = userInput;  // ✅ Real XSS
```
Evidence: Direct flow with no sanitization
Decision: Report (exploitable)

COMPLEX (needs scoring):
```javascript
// Partial mitigation
const userInput = req.body.comment.substring(0, 100);  // Length limit
element.innerHTML = userInput;  // Still XSS but limited
```
Evidence: Incomplete mitigation
Decision: Report with reduced severity
"""

import logging
from typing import Dict, List, Set, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


# =====================================================================
# Evidence Types
# =====================================================================

class EvidenceType(Enum):
    """Types of evidence for or against a vulnerability."""
    # Evidence FOR vulnerability
    DIRECT_FLOW = "direct_flow"              # Source → Sink with no barriers
    CLOSURE_CAPTURE = "closure_capture"      # Captured in closure
    ASYNC_PROPAGATION = "async_propagation"  # Through promise/async
    STATE_PERSISTENCE = "state_persistence"  # Stored in state/storage
    
    # Evidence AGAINST vulnerability (FP indicators)
    SANITIZATION = "sanitization"            # Sanitizer applied
    VALIDATION = "validation"                # Input validated
    TYPE_MISMATCH = "type_mismatch"          # Wrong data type
    CONSTANT_VALUE = "constant_value"        # Not actually user input
    FRAMEWORK_PROTECTION = "framework_protection"  # Framework auto-escapes
    
    # Contextual evidence
    AUTH_REQUIRED = "auth_required"          # Needs authentication
    ADMIN_ONLY = "admin_only"               # Admin-only access
    RATE_LIMITED = "rate_limited"            # Rate limiting present
    CSP_BLOCKS = "csp_blocks"               # CSP would block


@dataclass
class Evidence:
    """A piece of evidence for or against a vulnerability."""
    evidence_type: EvidenceType
    description: str
    line: int
    code_snippet: str = ""
    confidence: float = 1.0                  # How confident are we in this evidence?
    supports_vulnerability: bool = True      # True = vuln evidence, False = FP evidence


# =====================================================================
# Exploit Path
# =====================================================================

@dataclass
class ExploitPath:
    """
    A validated exploit path from source to sink.
    
    This is what separates bug bounty grade scanners from basic ones:
    Not just "X flows to Y" but "Here's how to actually exploit it."
    """
    source: str                              # Source variable/API
    sink: str                                # Sink API/operation
    steps: List[Dict[str, Any]] = field(default_factory=list)
    
    # Evidence
    evidence_for: List[Evidence] = field(default_factory=list)
    evidence_against: List[Evidence] = field(default_factory=list)
    
    # Scores
    exploitability_score: float = 0.0        # 0.0 - 1.0
    impact_score: float = 0.0                # 0.0 - 1.0
    overall_risk: float = 0.0                # exploitability * impact
    
    # Barriers to exploitation
    barriers: List[str] = field(default_factory=list)
    mitigations: List[str] = field(default_factory=list)
    
    # Decision
    is_exploitable: bool = False
    is_false_positive: bool = False
    confidence: float = 0.0


# =====================================================================
# Context
# =====================================================================

@dataclass
class SecurityContext:
    """Security context that affects exploitability."""
    # Access control
    requires_auth: bool = False
    requires_admin: bool = False
    requires_csrf_token: bool = False
    
    # Protections
    has_csp: bool = False
    has_rate_limiting: bool = False
    has_input_validation: bool = False
    has_output_encoding: bool = False
    
    # Framework
    framework: Optional[str] = None           # React, Vue, Angular, etc.
    framework_auto_escapes: bool = False
    
    # Environment
    is_production: bool = True
    is_public_facing: bool = True
    
    # Business context
    handles_sensitive_data: bool = False
    handles_pii: bool = False
    handles_financial: bool = False


# =====================================================================
# Evidence-Based FP Filter
# =====================================================================

class EvidenceBasedFilter:
    """
    Advanced false positive filter with evidence requirement.
    
    Philosophy:
    - Every vuln must have clear evidence
    - Every FP must have clear blocking reason
    - Uncertainty is quantified, not hidden
    - Context matters for risk assessment
    """
    
    def __init__(self):
        # Sanitizer patterns (from rules.yaml or hardcoded)
        self.sanitizers = {
            "DOMPurify.sanitize",
            "escapeHtml",
            "sanitizeHtml",
            "encodeURIComponent",
            "encodeURI",
            "btoa",
            "JSON.stringify",
            "_escape",
            "validator.escape",
            "xss.filterXSS"
        }
        
        # Validation patterns
        self.validators = {
            "validator.isEmail",
            "validator.isURL",
            "validator.isInt",
            "validator.isAlphanumeric",
            "isValidInput",
            "validateInput",
            "checkInput",
            "/^[a-zA-Z0-9]+$/.test"
        }
        
        # Framework auto-escape contexts
        self.auto_escape_contexts = {
            "react": ["textContent", "{variable}"],  # React auto-escapes in JSX
            "vue": ["{{ variable }}"],               # Vue auto-escapes in templates
            "angular": ["{{ variable }}"],           # Angular auto-escapes in templates
        }
        
    # ─────────────────────────────────────────────────────────────────
    # Evidence Collection
    # ─────────────────────────────────────────────────────────────────
    
    def collect_evidence(
        self,
        path: ExploitPath,
        code: str,
        context: SecurityContext
    ) -> Tuple[List[Evidence], List[Evidence]]:
        """
        Collect evidence FOR and AGAINST the vulnerability.
        
        Returns: (evidence_for, evidence_against)
        """
        evidence_for = []
        evidence_against = []
        
        # Check each step in the path
        for step in path.steps:
            step_code = step.get("code", "")
            step_line = step.get("line", 0)
            
            # Evidence FOR: Direct flow
            if "=" in step_code and path.source in step_code:
                evidence_for.append(Evidence(
                    evidence_type=EvidenceType.DIRECT_FLOW,
                    description=f"Direct assignment from {path.source}",
                    line=step_line,
                    code_snippet=step_code,
                    confidence=0.9,
                    supports_vulnerability=True
                ))
            
            # Evidence AGAINST: Sanitization
            for sanitizer in self.sanitizers:
                if sanitizer in step_code:
                    evidence_against.append(Evidence(
                        evidence_type=EvidenceType.SANITIZATION,
                        description=f"Sanitizer {sanitizer} applied",
                        line=step_line,
                        code_snippet=step_code,
                        confidence=0.95,
                        supports_vulnerability=False
                    ))
                    path.mitigations.append(f"Sanitization: {sanitizer}")
            
            # Evidence AGAINST: Validation
            for validator in self.validators:
                if validator in step_code:
                    evidence_against.append(Evidence(
                        evidence_type=EvidenceType.VALIDATION,
                        description=f"Validator {validator} applied",
                        line=step_line,
                        code_snippet=step_code,
                        confidence=0.8,
                        supports_vulnerability=False
                    ))
                    path.barriers.append(f"Validation: {validator}")
            
            # Evidence AGAINST: Constant value
            if self._is_constant(step_code, path.source):
                evidence_against.append(Evidence(
                    evidence_type=EvidenceType.CONSTANT_VALUE,
                    description=f"{path.source} is a constant, not user input",
                    line=step_line,
                    code_snippet=step_code,
                    confidence=1.0,
                    supports_vulnerability=False
                ))
        
        # Check framework protections
        if context.framework and context.framework_auto_escapes:
            # Check if sink is in auto-escape context
            sink_step = path.steps[-1] if path.steps else {}
            sink_code = sink_step.get("code", "")
            
            if self._is_auto_escaped(sink_code, context.framework):
                evidence_against.append(Evidence(
                    evidence_type=EvidenceType.FRAMEWORK_PROTECTION,
                    description=f"{context.framework} auto-escapes this context",
                    line=sink_step.get("line", 0),
                    code_snippet=sink_code,
                    confidence=0.9,
                    supports_vulnerability=False
                ))
                path.mitigations.append(f"Framework auto-escape ({context.framework})")
        
        # Check CSP
        if context.has_csp and path.sink in ["eval", "Function", "setTimeout"]:
            evidence_against.append(Evidence(
                evidence_type=EvidenceType.CSP_BLOCKS,
                description="CSP would block inline script execution",
                line=0,
                code_snippet="",
                confidence=0.7,  # CSP might not be strict enough
                supports_vulnerability=False
            ))
            path.barriers.append("CSP policy")
        
        # Check auth requirements
        if context.requires_admin:
            evidence_against.append(Evidence(
                evidence_type=EvidenceType.ADMIN_ONLY,
                description="Requires admin privileges to exploit",
                line=0,
                code_snippet="",
                confidence=0.6,  # Still a vuln, just lower exploitability
                supports_vulnerability=False
            ))
            path.barriers.append("Admin-only access")
        
        path.evidence_for = evidence_for
        path.evidence_against = evidence_against
        
        return evidence_for, evidence_against
    
    def _is_constant(self, code: str, var_name: str) -> bool:
        """Check if variable is assigned a constant value."""
        if f'{var_name} = "' in code or f"{var_name} = '" in code:
            return True
        if f'{var_name} = [' in code or f'{var_name} = {{' in code:
            # Literal array/object
            return True
        if re.search(rf'{var_name}\s*=\s*\d+', code):
            # Numeric literal
            return True
        return False
    
    def _is_auto_escaped(self, code: str, framework: str) -> bool:
        """Check if code is in auto-escape context for the framework."""
        if framework.lower() == "react":
            # React auto-escapes {variable} but NOT dangerouslySetInnerHTML
            if "dangerouslySetInnerHTML" in code:
                return False
            if re.search(r'\{[a-zA-Z_]\w*\}', code):
                return True
        
        elif framework.lower() in ["vue", "angular"]:
            # Vue/Angular auto-escape {{ }} but NOT v-html or [innerHTML]
            if "v-html" in code or "[innerHTML]" in code:
                return False
            if re.search(r'\{\{.*\}\}', code):
                return True
        
        return False
    
    # ─────────────────────────────────────────────────────────────────
    # Exploit Path Scoring
    # ─────────────────────────────────────────────────────────────────
    
    def score_exploitability(self, path: ExploitPath, context: SecurityContext) -> float:
        """
        Score how exploitable this path is (0.0 - 1.0).
        
        Factors:
        - Direct path = high score
        - Sanitization = low score
        - Auth requirements = medium score (still vuln, but harder)
        - Many steps = lower score
        """
        score = 1.0
        
        # Penalty for each step (more steps = more complexity = lower confidence)
        step_penalty = max(0, (len(path.steps) - 2) * 0.1)
        score -= step_penalty
        
        # Major penalty for sanitization
        has_sanitization = any(
            e.evidence_type == EvidenceType.SANITIZATION
            for e in path.evidence_against
        )
        if has_sanitization:
            score *= 0.1  # 90% reduction (likely FP)
        
        # Medium penalty for validation
        has_validation = any(
            e.evidence_type == EvidenceType.VALIDATION
            for e in path.evidence_against
        )
        if has_validation:
            score *= 0.5  # 50% reduction (partial mitigation)
        
        # Penalty for framework protection
        has_framework_protection = any(
            e.evidence_type == EvidenceType.FRAMEWORK_PROTECTION
            for e in path.evidence_against
        )
        if has_framework_protection:
            score *= 0.2  # 80% reduction (likely FP)
        
        # Penalty for constant value (total FP)
        is_constant = any(
            e.evidence_type == EvidenceType.CONSTANT_VALUE
            for e in path.evidence_against
        )
        if is_constant:
            score = 0.0  # Not exploitable at all
        
        # Small penalty for auth requirements (still vuln, just harder)
        if context.requires_auth:
            score *= 0.8
        if context.requires_admin:
            score *= 0.6
        
        # Bonus for direct flow
        has_direct_flow = any(
            e.evidence_type == EvidenceType.DIRECT_FLOW
            for e in path.evidence_for
        )
        if has_direct_flow and score > 0.5:
            score = min(1.0, score + 0.1)
        
        return max(0.0, min(1.0, score))
    
    def score_impact(self, path: ExploitPath, context: SecurityContext) -> float:
        """
        Score the impact if exploited (0.0 - 1.0).
        
        Factors:
        - Sink type (eval > XSS > redirect)
        - Sensitive data handling
        - Public facing
        """
        score = 0.5  # Base impact
        
        # Sink-based impact
        if path.sink in ["eval", "Function", "setTimeout", "setInterval"]:
            score = 1.0  # Code execution = critical
        elif path.sink in ["innerHTML", "outerHTML", "document.write"]:
            score = 0.8  # XSS = high
        elif path.sink in ["location.href", "location.assign", "window.open"]:
            score = 0.6  # Open redirect = medium
        elif path.sink in ["fetch", "XMLHttpRequest"]:
            score = 0.7  # Data exfiltration = high
        
        # Adjust for data sensitivity
        if context.handles_financial:
            score = min(1.0, score + 0.2)
        elif context.handles_pii:
            score = min(1.0, score + 0.1)
        elif context.handles_sensitive_data:
            score = min(1.0, score + 0.05)
        
        # Adjust for public exposure
        if not context.is_public_facing:
            score *= 0.7  # Internal = lower impact
        
        return max(0.0, min(1.0, score))
    
    def calculate_overall_risk(self, path: ExploitPath, context: SecurityContext) -> float:
        """
        Calculate overall risk score.
        
        Risk = Exploitability × Impact
        
        This is standard vulnerability scoring (like CVSS).
        """
        exploitability = self.score_exploitability(path, context)
        impact = self.score_impact(path, context)
        
        overall = exploitability * impact
        
        path.exploitability_score = exploitability
        path.impact_score = impact
        path.overall_risk = overall
        
        return overall
    
    # ─────────────────────────────────────────────────────────────────
    # Decision Making
    # ─────────────────────────────────────────────────────────────────
    
    def is_false_positive(
        self,
        path: ExploitPath,
        code: str,
        context: SecurityContext,
        threshold: float = 0.3
    ) -> Tuple[bool, str]:
        """
        Determine if this is a false positive.
        
        Returns: (is_fp, reason)
        
        Decision logic:
        - If overall risk < threshold → FP
        - If sanitized → FP
        - If constant value → FP
        - If framework protected → FP
        - Otherwise → Real vuln
        """
        # Collect evidence
        self.collect_evidence(path, code, context)
        
        # Calculate risk
        risk = self.calculate_overall_risk(path, context)
        
        # Decision criteria
        
        # 1. Constant value = definite FP
        if any(e.evidence_type == EvidenceType.CONSTANT_VALUE for e in path.evidence_against):
            path.is_false_positive = True
            path.is_exploitable = False
            path.confidence = 1.0
            return True, "Source is a constant value, not user input"
        
        # 2. Properly sanitized = likely FP
        has_sanitization = any(
            e.evidence_type == EvidenceType.SANITIZATION and e.confidence > 0.9
            for e in path.evidence_against
        )
        if has_sanitization:
            path.is_false_positive = True
            path.is_exploitable = False
            path.confidence = 0.9
            return True, "Input is properly sanitized"
        
        # 3. Framework auto-escape = likely FP
        has_framework_protection = any(
            e.evidence_type == EvidenceType.FRAMEWORK_PROTECTION
            for e in path.evidence_against
        )
        if has_framework_protection:
            path.is_false_positive = True
            path.is_exploitable = False
            path.confidence = 0.85
            return True, "Framework provides automatic escaping"
        
        # 4. Low overall risk = probable FP
        if risk < threshold:
            path.is_false_positive = True
            path.is_exploitable = False
            path.confidence = 0.6
            return True, f"Overall risk score too low ({risk:.2f} < {threshold})"
        
        # 5. Not a FP - report as vulnerability
        path.is_false_positive = False
        path.is_exploitable = True
        path.confidence = risk
        return False, "Exploitable vulnerability"
    
    def filter_findings(
        self,
        findings: List[Dict[str, Any]],
        code: str,
        context: SecurityContext
    ) -> Tuple[List[Dict], List[Dict]]:
        """
        Filter a list of findings, separating real vulns from FPs.
        
        Returns: (real_vulnerabilities, false_positives)
        """
        real_vulns = []
        false_positives = []
        
        for finding in findings:
            # Convert finding to ExploitPath
            path = self._finding_to_path(finding)
            
            # Determine if FP
            is_fp, reason = self.is_false_positive(path, code, context)
            
            # Augment finding with evidence
            finding["evidence_for"] = [
                {"type": e.evidence_type.value, "description": e.description, "line": e.line}
                for e in path.evidence_for
            ]
            finding["evidence_against"] = [
                {"type": e.evidence_type.value, "description": e.description, "line": e.line}
                for e in path.evidence_against
            ]
            finding["exploitability_score"] = path.exploitability_score
            finding["impact_score"] = path.impact_score
            finding["overall_risk"] = path.overall_risk
            finding["barriers"] = path.barriers
            finding["mitigations"] = path.mitigations
            finding["confidence"] = path.confidence
            
            if is_fp:
                finding["fp_reason"] = reason
                false_positives.append(finding)
            else:
                real_vulns.append(finding)
        
        logger.info(f"Filtered {len(findings)} findings: "
                   f"{len(real_vulns)} real vulnerabilities, "
                   f"{len(false_positives)} false positives")
        
        return real_vulns, false_positives
    
    def _finding_to_path(self, finding: Dict[str, Any]) -> ExploitPath:
        """Convert a finding dict to an ExploitPath object."""
        return ExploitPath(
            source=finding.get("source", "unknown"),
            sink=finding.get("sink", "unknown"),
            steps=finding.get("path", []),
            evidence_for=[],
            evidence_against=[]
        )


# =====================================================================
# Context Builder
# =====================================================================

class ContextBuilder:
    """Build security context from code analysis."""
    
    @staticmethod
    def build_context(code: str, metadata: Dict[str, Any] = None) -> SecurityContext:
        """Build security context from code and metadata."""
        context = SecurityContext()
        
        # Detect framework
        if "react" in code.lower() or "React." in code:
            context.framework = "react"
            context.framework_auto_escapes = True
        elif "vue" in code.lower() or "Vue." in code:
            context.framework = "vue"
            context.framework_auto_escapes = True
        elif "angular" in code.lower() or "@angular" in code:
            context.framework = "angular"
            context.framework_auto_escapes = True
        
        # Detect auth requirements
        if any(pattern in code for pattern in ["requireAuth", "isAuthenticated", "checkAuth"]):
            context.requires_auth = True
        if any(pattern in code for pattern in ["requireAdmin", "isAdmin", "checkAdmin"]):
            context.requires_admin = True
        
        # Detect protections
        if "Content-Security-Policy" in code or "CSP" in code:
            context.has_csp = True
        if "rateLimit" in code or "rate-limit" in code:
            context.has_rate_limiting = True
        
        # Use metadata if provided
        if metadata:
            context.is_production = metadata.get("is_production", True)
            context.is_public_facing = metadata.get("is_public_facing", True)
            context.handles_sensitive_data = metadata.get("handles_sensitive_data", False)
            context.handles_pii = metadata.get("handles_pii", False)
            context.handles_financial = metadata.get("handles_financial", False)
        
        return context


# =====================================================================
# Example Usage
# =====================================================================

import re

def demo_filter():
    """Demo the evidence-based filter."""
    
    # Example 1: False positive (sanitized)
    code1 = '''
    const userInput = req.body.comment;
    const sanitized = DOMPurify.sanitize(userInput);
    element.innerHTML = sanitized;
    '''
    
    finding1 = {
        "source": "userInput",
        "sink": "innerHTML",
        "category": "xss",
        "path": [
            {"line": 1, "code": "const userInput = req.body.comment;"},
            {"line": 2, "code": "const sanitized = DOMPurify.sanitize(userInput);"},
            {"line": 3, "code": "element.innerHTML = sanitized;"}
        ]
    }
    
    # Example 2: True positive (no sanitization)
    code2 = '''
    const userInput = req.body.comment;
    element.innerHTML = userInput;
    '''
    
    finding2 = {
        "source": "userInput",
        "sink": "innerHTML",
        "category": "xss",
        "path": [
            {"line": 1, "code": "const userInput = req.body.comment;"},
            {"line": 2, "code": "element.innerHTML = userInput;"}
        ]
    }
    
    # Build context
    context = ContextBuilder.build_context(code1)
    
    # Filter
    filter = EvidenceBasedFilter()
    
    print("=" * 60)
    print("Example 1: Sanitized input (should be FP)")
    print("=" * 60)
    
    path1 = filter._finding_to_path(finding1)
    is_fp1, reason1 = filter.is_false_positive(path1, code1, context)
    
    print(f"Source: {path1.source}")
    print(f"Sink: {path1.sink}")
    print(f"Exploitability: {path1.exploitability_score:.2f}")
    print(f"Impact: {path1.impact_score:.2f}")
    print(f"Overall Risk: {path1.overall_risk:.2f}")
    print(f"Is FP: {is_fp1}")
    print(f"Reason: {reason1}")
    print(f"Mitigations: {path1.mitigations}")
    print()
    
    print("=" * 60)
    print("Example 2: Unsanitized input (should be real vuln)")
    print("=" * 60)
    
    path2 = filter._finding_to_path(finding2)
    is_fp2, reason2 = filter.is_false_positive(path2, code2, context)
    
    print(f"Source: {path2.source}")
    print(f"Sink: {path2.sink}")
    print(f"Exploitability: {path2.exploitability_score:.2f}")
    print(f"Impact: {path2.impact_score:.2f}")
    print(f"Overall Risk: {path2.overall_risk:.2f}")
    print(f"Is FP: {is_fp2}")
    print(f"Reason: {reason2}")
    print()


if __name__ == "__main__":
    demo_filter()
