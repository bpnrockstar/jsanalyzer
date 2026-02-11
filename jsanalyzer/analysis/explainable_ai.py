"""
Explainable AI - Generates human-readable explanations for security findings

This makes the scanner "think like Claude" by providing:
- Natural language reasoning chains
- Evidence for and against findings
- Attack scenario narratives
- Fix recommendations with examples
- Business impact assessment
"""

from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity


@dataclass
class Explanation:
    """Human-readable explanation of a security finding"""
    reasoning: str  # Why this is vulnerable
    evidence_for: List[str]  # Evidence supporting the finding
    evidence_against: List[str]  # Evidence that might disprove it
    attack_scenario: str  # How an attacker would exploit
    business_impact: str  # Real-world consequences
    fix_recommendation: str  # How to remediate
    code_example: Optional[str]  # Example fix
    confidence_breakdown: Dict[str, float]  # What contributes to confidence
    uncertainty_notes: List[str]  # Things we're uncertain about


class ExplainableAI:
    """Generates Claude-style explanations for security findings"""
    
    def __init__(self):
        # Vulnerability-specific explanation templates
        self.explanation_templates = self._build_explanation_db()
        
        # Evidence type descriptions
        self.evidence_descriptions = {
            'taint_flow': "User-controlled input flows to dangerous sink",
            'no_sanitization': "No sanitization or validation detected in data flow",
            'dangerous_sink': "Uses dangerous function that can execute code/modify DOM",
            'user_input_source': "Data originates from user-controllable source",
            'missing_authz': "No authorization check before sensitive operation",
            'weak_crypto': "Uses cryptographically weak algorithm or configuration",
            'direct_access': "Direct object access without ownership validation",
        }
    
    def explain(self, finding: Finding, code_context: Optional[Dict] = None) -> Explanation:
        """
        Generate comprehensive explanation for a finding.
        
        Returns Claude-style explanation with:
        - Natural language reasoning
        - Evidence chains
        - Attack scenarios
        - Business impact
        - Fix recommendations
        """
        vuln_type = finding.vulnerability_type
        template = self.explanation_templates.get(vuln_type, self._default_template())
        
        # Build evidence lists
        evidence_for = self._build_evidence_for(finding)
        evidence_against = self._build_evidence_against(finding, code_context)
        
        # Generate reasoning
        reasoning = self._generate_reasoning(finding, evidence_for, template)
        
        # Generate attack scenario
        attack_scenario = self._generate_attack_scenario(finding, template)
        
        # Assess business impact
        business_impact = self._assess_business_impact(finding, code_context)
        
        # Generate fix recommendation
        fix_recommendation = self._generate_fix(finding, template)
        code_example = self._generate_code_example(finding, template)
        
        # Break down confidence score
        confidence_breakdown = self._explain_confidence(finding)
        
        # List uncertainties
        uncertainty_notes = self._identify_uncertainties(finding, code_context)
        
        return Explanation(
            reasoning=reasoning,
            evidence_for=evidence_for,
            evidence_against=evidence_against,
            attack_scenario=attack_scenario,
            business_impact=business_impact,
            fix_recommendation=fix_recommendation,
            code_example=code_example,
            confidence_breakdown=confidence_breakdown,
            uncertainty_notes=uncertainty_notes
        )
    
    def format_for_display(self, explanation: Explanation, finding: Finding) -> str:
        """Format explanation as readable text (Claude-style output)"""
        
        lines = []
        
        # Header
        lines.append(f"🔍 **{finding.title}**")
        lines.append(f"Severity: **{finding.severity.value.upper()}**")
        lines.append(f"Location: {finding.location.file_path}:{finding.location.line_start}")
        lines.append(f"Confidence: {self._format_confidence(finding, explanation)}")
        lines.append("")
        
        # Reasoning
        lines.append("🧠 **Why This Is Vulnerable:**")
        lines.append(explanation.reasoning)
        lines.append("")
        
        # Evidence
        lines.append("✅ **Evidence Supporting This Finding:**")
        for i, evidence in enumerate(explanation.evidence_for, 1):
            lines.append(f"  {i}. {evidence}")
        lines.append("")
        
        if explanation.evidence_against:
            lines.append("⚠️ **Counterevidence (Why This Might Be Safe):**")
            for i, evidence in enumerate(explanation.evidence_against, 1):
                lines.append(f"  {i}. {evidence}")
            lines.append("")
        
        # Attack scenario
        lines.append("🎯 **How an Attacker Would Exploit This:**")
        lines.append(explanation.attack_scenario)
        lines.append("")
        
        # Business impact
        lines.append("💼 **Business Impact:**")
        lines.append(explanation.business_impact)
        lines.append("")
        
        # Fix
        lines.append("🔧 **How to Fix:**")
        lines.append(explanation.fix_recommendation)
        if explanation.code_example:
            lines.append("")
            lines.append("**Example Fix:**")
            lines.append("```javascript")
            lines.append(explanation.code_example)
            lines.append("```")
        lines.append("")
        
        # Uncertainty
        if explanation.uncertainty_notes:
            lines.append("❓ **Uncertainties:**")
            for note in explanation.uncertainty_notes:
                lines.append(f"  • {note}")
        
        return "\n".join(lines)
    
    def _generate_reasoning(self, finding: Finding, evidence: List[str], template: Dict) -> str:
        """Generate natural language reasoning"""
        vuln_name = finding.vulnerability_type.value.replace('_', ' ').title()
        
        reasoning = f"I identified a {vuln_name} vulnerability because:\n\n"
        
        for i, evidence_item in enumerate(evidence, 1):
            reasoning += f"{i}. {evidence_item}\n"
        
        # Add template-specific reasoning
        if 'reasoning_pattern' in template:
            reasoning += f"\n{template['reasoning_pattern']}"
        
        return reasoning.strip()
    
    def _generate_attack_scenario(self, finding: Finding, template: Dict) -> str:
        """Generate step-by-step attack scenario"""
        if 'attack_steps' in template:
            steps = template['attack_steps']
            scenario = "An attacker can exploit this vulnerability by:\n\n"
            for i, step in enumerate(steps, 1):
                scenario += f"**Step {i}:** {step}\n"
            return scenario.strip()
        
        # Generic attack scenario
        return self._generic_attack_scenario(finding)
    
    def _assess_business_impact(self, finding: Finding, code_context: Optional[Dict]) -> str:
        """Assess real-world business impact"""
        severity = finding.severity
        vuln_type = finding.vulnerability_type
        
        impacts = []
        
        # Technical impact
        if vuln_type in [VulnerabilityType.DOM_XSS, VulnerabilityType.REFLECTED_XSS]:
            impacts.append("**Account Takeover**: Attacker can steal session cookies and impersonate users")
            impacts.append("**Data Theft**: Sensitive user data can be exfiltrated")
            impacts.append("**Malware Distribution**: Can inject malicious scripts affecting all users")
        
        elif vuln_type == VulnerabilityType.COMMAND_INJECTION:
            impacts.append("**System Compromise**: Attacker gains code execution on server")
            impacts.append("**Data Breach**: Complete database access possible")
            impacts.append("**Lateral Movement**: Can pivot to internal systems")
        
        elif vuln_type == VulnerabilityType.IDOR:
            impacts.append("**Data Breach**: Unauthorized access to other users' data")
            impacts.append("**Privacy Violation**: GDPR/CCPA compliance violation")
            impacts.append("**Privilege Escalation**: Can access admin-only resources")
        
        # Business consequences
        if severity == Severity.CRITICAL:
            impacts.append("**Brand Damage**: Severe reputational harm if exploited publicly")
            impacts.append("**Legal Liability**: Potential fines and lawsuits")
            impacts.append("**Revenue Loss**: Service disruption and customer churn")
        
        # Compliance impact
        if code_context and code_context.get('handles_pii'):
            impacts.append("**Compliance**: Violates GDPR, HIPAA, PCI-DSS requirements")
        
        return "\n".join(impacts) if impacts else "Medium business impact - requires manual assessment"
    
    def _generate_fix(self, finding: Finding, template: Dict) -> str:
        """Generate specific fix recommendations"""
        if 'fixes' in template:
            fixes = template['fixes']
            recommendation = "**Recommended fixes (in order of preference):**\n\n"
            for i, fix in enumerate(fixes, 1):
                recommendation += f"{i}. {fix}\n"
            return recommendation.strip()
        
        return "Apply input validation and output encoding appropriate for the context."
    
    def _generate_code_example(self, finding: Finding, template: Dict) -> Optional[str]:
        """Generate example fix code"""
        return template.get('code_example')
    
    def _build_evidence_for(self, finding: Finding) -> List[str]:
        """Build list of evidence supporting the finding"""
        evidence = []
        
        # Check metadata for evidence
        metadata = finding.metadata or {}
        
        if metadata.get('semantic_flow'):
            flow_type = metadata.get('flow_type', 'unknown')
            evidence.append(f"✓ Data flow detected: {flow_type} flow from source to sink")
        
        if metadata.get('source_type'):
            evidence.append(f"✓ User-controlled source: {metadata['source_type']}")
        
        if metadata.get('sink_type'):
            evidence.append(f"✓ Dangerous sink: {metadata['sink_type']}")
        
        if not metadata.get('sanitizations', []):
            evidence.append("✓ No sanitization detected in data flow")
        
        # High confidence scores
        if finding.ast_score and finding.ast_score > 0.8:
            evidence.append("✓ High AST analysis confidence (static code structure)")
        
        if finding.ai_score and finding.ai_score > 0.8:
            evidence.append("✓ High semantic analysis confidence (code behavior)")
        
        # Code snippet evidence
        if finding.location and finding.location.code_snippet:
            evidence.append(f"✓ Code location: {finding.location.code_snippet[:100]}")
        
        return evidence if evidence else ["✓ Pattern matching detected vulnerability signature"]
    
    def _build_evidence_against(self, finding: Finding, code_context: Optional[Dict]) -> List[str]:
        """Build list of evidence that might disprove the finding"""
        evidence = []
        
        metadata = finding.metadata or {}
        
        # Low confidence scores
        if finding.context_score and finding.context_score < 0.5:
            evidence.append("⚠ Low context confidence - might be false positive")
        
        # Sanitization present
        if metadata.get('sanitizations'):
            evidence.append(f"⚠ Some sanitization detected: {metadata['sanitizations']}")
        
        # Test code
        if code_context and code_context.get('is_test_code'):
            evidence.append("⚠ Found in test code - lower security priority")
        
        # Framework protection
        if code_context and code_context.get('framework_protection'):
            protection = code_context['framework_protection']
            evidence.append(f"⚠ Framework provides some protection: {protection}")
        
        # CSP headers
        if code_context and code_context.get('has_csp'):
            evidence.append("⚠ Content-Security-Policy header detected - mitigates some attacks")
        
        return evidence
    
    def _explain_confidence(self, finding: Finding) -> Dict[str, float]:
        """Break down confidence score into components"""
        breakdown = {}
        
        if finding.ast_score:
            breakdown['AST Analysis'] = finding.ast_score
        
        if finding.ai_score:
            breakdown['Semantic Analysis'] = finding.ai_score
        
        if finding.context_score:
            breakdown['Context Understanding'] = finding.context_score
        
        # Calculate overall
        scores = [v for v in breakdown.values() if v is not None]
        if scores:
            breakdown['Overall'] = sum(scores) / len(scores)
        
        return breakdown
    
    def _identify_uncertainties(self, finding: Finding, code_context: Optional[Dict]) -> List[str]:
        """Identify what we're uncertain about"""
        uncertainties = []
        
        # Runtime behavior
        if not finding.metadata or not finding.metadata.get('dynamic_analysis'):
            uncertainties.append("Cannot see runtime behavior - there might be validation at runtime")
        
        # Framework magic
        if code_context and code_context.get('framework'):
            framework = code_context['framework']
            uncertainties.append(f"Uncertain about {framework} framework's automatic protections")
        
        # External dependencies
        uncertainties.append("Cannot analyze behavior of external libraries/APIs")
        
        # Configuration
        uncertainties.append("Cannot see production configuration (CSP, security headers, WAF)")
        
        return uncertainties
    
    def _format_confidence(self, finding: Finding, explanation: Explanation) -> str:
        """Format confidence as Claude-style natural language"""
        breakdown = explanation.confidence_breakdown
        overall = breakdown.get('Overall', 0.0)
        
        if overall > 0.9:
            level = "Very High"
        elif overall > 0.75:
            level = "High"
        elif overall > 0.5:
            level = "Medium"
        else:
            level = "Low"
        
        parts = [f"{k}: {v:.0%}" for k, v in breakdown.items() if k != 'Overall']
        detail = ", ".join(parts) if parts else "pattern-based"
        
        uncertainty = "" if not explanation.uncertainty_notes else " (with noted uncertainties below)"
        
        return f"{level} ({overall:.0%} - {detail}){uncertainty}"
    
    def _generic_attack_scenario(self, finding: Finding) -> str:
        """Generic attack scenario when no template available"""
        return (
            f"An attacker could exploit this {finding.vulnerability_type.value} "
            f"to compromise the application. The specific attack steps depend on "
            f"the vulnerability context and application architecture."
        )
    
    def _default_template(self) -> Dict:
        """Default template when specific template not available"""
        return {
            'reasoning_pattern': "This follows standard vulnerability patterns.",
            'attack_steps': [
                "Identify vulnerable endpoint or functionality",
                "Craft malicious input payload",
                "Trigger vulnerability through normal application flow",
                "Exploit the security weakness"
            ],
            'fixes': [
                "Apply appropriate input validation",
                "Implement output encoding for the context",
                "Add security controls (CSP, sanitization, etc.)",
                "Review and test the fix thoroughly"
            ]
        }
    
    def _build_explanation_db(self) -> Dict[VulnerabilityType, Dict]:
        """Build database of vulnerability-specific explanations"""
        return {
            VulnerabilityType.DOM_XSS: {
                'reasoning_pattern': "DOM-based XSS occurs when user-controlled data reaches a dangerous DOM manipulation function without proper encoding.",
                'attack_steps': [
                    "Craft URL with malicious JavaScript payload in parameter",
                    "Social engineer victim to click the link (phishing, ads, etc.)",
                    "Victim's browser executes the malicious script",
                    "Attacker steals cookies, tokens, or performs actions as the victim",
                ],
                'fixes': [
                    "Use textContent instead of innerHTML (safest - no HTML interpretation)",
                    "Apply DOMPurify.sanitize() before using innerHTML",
                    "Use framework's built-in escaping (React's {}, Vue's {{}}, Angular's {{}})",
                    "Implement Content-Security-Policy header to block inline scripts",
                ],
                'code_example': "// Unsafe:\nelement.innerHTML = userInput;\n\n// Safe:\nelement.textContent = userInput;\n// or\nelement.innerHTML = DOMPurify.sanitize(userInput);"
            },
            
            VulnerabilityType.COMMAND_INJECTION: {
                'reasoning_pattern': "Command injection allows attackers to execute arbitrary code by injecting commands into evaluated expressions.",
                'attack_steps': [
                    "Identify eval(), Function(), or similar dynamic code execution",
                    "Inject malicious payload (e.g., '; maliciousCode();//')",
                    "Execute attack payload through normal application flow",
                    "Gain code execution with application privileges",
                ],
                'fixes': [
                    "Remove eval() and Function() entirely - use safe alternatives",
                    "If unavoidable, use strict allowlists for input validation",
                    "Run code in sandboxed environment (iframe, Web Workers)",
                    "Implement strong Content-Security-Policy to block unsafe eval",
                ],
                'code_example': "// Unsafe:\neval(userInput);\n\n// Safe:\n// Don't use eval at all\n// Or use JSON.parse for data:\nconst data = JSON.parse(userInput);"
            },
            
            VulnerabilityType.IDOR: {
                'reasoning_pattern': "IDOR (Insecure Direct Object Reference) allows accessing resources by manipulating IDs without ownership validation.",
                'attack_steps': [
                    "Observe resource access pattern (e.g., /api/user/123)",
                    "Change ID to access other users' resources (e.g., /api/user/124)",
                    "Enumerate resources by incrementing/decrementing IDs",
                    "Access unauthorized data or perform unauthorized actions",
                ],
                'fixes': [
                    "Add ownership validation: verify requester owns the resource",
                    "Use UUIDs instead of sequential IDs (prevents enumeration)",
                    "Implement access control checks before every data access",
                    "Use indirect references (session-based mapping to actual IDs)",
                ],
                'code_example': "// Unsafe:\nconst user = await db.users.findById(req.params.id);\n\n// Safe:\nconst user = await db.users.findById(req.params.id);\nif (user.id !== req.user.id) throw new ForbiddenError();"
            },
 
            # Add more vulnerability types...
        }
