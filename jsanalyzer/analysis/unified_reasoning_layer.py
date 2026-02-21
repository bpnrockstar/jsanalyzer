"""
Unified Reasoning Layer - Correlates findings across all detectors

This addresses the critique: "Too many isolated detectors working in silos"

Instead of 60+ detectors producing independent findings, this layer:
1. Correlates findings across detectors
2. Builds exploit chains (finding A + finding B = critical vulnerability)
3. Eliminates redundant detections
4. Prioritizes based on impact correlation
5. Provides holistic program understanding

This is what makes the scanner "think" about the whole program.
"""

import logging
from typing import Dict, List, Set, Optional, Any, Tuple
from dataclasses import dataclass, field
from collections import defaultdict
from enum import Enum

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity
from jsanalyzer.analysis.program_behavior_model import ProgramBehaviorModel, DataFlow

logger = logging.getLogger(__name__)


class CorrelationType(Enum):
    """Types of correlations between findings"""
    EXPLOIT_CHAIN = "exploit_chain"  # Finding A enables exploiting finding B
    AMPLIFICATION = "amplification"  # Finding A makes finding B worse
    PREREQUISITE = "prerequisite"  # Finding A is needed for finding B
    REDUNDANT = "redundant"  # Same issue detected multiple ways
    COMPLEMENTARY = "complementary"  # Different aspects of same issue


@dataclass
class FindingCorrelation:
    """Represents a correlation between two findings"""
    finding1: Finding
    finding2: Finding
    correlation_type: CorrelationType
    combined_severity: Severity
    explanation: str
    confidence: float


@dataclass
class ExploitChain:
    """Represents a chain of findings that together form an exploit"""
    findings: List[Finding]
    chain_type: str  # 'dom_xss_chain', 'auth_bypass_chain', etc.
    attack_scenario: str
    final_severity: Severity
    steps: List[str] = field(default_factory=list)


@dataclass
class VulnerabilityCluster:
    """Group of related findings forming a vulnerability pattern"""
    primary_finding: Finding
    related_findings: List[Finding]
    pattern_name: str
    business_impact: str
    remediation_priority: int  # 1-10, 10 = highest


class UnifiedReasoningLayer:
    """
    Provides holistic understanding of security issues by correlating
    findings across all detectors.
    
    This is what enables "Claude-like reasoning" - seeing the big picture
    rather than isolated patterns.
    """
    
    def __init__(self):
        self.correlations: List[FindingCorrelation] = []
        self.exploit_chains: List[ExploitChain] = []
        self.clusters: List[VulnerabilityCluster] = []
        
        # Correlation rules
        self._init_correlation_rules()
        
    def _init_correlation_rules(self):
        """Initialize rules for correlating findings"""
        self.correlation_rules = {
            # Rule: CORS + XSS = Data Exfiltration Chain
            ('cors_misconfiguration', 'dom_xss'): {
                'type': CorrelationType.EXPLOIT_CHAIN,
                'severity_boost': 2,  # Elevate severity by 2 levels
                'explanation': 'CORS misconfiguration allows attacker to exfiltrate XSS-stolen data'
            },
            
            # Rule: Auth Bypass + IDOR = Full Account Takeover
            ('auth_bypass', 'idor'): {
                'type': CorrelationType.EXPLOIT_CHAIN,
                'severity_boost': 2,
                'explanation': 'Authentication bypass + IDOR allows access to any user data'
            },
            
            # Rule: Prototype Pollution + ???
            ('prototype_pollution', 'dom_xss'): {
                'type': CorrelationType.AMPLIFICATION,
                'severity_boost': 1,
                'explanation': 'Prototype pollution can be used to trigger or amplify XSS'
            },
            
            # Rule: CSRF + State Changing Operation
            ('csrf', 'state_mutation'): {
                'type': CorrelationType.PREREQUISITE,
                'severity_boost': 1,
                'explanation': 'CSRF vulnerability affecting state-changing operation'
            },
            
            # Rule: PostMessage + DOM XSS
            ('postmessage', 'dom_xss'): {
                'type': CorrelationType.EXPLOIT_CHAIN,
                'severity_boost': 2,
                'explanation': 'PostMessage source flows directly to DOM XSS sink'
            },
        }
        
    def analyze(self, findings: List[Finding], behavior_model: Optional[ProgramBehaviorModel] = None) -> Dict[str, Any]:
        """
        Perform unified analysis across all findings.
        
        Returns:
            Analysis results with correlations, chains, and prioritized findings
        """
        logger.info(f"Starting unified analysis of {len(findings)} findings")
        
        # Phase 1: Find correlations between findings
        self._correlate_findings(findings)
        
        # Phase 2: Build exploit chains
        self._build_exploit_chains(findings)
        
        # Phase 3: Cluster related vulnerabilities
        self._cluster_vulnerabilities(findings)
        
        # Phase 4: Use behavior model for deeper insights
        if behavior_model:
            self._enrich_with_behavior_model(findings, behavior_model)
        
        # Phase 5: Deduplicate and prioritize
        deduplicated = self._deduplicate_findings(findings)
        prioritized = self._prioritize_findings(deduplicated)
        
        logger.info(f"Unified analysis complete: {len(self.exploit_chains)} chains, {len(self.clusters)} clusters")
        
        return {
            'original_findings': len(findings),
            'deduplicated_findings': len(deduplicated),
            'correlations': self.correlations,
            'exploit_chains': self.exploit_chains,
            'vulnerability_clusters': self.clusters,
            'prioritized_findings': prioritized,
            'high_impact_chains': [c for c in self.exploit_chains if c.final_severity == Severity.CRITICAL]
        }
        
    def _correlate_findings(self, findings: List[Finding]):
        """Find correlations between findings using correlation rules"""
        self.correlations.clear()
        
        # Compare each pair of findings
        for i, finding1 in enumerate(findings):
            for finding2 in findings[i+1:]:
                correlation = self._check_correlation(finding1, finding2)
                if correlation:
                    self.correlations.append(correlation)
                    
    def _check_correlation(self, finding1: Finding, finding2: Finding) -> Optional[FindingCorrelation]:
        """Check if two findings are correlated"""
        # Extract vulnerability types
        vuln_type1 = self._normalize_vuln_type(finding1.vulnerability_type)
        vuln_type2 = self._normalize_vuln_type(finding2.vulnerability_type)
        
        # Check against correlation rules
        rule_key = (vuln_type1, vuln_type2)
        reverse_key = (vuln_type2, vuln_type1)
        
        rule = self.correlation_rules.get(rule_key) or self.correlation_rules.get(reverse_key)
        
        if rule:
            # Calculate combined severity
            severity_boost = rule.get('severity_boost', 0)
            # Get max severity by mapping to numeric values
            sev_order = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
            max_sev = finding1.severity if sev_order.get(finding1.severity, 0) >= sev_order.get(finding2.severity, 0) else finding2.severity
            combined_severity = self._boost_severity(max_sev, severity_boost)
            
            return FindingCorrelation(
                finding1=finding1,
                finding2=finding2,
                correlation_type=rule['type'],
                combined_severity=combined_severity,
                explanation=rule['explanation'],
                confidence=0.8
            )
            
        # Heuristic correlations (without explicit rules)
        return self._heuristic_correlation(finding1, finding2)
        
    def _heuristic_correlation(self, finding1: Finding, finding2: Finding) -> Optional[FindingCorrelation]:
        """Find correlations using heuristics when no explicit rule exists"""
        # Same file/function = likely related
        if self._same_location(finding1, finding2):
            # Determine combined severity (use the higher one)
            severity_order = {
                Severity.CRITICAL: 5,
                Severity.HIGH: 4,
                Severity.MEDIUM: 3,
                Severity.LOW: 2,
                Severity.INFO: 1
            }
            combined_severity = max(
                finding1.severity, 
                finding2.severity, 
                key=lambda s: severity_order.get(s, 0)
            )
            return FindingCorrelation(
                finding1=finding1,
                finding2=finding2,
                correlation_type=CorrelationType.COMPLEMENTARY,
                combined_severity=combined_severity,
                explanation=f"Multiple vulnerabilities in same location",
                confidence=0.6
            )
            
        return None
        
    def _build_exploit_chains(self, findings: List[Finding]):
        """Build exploit chains from correlated findings"""
        self.exploit_chains.clear()
        
        # Use correlations to build chains
        for correlation in self.correlations:
            if correlation.correlation_type == CorrelationType.EXPLOIT_CHAIN:
                chain = ExploitChain(
                    findings=[correlation.finding1, correlation.finding2],
                    chain_type=self._determine_chain_type(correlation),
                    attack_scenario=correlation.explanation,
                    final_severity=correlation.combined_severity,
                    steps=self._generate_attack_steps(correlation)
                )
                self.exploit_chains.append(chain)
                
        # Look for multi-step chains (A -> B -> C)
        self._extend_chains()
        
    def _extend_chains(self):
        """Extend 2-step chains to multi-step chains"""
        extended = []
        
        for chain in self.exploit_chains:
            # See if another finding extends this chain
            last_finding = chain.findings[-1]
            
            for correlation in self.correlations:
                if correlation.finding1 == last_finding:
                    # This finding extends the chain
                    extended_chain = ExploitChain(
                        findings=chain.findings + [correlation.finding2],
                        chain_type=chain.chain_type,
                        attack_scenario=f"{chain.attack_scenario} → {correlation.explanation}",
                        final_severity=correlation.combined_severity,
                        steps=chain.steps + [correlation.explanation]
                    )
                    extended.append(extended_chain)
                    
        self.exploit_chains.extend(extended)
        
    def _cluster_vulnerabilities(self, findings: List[Finding]):
        """Group related findings into vulnerability clusters"""
        self.clusters.clear()
        
        # Group by location
        location_groups = defaultdict(list)
        for finding in findings:
            if finding.location:
                key = f"{finding.location.file_path}:{finding.location.line_start}"
                location_groups[key].append(finding)
                
        # Create clusters for locations with multiple findings
        for location, group_findings in location_groups.items():
            if len(group_findings) > 1:
                # Sort by severity to get primary finding
                sorted_findings = sorted(group_findings, key=lambda f: f.severity.value, reverse=True)
                
                cluster = VulnerabilityCluster(
                    primary_finding=sorted_findings[0],
                    related_findings=sorted_findings[1:],
                    pattern_name=self._identify_pattern(group_findings),
                    business_impact=self._assess_business_impact(group_findings),
                    remediation_priority=self._calculate_priority(group_findings)
                )
                self.clusters.append(cluster)
                
    def _enrich_with_behavior_model(self, findings: List[Finding], model: ProgramBehaviorModel):
        """Use behavior model to enrich findings with semantic context"""
        # Get exploitable flows from model
        exploitable_flows = model.get_exploitable_flows(min_confidence=0.6)
        
        # Match findings to flows
        for finding in findings:
            # Try to find corresponding flow in behavior model
            matching_flows = self._find_matching_flows(finding, exploitable_flows)
            
            if matching_flows:
                # Enrich finding with flow information
                if not finding.metadata:
                    finding.metadata = {}
                    
                finding.metadata['semantic_flows'] = [
                    {
                        'source': f.source.type,
                        'sink': f.sink.type,
                        'flow_type': f.flow_type.value,
                        'confidence': f.confidence
                    }
                    for f in matching_flows
                ]
                
                # Boost confidence based on semantic analysis
                if finding.context_score < 0.8:
                    finding.context_score = min(0.9, finding.context_score + 0.2)
                    
    def _find_matching_flows(self, finding: Finding, flows: List[DataFlow]) -> List[DataFlow]:
        """Find flows in behavior model matching this finding"""
        matching = []
        
        # Match based on vulnerability type and location
        for flow in flows:
            # Simple heuristic: match sink type to vulnerability type
            if self._flow_matches_finding(flow, finding):
                matching.append(flow)
                
        return matching
        
    def _flow_matches_finding(self, flow: DataFlow, finding: Finding) -> bool:
        """Check if a data flow corresponds to a finding"""
        # Map sink types to vulnerability types
        sink_to_vuln = {
            'dom_xss': VulnerabilityType.DOM_XSS,
            'eval': VulnerabilityType.COMMAND_INJECTION,
            'open_redirect': VulnerabilityType.OPEN_REDIRECT,
        }
        
        expected_vuln = sink_to_vuln.get(flow.sink.type)
        return expected_vuln == finding.vulnerability_type
        
    def _deduplicate_findings(self, findings: List[Finding]) -> List[Finding]:
        """Remove redundant findings"""
        # Group by vulnerability type and location
        seen = set()
        deduplicated = []
        
        for finding in findings:
            # Create fingerprint
            key = (
                finding.vulnerability_type,
                finding.location.file_path if finding.location else '',
                finding.location.line_start if finding.location else 0
            )
            
            if key not in seen:
                seen.add(key)
                deduplicated.append(finding)
            else:
                # Duplicate - but update confidence if higher
                for existing in deduplicated:
                    if self._same_finding(existing, finding):
                        existing.context_score = max(existing.context_score, finding.context_score)
                        break
                        
        logger.info(f"Deduplication: {len(findings)} -> {len(deduplicated)} findings")
        return deduplicated
        
    def _prioritize_findings(self, findings: List[Finding]) -> List[Finding]:
        """Prioritize findings based on severity, exploitability, and impact"""
        def priority_score(finding):
            # Base score from severity
            severity_scores = {
                Severity.CRITICAL: 100,
                Severity.HIGH: 70,
                Severity.MEDIUM: 40,
                Severity.LOW: 20,
                Severity.INFO: 5
            }
            score = severity_scores.get(finding.severity, 0)
            
            # Boost for high confidence
            score += finding.context_score * 30
            
            # Boost if part of exploit chain
            if any(finding in chain.findings for chain in self.exploit_chains):
                score += 50
                
            # Boost if in a cluster (multiple issues in same place)
            if any(finding in [c.primary_finding] + c.related_findings for c in self.clusters):
                score += 20
                
            return score
            
        return sorted(findings, key=priority_score, reverse=True)
        
    # ===== Helper methods =====
    
    def _normalize_vuln_type(self, vuln_type: VulnerabilityType) -> str:
        """Normalize vulnerability type to correlation rule key"""
        mapping = {
            VulnerabilityType.DOM_XSS: 'dom_xss',
            VulnerabilityType.REFLECTED_XSS: 'dom_xss',
            VulnerabilityType.OPEN_REDIRECT: 'open_redirect',
            VulnerabilityType.COMMAND_INJECTION: 'eval',
            VulnerabilityType.CORS_MISCONFIGURATION: 'cors_misconfiguration',
            VulnerabilityType.INSECURE_POSTMESSAGE: 'postmessage',
            VulnerabilityType.IDOR: 'idor',
            VulnerabilityType.PROTOTYPE_POLLUTION: 'prototype_pollution',
            VulnerabilityType.CSRF: 'csrf',
        }
        return mapping.get(vuln_type, vuln_type.value)
        
    def _boost_severity(self, base_severity: Severity, boost: int) -> Severity:
        """Increase severity by boost levels"""
        severity_order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
        
        try:
            current_index = severity_order.index(base_severity)
            new_index = min(current_index + boost, len(severity_order) - 1)
            return severity_order[new_index]
        except ValueError:
            return base_severity
            
    def _same_location(self, finding1: Finding, finding2: Finding) -> bool:
        """Check if two findings are in the same location"""
        if not finding1.location or not finding2.location:
            return False
            
        return (
            finding1.location.file_path == finding2.location.file_path and
            abs(finding1.location.line_start - finding2.location.line_start) < 10
        )
        
    def _same_finding(self, finding1: Finding, finding2: Finding) -> bool:
        """Check if two findings are the same"""
        return (
            finding1.vulnerability_type == finding2.vulnerability_type and
            self._same_location(finding1, finding2)
        )
        
    def _determine_chain_type(self, correlation: FindingCorrelation) -> str:
        """Determine the type of exploit chain"""
        types = [
            self._normalize_vuln_type(correlation.finding1.vulnerability_type),
            self._normalize_vuln_type(correlation.finding2.vulnerability_type)
        ]
        return '_'.join(sorted(types)) + '_chain'
        
    def _generate_attack_steps(self, correlation: FindingCorrelation) -> List[str]:
        """Generate attack steps for exploit chain"""
        return [
            f"1. Exploit {correlation.finding1.vulnerability_type.value}",
            f"2. Use result to exploit {correlation.finding2.vulnerability_type.value}",
            f"3. {correlation.explanation}"
        ]
        
    def _identify_pattern(self, findings: List[Finding]) -> str:
        """Identify vulnerability pattern from group of findings"""
        types = [f.vulnerability_type.value for f in findings]
        return f"Multiple issues: {', '.join(set(types))}"
        
    def _assess_business_impact(self, findings: List[Finding]) -> str:
        """Assess business impact of vulnerability cluster"""
        if any(f.severity == Severity.CRITICAL for f in findings):
            return "Critical business impact - immediate remediation required"
        elif any(f.severity == Severity.HIGH for f in findings):
            return "High business impact - remediation prioritized"
        else:
            return "Medium business impact - schedule remediation"
            
    def _calculate_priority(self, findings: List[Finding]) -> int:
        """Calculate remediation priority (1-10)"""
        severity_to_priority = {
            Severity.CRITICAL: 10,
            Severity.HIGH: 8,
            Severity.MEDIUM: 5,
            Severity.LOW: 2,
            Severity.INFO: 1
        }
        
        # Find max severity using priority mapping as key (avoids enum comparison)
        if not findings:
            return 1
        max_severity = max((f.severity for f in findings), key=lambda s: severity_to_priority.get(s, 0))
        
        base_priority = severity_to_priority.get(max_severity, 5)
        
        # Boost if multiple findings
        if len(findings) > 3:
            base_priority = min(10, base_priority + 2)
            
        return base_priority
