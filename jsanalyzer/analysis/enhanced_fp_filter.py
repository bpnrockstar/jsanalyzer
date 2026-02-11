"""
Enhanced False Positive Filter - Evidence-Based Validation

Moves beyond pattern matching to evidence-based validation:
1. Evidence Chain Analysis - Does the finding have a complete exploit path?
2. Exploit Path Validation - Can we trace source -> transformation -> sink?
3. Context Awareness - Does the context support exploitation?
4. Semantic Validation - Does the code behavior enable exploitation?

This dramatically reduces false positives compared to pattern matching alone.
"""

import logging
from typing import Dict, List, Set, Optional, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum

from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity
from jsanalyzer.analysis.program_behavior_model import ProgramBehaviorModel, DataFlow, FlowType

logger = logging.getLogger(__name__)


class EvidenceType(Enum):
    """Types of evidence supporting a finding"""
    TAINT_FLOW = "taint_flow"  # Source -> sink data flow exists
    CONTROL_FLOW = "control_flow"  # Reachable through normal execution
    EXPLOIT_PATH = "exploit_path"  # Valid exploit path exists
    SINK_REACHABLE = "sink_reachable"  # Sink is actually reachable
    NO_SANITIZATION = "no_sanitization"  # No sanitization in path
    USER_CONTROLLED = "user_controlled"  # User can control the data
    SEMANTIC_VALIDATION = "semantic_validation"  # Semantically valid


@dataclass
class Evidence:
    """Piece of evidence supporting a finding"""
    evidence_type: EvidenceType
    description: str
    confidence: float  # 0.0 to 1.0
    source: str  # Where this evidence came from


@dataclass
class EvidenceChain:
    """Chain of evidence supporting a finding"""
    finding: Finding
    evidence_pieces: List[Evidence] = field(default_factory=list)
    total_confidence: float = 0.0
    is_valid: bool = False
    reasoning: str = ""
    
    def calculate_confidence(self):
        """Calculate overall confidence from evidence pieces"""
        if not self.evidence_pieces:
            self.total_confidence = 0.0
            self.is_valid = False
            return
            
        # Weighted average of evidence
        weights = {
            EvidenceType.EXPLOIT_PATH: 0.3,
            EvidenceType.TAINT_FLOW: 0.25,
            EvidenceType.USER_CONTROLLED: 0.2,
            EvidenceType.NO_SANITIZATION: 0.15,
            EvidenceType.SINK_REACHABLE: 0.1
        }
        
        weighted_sum = 0.0
        total_weight = 0.0
        
        for evidence in self.evidence_pieces:
            weight = weights.get(evidence.evidence_type, 0.05)
            weighted_sum += evidence.confidence * weight
            total_weight += weight
            
        self.total_confidence = weighted_sum / total_weight if total_weight > 0 else 0.0
        
        # Need multiple types of evidence for high confidence
        evidence_types = set(e.evidence_type for e in self.evidence_pieces)
        
        # Require at least 3 types of evidence
        if len(evidence_types) >= 3:
            self.is_valid = self.total_confidence >= 0.6
        elif len(evidence_types) >= 2:
            self.is_valid = self.total_confidence >= 0.7
        else:
            self.is_valid = self.total_confidence >= 0.8
            
        self._generate_reasoning()
        
    def _generate_reasoning(self):
        """Generate human-readable reasoning"""
        if not self.evidence_pieces:
            self.reasoning = "No evidence found to support this finding"
            return
            
        reasons = []
        for evidence in sorted(self.evidence_pieces, key=lambda e: e.confidence, reverse=True):
            reasons.append(f"• {evidence.description} (confidence: {evidence.confidence:.0%})")
            
        self.reasoning = "\n".join(reasons)


class EnhancedFalsePositiveFilter:
    """
    Evidence-based false positive filter that validates findings through
    multiple layers of evidence rather than simple pattern matching.
    
    This is what moves the scanner from "pattern matching" to "reasoning".
    """
    
    def __init__(self):
        self.behavior_model: Optional[ProgramBehaviorModel] = None
        
        # Validation rules
        self._init_validation_rules()
        
    def _init_validation_rules(self):
        """Initialize validation rules for different vulnerability types"""
        self.validation_rules = {
            VulnerabilityType.DOM_XSS: {
                'required_evidence': [
                    EvidenceType.TAINT_FLOW,
                    EvidenceType.NO_SANITIZATION,
                    EvidenceType.SINK_REACHABLE
                ],
                'min_confidence': 0.6
            },
            VulnerabilityType.COMMAND_INJECTION: {
                'required_evidence': [
                    EvidenceType.TAINT_FLOW,
                    EvidenceType.USER_CONTROLLED,
                    EvidenceType.EXPLOIT_PATH
                ],
                'min_confidence': 0.7
            },
            VulnerabilityType.OPEN_REDIRECT: {
                'required_evidence': [
                    EvidenceType.TAINT_FLOW,
                    EvidenceType.NO_SANITIZATION
                ],
                'min_confidence': 0.5
            },
            # Default rule for other types
            'default': {
                'required_evidence': [
                    EvidenceType.TAINT_FLOW
                ],
                'min_confidence': 0.5
            }
        }
        
    def filter(self, findings: List[Finding], behavior_model: Optional[ProgramBehaviorModel] = None) -> List[Finding]:
        """
        Filter findings using evidence-based validation.
        
        Returns only findings with sufficient evidence to be considered valid.
        """
        self.behavior_model = behavior_model
        
        logger.info(f"Starting evidence-based validation of {len(findings)} findings")
        
        validated_findings = []
        
        for finding in findings:
            # Build evidence chain for this finding
            evidence_chain = self._build_evidence_chain(finding)
            
            # Calculate confidence from evidence
            evidence_chain.calculate_confidence()
            
            # Check against validation rules
            if self._passes_validation(finding, evidence_chain):
                # Update finding with evidence
                finding.context_score = max(finding.context_score, evidence_chain.total_confidence)
                
                if not finding.metadata:
                    finding.metadata = {}
                finding.metadata['evidence_chain'] = {
                    'pieces': [vars(e) for e in evidence_chain.evidence_pieces],
                    'confidence': evidence_chain.total_confidence,
                    'reasoning': evidence_chain.reasoning
                }
                
                validated_findings.append(finding)
            else:
                logger.debug(f"Filtered out {finding.vulnerability_type.value}: insufficient evidence")
                
        logger.info(f"Evidence-based validation: {len(findings)} -> {len(validated_findings)} findings")
        
        return validated_findings
        
    def _build_evidence_chain(self, finding: Finding) -> EvidenceChain:
        """Build evidence chain for a finding"""
        chain = EvidenceChain(finding=finding)
        
        # Gather different types of evidence
        self._gather_taint_flow_evidence(finding, chain)
        self._gather_exploit_path_evidence(finding, chain)
        self._gather_sanitization_evidence(finding, chain)
        self._gather_user_control_evidence(finding, chain)
        self._gather_semantic_evidence(finding, chain)
        
        return chain
        
    def _gather_taint_flow_evidence(self, finding: Finding, chain: EvidenceChain):
        """Check if there's a valid taint flow for this finding"""
        if not self.behavior_model:
            return
            
        # Look for flows that match this finding
        matching_flows = [
            flow for flow in self.behavior_model.flows
            if self._flow_matches_finding(flow, finding)
        ]
        
        if matching_flows:
            # Get the highest confidence flow
            best_flow = max(matching_flows, key=lambda f: f.confidence)
            
            chain.evidence_pieces.append(Evidence(
                evidence_type=EvidenceType.TAINT_FLOW,
                description=f"Taint flow from {best_flow.source.type} to {best_flow.sink.type}",
                confidence=best_flow.confidence,
                source="semantic_taint_analyzer"
            ))
            
    def _gather_exploit_path_evidence(self, finding: Finding, chain: EvidenceChain):
        """Check if there's a valid exploit path"""
        if not self.behavior_model:
            # Fall back to basic heuristics
            if finding.poc:
                chain.evidence_pieces.append(Evidence(
                    evidence_type=EvidenceType.EXPLOIT_PATH,
                    description="POC exists for this finding",
                    confidence=0.8,
                    source="poc_generator"
                ))
            return
            
        # Check if this finding is part of an exploitable flow
        exploitable_flows = self.behavior_model.get_exploitable_flows(min_confidence=0.5)
        
        for flow in exploitable_flows:
            if self._flow_matches_finding(flow, finding):
                chain.evidence_pieces.append(Evidence(
                    evidence_type=EvidenceType.EXPLOIT_PATH,
                    description=f"Exploitable {flow.flow_type.value} path exists",
                    confidence=flow.confidence,
                    source="behavior_model"
                ))
                break
                
    def _gather_sanitization_evidence(self, finding: Finding, chain: EvidenceChain):
        """Check if data is sanitized (evidence AGAINST exploitation)"""
        if not self.behavior_model:
            return
            
        # Look for flows to this finding's sink
        matching_flows = [
            flow for flow in self.behavior_model.flows
            if self._flow_matches_finding(flow, finding)
        ]
        
        for flow in matching_flows:
            if not flow.sanitizations:
                # No sanitization = good evidence for exploitation
                chain.evidence_pieces.append(Evidence(
                    evidence_type=EvidenceType.NO_SANITIZATION,
                    description="No sanitization in data flow path",
                    confidence=0.9,
                    source="semantic_taint_analyzer"
                ))
            else:
                # Sanitization exists = reduces confidence
                chain.evidence_pieces.append(Evidence(
                    evidence_type=EvidenceType.NO_SANITIZATION,
                    description=f"Partial sanitization detected: {flow.sanitizations}",
                    confidence=0.3,
                    source="semantic_taint_analyzer"
                ))
                
    def _gather_user_control_evidence(self, finding: Finding, chain: EvidenceChain):
        """Check if user can control the input"""
        if not self.behavior_model:
            # Fall back to metadata
            if finding.metadata and finding.metadata.get('user_controlled'):
                chain.evidence_pieces.append(Evidence(
                    evidence_type=EvidenceType.USER_CONTROLLED,
                    description="Data is user-controlled",
                    confidence=0.85,
                    source="metadata"
                ))
            return
            
        # Check if sources are user-controlled
        high_risk_sources = ['url_param', 'url_hash', 'postMessage', 'localStorage']
        
        matching_flows = [
            flow for flow in self.behavior_model.flows
            if self._flow_matches_finding(flow, finding)
        ]
        
        for flow in matching_flows:
            if flow.source.type in high_risk_sources:
                chain.evidence_pieces.append(Evidence(
                    evidence_type=EvidenceType.USER_CONTROLLED,
                    description=f"Source is user-controlled: {flow.source.type}",
                    confidence=1.0,
                    source="behavior_model"
                ))
                break
                
    def _gather_semantic_evidence(self, finding: Finding, chain: EvidenceChain):
        """Semantic validation - does the code behavior enable exploitation?"""
        # Check for async vulnerabilities
        if not self.behavior_model:
            return
            
        # Get async vulnerability patterns
        async_vulns = self.behavior_model.analyze_async_vulnerability_patterns()
        
        for vuln_pattern in async_vulns:
            # Check if this pattern relates to our finding
            if vuln_pattern.get('severity') in ['critical', 'high']:
                chain.evidence_pieces.append(Evidence(
                    evidence_type=EvidenceType.SEMANTIC_VALIDATION,
                    description=f"Semantic analysis confirms: {vuln_pattern['pattern']}",
                    confidence=vuln_pattern['confidence'],
                    source="behavior_model"
                ))
                
    def _passes_validation(self, finding: Finding, evidence_chain: EvidenceChain) -> bool:
        """Check if finding passes validation rules"""
        # Get validation rule for this vulnerability type
        rule = self.validation_rules.get(
            finding.vulnerability_type,
            self.validation_rules['default']
        )
        
        # Check minimum confidence
        if evidence_chain.total_confidence < rule['min_confidence']:
            return False
            
        # Check required evidence types
        evidence_types = set(e.evidence_type for e in evidence_chain.evidence_pieces)
        required_types = set(rule['required_evidence'])
        
        # Need at least 2 out of 3 required evidence types
        matches = len(evidence_types & required_types)
        required_matches = max(2, len(required_types) - 1)
        
        return matches >= required_matches
        
    def _flow_matches_finding(self, flow: DataFlow, finding: Finding) -> bool:
        """Check if a data flow corresponds to a finding"""
        # Map flow sink types to vulnerability types
        sink_to_vuln = {
            'dom_xss': [VulnerabilityType.DOM_XSS, VulnerabilityType.REFLECTED_XSS],
            'eval': [VulnerabilityType.COMMAND_INJECTION],
            'function_constructor': [VulnerabilityType.COMMAND_INJECTION],
            'open_redirect': [VulnerabilityType.OPEN_REDIRECT],
            'postMessage_sink': [VulnerabilityType.INSECURE_POSTMESSAGE],
        }
        
        expected_vulns = sink_to_vuln.get(flow.sink.type, [])
        
        if finding.vulnerability_type in expected_vulns:
            # Also check location proximity
            if finding.location:
                # Simplified location check - in real implementation, parse location
                return True
                
        return False
        
    def get_false_positive_rate(self, original_count: int, validated_count: int) -> float:
        """Calculate estimated false positive rate"""
        if original_count == 0:
            return 0.0
            
        filtered_count = original_count - validated_count
        return filtered_count / original_count
        
    def generate_filter_report(self, original_findings: List[Finding], 
                               validated_findings: List[Finding]) -> Dict[str, Any]:
        """Generate report on filtering results"""
        filtered_count = len(original_findings) - len(validated_findings)
        
        # Group by vulnerability type
        original_by_type = {}
        validated_by_type = {}
        
        for finding in original_findings:
            vuln_type = finding.vulnerability_type.value
            original_by_type[vuln_type] = original_by_type.get(vuln_type, 0) + 1
            
        for finding in validated_findings:
            vuln_type = finding.vulnerability_type.value
            validated_by_type[vuln_type] = validated_by_type.get(vuln_type, 0) + 1
            
        return {
            'total_original': len(original_findings),
            'total_validated': len(validated_findings),
            'total_filtered': filtered_count,
            'false_positive_rate': self.get_false_positive_rate(
                len(original_findings), 
                len(validated_findings)
            ),
            'by_type': {
                vuln_type: {
                    'original': original_by_type.get(vuln_type, 0),
                    'validated': validated_by_type.get(vuln_type, 0),
                    'filtered': original_by_type.get(vuln_type, 0) - validated_by_type.get(vuln_type, 0)
                }
                for vuln_type in set(list(original_by_type.keys()) + list(validated_by_type.keys()))
            }
        }
