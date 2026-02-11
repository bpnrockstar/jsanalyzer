"""
Context Scorer - Combines all semantic signals into final confidence scores
Makes scanner think like: "High confidence this is real XSS because: business context + intent + dataflow"
"""

import logging
import math
from typing import Dict, List, Set, Optional, Tuple, Any
from dataclasses import dataclass
from enum import Enum
from jsanalyzer.analysis.intent_classifier import FunctionIntent
from jsanalyzer.analysis.variable_semantics import VariableSemantic
from jsanalyzer.analysis.business_logic_reasoner import BusinessLogicFinding, VulnerabilityClass

logger = logging.getLogger(__name__)

class ConfidenceLevel(Enum):
    VERY_HIGH = "very_high"    # 0.9-1.0
    HIGH = "high"              # 0.7-0.89
    MEDIUM = "medium"          # 0.5-0.69
    LOW = "low"                # 0.3-0.49
    VERY_LOW = "very_low"      # 0.0-0.29

@dataclass
class ContextualScore:
    finding_id: str
    vulnerability_type: str
    base_confidence: float
    semantic_confidence: float
    business_confidence: float
    dataflow_confidence: float
    final_confidence: float
    confidence_level: ConfidenceLevel
    confidence_factors: Dict[str, float]
    reasoning: List[str]
    
class ContextScorer:
    """
    Calculates sophisticated confidence scores using all semantic context.
    
    Scoring Components (weighted):
    1. Pattern Match Score (20%): Traditional regex/pattern detection
    2. Semantic Context Score (25%): Variable semantics + function intent
    3. Business Logic Score (30%): Business security reasoning
    4. Dataflow Score (25%): Taint analysis + call graph evidence
    
    Confidence Calibration:
    - Multiple independent signals boost confidence
    - Contradictory signals reduce confidence  
    - Business-critical contexts amplify severity
    - Known false positive patterns reduce confidence
    """
    
    def __init__(self):
        self._load_confidence_models()
        
    def _load_confidence_models(self):
        """Load confidence calculation models"""
        
        # Vulnerability type confidence weights
        self.vuln_weights = {
            'injection': {
                'pattern_weight': 0.15,      # Less reliance on patterns
                'semantic_weight': 0.30,     # High semantic importance
                'business_weight': 0.35,     # Business context critical
                'dataflow_weight': 0.20      # Dataflow evidence important
            },
            'authorization': {
                'pattern_weight': 0.10,      # Minimal pattern reliance
                'semantic_weight': 0.25,     # Semantic signals matter
                'business_weight': 0.50,     # Business logic is key
                'dataflow_weight': 0.15      # Less dataflow dependent
            },
            'xss': {
                'pattern_weight': 0.20,      # Some pattern relevance
                'semantic_weight': 0.25,     # Variable semantics help
                'business_weight': 0.25,     # Context matters
                'dataflow_weight': 0.30      # Dataflow critical
            },
            'csrf': {
                'pattern_weight': 0.25,      # Pattern detection important
                'semantic_weight': 0.20,     # Some semantic relevance  
                'business_weight': 0.35,     # Business impact key
                'dataflow_weight': 0.20      # Moderate dataflow importance
            },
            'default': {
                'pattern_weight': 0.20,
                'semantic_weight': 0.25,
                'business_weight': 0.30,
                'dataflow_weight': 0.25
            }
        }
        
        # Business context multipliers
        self.business_multipliers = {
            'payment': 1.3,      # Financial operations get boost
            'admin': 1.2,        # Admin functions critical  
            'auth': 1.2,         # Authentication critical
            'pii': 1.1,          # Personal data important
            'api': 1.1,          # External interfaces matter
            'generic': 1.0       # No boost for generic
        }
        
        # Semantic signal boosters
        self.semantic_boosters = {
            'payment_amount': 1.4,     # Payment vars critical
            'privilege_flag': 1.3,     # Privilege vars critical
            'session_token': 1.2,      # Auth tokens important
            'user_input': 1.2,         # User input significant
            'secret_data': 1.3,        # Secrets critical
            'pii_data': 1.1,           # PII important
            'redirect_url': 1.1,       # URLs matter for redirects
            'file_path': 1.1           # Paths matter for traversal
        }
        
        # Confidence penalty patterns (known false positives)
        self.fp_penalties = {
            'minified_variables': 0.7,    # Minified code less reliable
            'test_code': 0.5,             # Test code not production
            'comment_patterns': 0.3,      # Commented out code
            'library_code': 0.6,          # Third party libraries
            'config_values': 0.8,         # Configuration strings
            'debug_output': 0.4           # Debug/logging code
        }
        
    def score_finding(self, finding_data: Dict, semantic_context: Dict, 
                     business_context: Dict, dataflow_context: Dict) -> ContextualScore:
        """
        Calculate sophisticated confidence score for a security finding
        
        Args:
            finding_data: {
                'id': str,
                'vulnerability_type': str,
                'base_confidence': float,
                'description': str,
                'location': Dict,
                'pattern_evidence': Dict
            }
            semantic_context: {
                'function_intent': FunctionIntent,
                'variable_semantics': List[VariableSemantic],
                'semantic_signals': Dict
            }
            business_context: {
                'business_findings': List[BusinessLogicFinding],
                'business_impact': str,
                'exploitation_scenario': str
            }
            dataflow_context: {
                'taint_flows': List[Dict],
                'call_graph': Dict,
                'interprocedural_evidence': Dict
            }
        """
        
        vuln_type = finding_data['vulnerability_type']
        base_confidence = finding_data['base_confidence']
        
        # Get weights for vulnerability type
        weights = self.vuln_weights.get(vuln_type, self.vuln_weights['default'])
        
        # Calculate component scores
        pattern_score = self._calculate_pattern_score(finding_data)
        semantic_score = self._calculate_semantic_score(semantic_context, vuln_type)
        business_score = self._calculate_business_score(business_context, vuln_type)
        dataflow_score = self._calculate_dataflow_score(dataflow_context, vuln_type)
        
        # Apply false positive penalties
        fp_penalty = self._calculate_fp_penalty(finding_data, semantic_context)
        
        # Weighted combination
        weighted_score = (
            pattern_score * weights['pattern_weight'] +
            semantic_score * weights['semantic_weight'] + 
            business_score * weights['business_weight'] +
            dataflow_score * weights['dataflow_weight']
        )
        
        # Apply business context multiplier
        function_intent = semantic_context.get('function_intent')
        business_multiplier = 1.0
        if function_intent:
            business_multiplier = self.business_multipliers.get(
                function_intent.primary_intent, 1.0
            )
        
        # Final confidence with penalties and multipliers
        final_confidence = weighted_score * business_multiplier * fp_penalty
        final_confidence = min(max(final_confidence, 0.0), 1.0)  # Clamp to [0,1]
        
        # Determine confidence level
        confidence_level = self._get_confidence_level(final_confidence)
        
        # Build reasoning explanation
        reasoning = self._build_reasoning(
            pattern_score, semantic_score, business_score, dataflow_score,
            business_multiplier, fp_penalty, weights, semantic_context, business_context
        )
        
        return ContextualScore(
            finding_id=finding_data['id'],
            vulnerability_type=vuln_type,
            base_confidence=base_confidence,
            semantic_confidence=semantic_score,
            business_confidence=business_score,
            dataflow_confidence=dataflow_score,
            final_confidence=final_confidence,
            confidence_level=confidence_level,
            confidence_factors={
                'pattern_score': pattern_score,
                'semantic_score': semantic_score,
                'business_score': business_score,
                'dataflow_score': dataflow_score,
                'business_multiplier': business_multiplier,
                'fp_penalty': fp_penalty,
                'weights': weights
            },
            reasoning=reasoning
        )
    
    def _calculate_pattern_score(self, finding_data: Dict) -> float:
        """Calculate confidence from traditional pattern matching"""
        base_confidence = finding_data.get('base_confidence', 0.5)
        pattern_evidence = finding_data.get('pattern_evidence', {})
        
        # Boost for multiple pattern matches
        pattern_count = pattern_evidence.get('pattern_count', 1) 
        pattern_boost = min(1.0 + (pattern_count - 1) * 0.1, 1.3)
        
        # Exact vs partial matches
        exact_matches = pattern_evidence.get('exact_matches', 0)
        partial_matches = pattern_evidence.get('partial_matches', 0)
        
        match_quality = 1.0
        if exact_matches > 0:
            match_quality = 1.2
        elif partial_matches > exact_matches:
            match_quality = 0.8
            
        return min(base_confidence * pattern_boost * match_quality, 1.0)
    
    def _calculate_semantic_score(self, semantic_context: Dict, vuln_type: str) -> float:
        """Calculate confidence from semantic understanding"""
        score = 0.5  # Base semantic score
        
        function_intent = semantic_context.get('function_intent')
        variable_semantics = semantic_context.get('variable_semantics', [])
        
        # Function intent relevance
        if function_intent:
            # Higher confidence for vulnerabilities in relevant business contexts
            intent_relevance = {
                'injection': ['api', 'validation', 'ui'],
                'authorization': ['auth', 'admin', 'payment'],
                'xss': ['ui', 'analytics', 'validation'],
                'csrf': ['payment', 'admin', 'auth']
            }
            
            relevant_intents = intent_relevance.get(vuln_type, [])
            if function_intent.primary_intent in relevant_intents:
                score += 0.2 * function_intent.confidence
        
        # Variable semantic relevance
        semantic_boost = 0.0
        for var_semantic in variable_semantics:
            if var_semantic.confidence > 0.7:  # High confidence semantics only
                booster = self.semantic_boosters.get(var_semantic.semantic_label, 1.0)
                if booster > 1.0:  # Only apply positive boosters
                    semantic_boost += (booster - 1.0) * var_semantic.confidence
        
        score += min(semantic_boost, 0.3)  # Cap semantic boost
        
        return min(score, 1.0)
    
    def _calculate_business_score(self, business_context: Dict, vuln_type: str) -> float:
        """Calculate confidence from business logic reasoning"""
        business_findings = business_context.get('business_findings', [])
        
        if not business_findings:
            return 0.4  # Moderate score without business context
        
        # Higher score for matching business logic vulnerabilities
        score = 0.4
        
        for finding in business_findings:
            # Map business logic findings to vulnerability types
            business_vuln_map = {
                VulnerabilityClass.AUTHORIZATION_BYPASS: 'authorization',
                VulnerabilityClass.PAYMENT_MANIPULATION: 'injection',
                VulnerabilityClass.PRIVILEGE_ESCALATION: 'authorization',
                VulnerabilityClass.DATA_EXPOSURE: 'xss',
                VulnerabilityClass.INJECTION_ATTACK: 'injection',
                VulnerabilityClass.UNSAFE_REDIRECT: 'injection',
                VulnerabilityClass.SENSITIVE_DATA_LEAK: 'xss'
            }
            
            if business_vuln_map.get(finding.vulnerability_class) == vuln_type:
                # Direct business logic confirmation
                score += 0.3 * finding.confidence
                
                # Severity boost
                severity_boost = {
                    'critical': 0.2,
                    'high': 0.1,
                    'medium': 0.05
                }.get(finding.severity, 0.0)
                
                score += severity_boost
        
        return min(score, 1.0)
    
    def _calculate_dataflow_score(self, dataflow_context: Dict, vuln_type: str) -> float:
        """Calculate confidence from dataflow analysis"""
        taint_flows = dataflow_context.get('taint_flows', [])
        call_graph = dataflow_context.get('call_graph', {})
        
        if not taint_flows:
            return 0.3  # Low score without dataflow evidence
        
        score = 0.3
        
        for flow in taint_flows:
            # Complete source-to-sink flows boost confidence
            if flow.get('complete_flow', False):
                score += 0.3
                
            # Cross-function flows indicate real dataflow
            if flow.get('cross_function', False):
                score += 0.1
                
            # Sanitization breaks confidence
            if flow.get('sanitized', False):
                score -= 0.2
                
            # Source/sink type relevance
            source_type = flow.get('source_type', '')
            sink_type = flow.get('sink_type', '')
            
            flow_relevance = {
                'injection': [('user_input', 'dangerous_sink')],
                'xss': [('user_input', 'dom_sink')],
                'authorization': [('privilege_var', 'access_control')]
            }
            
            relevant_flows = flow_relevance.get(vuln_type, [])
            for rel_source, rel_sink in relevant_flows:
                if rel_source in source_type and rel_sink in sink_type:
                    score += 0.2
        
        return min(score, 1.0)
    
    def _calculate_fp_penalty(self, finding_data: Dict, semantic_context: Dict) -> float:
        """Calculate false positive penalty"""
        penalty = 1.0  # No penalty by default
        
        # Check for false positive indicators
        location = finding_data.get('location', {})
        file_path = location.get('file_path', '')
        code_line = location.get('code_line', '')
        
        # Test code detection
        if any(test_indicator in file_path.lower() 
               for test_indicator in ['test', 'spec', 'mock', '__test__']):
            penalty *= self.fp_penalties['test_code']
        
        # Library/vendor code
        if any(lib_indicator in file_path.lower() 
               for lib_indicator in ['node_modules', 'vendor', 'lib/', 'libs/']):
            penalty *= self.fp_penalties['library_code']
        
        # Commented code
        if code_line.strip().startswith('//') or '/*' in code_line:
            penalty *= self.fp_penalties['comment_patterns']
        
        # Minified code indicators
        variable_semantics = semantic_context.get('variable_semantics', [])
        minified_count = sum(1 for vs in variable_semantics if vs.evidence.get('is_minified', False))
        if minified_count > 2:  # Multiple minified variables
            penalty *= self.fp_penalties['minified_variables']
        
        # Debug/logging patterns
        if any(debug_pattern in code_line.lower() 
               for debug_pattern in ['console.log', 'debug', 'trace', 'logger']):
            penalty *= self.fp_penalties['debug_output']
        
        return penalty
    
    def _get_confidence_level(self, confidence: float) -> ConfidenceLevel:
        """Convert numerical confidence to categorical level"""
        if confidence >= 0.9:
            return ConfidenceLevel.VERY_HIGH
        elif confidence >= 0.7:
            return ConfidenceLevel.HIGH
        elif confidence >= 0.5:
            return ConfidenceLevel.MEDIUM
        elif confidence >= 0.3:
            return ConfidenceLevel.LOW
        else:
            return ConfidenceLevel.VERY_LOW
    
    def _build_reasoning(self, pattern_score: float, semantic_score: float, 
                        business_score: float, dataflow_score: float,
                        business_multiplier: float, fp_penalty: float,
                        weights: Dict, semantic_context: Dict, business_context: Dict) -> List[str]:
        """Build human-readable confidence reasoning"""
        reasoning = []
        
        # Component scores
        if pattern_score > 0.7:
            reasoning.append(f"Strong pattern match evidence (score: {pattern_score:.2f})")
        elif pattern_score > 0.5:
            reasoning.append(f"Moderate pattern match evidence (score: {pattern_score:.2f})")
        
        if semantic_score > 0.7:
            reasoning.append(f"High semantic relevance (score: {semantic_score:.2f})")
            function_intent = semantic_context.get('function_intent')
            if function_intent:
                reasoning.append(f"Function intent: {function_intent.primary_intent} (confidence: {function_intent.confidence:.2f})")
        
        if business_score > 0.7:
            reasoning.append(f"Strong business logic evidence (score: {business_score:.2f})")
            business_findings = business_context.get('business_findings', [])
            if business_findings:
                reasoning.append(f"Business logic vulnerabilities found: {len(business_findings)}")
        
        if dataflow_score > 0.7:
            reasoning.append(f"Strong dataflow evidence (score: {dataflow_score:.2f})")
        
        # Business context
        if business_multiplier > 1.0:
            reasoning.append(f"Critical business context amplifies confidence (multiplier: {business_multiplier:.2f})")
        
        # False positive signals
        if fp_penalty < 0.9:
            reasoning.append(f"Confidence reduced by false positive indicators (penalty: {fp_penalty:.2f})")
        
        if not reasoning:
            reasoning.append("Moderate confidence from combined weak signals")
        
        return reasoning
    
    def batch_score_findings(self, findings: List[Dict]) -> List[ContextualScore]:
        """Score multiple findings efficiently"""
        scores = []
        
        for finding in findings:
            try:
                score = self.score_finding(
                    finding.get('finding_data', {}),
                    finding.get('semantic_context', {}),
                    finding.get('business_context', {}),
                    finding.get('dataflow_context', {})
                )
                scores.append(score)
            except Exception as e:
                logger.error(f"Error scoring finding {finding.get('id', 'unknown')}: {e}")
                # Add default low confidence score
                scores.append(ContextualScore(
                    finding_id=finding.get('id', 'unknown'),
                    vulnerability_type=finding.get('vulnerability_type', 'unknown'),
                    base_confidence=0.1,
                    semantic_confidence=0.1,
                    business_confidence=0.1,
                    dataflow_confidence=0.1,
                    final_confidence=0.1,
                    confidence_level=ConfidenceLevel.VERY_LOW,
                    confidence_factors={},
                    reasoning=["Error in confidence calculation"]
                ))
        
        return scores