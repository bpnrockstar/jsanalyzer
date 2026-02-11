"""
Uncertainty Quantification - Quantifies and explains confidence in findings

Provides:
- Bayesian confidence scoring
- Epistemic vs aleatoric uncertainty
- Confidence calibration
- "I don't know" detection
"""

from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import math


class UncertaintyType(Enum):
    """Types of uncertainty in security analysis"""
    EPISTEMIC = "epistemic"  # Uncertainty due to lack of knowledge
    ALEATORIC = "aleatoric"  # Uncertainty due to inherent randomness
    MODEL = "model"  # Uncertainty in our detection model
    DATA = "data"  # Uncertainty due to incomplete data


@dataclass
class UncertaintyScore:
    """Quantified uncertainty breakdown"""
    overall_confidence: float  # 0.0-1.0
    uncertainty_level: float  # 0.0-1.0 (inverse of confidence)
    epistemic_uncertainty: float  # Reducible with more knowledge
    aleatoric_uncertainty: float  # Irreducible uncertainty
    uncertainty_sources: List[str]  # What causes uncertainty
    confidence_interval: Tuple[float, float]  # Lower and upper bounds
    should_flag_uncertain: bool  # Should we say "low confidence"?


class UncertaintyQuantifier:
    """Quantifies uncertainty in security findings"""
    
    def __init__(self):
        # Confidence thresholds
        self.high_confidence_threshold = 0.8
        self.medium_confidence_threshold = 0.5
        self.low_confidence_threshold = 0.3
        
        # Uncertainty factors and their weights
        self.uncertainty_factors = self._init_uncertainty_factors()
    
    def quantify(
        self,
        finding_data: Dict,
        code_context: Optional[Dict] = None
    ) -> UncertaintyScore:
        """
        Quantify uncertainty in a finding.
        
        Analyzes:
        - Static analysis confidence
        - Semantic analysis confidence
        - Code context completeness
        - Data flow confidence
        - Missing information
        
        Returns breakdown of uncertainty sources and calibrated confidence
        """
        # Calculate base confidence from scores
        base_confidence = self._calculate_base_confidence(finding_data)
        
        # Apply uncertainty adjustments
        epistemic = self._calculate_epistemic_uncertainty(finding_data, code_context)
        aleatoric = self._calculate_aleatoric_uncertainty(finding_data)
        
        # Adjust confidence based on uncertainty
        adjusted_confidence = self._adjust_for_uncertainty(
            base_confidence, epistemic, aleatoric
        )
        
        # Calculate confidence interval
        confidence_interval = self._calculate_confidence_interval(
            adjusted_confidence, epistemic, aleatoric
        )
        
        # Identify uncertainty sources
        uncertainty_sources = self._identify_uncertainty_sources(
            finding_data, code_context, epistemic, aleatoric
        )
        
        # Determine if we should flag as uncertain
        should_flag = adjusted_confidence < self.medium_confidence_threshold
        
        return UncertaintyScore(
            overall_confidence=adjusted_confidence,
            uncertainty_level=1.0 - adjusted_confidence,
            epistemic_uncertainty=epistemic,
            aleatoric_uncertainty=aleatoric,
            uncertainty_sources=uncertainty_sources,
            confidence_interval=confidence_interval,
            should_flag_uncertain=should_flag
        )
    
    def format_uncertainty(self, uncertainty: UncertaintyScore) -> str:
        """Format uncertainty as human-readable text"""
        lines = []
        
        # Overall confidence
        conf_pct = uncertainty.overall_confidence * 100
        if uncertainty.overall_confidence >= self.high_confidence_threshold:
            level = "High"
            emoji = "✅"
        elif uncertainty.overall_confidence >= self.medium_confidence_threshold:
            level = "Medium"
            emoji = "⚠️"
        else:
            level = "Low"
            emoji = "❌"
        
        lines.append(f"{emoji} **Confidence: {level} ({conf_pct:.0f}%)**")
        
        # Confidence interval
        lower, upper = uncertainty.confidence_interval
        lines.append(f"95% confidence interval: {lower:.0%} - {upper:.0%}")
        lines.append("")
        
        # Uncertainty breakdown
        if uncertainty.epistemic_uncertainty > 0.1:
            lines.append(f"📚 **Epistemic Uncertainty (Reducible): {uncertainty.epistemic_uncertainty:.0%}**")
            lines.append("This uncertainty could be reduced with more information:")
            sources = [s for s in uncertainty.uncertainty_sources if 'missing' in s.lower() or 'unknown' in s.lower()]
            for source in sources[:3]:
                lines.append(f"  • {source}")
            lines.append("")
        
        if uncertainty.aleatoric_uncertainty > 0.1:
            lines.append(f"🎲 **Aleatoric Uncertainty (Irreducible): {uncertainty.aleatoric_uncertainty:.0%}**")
            lines.append("This uncertainty is inherent to the analysis:")
            sources = [s for s in uncertainty.uncertainty_sources if s not in sources]
            for source in sources[:3]:
                lines.append(f"  • {source}")
            lines.append("")
        
        # Recommendation
        if uncertainty.should_flag_uncertain:
            lines.append("⚠️ **Recommendation:** Manual review recommended due to low confidence")
        
        return "\n".join(lines)
    
    def calibrate_confidence(
        self,
        predicted_confidence: float,
        ground_truth: Optional[bool] = None
    ) -> float:
        """
        Calibrate confidence score based on historical accuracy.
        
        Uses Platt scaling to adjust confidence scores to match
        actual precision rates.
        """
        # Apply calibration curve (sigmoid function)
        # In production, these would be learned from validation data
        calibrated = 1 / (1 + math.exp(-5 * (predicted_confidence - 0.5)))
        return calibrated
    
    def should_defer_to_human(self, uncertainty: UncertaintyScore) -> Tuple[bool, str]:
        """
        Determine if we should defer to human judgment.
        
        Returns (should_defer, reason)
        """
        # Very low confidence
        if uncertainty.overall_confidence < self.low_confidence_threshold:
            return True, "Confidence too low for automated decision"
        
        # High epistemic uncertainty
        if uncertainty.epistemic_uncertainty > 0.5:
            return True, "Too much missing information"
        
        # Wide confidence interval
        lower, upper = uncertainty.confidence_interval
        if upper - lower > 0.4:
            return True, "Confidence interval too wide"
        
        # Multiple high-impact uncertainty sources
        critical_sources = [
            s for s in uncertainty.uncertainty_sources
            if 'critical' in s.lower() or 'framework' in s.lower()
        ]
        if len(critical_sources) >= 3:
            return True, f"Too many critical uncertainties: {len(critical_sources)}"
        
        return False, ""
    
    def _calculate_base_confidence(self, finding_data: Dict) -> float:
        """Calculate base confidence from detection scores"""
        scores = []
        
        if 'ast_score' in finding_data and finding_data['ast_score']:
            scores.append(finding_data['ast_score'])
        
        if 'ai_score' in finding_data and finding_data['ai_score']:
            scores.append(finding_data['ai_score'])
        
        if 'context_score' in finding_data and finding_data['context_score']:
            scores.append(finding_data['context_score'])
        
        # If no scores, use pattern matching baseline
        if not scores:
            return 0.5  # Default medium confidence for pattern matches
        
        # Weighted average (AI score weighted higher)
        weights = [0.3, 0.5, 0.2] if len(scores) == 3 else [1.0 / len(scores)] * len(scores)
        return sum(s * w for s, w in zip(scores, weights))
    
    def _calculate_epistemic_uncertainty(
        self,
        finding_data: Dict,
        code_context: Optional[Dict]
    ) -> float:
        """Calculate uncertainty due to missing knowledge"""
        uncertainty = 0.0
        
        # Missing code context
        if not code_context:
            uncertainty += 0.3
        
        # No semantic analysis
        if 'semantic_flow' not in (finding_data.get('metadata') or {}):
            uncertainty += 0.2
        
        # Unknown framework
        if code_context and not code_context.get('framework'):
            uncertainty += 0.1
        
        # Missing sanitization info
        metadata = finding_data.get('metadata') or {}
        if not metadata.get('sanitizations'):
            uncertainty += 0.1
        
        # No data flow info
        if not metadata.get('flow_type'):
            uncertainty += 0.2
        
        # Cannot see runtime behavior
        if not finding_data.get('dynamic_analysis'):
            uncertainty += 0.1
        
        return min(uncertainty, 1.0)
    
    def _calculate_aleatoric_uncertainty(self, finding_data: Dict) -> float:
        """Calculate inherent uncertainty"""
        uncertainty = 0.0
        
        # Complex code patterns
        if finding_data.get('complexity_score', 0) > 0.7:
            uncertainty += 0.2
        
        # Minified/obfuscated code
        if finding_data.get('is_minified'):
            uncertainty += 0.3
        
        # Dynamic code generation
        metadata = finding_data.get('metadata') or {}
        if 'eval' in str(metadata).lower() or 'Function' in str(metadata):
            uncertainty += 0.2
        
        # Implicit behavior
        if metadata.get('implicit_flows'):
            uncertainty += 0.1
        
        return min(uncertainty, 1.0)
    
    def _adjust_for_uncertainty(
        self,
        base_confidence: float,
        epistemic: float,
        aleatoric: float
    ) -> float:
        """Adjust confidence based on uncertainty"""
        # Total uncertainty reduces confidence
        total_uncertainty = (epistemic + aleatoric) / 2
        
        # Apply penalty (uncertainty reduces confidence non-linearly)
        penalty = total_uncertainty * (1 + total_uncertainty)
        adjusted = base_confidence * (1 - penalty)
        
        return max(0.0, min(1.0, adjusted))
    
    def _calculate_confidence_interval(
        self,
        confidence: float,
        epistemic: float,
        aleatoric: float
    ) -> Tuple[float, float]:
        """Calculate 95% confidence interval"""
        # Uncertainty increases interval width
        total_uncertainty = epistemic + aleatoric
        margin = total_uncertainty * 0.5  # +/- margin
        
        lower = max(0.0, confidence - margin)
        upper = min(1.0, confidence + margin)
        
        return (lower, upper)
    
    def _identify_uncertainty_sources(
        self,
        finding_data: Dict,
        code_context: Optional[Dict],
        epistemic: float,
        aleatoric: float
    ) -> List[str]:
        """Identify what's causing uncertainty"""
        sources = []
        
        # Epistemic sources (missing knowledge)
        if not code_context:
            sources.append("Missing code context (no framework/environment info)")
        
        metadata = finding_data.get('metadata') or {}
        if not metadata.get('semantic_flow'):
            sources.append("No semantic data flow analysis performed")
        
        if not metadata.get('sanitizations'):
            sources.append("Unknown if sanitization exists elsewhere")
        
        if not finding_data.get('dynamic_analysis'):
            sources.append("Cannot observe runtime behavior (static analysis only)")
        
        if code_context and not code_context.get('framework'):
            sources.append("Unknown framework - unclear what protections exist")
        
        # Aleatoric sources (inherent)
        if finding_data.get('is_minified'):
            sources.append("Minified code - harder to analyze accurately")
        
        if finding_data.get('complexity_score', 0) > 0.7:
            sources.append("Complex code patterns - inherent analysis difficulty")
        
        if 'eval' in str(metadata).lower():
            sources.append("Dynamic code generation - unpredictable behavior")
        
        # External factors
        sources.append("Cannot analyze external library behavior")
        sources.append("Cannot see production configuration (CSP, WAF, etc.)")
        
        return sources
    
    def _init_uncertainty_factors(self) -> Dict[str, float]:
        """Initialize uncertainty factors and their weights"""
        return {
            'no_semantic_analysis': 0.3,
            'no_code_context': 0.2,
            'minified_code': 0.3,
            'dynamic_code_gen': 0.2,
            'unknown_framework': 0.15,
            'complex_patterns': 0.15,
            'no_sanitization_info': 0.1,
            'no_runtime_data': 0.1,
        }
