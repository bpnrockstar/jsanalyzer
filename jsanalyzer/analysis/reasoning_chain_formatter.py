"""
Reasoning Chain Formatter - Shows step-by-step reasoning process

Makes the scanner's logic visible and auditable:
- Chain-of-thought reasoning
- Evidence accumulation
- Decision trees
- Counterfactual analysis
"""

from typing import List, Dict, Optional, Any
from dataclasses import dataclass, field
from enum import Enum


class ReasoningStepType(Enum):
    """Types of reasoning steps"""
    OBSERVATION = "observation"  # What we see in the code
    INFERENCE = "inference"  # What we deduce from observations
    EVIDENCE = "evidence"  # Evidence for/against hypothesis
    HYPOTHESIS = "hypothesis"  # Vulnerability hypothesis
    VALIDATION = "validation"  # Testing the hypothesis
    CONCLUSION = "conclusion"  # Final determination
    COUNTERFACTUAL = "counterfactual"  # "What if X was different?"


@dataclass
class ReasoningStep:
    """Single step in reasoning chain"""
    step_type: ReasoningStepType
    description: str
    supporting_facts: List[str] = field(default_factory=list)
    confidence: float = 1.0  # Confidence in this step
    parent_step: Optional[int] = None  # Index of parent step
    child_steps: List[int] = field(default_factory=list)


@dataclass
class ReasoningChain:
    """Complete chain of reasoning for a finding"""
    steps: List[ReasoningStep]
    final_conclusion: str
    confidence_trace: List[float]  # How confidence evolved
    alternative_hypotheses: List[str]  # Other possibilities considered
    decision_points: List[Dict]  # Key decision points


class ReasoningChainFormatter:
    """Formats reasoning chain as Claude-style step-by-step explanation"""
    
    def __init__(self):
        self.step_emojis = {
            ReasoningStepType.OBSERVATION: "👁️",
            ReasoningStepType.INFERENCE: "🧠",
            ReasoningStepType.EVIDENCE: "📊",
            ReasoningStepType.HYPOTHESIS: "💡",
            ReasoningStepType.VALIDATION: "✓",
            ReasoningStepType.CONCLUSION: "⚡",
            ReasoningStepType.COUNTERFACTUAL: "🤔",
        }
    
    def build_reasoning_chain(
        self,
        finding_data: Dict,
        semantic_analysis: Optional[Dict] = None
    ) -> ReasoningChain:
        """
        Build complete reasoning chain for a finding.
        
        Traces the logical steps from initial observation
        to final vulnerability determination.
        """
        steps = []
        confidence_trace = []
        alternatives = []
        decisions = []
        
        # Step 1: Initial observation
        observation = self._create_observation_step(finding_data)
        steps.append(observation)
        confidence_trace.append(observation.confidence)
        
        # Step 2: Hypothesis generation
        hypotheses = self._generate_hypotheses(finding_data, semantic_analysis)
        for i, hypothesis in enumerate(hypotheses):
            step_idx = len(steps)
            steps.append(hypothesis)
            confidence_trace.append(hypothesis.confidence)
            if i > 0:  # Track alternatives
                alternatives.append(hypothesis.description)
        
        # Step 3: Evidence collection
        evidence_steps = self._collect_evidence(finding_data, semantic_analysis)
        for evidence in evidence_steps:
            evidence.parent_step = 1  # Link to primary hypothesis
            steps.append(evidence)
            confidence_trace.append(evidence.confidence)
        
        # Step 4: Validation
        validation_step = self._validate_hypothesis(finding_data, evidence_steps)
        validation_step.parent_step = 1
        steps.append(validation_step)
        confidence_trace.append(validation_step.confidence)
        
        # Step 5: Counterfactual analysis
        counterfactuals = self._analyze_counterfactuals(finding_data)
        for cf in counterfactuals:
            steps.append(cf)
            confidence_trace.append(cf.confidence)
            decisions.append({
                'question': cf.description,
                'answer': cf.supporting_facts[0] if cf.supporting_facts else "No"
            })
        
        # Step 6: Final conclusion
        conclusion = self._draw_conclusion(
            finding_data, evidence_steps, validation_step, counterfactuals
        )
        steps.append(conclusion)
        confidence_trace.append(conclusion.confidence)
        
        return ReasoningChain(
            steps=steps,
            final_conclusion=conclusion.description,
            confidence_trace=confidence_trace,
            alternative_hypotheses=alternatives,
            decision_points=decisions
        )
    
    def format_chain(self, chain: ReasoningChain) -> str:
        """Format reasoning chain as readable text"""
        lines = []
        
        lines.append("# 🧠 Reasoning Chain")
        lines.append("")
        lines.append("Here's my step-by-step analysis:")
        lines.append("")
        
        # Format each step
        for i, step in enumerate(chain.steps, 1):
            emoji = self.step_emojis.get(step.step_type, "•")
            step_name = step.step_type.value.replace('_', ' ').title()
            
            lines.append(f"## {emoji} Step {i}: {step_name}")
            lines.append(step.description)
            
            if step.supporting_facts:
                lines.append("")
                lines.append("**Supporting facts:**")
                for fact in step.supporting_facts:
                    lines.append(f"  - {fact}")
            
            if step.confidence < 1.0:
                lines.append(f"  *(Confidence: {step.confidence:.0%})*")
            
            lines.append("")
        
        # Show confidence evolution
        if len(chain.confidence_trace) > 1:
            lines.append("## 📈 Confidence Evolution")
            lines.append(self._format_confidence_evolution(chain.confidence_trace))
            lines.append("")
        
        # Show alternatives considered
        if chain.alternative_hypotheses:
            lines.append("## 🔄 Alternative Hypotheses Considered")
            for alt in chain.alternative_hypotheses:
                lines.append(f"  - ❌ {alt}")
            lines.append("")
        
        # Show decision points
        if chain.decision_points:
            lines.append("## 🎯 Key Decisions")
            for decision in chain.decision_points:
                q = decision['question']
                a = decision['answer']
                lines.append(f"  - **{q}** → {a}")
            lines.append("")
        
        # Final conclusion
        lines.append("## ⚡ Final Conclusion")
        lines.append(chain.final_conclusion)
        
        return "\n".join(lines)
    
    def format_compact(self, chain: ReasoningChain) -> str:
        """Format as compact single paragraph"""
        parts = []
        
        for step in chain.steps:
            if step.step_type in [ReasoningStepType.OBSERVATION, ReasoningStepType.INFERENCE, ReasoningStepType.CONCLUSION]:
                parts.append(step.description)
        
        return " ".join(parts)
    
    def _create_observation_step(self, finding_data: Dict) -> ReasoningStep:
        """Create initial observation step"""
        code_snippet = finding_data.get('code_snippet', '')
        vuln_type = finding_data.get('vulnerability_type', 'vulnerability')
        
        description = (
            f"I observed a potential {vuln_type} pattern in the code. "
            f"The code contains: `{code_snippet[:100]}...`"
        )
        
        facts = [
            f"File: {finding_data.get('file_path', 'unknown')}",
            f"Line: {finding_data.get('line_start', '?')}",
            f"Pattern: {vuln_type}"
        ]
        
        return ReasoningStep(
            step_type=ReasoningStepType.OBSERVATION,
            description=description,
            supporting_facts=facts,
            confidence=1.0
        )
    
    def _generate_hypotheses(
        self,
        finding_data: Dict,
        semantic_analysis: Optional[Dict]
    ) -> List[ReasoningStep]:
        """Generate vulnerability hypotheses"""
        hypotheses = []
        
        # Primary hypothesis
        vuln_type = finding_data.get('vulnerability_type', 'vulnerability')
        primary = ReasoningStep(
            step_type=ReasoningStepType.HYPOTHESIS,
            description=f"**Hypothesis 1**: This is a real {vuln_type} vulnerability because user input flows to a dangerous sink without validation.",
            supporting_facts=[
                "Pattern matches known vulnerability signature",
                "Code structure indicates data flow from source to sink"
            ],
            confidence=0.7
        )
        hypotheses.append(primary)
        
       # Alternative hypothesis
        if semantic_analysis and semantic_analysis.get('has_sanitization'):
            alternative = ReasoningStep(
                step_type=ReasoningStepType.HYPOTHESIS,
                description=f"**Alternative**: This might be safe if the sanitization is sufficient.",
                supporting_facts=["Some sanitization detected in code"],
                confidence=0.3
            )
            hypotheses.append(alternative)
        
        return hypotheses
    
    def _collect_evidence(
        self,
        finding_data: Dict,
        semantic_analysis: Optional[Dict]
    ) -> List[ReasoningStep]:
        """Collect evidence for hypotheses"""
        evidence_steps = []
        
        # Evidence from semantic analysis
        if semantic_analysis:
            if semantic_analysis.get('data_flow'):
                evidence = ReasoningStep(
                    step_type=ReasoningStepType.EVIDENCE,
                    description="**Evidence FOR vulnerability**: Data flow analysis confirms user input reaches dangerous sink",
                    supporting_facts=[
                        f"Source: {semantic_analysis.get('source_type', 'user input')}",
                        f"Sink: {semantic_analysis.get('sink_type', 'dangerous function')}",
                        f"Flow type: {semantic_analysis.get('flow_type', 'direct')}"
                    ],
                    confidence=0.9
                )
                evidence_steps.append(evidence)
            
            if not semantic_analysis.get('sanitizations'):
                evidence = ReasoningStep(
                    step_type=ReasoningStepType.EVIDENCE,
                    description="**Evidence FOR vulnerability**: No sanitization found in data flow path",
                    supporting_facts=["Analyzed entire data flow", "No validation/encoding detected"],
                    confidence=0.8
                )
                evidence_steps.append(evidence)
            else:
                evidence = ReasoningStep(
                    step_type=ReasoningStepType.EVIDENCE,
                    description="**Evidence AGAINST vulnerability**: Some sanitization present",
                    supporting_facts=[f"Sanitization: {semantic_analysis.get('sanitizations')}"],
                    confidence=0.6
                )
                evidence_steps.append(evidence)
        
        # Evidence from pattern matching
        if finding_data.get('ast_score', 0) > 0.8:
            evidence = ReasoningStep(
                step_type=ReasoningStepType.EVIDENCE,
                description="**Evidence FOR vulnerability**: High AST analysis confidence",
                supporting_facts=[f"AST score: {finding_data.get('ast_score'):.0%}"],
                confidence=finding_data.get('ast_score', 0.5)
            )
            evidence_steps.append(evidence)
        
        return evidence_steps
    
    def _validate_hypothesis(
        self,
        finding_data: Dict,
        evidence_steps: List[ReasoningStep]
    ) -> ReasoningStep:
        """Validate hypothesis against evidence"""
        
        # Count evidence for vs against
        evidence_for = sum(1 for e in evidence_steps if 'FOR' in e.description)
        evidence_against = sum(1 for e in evidence_steps if 'AGAINST' in e.description)
        
        if evidence_for > evidence_against:
            validation = "The evidence strongly supports the vulnerability hypothesis."
            confidence = 0.8
        elif evidence_for == evidence_against:
            validation = "The evidence is mixed - manual review recommended."
            confidence = 0.5
        else:
            validation = "The evidence suggests this might be a false positive."
            confidence = 0.3
        
        return ReasoningStep(
            step_type=ReasoningStepType.VALIDATION,
            description=validation,
            supporting_facts=[
                f"Evidence for: {evidence_for} points",
                f"Evidence against: {evidence_against} points"
            ],
            confidence=confidence
        )
    
    def _analyze_counterfactuals(self, finding_data: Dict) -> List[ReasoningStep]:
        """Analyze 'what if' scenarios"""
        counterfactuals = []
        
        # What if there was sanitization?
        cf1 = ReasoningStep(
            step_type=ReasoningStepType.COUNTERFACTUAL,
            description="**What if sanitization was added?**",
            supporting_facts=["Then the vulnerability would be mitigated"],
            confidence=0.9
        )
        counterfactuals.append(cf1)
        
        # What if this is test code?
        metadata = finding_data.get('metadata') or {}
        if metadata.get('is_test'):
            cf2 = ReasoningStep(
                step_type=ReasoningStepType.COUNTERFACTUAL,
                description="**What if this is test code?**",
                supporting_facts=["Test code has lower security requirements", "May not need fixing"],
                confidence=0.7
            )
            counterfactuals.append(cf2)
        
        # What if framework provides protection?
        if metadata.get('framework'):
            cf3 = ReasoningStep(
                step_type=ReasoningStepType.COUNTERFACTUAL,
                description=f"**What if the {metadata['framework']} framework provides auto-protection?**",
                supporting_facts=["Framework might have built-in sanitization", "Need to verify framework version"],
                confidence=0.6
            )
            counterfactuals.append(cf3)
        
        return counterfactuals
    
    def _draw_conclusion(
        self,
        finding_data: Dict,
        evidence_steps: List[ReasoningStep],
        validation_step: ReasoningStep,
        counterfactuals: List[ReasoningStep]
    ) -> ReasoningStep:
        """Draw final conclusion"""
        
        vuln_type = finding_data.get('vulnerability_type', 'vulnerability')
        confidence = validation_step.confidence
        
        if confidence > 0.7:
            conclusion = (
                f"**CONCLUSION**: This is likely a real {vuln_type} vulnerability. "
                f"The evidence strongly supports this finding, and I recommend fixing it."
            )
        elif confidence > 0.4:
            conclusion = (
                f"**CONCLUSION**: This might be a {vuln_type} vulnerability. "
                f"The evidence is mixed, so I recommend manual review to confirm."
            )
        else:
            conclusion = (
                f"**CONCLUSION**: This is likely a false positive. "
                f"The evidence suggests the code may be safe, but verify the sanitization."
            )
        
        facts = [
            f"Final confidence: {confidence:.0%}",
            f"Evidence pieces: {len(evidence_steps)}",
            f"Counterfactuals considered: {len(counterfactuals)}"
        ]
        
        return ReasoningStep(
            step_type=ReasoningStepType.CONCLUSION,
            description=conclusion,
            supporting_facts=facts,
            confidence=confidence
        )
    
    def _format_confidence_evolution(self, trace: List[float]) -> str:
        """Format confidence evolution as ASCII chart"""
        if not trace:
            return "No confidence data"
        
        lines = []
        for i, conf in enumerate(trace, 1):
            bar_length = int(conf * 20)
            bar = "█" * bar_length + "░" * (20 - bar_length)
            lines.append(f"  Step {i}: {bar} {conf:.0%}")
        
        return "\n".join(lines)
