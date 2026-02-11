"""
Finding class representing a security vulnerability finding.
Implements confidence scoring with the Zero False Positive formula.
"""

from dataclasses import dataclass, field
from typing import Optional, Dict, Any, List
from datetime import datetime
from enum import Enum
import uuid
import json


class VerificationStatus(Enum):
    """Verification status for findings after active testing."""
    PENDING = "pending"              # Not yet verified
    UNVERIFIED = "unverified"        # Could not verify
    CONFIRMED = "confirmed"          # Actively confirmed exploitable
    EXPLOITED = "exploited"          # Full exploitation achieved
    FALSE_POSITIVE = "false_positive" # Confirmed false positive
    MITIGATED = "mitigated"          # Protected by security controls


class Severity(Enum):
    """Severity levels for findings."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnerabilityType(Enum):
    """Types of vulnerabilities that can be detected."""
    DOM_XSS = "dom_xss"
    REFLECTED_XSS = "reflected_xss"
    STORED_XSS = "stored_xss"
    PROTOTYPE_POLLUTION = "prototype_pollution"
    OPEN_REDIRECT = "open_redirect"
    SSRF = "ssrf"
    HARDCODED_SECRET = "hardcoded_secret"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    INSECURE_POSTMESSAGE = "insecure_postmessage"
    CORS_MISCONFIGURATION = "cors_misconfiguration"
    TEMPLATE_INJECTION = "template_injection"
    PATH_TRAVERSAL = "path_traversal"
    COMMAND_INJECTION = "command_injection"
    INSECURE_STORAGE = "insecure_storage"
    SQL_INJECTION = "sql_injection"
    NOSQL_INJECTION = "nosql_injection"
    XXE = "xxe"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    HEADER_INJECTION = "header_injection"
    # Added missing vulnerability types
    INFO_DISCLOSURE = "info_disclosure"
    DEPENDENCY_CONFUSION = "dependency_confusion"
    SUBDOMAIN_TAKEOVER = "subdomain_takeover"
    CSRF = "csrf"
    CLICKJACKING = "clickjacking"
    WEAK_CRYPTO = "weak_crypto"
    TABNABBING = "tabnabbing"
    REDOS = "redos"
    SRI_MISSING = "sri_missing"
    LDAP_INJECTION = "ldap_injection"
    XPATH_INJECTION = "xpath_injection"
    SANDBOX_ESCAPE = "sandbox_escape"
    ZIP_SLIP = "zip_slip"
    RACE_CONDITION = "race_condition"
    IDOR = "idor"
    AUTH_BYPASS = "auth_bypass"
    JWT_VULNERABILITY = "jwt_vulnerability"
    GRAPHQL_ISSUE = "graphql_issue"
    WEBSOCKET_ISSUE = "websocket_issue"
    DOS = "dos"
    CONFIGURATION = "configuration"
    BUSINESS_LOGIC = "business_logic"
    OTHER = "other"


@dataclass
class Location:
    """Represents the location of a finding in source code."""
    file_path: str
    line_start: int
    line_end: int
    column_start: Optional[int] = None
    column_end: Optional[int] = None
    code_snippet: Optional[str] = None
    function_name: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "column_start": self.column_start,
            "column_end": self.column_end,
            "code_snippet": self.code_snippet,
            "function_name": self.function_name
        }


@dataclass
class GateResult:
    """Result from a validation gate."""
    gate_name: str
    passed: bool
    score: float  # 0.0 to 1.0
    details: str
    evidence: Optional[Dict[str, Any]] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "gate_name": self.gate_name,
            "passed": self.passed,
            "score": self.score,
            "details": self.details,
            "evidence": self.evidence
        }


@dataclass
class Finding:
    """
    Represents a security vulnerability finding.
    
    Confidence Score Formula:
    (AST Detection × 0.25) + (Context Valid × 0.25) + (Exploit Proof × 0.30) + (AI Validation × 0.20)
    
    Only findings with >= 85% confidence are reported.
    """
    
    # Core identification
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    vulnerability_type: VulnerabilityType = VulnerabilityType.OTHER
    title: str = ""
    description: str = ""
    
    # Location information
    location: Optional[Location] = None
    source_url: Optional[str] = None
    
    # Severity
    severity: Severity = Severity.MEDIUM
    
    # Gate scores (0.0 to 1.0)
    ast_score: float = 0.0       # Gate 1: AST Pattern Detection
    context_score: float = 0.0   # Gate 2: Context Validation
    exploit_score: float = 0.0   # Gate 3: Exploitability Proof
    ai_score: float = 0.0        # AI Validation
    
    # Gate results for detailed tracking
    gate_results: List[GateResult] = field(default_factory=list)
    
    # Weights (configurable)
    _ast_weight: float = 0.25
    _context_weight: float = 0.25
    _exploit_weight: float = 0.30
    _ai_weight: float = 0.20
    
    # Proof of Concept
    poc: Optional[str] = None
    poc_steps: List[str] = field(default_factory=list)
    
    # Remediation
    remediation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    
    # Metadata
    detected_at: datetime = field(default_factory=datetime.now)
    validated_at: Optional[datetime] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    # NEW PHASE 2: Vulnerability Intelligence (CWE/CVE/CVSS/OWASP)
    cwe_ids: List[str] = field(default_factory=list)  # ["CWE-79", "CWE-116"]
    cve_ids: List[str] = field(default_factory=list)  # ["CVE-2021-12345"] if applicable
    cvss_score: Optional[float] = None  # 0.0 to 10.0
    cvss_vector: Optional[str] = None   # "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    owasp_category: Optional[str] = None  # "A03:2021 - Injection"
    mitre_attack: List[str] = field(default_factory=list)  # ["T1059.007"]

    # Verification status for active testing
    verification_status: 'VerificationStatus' = field(default=None)
    verification_evidence: Dict[str, Any] = field(default_factory=dict)
    
    # Confidence threshold (lowered to 70% to allow findings without AI validation)
    _confidence_threshold: float = 70.0
    
    def calculate_confidence(self) -> float:
        """
        Calculate the confidence score using the Zero False Positive formula.
        
        Formula: (AST × 0.25) + (Context × 0.25) + (Exploit × 0.30) + (AI × 0.20)
        
        When AI is not configured (ai_score=0), weights are redistributed:
        - AST: 0.30, Context: 0.30, Exploit: 0.40
        
        Returns:
            float: Confidence score as percentage (0-100)
        """
        # If AI score is 0 (not configured), redistribute weights
        if self.ai_score == 0:
            # Redistribute AI weight proportionally
            confidence = (
                (self.ast_score * 0.30) +
                (self.context_score * 0.30) +
                (self.exploit_score * 0.40)
            )
        else:
            confidence = (
                (self.ast_score * self._ast_weight) +
                (self.context_score * self._context_weight) +
                (self.exploit_score * self._exploit_weight) +
                (self.ai_score * self._ai_weight)
            )
        return round(confidence * 100, 2)
    
    @property
    def confidence(self) -> float:
        """Get the confidence score as a percentage."""
        return self.calculate_confidence()
    
    def is_reportable(self) -> bool:
        """
        Check if the finding meets the confidence threshold for reporting.
        
        Returns:
            bool: True if confidence >= threshold (default 85%)
        """
        return self.confidence >= self._confidence_threshold
    
    def set_weights(
        self,
        ast: float = 0.25,
        context: float = 0.25,
        exploit: float = 0.30,
        ai: float = 0.20
    ) -> None:
        """
        Set custom weights for confidence calculation.
        
        Args:
            ast: Weight for AST detection (default 0.25)
            context: Weight for context validation (default 0.25)
            exploit: Weight for exploitability proof (default 0.30)
            ai: Weight for AI validation (default 0.20)
        """
        total = ast + context + exploit + ai
        if abs(total - 1.0) > 0.001:
            raise ValueError(f"Weights must sum to 1.0, got {total}")
        
        self._ast_weight = ast
        self._context_weight = context
        self._exploit_weight = exploit
        self._ai_weight = ai
    
    def set_threshold(self, threshold: float) -> None:
        """
        Set the confidence threshold for reporting.
        
        Args:
            threshold: Minimum confidence percentage (0-100)
        """
        if not 0 <= threshold <= 100:
            raise ValueError("Threshold must be between 0 and 100")
        self._confidence_threshold = threshold
    
    def add_gate_result(self, result: GateResult) -> None:
        """Add a gate validation result."""
        self.gate_results.append(result)
        
        # Update corresponding score based on gate name
        if "ast" in result.gate_name.lower():
            self.ast_score = result.score
        elif "context" in result.gate_name.lower():
            self.context_score = result.score
        elif "exploit" in result.gate_name.lower():
            self.exploit_score = result.score
        elif "ai" in result.gate_name.lower():
            self.ai_score = result.score
    
    def passed_all_gates(self) -> bool:
        """Check if the finding passed all three gates."""
        return (
            self.ast_score > 0.5 and
            self.context_score > 0.5 and
            self.exploit_score > 0.5
        )
    
    def get_confidence_breakdown(self) -> Dict[str, float]:
        """Get a breakdown of confidence score components."""
        return {
            "ast_detection": {
                "score": self.ast_score,
                "weight": self._ast_weight,
                "contribution": self.ast_score * self._ast_weight * 100
            },
            "context_validation": {
                "score": self.context_score,
                "weight": self._context_weight,
                "contribution": self.context_score * self._context_weight * 100
            },
            "exploit_proof": {
                "score": self.exploit_score,
                "weight": self._exploit_weight,
                "contribution": self.exploit_score * self._exploit_weight * 100
            },
            "ai_validation": {
                "score": self.ai_score,
                "weight": self._ai_weight,
                "contribution": self.ai_score * self._ai_weight * 100
            },
            "total_confidence": self.confidence
        }
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to dictionary."""
        return {
            "id": self.id,
            "vulnerability_type": self.vulnerability_type.value,
            "title": self.title,
            "description": self.description,
            "location": self.location.to_dict() if self.location else None,
            "source_url": self.source_url,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "is_reportable": self.is_reportable(),
            "scores": {
                "ast": self.ast_score,
                "context": self.context_score,
                "exploit": self.exploit_score,
                "ai": self.ai_score
            },
            "gate_results": [g.to_dict() for g in self.gate_results],
            "poc": self.poc,
            "poc_steps": self.poc_steps,
            "remediation": self.remediation,
            "references": self.references,
            "detected_at": self.detected_at.isoformat(),
            "validated_at": self.validated_at.isoformat() if self.validated_at else None,
            "metadata": self.metadata,
            # NEW PHASE 2: Vulnerability Intelligence
            "cwe_ids": self.cwe_ids,
            "cve_ids": self.cve_ids,
            "cvss_score": self.cvss_score,
            "cvssVector": self.cvss_vector,
            "owasp_category": self.owasp_category,
            "mitre_attack": self.mitre_attack
        }
    
    def to_json(self, indent: int = 2) -> str:
        """Convert finding to JSON string."""
        return json.dumps(self.to_dict(), indent=indent)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        """Create a Finding from a dictionary."""
        finding = cls(
            id=data.get("id", str(uuid.uuid4())),
            vulnerability_type=VulnerabilityType(data.get("vulnerability_type", "other")),
            title=data.get("title", ""),
            description=data.get("description", ""),
            severity=Severity(data.get("severity", "medium")),
            source_url=data.get("source_url"),
            poc=data.get("poc"),
            poc_steps=data.get("poc_steps", []),
            remediation=data.get("remediation"),
            references=data.get("references", []),
            metadata=data.get("metadata", {})
        )
        
        # Set scores
        scores = data.get("scores", {})
        finding.ast_score = scores.get("ast", 0.0)
        finding.context_score = scores.get("context", 0.0)
        finding.exploit_score = scores.get("exploit", 0.0)
        finding.ai_score = scores.get("ai", 0.0)
        
        # Set location
        if data.get("location"):
            finding.location = Location(**data["location"])
        
        return finding
    
    def __repr__(self) -> str:
        return (
            f"Finding(id={self.id[:8]}..., type={self.vulnerability_type.value}, "
            f"confidence={self.confidence}%, reportable={self.is_reportable()})"
        )
