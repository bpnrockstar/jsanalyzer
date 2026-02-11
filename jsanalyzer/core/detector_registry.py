"""
JSAnalyzer Detector Registry.

Centralized registry for all vulnerability detectors.
Provides single source of truth for:
- Available detectors and their metadata
- Severity classifications
- CWE mappings
- Detector instantiation
"""

import logging
from typing import Dict, List, Type, Optional, Any, Callable
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


class DetectorCategory(Enum):
    """Detector categories by impact type."""
    INJECTION = "injection"           # XSS, SQLi, NoSQL, SSTI, etc.
    AUTHENTICATION = "authentication" # Auth bypass, session, OAuth
    AUTHORIZATION = "authorization"   # IDOR, access control
    CRYPTOGRAPHIC = "cryptographic"   # Weak crypto, secrets
    CONFIGURATION = "configuration"   # CORS, CSP, headers
    DATA_EXPOSURE = "data_exposure"   # Info disclosure, PII
    CLIENT_SIDE = "client_side"       # DOM-based, postMessage
    SUPPLY_CHAIN = "supply_chain"     # Dependencies, libraries


@dataclass
class DetectorMetadata:
    """Metadata for a vulnerability detector."""
    name: str
    description: str
    category: DetectorCategory
    cwe_ids: List[int]
    severity_range: tuple  # (min, max) severity
    bug_bounty_value: str  # Typical payout range
    owasp_category: Optional[str] = None
    requires_ast: bool = True
    requires_network: bool = False
    confidence_threshold: float = 70.0
    enabled_by_default: bool = True
    
    @property
    def cwe_string(self) -> str:
        """Get CWE IDs as comma-separated string."""
        return ", ".join(f"CWE-{cwe}" for cwe in self.cwe_ids)


@dataclass
class DetectorRegistration:
    """Registration entry for a detector."""
    detector_class: Type
    metadata: DetectorMetadata
    instance: Optional[Any] = None
    
    def get_instance(self):
        """Get or create detector instance."""
        if self.instance is None:
            self.instance = self.detector_class()
        return self.instance


class DetectorRegistry:
    """
    Centralized registry for all vulnerability detectors.
    
    Features:
    - Single source of truth for detector list
    - Dynamic detector loading
    - Category-based filtering
    - Metadata access for reporting
    """
    
    _instance: Optional['DetectorRegistry'] = None
    
    def __new__(cls):
        """Singleton pattern."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance
    
    def __init__(self):
        if self._initialized:
            return
        
        self._detectors: Dict[str, DetectorRegistration] = {}
        self._initialized = True
        self._register_all_detectors()
    
    def _register_all_detectors(self):
        """Register all built-in detectors."""
        
        # Import detectors
        from jsanalyzer.analysis import (
            DOMXSSDetector, SecretsDetector, AuthBypassDetector,
            BusinessLogicDetector, PrototypePollutionDetector,
            OpenRedirectDetector, LibraryCVEScanner, CORSDetector,
            JWTDetector, TemplateInjectionDetector, InfoDisclosureDetector,
            CSRFDetector, ReDoSDetector, WeakCryptoDetector,
            WebSocketDetector, SRIDetector, TabnabbingDetector,
            ClickjackingDetector, PostMessageDetector, EndpointDetector,
            DependencyAuditor, IDORDetector, GraphQLDetector,
            RaceConditionDetector, SensitiveDataFlowDetector,
            OAuthDetector, EvalDetector, SSRFDetector,
            NoSQLInjectionDetector, ServerSideJSInjectionDetector,
            SQLInjectionDetector, LDAPInjectionDetector,
            XPathInjectionDetector, XXEDetector, AttributeInjectionDetector,
            # PHASE 4: NEW ADVANCED DETECTORS
            HTTPParameterPollutionDetector, CSSInjectionDetector,
            MassAssignmentDetector, PathTraversalDetector
        )
        
        # Register each detector with metadata
        self._register_detector(
            DOMXSSDetector,
            DetectorMetadata(
                name="DOM XSS Detector",
                description="Detects DOM-based Cross-Site Scripting vulnerabilities where user input flows to dangerous sinks",
                category=DetectorCategory.INJECTION,
                cwe_ids=[79, 116],
                severity_range=("medium", "critical"),
                bug_bounty_value="$500-$10,000",
                owasp_category="A03:2021 - Injection"
            )
        )
        
        self._register_detector(
            SecretsDetector,
            DetectorMetadata(
                name="Secrets Detector",
                description="Detects hardcoded API keys, tokens, and credentials using entropy analysis and pattern matching",
                category=DetectorCategory.CRYPTOGRAPHIC,
                cwe_ids=[798, 312, 321],
                severity_range=("medium", "critical"),
                bug_bounty_value="$500-$25,000",
                owasp_category="A02:2021 - Cryptographic Failures"
            )
        )
        
        self._register_detector(
            AuthBypassDetector,
            DetectorMetadata(
                name="Auth Bypass Detector",
                description="Detects authentication bypass vulnerabilities in client-side auth logic",
                category=DetectorCategory.AUTHENTICATION,
                cwe_ids=[287, 306],
                severity_range=("high", "critical"),
                bug_bounty_value="$1,000-$20,000",
                owasp_category="A07:2021 - Identification and Authentication Failures"
            )
        )
        
        self._register_detector(
            PrototypePollutionDetector,
            DetectorMetadata(
                name="Prototype Pollution Detector",
                description="Detects prototype pollution vulnerabilities that can lead to RCE or auth bypass",
                category=DetectorCategory.INJECTION,
                cwe_ids=[1321],
                severity_range=("medium", "critical"),
                bug_bounty_value="$1,000-$15,000",
                owasp_category="A03:2021 - Injection"
            )
        )
        
        self._register_detector(
            OpenRedirectDetector,
            DetectorMetadata(
                name="Open Redirect Detector",
                description="Detects open redirect vulnerabilities useful for phishing",
                category=DetectorCategory.CLIENT_SIDE,
                cwe_ids=[601],
                severity_range=("low", "medium"),
                bug_bounty_value="$200-$1,000",
                owasp_category="A01:2021 - Broken Access Control"
            )
        )
        
        self._register_detector(
            CORSDetector,
            DetectorMetadata(
                name="CORS Misconfiguration Detector",
                description="Detects overly permissive CORS configurations",
                category=DetectorCategory.CONFIGURATION,
                cwe_ids=[346, 942],
                severity_range=("medium", "high"),
                bug_bounty_value="$500-$5,000",
                owasp_category="A05:2021 - Security Misconfiguration"
            )
        )
        
        self._register_detector(
            JWTDetector,
            DetectorMetadata(
                name="JWT Vulnerability Detector",
                description="Detects JWT implementation vulnerabilities (weak secrets, algorithm confusion)",
                category=DetectorCategory.AUTHENTICATION,
                cwe_ids=[347, 327],
                severity_range=("medium", "critical"),
                bug_bounty_value="$1,000-$10,000",
                owasp_category="A02:2021 - Cryptographic Failures"
            )
        )
        
        self._register_detector(
            TemplateInjectionDetector,
            DetectorMetadata(
                name="Template Injection Detector",
                description="Detects client-side template injection in Angular/Vue/React",
                category=DetectorCategory.INJECTION,
                cwe_ids=[94],
                severity_range=("medium", "critical"),
                bug_bounty_value="$1,000-$15,000",
                owasp_category="A03:2021 - Injection"
            )
        )
        
        self._register_detector(
            PostMessageDetector,
            DetectorMetadata(
                name="PostMessage Detector",
                description="Detects insecure postMessage handlers without origin validation",
                category=DetectorCategory.CLIENT_SIDE,
                cwe_ids=[346, 940],
                severity_range=("medium", "high"),
                bug_bounty_value="$500-$5,000",
                owasp_category="A01:2021 - Broken Access Control"
            )
        )
        
        self._register_detector(
            IDORDetector,
            DetectorMetadata(
                name="IDOR Detector",
                description="Detects Insecure Direct Object Reference patterns in API calls",
                category=DetectorCategory.AUTHORIZATION,
                cwe_ids=[639],
                severity_range=("medium", "critical"),
                bug_bounty_value="$1,000-$15,000",
                owasp_category="A01:2021 - Broken Access Control"
            )
        )
        
        self._register_detector(
            GraphQLDetector,
            DetectorMetadata(
                name="GraphQL Vulnerability Detector",
                description="Detects GraphQL introspection, batching attacks, and injection",
                category=DetectorCategory.INJECTION,
                cwe_ids=[200, 400],
                severity_range=("low", "high"),
                bug_bounty_value="$500-$5,000",
                owasp_category="A03:2021 - Injection"
            )
        )
        
        self._register_detector(
            RaceConditionDetector,
            DetectorMetadata(
                name="Race Condition Detector",
                description="Detects potential race conditions in async operations",
                category=DetectorCategory.AUTHORIZATION,
                cwe_ids=[362, 367],
                severity_range=("medium", "critical"),
                bug_bounty_value="$1,000-$25,000",
                owasp_category="A04:2021 - Insecure Design"
            )
        )
        
        self._register_detector(
            NoSQLInjectionDetector,
            DetectorMetadata(
                name="NoSQL Injection Detector",
                description="Detects MongoDB and NoSQL injection vulnerabilities",
                category=DetectorCategory.INJECTION,
                cwe_ids=[943],
                severity_range=("high", "critical"),
                bug_bounty_value="$1,000-$15,000",
                owasp_category="A03:2021 - Injection"
            )
        )
        
        self._register_detector(
            ServerSideJSInjectionDetector,
            DetectorMetadata(
                name="Server-Side JS Injection Detector",
                description="Detects eval(), vm.runInContext(), and other RCE sinks",
                category=DetectorCategory.INJECTION,
                cwe_ids=[94, 95],
                severity_range=("critical", "critical"),
                bug_bounty_value="$10,000-$50,000",
                owasp_category="A03:2021 - Injection"
            )
        )

        self._register_detector(
            XXEDetector,
            DetectorMetadata(
                name="XXE Detector",
                description="Detects XML External Entity injection vulnerabilities (7 parsers: xml2js, DOMParser, xmldom, sax, expat, libxml, libxmljs)",
                category=DetectorCategory.INJECTION,
                cwe_ids=[611, 827],
                severity_range=("medium", "critical"),
                bug_bounty_value="$500-$15,000",
                owasp_category="A05:2021 - Security Misconfiguration"
            )
        )

        self._register_detector(
            OAuthDetector,
            DetectorMetadata(
                name="OAuth Vulnerability Detector",
                description="Detects OAuth/OpenID Connect misconfigurations",
                category=DetectorCategory.AUTHENTICATION,
                cwe_ids=[287, 346],
                severity_range=("medium", "critical"),
                bug_bounty_value="$1,000-$10,000",
                owasp_category="A07:2021 - Identification and Authentication Failures"
            )
        )
        
        self._register_detector(
            SSRFDetector,
            DetectorMetadata(
                name="SSRF Detector",
                description="Detects Server-Side Request Forgery patterns",
                category=DetectorCategory.INJECTION,
                cwe_ids=[918],
                severity_range=("medium", "critical"),
                bug_bounty_value="$1,000-$20,000",
                owasp_category="A10:2021 - Server-Side Request Forgery"
            )
        )
        
        self._register_detector(
            EvalDetector,
            DetectorMetadata(
                name="Unsafe Code Execution Detector",
                description="Detects dangerous eval(), innerHTML, and code execution patterns",
                category=DetectorCategory.INJECTION,
                cwe_ids=[95],
                severity_range=("medium", "critical"),
                bug_bounty_value="$500-$10,000",
                owasp_category="A03:2021 - Injection"
            )
        )

        # PHASE 4: NEW ADVANCED DETECTORS (Bug Bounty Enhancement)
        self._register_detector(
            HTTPParameterPollutionDetector,
            DetectorMetadata(
                name="HTTP Parameter Pollution Detector",
                description="Detects improper handling of duplicate URL parameters",
                category=DetectorCategory.INJECTION,
                cwe_ids=[235, 20],
                severity_range=("low", "medium"),
                bug_bounty_value="$200-$2,500",
                owasp_category="A04:2021 - Insecure Design"
            )
        )

        self._register_detector(
            CSSInjectionDetector,
            DetectorMetadata(
                name="CSS Injection Detector",
                description="Detects CSS injection for data exfiltration attacks",
                category=DetectorCategory.INJECTION,
                cwe_ids=[79, 1395],
                severity_range=("low", "medium"),
                bug_bounty_value="$500-$5,000",
                owasp_category="A03:2021 - Injection"
            )
        )

        self._register_detector(
            MassAssignmentDetector,
            DetectorMetadata(
                name="Mass Assignment Detector",
                description="Detects dangerous object spreading/assignment patterns",
                category=DetectorCategory.AUTHORIZATION,
                cwe_ids=[915, 862],
                severity_range=("medium", "high"),
                bug_bounty_value="$1,000-$8,000",
                owasp_category="A01:2021 - Broken Access Control"
            )
        )

        self._register_detector(
            PathTraversalDetector,
            DetectorMetadata(
                name="Path Traversal Detector",
                description="Detects path traversal in file operations and API calls",
                category=DetectorCategory.INJECTION,
                cwe_ids=[22, 23],
                severity_range=("medium", "high"),
                bug_bounty_value="$500-$10,000",
                owasp_category="A01:2021 - Broken Access Control"
            )
        )
        
        # Register remaining detectors with default metadata
        self._register_simple_detectors([
            (BusinessLogicDetector, "Business Logic", DetectorCategory.AUTHORIZATION, [840]),
            (LibraryCVEScanner, "Library CVE Scanner", DetectorCategory.SUPPLY_CHAIN, [1035]),
            (InfoDisclosureDetector, "Info Disclosure", DetectorCategory.DATA_EXPOSURE, [200]),
            (CSRFDetector, "CSRF", DetectorCategory.CLIENT_SIDE, [352]),
            (ReDoSDetector, "ReDoS", DetectorCategory.INJECTION, [1333]),
            (WeakCryptoDetector, "Weak Crypto", DetectorCategory.CRYPTOGRAPHIC, [327]),
            (WebSocketDetector, "WebSocket", DetectorCategory.CLIENT_SIDE, [345]),
            (SRIDetector, "SRI", DetectorCategory.SUPPLY_CHAIN, [353]),
            (TabnabbingDetector, "Tabnabbing", DetectorCategory.CLIENT_SIDE, [1022]),
            (ClickjackingDetector, "Clickjacking", DetectorCategory.CLIENT_SIDE, [1021]),
            (EndpointDetector, "Endpoint Discovery", DetectorCategory.DATA_EXPOSURE, [200]),
            (DependencyAuditor, "Dependency Audit", DetectorCategory.SUPPLY_CHAIN, [1035]),
            (SensitiveDataFlowDetector, "Sensitive Data Flow", DetectorCategory.DATA_EXPOSURE, [359]),
            (AttributeInjectionDetector, "Attribute Injection", DetectorCategory.INJECTION, [79]),
        ])
        
        logger.info(f"Registered {len(self._detectors)} vulnerability detectors")
    
    def _register_detector(self, detector_class: Type, metadata: DetectorMetadata):
        """Register a detector with full metadata."""
        name = detector_class.__name__
        self._detectors[name] = DetectorRegistration(
            detector_class=detector_class,
            metadata=metadata
        )
    
    def _register_simple_detectors(self, detectors: List[tuple]):
        """Register detectors with minimal metadata."""
        for detector_class, name, category, cwes in detectors:
            self._register_detector(
                detector_class,
                DetectorMetadata(
                    name=name,
                    description=f"{name} vulnerability detector",
                    category=category,
                    cwe_ids=cwes,
                    severity_range=("low", "high"),
                    bug_bounty_value="$100-$5,000"
                )
            )
    
    def get_all_detectors(self) -> List[Any]:
        """Get instances of all registered detectors."""
        return [reg.get_instance() for reg in self._detectors.values()]
    
    def get_enabled_detectors(self) -> List[Any]:
        """Get instances of all enabled detectors."""
        return [
            reg.get_instance() 
            for reg in self._detectors.values() 
            if reg.metadata.enabled_by_default
        ]
    
    def get_detector_by_name(self, name: str) -> Optional[Any]:
        """Get a specific detector by class name."""
        if name in self._detectors:
            return self._detectors[name].get_instance()
        return None
    
    def get_detectors_by_category(self, category: DetectorCategory) -> List[Any]:
        """Get all detectors in a specific category."""
        return [
            reg.get_instance()
            for reg in self._detectors.values()
            if reg.metadata.category == category
        ]
    
    def get_metadata(self, detector_name: str) -> Optional[DetectorMetadata]:
        """Get metadata for a specific detector."""
        if detector_name in self._detectors:
            return self._detectors[detector_name].metadata
        return None
    
    def get_all_metadata(self) -> Dict[str, DetectorMetadata]:
        """Get metadata for all detectors."""
        return {name: reg.metadata for name, reg in self._detectors.items()}
    
    @property
    def count(self) -> int:
        """Get total number of registered detectors."""
        return len(self._detectors)
    
    def get_detector_table(self) -> List[Dict[str, str]]:
        """Get detector information as table for CLI display."""
        table = []
        for i, (name, reg) in enumerate(self._detectors.items(), 1):
            meta = reg.metadata
            table.append({
                "id": str(i),
                "name": meta.name,
                "cwes": meta.cwe_string,
                "category": meta.category.value,
                "bounty": meta.bug_bounty_value
            })
        return table


# Global registry instance
DETECTOR_REGISTRY = DetectorRegistry()


def get_detector_count() -> int:
    """Get the number of registered detectors."""
    return DETECTOR_REGISTRY.count


def get_all_detectors() -> List[Any]:
    """Get all detector instances."""
    return DETECTOR_REGISTRY.get_all_detectors()
