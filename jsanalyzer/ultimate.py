"""
JSAnalyzer Ultimate - Complete Integrated Security Scanner.
Connects all modules for comprehensive JavaScript security analysis.
"""

import logging
import asyncio
import json
import os
from typing import List, Dict, Any, Optional, Set
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime

# Core
from jsanalyzer.core.finding import Finding, Severity, VulnerabilityType
from jsanalyzer.core.config import Config

# Recon
from jsanalyzer.recon import (
    ReconPipeline, ReconResult,
    SubdomainEnumerator, JSURLCollector,
    AuthenticatedCollector, AuthConfig
)

# Collection
from jsanalyzer.collection import (
    Deduplicator, JSFile, ScopeFilter, LibraryDetector
)

# Analysis (29 detectors - 19 original + 4 new high-value + 3 critical + 2 expert)
from jsanalyzer.analysis import (
    DOMXSSDetector, SecretsDetector, AuthBypassDetector,
    BusinessLogicDetector, PrototypePollutionDetector,
    OpenRedirectDetector, LibraryCVEScanner, CORSDetector,
    ConfigurationDetector, MemoryLeakDetector, JWTDetector, TemplateInjectionDetector, InfoDisclosureDetector,
    CSRFDetector, ReDoSDetector, WeakCryptoDetector,
    WebSocketDetector, SRIDetector, TabnabbingDetector,
    ClickjackingDetector, PostMessageDetector, EndpointDetector,
    DependencyAuditor, FalsePositiveFilter, AttributeInjectionDetector,
    # NEW HIGH-VALUE BUG BOUNTY DETECTORS
    IDORDetector, GraphQLDetector, RaceConditionDetector, SensitiveDataFlowDetector,
    # ADDITIONAL CRITICAL DETECTORS
    OAuthDetector, EvalDetector, SSRFDetector,
    # EXPERT-LEVEL ADVANCED DETECTORS
    NoSQLInjectionDetector, ServerSideJSInjectionDetector,
    SQLInjectionDetector, LDAPInjectionDetector, XPathInjectionDetector,
    XXEDetector,
    # PHASE 4: NEW ADVANCED DETECTORS
    HTTPParameterPollutionDetector, CSSInjectionDetector,
    MassAssignmentDetector, PathTraversalDetector,
    # INTER-FILE TAINT ANALYSIS
    InterFileTaintAnalyzer,
    # PHASE 5 FEATURES
    ExploitChainDetector, BusinessLogicFuzzer,
    # CLAUDE-JS-REASONER (renamed from BusinessLogicReasoner to avoid duplicate)
    SemanticBusinessReasoner,
    # GLOBAL DATA GRAPH (cross-file symbol resolution)
    GlobalDataGraph,
    # PHASE 5: Cross-File Module Resolution
    ModuleResolver,
    # CONFIDENCE CALIBRATION
    ConfidenceCalibrator, calibrate_findings
)

# URL & Subdomain Extraction
from jsanalyzer.analysis.url_extractor import URLExtractor, extract_urls_from_files, ExtractionResult

# Validation
from jsanalyzer.validation import ValidationManager, ActiveVerifier, add_verification_badge
from jsanalyzer.validation.ai_validation_engine import AIValidationEngine  # High-Accuracy CoT Engine

# POC & Reporting
from jsanalyzer.poc_generator import POCGenerator
from jsanalyzer.reporting import Reporter
from jsanalyzer.reporting.auto_report_generator import AutoReportGenerator, ReportMetadata
from jsanalyzer.reporting.graph_exporter import GraphExporter

# Advanced Features
from jsanalyzer.recon.source_map import SourceReconstructor
from jsanalyzer.reporting.spec_generator import SpecGenerator
from jsanalyzer.poc_generator.hook_generator import HookScriptGenerator

# Progress tracking
from jsanalyzer.progress import progress_bar, progress_counter, phase_header, PhaseTimer

# NEW: Advanced Validation Pipeline
try:
    from jsanalyzer.core.validation_pipeline import ValidationPipeline
    from jsanalyzer.analysis.semantic_analyzer import SemanticAnalyzer
    ADVANCED_VALIDATION_AVAILABLE = True
except ImportError:
    ADVANCED_VALIDATION_AVAILABLE = False

logger = logging.getLogger(__name__)

# Global variable for worker process
_worker_detectors: List[Any] = []
_worker_initialized = False

def init_worker():
    """Initialize detectors in worker process."""
    global _worker_detectors, _worker_initialized
    if _worker_initialized and _worker_detectors:
        return  # Already initialized

    from jsanalyzer.analysis import (
        DOMXSSDetector, SecretsDetector, AuthBypassDetector,
        BusinessLogicDetector, PrototypePollutionDetector,
        OpenRedirectDetector, LibraryCVEScanner, CORSDetector,
        JWTDetector, TemplateInjectionDetector, InfoDisclosureDetector,
        CSRFDetector, ReDoSDetector, WeakCryptoDetector,
        WebSocketDetector, SRIDetector, TabnabbingDetector,
        ClickjackingDetector, PostMessageDetector, EndpointDetector,
        DependencyAuditor,
        # NEW HIGH-VALUE DETECTORS
        IDORDetector, GraphQLDetector, RaceConditionDetector, SensitiveDataFlowDetector,
        # ADDITIONAL CRITICAL DETECTORS
        OAuthDetector, EvalDetector, SSRFDetector,
        # EXPERT-LEVEL ADVANCED DETECTORS
        NoSQLInjectionDetector, ServerSideJSInjectionDetector,
        SQLInjectionDetector, LDAPInjectionDetector, XPathInjectionDetector, XXEDetector,
        # PHASE 4: NEW ADVANCED DETECTORS
        HTTPParameterPollutionDetector, CSSInjectionDetector,
        MassAssignmentDetector, PathTraversalDetector
    )
    from jsanalyzer.analysis.server_side_detector import ServerSideVulnerabilityDetector
    from jsanalyzer.analysis.sql_injection_detector import SQLInjectionDetector
    from jsanalyzer.analysis.ldap_injection_detector import LDAPInjectionDetector
    from jsanalyzer.analysis.xpath_injection_detector import XPathInjectionDetector
    from jsanalyzer.analysis.xxe_detector import XXEDetector  # NEW: XML External Entity detector
    from jsanalyzer.analysis.hpp_detector import HTTPParameterPollutionDetector
    from jsanalyzer.analysis.css_injection_detector import CSSInjectionDetector
    from jsanalyzer.analysis.mass_assignment_detector import MassAssignmentDetector
    from jsanalyzer.analysis.path_traversal_detector import PathTraversalDetector
    from jsanalyzer.analysis.configuration_detector import ConfigurationDetector
    from jsanalyzer.analysis.memory_leak_detector import MemoryLeakDetector
    from jsanalyzer.analysis.zip_slip_detector import ZipSlipDetector
    from jsanalyzer.analysis.high_recall_detector import HighRecallServerSideDetector
    from jsanalyzer.analysis.supply_chain_detector import SupplyChainDetector
    from jsanalyzer.analysis.business_logic_detector import BusinessLogicDetector
    from jsanalyzer.analysis.business_logic_fuzzer import BusinessLogicFuzzer
    
    _worker_detectors = [
        DOMXSSDetector(), SecretsDetector(), AuthBypassDetector(),
        HighRecallServerSideDetector(), # Added for High Recall
        SupplyChainDetector(),          # Added for High Recall
        BusinessLogicDetector(),        # Added for High Recall

        PrototypePollutionDetector(),
        OpenRedirectDetector(), LibraryCVEScanner(), CORSDetector(),
        ConfigurationDetector(), MemoryLeakDetector(), ZipSlipDetector(),
        JWTDetector(), TemplateInjectionDetector(), InfoDisclosureDetector(),
        CSRFDetector(), ReDoSDetector(), WeakCryptoDetector(),
        WebSocketDetector(), SRIDetector(), TabnabbingDetector(),
        ClickjackingDetector(), PostMessageDetector(), EndpointDetector(),
        DependencyAuditor(),
        # NEW HIGH-VALUE DETECTORS
        IDORDetector(), GraphQLDetector(), RaceConditionDetector(), SensitiveDataFlowDetector(),
        # ADDITIONAL CRITICAL DETECTORS
        OAuthDetector(), EvalDetector(), SSRFDetector(),
        # EXPERT-LEVEL ADVANCED DETECTORS
        # EXPERT-LEVEL ADVANCED DETECTORS
        NoSQLInjectionDetector(), ServerSideJSInjectionDetector(),
        # UNIFIED SERVER-SIDE DETECTOR
        ServerSideVulnerabilityDetector(),
        # SPECIFIC INJECTION DETECTORS
        SQLInjectionDetector(),
        LDAPInjectionDetector(),
        XPathInjectionDetector(),
        XXEDetector(),  # NEW: XML External Entity detector
        # PHASE 4: NEW ADVANCED DETECTORS
        HTTPParameterPollutionDetector(),  # HTTP parameter pollution
        CSSInjectionDetector(),  # CSS injection for data exfiltration
        MassAssignmentDetector(),  # Mass assignment / privilege escalation
        PathTraversalDetector(),  # Path traversal / LFI
        # PHASE 5 - TEMPORARILY DISABLED FOR DEBUGGING
        # BusinessLogicFuzzer(),
        # CLAUDE-JS-REASONER — Semantic Business Logic Reasoning (DISABLED - causes hang)
        # SemanticBusinessReasoner(),
    ]
    _worker_initialized = True
    # Print to stderr for debugging on Linux
    import sys
    # Reduced verbose output - only log if debug enabled
    logger.debug(f"[Worker] Initialized {len(_worker_detectors)} detectors")



@dataclass
class ScanResult:
    """Complete scan result."""
    domain: str
    findings: List[Finding] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    subdomains: Set[str] = field(default_factory=set)
    js_files_scanned: int = 0
    libraries_detected: Dict = field(default_factory=dict)
    reports: Dict[str, str] = field(default_factory=dict)
    duration_seconds: float = 0.0
    timestamp: str = ""
    
    def __post_init__(self):
        self.timestamp = datetime.now().isoformat()
    
    def get_summary(self) -> Dict[str, int]:
        """Get findings summary by severity."""
        return {
            "critical": sum(1 for f in self.findings if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in self.findings if f.severity == Severity.HIGH),
            "medium": sum(1 for f in self.findings if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in self.findings if f.severity == Severity.LOW),
            "total": len(self.findings)
        }


class UltimateJSAnalyzer:
    """
    Ultimate JavaScript Security Analyzer.
    
    Integrates all modules:
    1. RECON: Subdomain enum + JS URL collection
    2. COLLECTION: Passive + Active + Dynamic + Authenticated
    3. PREPROCESSING: Dedup + Scope Filter + Library Detection
    4. ANALYSIS: 19 AST-based vulnerability detectors
    5. VALIDATION: Three-Gate + AI validation
    6. FILTERING: False positive elimination (85% threshold)
    7. OUTPUT: POC generation + JSON/HTML reports
    Orchestrates the entire scanning pipeline.
    """
    
    VERSION = "1.0.0"
    
    def __init__(
        self,
        output_dir: str = "reports",
        deep_mode: bool = False,
        ai_enabled: bool = False,
        ai_api_key: str = None,
        verify_enabled: bool = False,
        verify_rate_limit: float = 1.0,
        verify_safe_mode: bool = False,
        max_file_size_mb: float = 5.0,  # Skip files larger than 5MB (likely minified)
        fast_mode: bool = False,  # Run only critical detectors
        max_workers: int = None,  # Auto-detect optimal worker count  # NEW: Stealth mode
        base_url: str = None,
        min_confidence: float = 60.0,  # Minimum confidence threshold (0-100)
        # OOB/Blind detection options
        blind_detect_enabled: bool = False,
        oob_provider: str = "interactsh",
        oob_server: str = None,
        oob_api_key: str = None,
        oob_wait_time: float = 30.0,
        scan_profile = None,  # ScanProfile enum (STRICT or HUNTER)
        ai_mode: str = "strict",  # AI validation mode: strict or advisory
        cross_file: bool = False  # Enable inter-file taint analysis in scan/urls modes
    ):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.deep_mode = deep_mode
        self.min_confidence = min_confidence  # Configurable confidence threshold
        self.ai_enabled = ai_enabled
        self.ai_api_key = ai_api_key
        self.verify_enabled = verify_enabled
        self.verify_rate_limit = verify_rate_limit
        self.verify_safe_mode = verify_safe_mode  # NEW: Store safe mode setting
        self.base_url = base_url
        self.scan_profile = scan_profile  # Store scanning profile
        self.ai_mode = ai_mode  # AI validation mode: strict or advisory
        self.cross_file = cross_file  # Enable inter-file taint analysis
        
        # OOB/Blind detection configuration
        self.blind_detect_enabled = blind_detect_enabled
        self.oob_provider = oob_provider
        self.oob_server = oob_server
        self.oob_api_key = oob_api_key
        self.oob_wait_time = oob_wait_time
        
        # Performance settings
        self.max_file_size_bytes = int(max_file_size_mb * 1024 * 1024)
        self.fast_mode = fast_mode
        self.max_workers = max_workers or min(8, (os.cpu_count() or 1) + 2)

        # Configuration object for Phase 3 integrations
        from jsanalyzer.core.config import Config
        self.config = Config()
        
        # Tools
        self.subdomain_enumerator = SubdomainEnumerator(self.output_dir)
        self.js_collector = JSURLCollector(self.output_dir) # Changed from JSCollector to JSURLCollector based on imports
        self.library_detector = LibraryDetector()
        self.source_reconstructor = SourceReconstructor(str(self.output_dir))
        self.spec_generator = SpecGenerator(str(self.output_dir))
        self.hook_generator = HookScriptGenerator(str(self.output_dir))
        
        # Initialize all components
        self._init_components()
        
        logger.info(f"UltimateJSAnalyzer v{self.VERSION} initialized")
    
    def _init_components(self) -> None:
        """Initialize all analysis components."""
        # Recon
        self.recon_pipeline = ReconPipeline(str(self.output_dir))
        self.source_reconstructor = SourceReconstructor(str(self.output_dir))
        
        # Collection helpers
        self.scope_filter = ScopeFilter()
        self.library_detector = LibraryDetector()
        self.deduplicator = Deduplicator()
        
        # All vulnerability detectors (optimized for performance)
        if self.fast_mode:
            # Fast mode: Only critical/high-impact detectors (reduces analysis time by 60-70%)
            self.detectors = [
                DOMXSSDetector(),
                SecretsDetector(),
                AuthBypassDetector(),
                PrototypePollutionDetector(),
                IDORDetector(),
                GraphQLDetector(),
            ]
            logger.info(f"🚀 Fast mode: Using {len(self.detectors)} critical detectors")
        else:
            # Full mode: All detectors
            self.detectors = [
                # Critical/High Impact
                DOMXSSDetector(),
                SecretsDetector(),
                AuthBypassDetector(),
                PrototypePollutionDetector(),
                TemplateInjectionDetector(),
                EvalDetector(),  # Unsafe code execution (eval, innerHTML, dangerouslySetInnerHTML)
                SSRFDetector(),  # Server-Side Request Forgery
                
                # High/Medium Impact
                BusinessLogicDetector(),
                OpenRedirectDetector(),
                CORSDetector(),
                ConfigurationDetector(),
                MemoryLeakDetector(),
                JWTDetector(),
                CSRFDetector(),
                PostMessageDetector(),
                OAuthDetector(),  # OAuth/SSO vulnerabilities (missing state, PKCE, etc.)
                
                # Medium Impact
                InfoDisclosureDetector(),
                ReDoSDetector(),
                WeakCryptoDetector(),
                WebSocketDetector(),
                LibraryCVEScanner(),
                
                # NEW HIGH-VALUE BUG BOUNTY DETECTORS (added for maximum payout potential)
                IDORDetector(),           # IDOR - commonly $1,000-$10,000+ bounties
                GraphQLDetector(),        # GraphQL vulns - $500-$5,000+ bounties
                RaceConditionDetector(),  # Race conditions - $500-$25,000+ bounties
                SensitiveDataFlowDetector(),  # Privacy/PII - $500-$10,000+ bounties
                
                # EXPERT-LEVEL ADVANCED DETECTORS (for maximum coverage)
                NoSQLInjectionDetector(),      # MongoDB injection - $1,000-$15,000+ bounties
                ServerSideJSInjectionDetector(), # RCE via Node.js - $10,000-$50,000+ bounties
                SQLInjectionDetector(),
                LDAPInjectionDetector(),
                XPathInjectionDetector(),
                XXEDetector(),  # NEW: XML External Entity - $500-$15,000+ bounties

                # PHASE 4: NEW ADVANCED DETECTORS (Bug Bounty Enhancement)
                HTTPParameterPollutionDetector(),  # HTTP parameter pollution - $200-$2,500
                CSSInjectionDetector(),  # CSS injection for data exfiltration - $500-$5,000
                MassAssignmentDetector(),  # Mass assignment / privilege escalation - $1,000-$8,000
                PathTraversalDetector(),  # Path traversal / LFI - $500-$10,000

                # PHASE 5: BUSINESS LOGIC FUZZER
                BusinessLogicFuzzer(),
                # CLAUDE-JS-REASONER — Semantic Business Logic Reasoning
                SemanticBusinessReasoner(),

                # Lower Impact but useful
                SRIDetector(),  # Single instance (was duplicated)
                TabnabbingDetector(),
                ClickjackingDetector(),
                EndpointDetector(),
                AttributeInjectionDetector(),
                DependencyAuditor()
            ]
        
        # Validation & filtering
        self.validation_manager = ValidationManager(min_confidence_threshold=self.min_confidence / 100.0, ai_mode=self.ai_mode)
        self.fp_filter = FalsePositiveFilter(min_confidence=self.min_confidence)
        
        # Confidence calibrator for dynamic scoring
        self.confidence_calibrator = ConfidenceCalibrator()

        # Inter-file taint analyzer
        self.inter_file_analyzer = InterFileTaintAnalyzer()

        # Global data graph for cross-file symbol + taint resolution
        self.global_data_graph = GlobalDataGraph()

        # PHASE 5: Module Resolver for cross-file analysis
        self.module_resolver = ModuleResolver(
            project_root=str(self.output_dir.parent) if self.output_dir.exists() else ""
        )

        # REMOVED: ValidationPipeline & SemanticAnalyzer (never called, dead code)
        # These were initialized but never actually used in the validation flow
        # The code always uses self.validation_manager.validate_all() instead
        # Removing to save ~2MB memory and clean up codebase
        # if ADVANCED_VALIDATION_AVAILABLE:
        #     self.validation_pipeline = ValidationPipeline(strict_mode=True)
        #     self.semantic_analyzer = SemanticAnalyzer()
        #     logger.info("Advanced validation pipeline initialized")
        # else:
        #     self.validation_pipeline = None
        #     self.semantic_analyzer = None

        # Output
        self.poc_generator = POCGenerator()
        self.reporter = Reporter(Config())

        # Graph Database Export
        self.graph_exporter = GraphExporter(str(self.output_dir))

    def _enrich_finding_metadata(self, finding: Finding, detector_name: str) -> Finding:
        """
        PHASE 2: Enrich finding with CWE/CVE/CVSS/OWASP metadata from detector registry.
        Populates vulnerability intelligence fields automatically.
        """
        from jsanalyzer.core.detector_registry import DetectorRegistry

        try:
            registry = DetectorRegistry()
            metadata = registry.get_metadata(detector_name)

            if metadata:
                # Add CWE IDs from detector metadata
                finding.cwe_ids = [f"CWE-{cwe}" for cwe in metadata.cwe_ids]

                # Add OWASP category
                finding.owasp_category = metadata.owasp_category

                # Calculate CVSS score dynamically based on severity and exploitability
                finding.cvss_score = self._calculate_cvss(finding)
                finding.cvss_vector = self._generate_cvss_vector(finding)

        except Exception as e:
            logger.debug(f"Failed to enrich finding metadata: {e}")

        return finding

    def _calculate_cvss(self, finding: Finding) -> float:
        """Calculate CVSS 3.1 score dynamically based on severity and exploitability."""
        # Base score mapping
        base_scores = {
            Severity.CRITICAL: 9.5,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 2.5,
            Severity.INFO: 0.0
        }

        base = base_scores.get(finding.severity, 5.0)

        # Adjust based on exploitability (Gate 3 score)
        if finding.exploit_score >= 0.9:
            base += 0.5
        elif finding.exploit_score >= 0.8:
            base += 0.3

        # Cap at 10.0
        return min(round(base, 1), 10.0)

    def _generate_cvss_vector(self, finding: Finding) -> str:
        """Generate CVSS 3.1 vector string based on finding characteristics."""
        # Attack Vector
        av = "N"  # Network (default for JS vulns)

        # Attack Complexity
        ac = "L"  # Low (most JS vulns are straightforward)
        if finding.exploit_score < 0.6:
            ac = "H"  # High complexity

        # Privileges Required
        pr = "N"  # None (most client-side JS)
        if "auth" in finding.vulnerability_type.value.lower():
            pr = "L"  # Low privileges

        # User Interaction
        ui = "R"  # Required (user must visit page)
        if "stored" in finding.title.lower():
            ui = "N"  # None for stored XSS

        # Scope
        s = "C"  # Changed (XSS changes scope)
        if "ssrf" in finding.vulnerability_type.value.lower():
            s = "U"  # Unchanged

        # Impact metrics (based on severity)
        if finding.severity == Severity.CRITICAL:
            c, i, a = "H", "H", "H"
        elif finding.severity == Severity.HIGH:
            c, i, a = "L", "L", "N"
        elif finding.severity == Severity.MEDIUM:
            c, i, a = "L", "N", "N"
        else:
            c, i, a = "N", "N", "N"

        return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"

    @staticmethod
    def _analyze_single_file_parallel(file_path: str) -> Dict[str, Any]:
        """
        Static method for parallel worker. 
        Uses pre-initialized global detectors.
        Extracts original source from source maps when available.
        """
        global _worker_detectors, _worker_initialized
        
        # CRITICAL: Ensure detectors are initialized (fixes Linux fork issue)
        if not _worker_detectors or not _worker_initialized:
            init_worker()
        
        result = {
            "findings": [],
            "errors": [],
            "file": file_path,
            "status": "success",
            "source_map_extracted": False,
            "detector_count": len(_worker_detectors)  # Debug info
        }
        
        try:
            from jsanalyzer.core.parsed_file import ParsedFile
            from jsanalyzer.analysis.sourcemap_extractor import SourceMapExtractor
            
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    code = f.read()
            except Exception as e:
                result["errors"].append(f"Read error: {str(e)}")
                result["status"] = "error"
                return result
            
            # Try to extract original source from source map
            # This is crucial for finding secrets in comments!
            try:
                extractor = SourceMapExtractor()
                scannable_content, extracted_sources = extractor.get_scannable_content(file_path)
                
                if extracted_sources:
                    # Use original source instead of minified
                    code = scannable_content
                    result["source_map_extracted"] = True
                    result["extracted_sources"] = len(extracted_sources)
            except Exception as e:
                # Fallback to original minified code
                logger.debug(f"Failed to extract source map from {file_path}: {e}")

            # ── Pre-analysis beautification for minified code ──
            # If no source map was found and the code looks minified,
            # run jsbeautifier so tree-sitter produces cleaner line
            # numbers and detectors get readable context snippets.
            # BUG FIX: Skip beautification for EXTREMELY large lines (> 50K chars/line)
            # as jsbeautifier hangs on heavily obfuscated webpack bundles
            if not result.get("source_map_extracted"):
                try:
                    import jsbeautifier
                    avg_line_len = len(code) / max(code.count('\n') + 1, 1)
                    # Skip beautification if lines are absurdly long (likely obfuscated bundle)
                    if 500 < avg_line_len < 50000:  # Sweet spot: minified but not weaponized
                        opts = jsbeautifier.default_options()
                        opts.indent_size = 2
                        opts.max_preserve_newlines = 2
                        opts.wrap_line_length = 120
                        code = jsbeautifier.beautify(code, opts)
                        result["beautified"] = True
                    elif avg_line_len >= 50000:
                        result["skipped_beautification"] = "File too large/obfuscated for beautifier"
                except Exception:
                    pass  # beautification is optional, never block scanning

            # Create ParsedFile once
            # Note: We rely on ParsedFile parsing AST immediately or lazily. 
            # If it fails, we should catch it.
            try:
                parsed_file = ParsedFile(content=code, url=file_path, file_path=file_path)
            except Exception as e:
                 result["errors"].append(f"Parse error: {str(e)}")
                 # Fallback to raw code string for regex-based detectors
                 parsed_file = code 
            
            # Smart Skipping Optimization + AnalyzabilityContext
            from jsanalyzer.collection.file_classifier import FileClassifier, FileCategory
            classifier = FileClassifier()
            analyzability_context = classifier.analyze(file_path, code)
            category = analyzability_context.file_category

            # Store context summary in result for downstream use
            result["analyzability_context"] = {
                "is_minified": analyzability_context.is_minified,
                "is_webpack": analyzability_context.is_webpack,
                "bundler_type": analyzability_context.bundler_type,
                "minification_score": analyzability_context.minification_score,
            }

            active_detectors = _worker_detectors
            if category == FileCategory.MODIFIED_VENDOR:
                 result["errors"].append(f"Security Alert: Modified Vendor File detected! Forcing deep scan.")

            # PHASE 2: Execution Context Detection
            # Skip server-side detectors on client-side code (and vice versa)
            # This eliminates NoSQL/SQL/CmdInj false positives on webpack bundles
            try:
                from jsanalyzer.analysis.execution_context import ExecutionContextDetector
                ctx_detector = ExecutionContextDetector()
                exec_context, ctx_confidence = ctx_detector.detect_context(code)
                if ctx_confidence > 0.6:
                    filtered_detectors = []
                    for det in active_detectors:
                        det_name = det.__class__.__name__
                        if ctx_detector.should_skip_detector(det_name, exec_context):
                            # Log skipped detectors as debug info, not errors
                            logger.debug(f"Context filter: Skipped {det_name} ({exec_context.value})")
                            continue
                        filtered_detectors.append(det)
                    active_detectors = filtered_detectors
            except Exception as ctx_err:
                pass  # Context detection is optional - proceed with all detectors


            for detector in active_detectors:
                try:
                    if hasattr(detector, 'detect'):
                        det_findings = []
                        detector_name = detector.__class__.__name__
                        
                        # Debug: Log which detector is starting (helps identify hangs)
                        import sys
                        # Minimal worker output - only show in debug mode
                        logger.debug(f"[Worker] Running {detector_name}...")
                        
                        try:
                            # Pass AnalyzabilityContext to detectors that accept it
                            import inspect
                            sig = inspect.signature(detector.detect)
                            if 'context' in sig.parameters:
                                det_findings = detector.detect(parsed_file, context=analyzability_context)
                            else:
                                det_findings = detector.detect(parsed_file)
                        except Exception as det_err:
                             import traceback
                             result["errors"].append(f"{detector_name}: {str(det_err)}\n{traceback.format_exc()}")
                             continue

                        if det_findings:
                            # Enrich findings with analyzability context metadata
                            for f in det_findings:
                                if hasattr(f, 'metadata') and isinstance(f.metadata, dict):
                                    f.metadata['_is_minified'] = analyzability_context.is_minified
                                    f.metadata['_is_webpack'] = analyzability_context.is_webpack
                                    f.metadata['_bundler_type'] = analyzability_context.bundler_type
                                    f.metadata['_minification_score'] = analyzability_context.minification_score
                            result["findings"].extend(det_findings)
            

                except Exception as e:
                    detector_name = detector.__class__.__name__
                    result["errors"].append(f"{detector_name} crash: {str(e)}")
                    
        except Exception as e:
             result["errors"].append(f"Worker fatal: {str(e)}")
             result["status"] = "failed"
            

        return result

    def run_parallel_analysis(self, file_infos: List[Dict[str, str]], session_id: str, max_workers: int = None) -> List[Finding]:
        """
        Run analysis in parallel (or single-threaded if JSANALYZER_SINGLE_THREAD=1).
        Args:
            file_infos: List of dicts with 'path' and 'hash'
            session_id: Session identifier for state tracking
        """
        import concurrent.futures
        import os
        from pathlib import Path as _Path
        
        all_findings = []
        
        # Filter out large files for performance — BUT support windowed analysis
        filtered_files = []
        windowed_files = []   # Large files that get windowed (±200 lines around sinks)
        skipped_large = 0
        
        for file_info in file_infos:
            file_path = file_info['path']
            try:
                file_size = os.path.getsize(file_path)
                if file_size > self.max_file_size_bytes:
                    # Phase 4: Instead of skipping, analyse sinks within ±200 line windows
                    logger.debug(
                        f"🔎 Large file ({file_size / 1024 / 1024:.1f}MB) — "
                        f"using windowed analysis: {_Path(file_path).name}"
                    )
                    file_info['_windowed_only'] = True
                    windowed_files.append(file_info)
                    filtered_files.append(file_info)
                else:
                    filtered_files.append(file_info)
            except Exception:
                filtered_files.append(file_info)  # Include if we can't check size
        
        if windowed_files:
            logger.info(
                f"🔎 {len(windowed_files)} large files will use "
                f"windowed sink analysis (±200 lines)"
            )
        
        total_files = len(filtered_files)
        if total_files == 0:
            logger.warning("No files to analyze after filtering")
            return []
            
        from jsanalyzer.core.state_manager import StateManager
        state_manager = StateManager(str(self.output_dir), session_id)
        
        # Use optimal worker count
        if max_workers is None:
            max_workers = self.max_workers
        
        # Check for single-threaded mode (useful for debugging)
        single_thread = os.environ.get('JSANALYZER_SINGLE_THREAD', '').lower() in ('1', 'true', 'yes')
        
        if single_thread:
            logger.info("Running in single-threaded mode (JSANALYZER_SINGLE_THREAD=1)")
            # Initialize detectors manually for single thread
            init_worker()
            # Single-threaded analysis with progress bar
            pbar = progress_counter(total_files, desc="🔍 Analyzing files", unit="file")
            for info in filtered_files:
                file_path = info['path']
                f_hash = info['hash']
                file_name = _Path(file_path).name
                if hasattr(pbar, 'set_postfix_str'):
                    pbar.set_postfix_str(file_name[:40])
                try:
                    result = self._analyze_single_file_parallel(file_path)
                    
                    if result.get("errors"):
                        for err in result["errors"]:
                            logger.error(f"[Error] {file_path}: {err}")
                    
                    # Log detector count for debugging
                    detector_count = result.get("detector_count", 0)
                    logger.debug(f"[Debug] {file_path}: {detector_count} detectors, {len(result.get('findings', []))} findings")
                    
                    findings = result.get("findings", [])
                    all_findings.extend(findings)
                    
                    if result.get("status") == "success":
                        state_manager.mark_processed(f_hash, len(findings))
                    else:
                        state_manager.mark_failed(f_hash)
                except Exception as e:
                    logger.error(f"Analysis failed for {file_path}: {e}")
                    import traceback
                    logger.debug(traceback.format_exc())
                    state_manager.mark_failed(f_hash)
                pbar.update(1)
            pbar.close()
        else:
            # Parallel analysis with ProcessPoolExecutor
            logger.info(f"🚀 Running parallel analysis with {max_workers} workers ({len(self.detectors)} detectors)")
            future_to_file = {}
            
            pbar = progress_counter(total_files, desc="🔍 Analyzing files", unit="file")
            with concurrent.futures.ProcessPoolExecutor(max_workers=max_workers, initializer=init_worker) as executor:
                for info in filtered_files:
                    file_path = info['path']
                    f_hash = info['hash']
                    future = executor.submit(self._analyze_single_file_parallel, file_path)
                    future_to_file[future] = (file_path, f_hash)

                for future in concurrent.futures.as_completed(future_to_file):
                    file_path, f_hash = future_to_file[future]
                    file_name = _Path(file_path).name
                    if hasattr(pbar, 'set_postfix_str'):
                        pbar.set_postfix_str(file_name[:40])
                    try:
                        result = future.result()
                        
                        # Check for worker-reported errors
                        if result.get("errors"):
                            for err in result["errors"]:
                                logger.error(f"[Worker Error] {file_path}: {err}")
                        
                        # Log detector count for debugging
                        detector_count = result.get("detector_count", 0)
                        logger.debug(f"[Worker] {file_path}: {detector_count} detectors, {len(result.get('findings', []))} findings")
                                
                        findings = result.get("findings", [])

                        # PHASE 3: Enrich findings with CWE/CVE/CVSS metadata
                        for finding in findings:
                            detector_name = finding.metadata.get('detector_class', 'Unknown')
                            if detector_name == 'Unknown':
                                # Infer from vulnerability type
                                vuln_type = finding.vulnerability_type.value
                                detector_name = f"{vuln_type.title().replace('_', '')}Detector"
                            finding = self._enrich_finding_metadata(finding, detector_name)

                        all_findings.extend(findings)
                        
                        # Update state
                        if result.get("status") == "success":
                            state_manager.mark_processed(f_hash, len(findings))
                        else:
                            state_manager.mark_failed(f_hash)
                            
                    except Exception as e:
                        logger.error(f"Analysis failed for {file_path}: {e}")
                        state_manager.mark_failed(f_hash)
                    pbar.update(1)
            pbar.close()
        
        state_manager.close()
        return all_findings

    def _create_scan_folder(self, domain_or_target: str) -> Path:
        """
        Create a unique folder for this scan with timestamp.
        
        Args:
            domain_or_target: Domain name or 'local' for local scans
            
        Returns:
            Path to the scan folder
        """
        # Sanitize domain for folder name
        safe_name = domain_or_target.replace('/', '_').replace(':', '_').replace('*', '_')
        safe_name = safe_name.replace('?', '_').replace('<', '_').replace('>', '_')
        safe_name = safe_name.replace('"', '_').replace('|', '_').replace('\\', '_')
        
        # Create timestamp-based folder name
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        folder_name = f"scan_{safe_name}_{timestamp}"
        
        # Create folder inside reports directory
        scan_folder = self.output_dir / "reports" / folder_name
        scan_folder.mkdir(parents=True, exist_ok=True)
        
        logger.info(f"📂 Scan output folder: {scan_folder}")
        return scan_folder
    
    def scan_domain(
        self,
        domain: str,
        cookies_file: Optional[str] = None,
        auth_urls: Optional[List[str]] = None,
        use_katana: bool = True,
        filter_alive: bool = True,
        resume: bool = False
    ) -> ScanResult:
        """
        Complete domain scan from recon to report.
        
        Args:
            domain: Target domain (e.g., example.com)
            cookies_file: Path to cookies JSON for auth
            auth_urls: URLs requiring authentication
            use_katana: Use active crawling
            filter_alive: Only scan alive subdomains
        
        Returns:
            Complete ScanResult
        """
        start_time = datetime.now()
        result = ScanResult(domain=domain)
        
        self._print_banner()
        logger.info(f"🎯 Target: {domain}")
        logger.info(f"📁 Output: {self.output_dir}")
        
        # Create unique scan folder for organized output
        scan_folder = self._create_scan_folder(domain)
        result.stats["scan_folder"] = str(scan_folder)
        
        # Set scope
        self.scope_filter.set_target_domain(domain)
        
        # ========== PHASE 1: RECON ==========
        logger.info(phase_header("RECONNAISSANCE", "1"))
        
        recon_result = self.recon_pipeline.run(
            domain=domain,
            cookies_file=cookies_file,
            auth_urls=auth_urls,
            use_katana=use_katana,
            filter_alive=filter_alive
        )
        
        result.subdomains = recon_result.subdomains
        result.stats["subdomains"] = len(recon_result.subdomains)
        result.stats["js_urls"] = len(recon_result.js_urls)
        
        # Get collected JS files
        js_files = self.recon_pipeline.get_js_files()
        result.js_files_scanned = len(js_files)
        
        if not js_files:
            logger.warning("No JS files collected!")
            result.duration_seconds = (datetime.now() - start_time).total_seconds()
            return result
        
        # ========== PHASE 2: PREPROCESSING ==========
        logger.info(phase_header("PREPROCESSING", "2"))
        
        # Library detection
        logger.info("Detecting libraries and Source Maps...")
        new_files = []
        for js_path in progress_bar(js_files, desc="📚 Preprocessing", unit="file"):
            try:
                # 1. Detect Libraries
                with open(js_path, 'r', encoding='utf-8', errors='ignore') as f:
                    code = f.read()
                self.library_detector.detect(code, js_path)
                
                # 2. Reconstruct Source Maps
                reconstructed = self.source_reconstructor.process_file(js_path)
                if reconstructed:
                     new_files.extend(reconstructed)
            except Exception as e:
                logger.debug(f"Preprocessing error on {js_path}: {e}")
                
        if new_files:
            logger.info(f"Reconstructed {len(new_files)} original source files from maps")
            # Create findings on original files is better
            # We add them to the scan list
            js_files.extend(new_files)
        
        result.libraries_detected = self.library_detector.export()
        vulnerable_libs = self.library_detector.get_vulnerable()
        
        logger.info(f"Libraries detected: {len(result.libraries_detected)}")
        logger.info(f"Vulnerable libraries: {len(vulnerable_libs)}")
        
        # ========== PHASE 2.5: URL & SUBDOMAIN EXTRACTION ==========
        logger.info(phase_header("URL & SUBDOMAIN EXTRACTION", "2.5"))
        
        try:
            url_extractor = URLExtractor(target_domain=domain)
            url_extraction_result = extract_urls_from_files(
                [str(f) for f in js_files], 
                target_domain=domain
            )
            
            # Save extracted URLs to scan folder
            saved_files = url_extractor.save_results(url_extraction_result, str(scan_folder))
            
            result.stats["urls_extracted"] = len(url_extraction_result.urls)
            result.stats["subdomains_from_js"] = len(url_extraction_result.subdomains)
            result.stats["endpoints_extracted"] = len(url_extraction_result.endpoints)
            result.stats["out_of_scope_urls"] = len(url_extraction_result.out_of_scope)
            
            logger.info(f"📍 In-scope URLs found: {len(url_extraction_result.urls)}")
            logger.info(f"🌐 Subdomains from JS: {len(url_extraction_result.subdomains)}")
            logger.info(f"🔗 API endpoints: {len(url_extraction_result.endpoints)}")
            logger.info(f"🚫 Out-of-scope filtered: {len(url_extraction_result.out_of_scope)}")
            
            # Display found subdomains that weren't in recon
            new_subdomains = url_extraction_result.subdomains - set(result.subdomains)
            if new_subdomains:
                logger.warning(f"⚡ NEW subdomains found in JS (not from recon): {len(new_subdomains)}")
                for sub in sorted(new_subdomains)[:10]:  # Show top 10
                    logger.info(f"   → {sub}")
                if len(new_subdomains) > 10:
                    logger.info(f"   ... and {len(new_subdomains) - 10} more (see subdomains.txt)")
                    
                # Add to result subdomains
                result.subdomains.extend(list(new_subdomains))
                
            if saved_files.get('subdomains'):
                logger.info(f"   Saved to: {saved_files['subdomains']}")
            if saved_files.get('endpoints'):
                logger.info(f"   Endpoints: {saved_files['endpoints']}")
                
        except Exception as e:
            logger.warning(f"URL extraction error: {e}")
            result.stats["urls_extracted"] = 0
        
        # ========== PHASE 3: ANALYSIS ==========
        logger.info(phase_header("VULNERABILITY ANALYSIS", "3"))
        
        
        from jsanalyzer.core.state_manager import StateManager
        state_manager = StateManager(str(self.output_dir), domain)
        
        processed_hashes = set()
        if resume:
            processed_hashes = state_manager.get_processed_hashes()
        
        files_to_scan = []
        for js_path in progress_bar(js_files, desc="📋 Hashing files", unit="file"):
            try:
                # Need to read file to hash it for accurate tracking
                # For local files this is expensive but necessary for robustness
                # For resume to work we need stable IDs. File paths are okay but content hash is better if files change
                # Optimization step: only read if we are preparing to scan
                # We read it to hash it now.
                with open(js_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                
                f_hash = StateManager.compute_hash(content)
                state_manager.add_file(str(js_path), f_hash)
                
                if f_hash not in processed_hashes:
                    files_to_scan.append({'path': str(js_path), 'hash': f_hash})
                else:
                    logger.debug(f"Skipping {js_path} (already processed)")
            except Exception as e:
                logger.debug(f"Error checking {js_path}: {e}")
                
        logger.info(f"Files to scan: {len(files_to_scan)} (Total: {len(js_files)})")
        state_manager.close() # Close and let run_parallel reopen (or improve reuse)

        # Run parallel analysis
        all_findings = []
        if files_to_scan:
            # Just use list of dicts
            all_findings = self.run_parallel_analysis(files_to_scan, domain)
        
        result.stats["raw_findings"] = len(all_findings)
        logger.info(f"Raw findings: {len(all_findings)}")
        
        result.stats["raw_findings"] = len(all_findings)
        logger.info(f"Raw findings: {len(all_findings)}")
        # Note: raw_findings stat set here, not duplicated
        
        # ========== PHASE 3.5: INTER-FILE TAINT ANALYSIS ==========
        logger.info(phase_header("INTER-FILE TAINT ANALYSIS", "3.5"))
        
        try:
            # Build file content map for inter-file analysis
            file_contents = {}
            for js_path in progress_bar(js_files, desc="📖 Reading files", unit="file"):
                try:
                    with open(js_path, 'r', encoding='utf-8', errors='ignore') as f:
                        file_contents[str(js_path)] = f.read()
                except Exception as e:
                    logger.warning(f"Failed to read file for inter-file analysis {js_path}: {e}")
            
            # Run inter-file taint analysis
            cross_file_flows = self.inter_file_analyzer.analyze_files(file_contents)
            
            # Convert cross-file flows to findings
            from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
            for flow in cross_file_flows:
                cross_file_finding = Finding(
                    vulnerability_type=VulnerabilityType.DOM_XSS,
                    severity=Severity.HIGH,
                    title=f"Cross-File Taint Flow: {flow.source_export} → {flow.sink_expression}",
                    description=f"""
**Inter-Module Vulnerability Detected**

Tainted data flows across module boundaries from source to sink.

**Source:** `{flow.source_file}` (line {flow.source_line})
- Export: `{flow.source_export}`

**Sink:** `{flow.sink_file}` (line {flow.sink_line})
- Expression: `{flow.sink_expression}`

**Import Chain:** {' → '.join(flow.import_chain)}

This vulnerability spans multiple files, making it harder to detect manually.
                    """.strip(),
                    location=Location(
                        file_path=flow.sink_file,
                        line_start=flow.sink_line,
                        line_end=flow.sink_line
                    ),
                    ast_score=flow.confidence / 100.0,
                    context_score=0.8,
                    exploit_score=0.85
                )
                cross_file_finding.metadata['cross_file'] = True
                cross_file_finding.metadata['source_file'] = flow.source_file
                all_findings.append(cross_file_finding)
            
            inter_file_report = self.inter_file_analyzer.get_report()
            result.stats["inter_file_flows"] = len(cross_file_flows)
            result.stats["tainted_exports"] = inter_file_report.get("tainted_exports", 0)
            
            logger.info(f"Cross-file flows detected: {len(cross_file_flows)}")
            logger.info(f"Tainted exports found: {inter_file_report.get('tainted_exports', 0)}")
            
        except Exception as e:
            logger.warning(f"Inter-file analysis failed: {e}")
            result.stats["inter_file_flows"] = 0

        # ========== PHASE 3.6: GLOBAL DATA GRAPH (cross-file symbol resolution) ==========
        try:
            from jsanalyzer.analysis.role_inference_engine import RoleInferenceEngine as _RIE
            from jsanalyzer.analysis.ast_parser import ASTParser as _AST
            from types import SimpleNamespace

            _parser = _AST()
            _rie = _RIE(_parser)
            for fpath, content in file_contents.items():
                try:
                    tree = _parser.parse(content, tolerant=True)
                    if tree is None:
                        continue
                    roles = _rie.infer_all(tree, content)

                    # Discover exports / imports from AST as lightweight objects
                    exports_list = []
                    imports_list = []
                    for nd in _parser.walk(tree):
                        if nd.type in ('export_statement', 'export_declaration',
                                       'named_exports', 'ExportNamedDeclaration',
                                       'ExportDefaultDeclaration'):
                            name_node = nd.child_by_field_name('name') or nd.child_by_field_name('declaration')
                            if name_node and name_node.text:
                                exports_list.append(SimpleNamespace(
                                    name=name_node.text, line=nd.line,
                                    is_tainted=False, taint_sources=[],
                                    is_function=False,
                                ))
                        elif nd.type in ('import_statement', 'ImportDeclaration'):
                            src_node = nd.child_by_field_name('source')
                            if src_node and src_node.text:
                                src_text = src_node.text.strip("'\"")
                                # Extract local name(s) from import specifiers
                                for child in (nd.children or []):
                                    if child.type in ('import_specifier',
                                                       'ImportSpecifier',
                                                       'ImportDefaultSpecifier',
                                                       'identifier', 'Identifier'):
                                        local_name = child.text or ''
                                        if local_name:
                                            imports_list.append(SimpleNamespace(
                                                name=local_name,
                                                source_module=src_text,
                                                original_name=local_name,
                                                line=nd.line,
                                            ))
                    self.global_data_graph.ingest_file(fpath, exports_list, imports_list, roles)
                except Exception:
                    pass

            self.global_data_graph.resolve_cross_file_taint()

            # Count total tainted exports across all files
            total_tainted = sum(
                1 for sym in self.global_data_graph._symbols.values()
                if sym.is_tainted and sym.exported
            )
            result.stats["global_graph_tainted_exports"] = total_tainted
            logger.info(f"Global data graph: {self.global_data_graph.file_count} files, "
                        f"{self.global_data_graph.symbol_count} symbols, "
                        f"{total_tainted} tainted exports")
        except Exception as e:
            logger.warning(f"Global data graph phase failed: {e}")
            result.stats["global_graph_tainted_exports"] = 0

        # ========== PHASE 5: CROSS-FILE ANALYSIS (Module Resolution + Taint Propagation) ==========
        try:
            logger.info(phase_header("CROSS-FILE ANALYSIS", "3.7"))
            
            # Build file index for ModuleResolver
            all_js_paths = [str(p) for p in js_files]
            self.module_resolver.set_file_index(all_js_paths)
            
            # Build module dependency graph
            dependencies, adjacency = self.module_resolver.build_dependency_graph(file_contents)
            
            # Detect circular imports (security-relevant)
            circular = self.module_resolver.detect_circular_imports(adjacency)
            if circular:
                logger.warning(f"Circular imports detected: {len(circular)} cycles")
            
            # Generate cross-file findings from GlobalDataGraph 
            cross_file_findings = self.global_data_graph.get_cross_file_findings()
            
            # Convert to proper Finding objects
            from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
            for cf_finding in cross_file_findings:
                if cf_finding['confidence'] < 0.5:
                    continue  # Skip low-confidence flows
                    
                finding = Finding(
                    vulnerability_type=VulnerabilityType.DOM_XSS,
                    severity=Severity.MEDIUM if cf_finding['hop_count'] > 2 else Severity.HIGH,
                    title=f"Cross-File Taint: {cf_finding['source_symbol']} → {cf_finding['dest_symbol']}",
                    description=(
                        f"**Cross-File Taint Propagation Detected**\n\n"
                        f"Tainted data flows across {cf_finding['hop_count']} file(s).\n\n"
                        f"**Source:** `{os.path.basename(cf_finding['source_file'])}` → "
                        f"`{cf_finding['source_symbol']}` ({cf_finding['source_taint_type']})\n\n"
                        f"**Sink:** `{os.path.basename(cf_finding['dest_file'])}` → "
                        f"`{cf_finding['dest_symbol']}`\n\n"
                        f"**Import Type:** {cf_finding['edge_kind']}\n\n"
                        f"Cross-file vulnerabilities are harder to detect manually "
                        f"and often missed in code review."
                    ),
                    location=Location(
                        file_path=cf_finding['dest_file'],
                        line_start=0,
                        line_end=0
                    ),
                    ast_score=cf_finding['confidence'],
                    context_score=0.8,
                    exploit_score=0.85
                )
                finding.metadata['cross_file'] = True
                finding.metadata['source_file'] = cf_finding['source_file']
                finding.metadata['hop_count'] = cf_finding['hop_count']
                finding.metadata['phase5'] = True
                all_findings.append(finding)
            
            # Stats
            resolver_stats = self.module_resolver.get_stats()
            result.stats['phase5_dependencies'] = len(dependencies)
            result.stats['phase5_circular_imports'] = len(circular)
            result.stats['phase5_cross_file_findings'] = len(cross_file_findings)
            result.stats['phase5_resolver_stats'] = resolver_stats
            
            logger.info(
                f"Phase 5: {len(dependencies)} module deps, "
                f"{len(cross_file_findings)} cross-file findings, "
                f"{len(circular)} circular imports"
            )
            
        except Exception as e:
            logger.warning(f"Phase 5 cross-file analysis failed: {e}")
            result.stats['phase5_cross_file_findings'] = 0
        
        # ========== PHASE 4: VALIDATION ==========
        logger.info(phase_header("THREE-GATE VALIDATION", "4"))
        
        validated = self.validation_manager.validate_all(all_findings)
        result.stats["after_validation"] = len(validated)
        logger.info(f"After Three-Gate: {len(validated)}")
        
        # AI Validation (optional)
        if self.ai_enabled and self.ai_api_key:
            logger.info("Running AI validation...")
            ai_manager = ValidationManager(ai_enabled=True, api_key=self.ai_api_key, ai_mode=self.ai_mode)
            validated = ai_manager.validate_all(validated)
            result.stats["after_ai"] = len(validated)
            logger.info(f"After AI: {len(validated)}")

        # ========== PHASE 4.3: DEDUPLICATION ==========
        if self.config.enable_deduplication:
            logger.info(phase_header("CROSS-SCAN DEDUPLICATION", "4.3"))

            try:
                from jsanalyzer.collection.finding_deduplicator import FindingDeduplicator
                deduplicator = FindingDeduplicator()
                validated = deduplicator.deduplicate(validated)

                # Get stats
                dedup_stats = deduplicator.get_stats()
                result.stats["unique_findings"] = dedup_stats.get('unique_findings', 0)
                result.stats["duplicate_findings"] = len([f for f in validated if f.metadata.get('is_duplicate')])

                logger.info(f"Total unique: {dedup_stats.get('total_unique_findings', 0)}")
                logger.info(f"New findings: {len([f for f in validated if not f.metadata.get('is_duplicate')])}")
                logger.info(f"Duplicates: {result.stats.get('duplicate_findings', 0)}")

                # Filter out duplicates if requested
                if self.config.hide_duplicates:
                    validated = [f for f in validated if not f.metadata.get('is_duplicate')]
                    logger.info(f"After hiding duplicates: {len(validated)}")

            except Exception as e:
                logger.warning(f"Deduplication failed: {e}")

        # ========== PHASE 4.4: WEBHOOK NOTIFICATIONS ==========
        if self.config.notifications.enabled:
            logger.info(phase_header("SENDING WEBHOOK NOTIFICATIONS", "4.4"))

            try:
                # FIXED: Don't mix asyncio.run() with existing event loop
                # asyncio.run() creates NEW loop which conflicts on Python 3.10+
                import asyncio
                from jsanalyzer.integrations.webhooks import WebhookNotifier

                notifier = WebhookNotifier(
                    webhook_url=self.config.notifications.webhook_url,
                    platform=self.config.notifications.platform
                )

                # Send notifications for high/critical findings
                high_severity = [f for f in validated
                                if f.severity.value in ['critical', 'high']]

                if high_severity:
                    logger.info(f"Sending {len(high_severity)} notifications to {self.config.notifications.platform}...")

                    # FIXED: Use asyncio.get_event_loop() consistently, not asyncio.run()
                    # asyncio.run() creates a NEW event loop which conflicts with existing one
                    loop = asyncio.get_event_loop()
                    for finding in high_severity:
                        loop.run_until_complete(notifier.notify_finding(finding))
                        # Use loop.run_until_complete for sleep as well
                        loop.run_until_complete(asyncio.sleep(0.5))  # Small delay to avoid rate limiting

                    logger.info(f"✓ Sent {len(high_severity)} webhook notifications")
                else:
                    logger.info("No high/critical findings to notify")

            except Exception as e:
                logger.warning(f"Webhook notifications failed: {e}")

        
        # ========== PHASE 4.5: CONFIDENCE CALIBRATION ==========
        logger.info(phase_header("CONFIDENCE CALIBRATION", "4.5"))

        try:
            # Use enhanced calibrator that checks per-finding context metadata
            calibrator = ConfidenceCalibrator()
            calibrated = []
            for finding in progress_bar(validated, desc="🎯 Calibrating", unit="finding"):
                calibrated.append(calibrator.calibrate(finding))

            # Log calibration stats
            high_conf = sum(1 for f in calibrated if f.confidence >= 90)
            medium_conf = sum(1 for f in calibrated if 70 <= f.confidence < 90)
            low_conf = sum(1 for f in calibrated if f.confidence < 70)

            result.stats["confidence_high"] = high_conf
            result.stats["confidence_medium"] = medium_conf
            result.stats["confidence_low"] = low_conf

            logger.info(f"Confidence distribution: HIGH={high_conf}, MEDIUM={medium_conf}, LOW={low_conf}")

            validated = calibrated
        except Exception as e:
            logger.warning(f"Confidence calibration failed: {e}")

        # ========== PHASE 4.6: WITHIN-SCAN DEDUPLICATION ==========
        try:
            from jsanalyzer.collection.finding_deduplicator import FindingDeduplicator
            within_dedup = FindingDeduplicator()
            pre_dedup = len(validated)
            validated = within_dedup.deduplicate_within_scan(validated)
            if pre_dedup > len(validated):
                logger.info(f"Within-scan dedup: {pre_dedup} -> {len(validated)} findings")
        except Exception as e:
            logger.debug(f"Within-scan deduplication failed: {e}")
        
        # ========== PHASE 5: FALSE POSITIVE FILTER ==========
        logger.info(phase_header("FALSE POSITIVE FILTERING", "5"))
        
        final_findings = self.fp_filter.filter(validated)
        result.findings = final_findings
        result.stats["final_findings"] = len(final_findings)
        result.stats["fp_excluded"] = len(self.fp_filter.get_excluded())
        
        logger.info(f"Final findings: {len(final_findings)}")
        logger.info(f"False positives excluded: {result.stats['fp_excluded']}")
        
        # ========== PHASE 5.5: ACTIVE VERIFICATION (OPTIONAL) ==========
        if self.verify_enabled:
            logger.info(phase_header("ACTIVE VERIFICATION", "5.5"))
            
            final_findings = self._run_verification(
                final_findings,
                base_url=f"https://{domain}" if not self.base_url else self.base_url
            )
            
            verified_count = sum(
                1 for f in final_findings 
                if hasattr(f, 'metadata') and f.metadata.get('badge')
            )
            result.stats["verified_active"] = verified_count
            logger.info(f"Verified ACTIVE findings: {verified_count}")
        
        # ========== PHASE 5.6: BLIND/OOB DETECTION (OPTIONAL) ==========
        if self.blind_detect_enabled:
            logger.info(phase_header("BLIND/OOB VULNERABILITY DETECTION", "5.6"))
            
            final_findings = self._run_blind_verification(
                final_findings,
                base_url=f"https://{domain}" if not self.base_url else self.base_url
            )
            
            blind_confirmed = sum(
                1 for f in final_findings
                if hasattr(f, 'metadata') and f.metadata.get('blind_verified')
            )
            result.stats["blind_confirmed"] = blind_confirmed
            if blind_confirmed:
                logger.warning(f"🔴 BLIND VULNS CONFIRMED: {blind_confirmed}")
        
        # ========== PHASE 6: POC GENERATION ==========
        logger.info(phase_header("POC GENERATION", "6"))
        
        poc_count = 0
        for finding in progress_bar(final_findings, desc="🧪 Generating POCs", unit="poc"):
            try:
                self.poc_generator.generate(finding)
                poc_count += 1
            except Exception as e:
                logger.debug(f"POC error: {e}")
        
        result.stats["pocs_generated"] = poc_count
        logger.info(f"POCs generated: {poc_count}")
        
        # ========== PHASE 7: REPORTING ==========
        logger.info(phase_header("REPORT GENERATION", "7"))
        
        self.reporter.set_excluded_findings(self.fp_filter.get_excluded())
        
        # Generate Confirmed Reports (Zero False Positive)
        confirmed_json = scan_folder / f"confirmed_report_{domain.replace('.', '_')}.json"
        confirmed_html = scan_folder / f"confirmed_report_{domain.replace('.', '_')}.html"
        
        self.reporter.generate(final_findings, result.stats, "json", output_path=confirmed_json)
        self.reporter.generate(final_findings, result.stats, "html", output_path=confirmed_html)

        # Generate Potential Bug Reports (High Recall)
        # Use validated findings (before FP filtering) to capture all potential issues
        potential_json = scan_folder / f"potential_bug_report_{domain.replace('.', '_')}.json"
        potential_html = scan_folder / f"potential_bug_report_{domain.replace('.', '_')}.html"
        
        # Calculate potential stats
        potential_stats = result.stats.copy()
        potential_stats["potential_findings_count"] = len(validated)
        
        self.reporter.generate(validated, potential_stats, "json", output_path=potential_json)
        self.reporter.generate(validated, potential_stats, "html", output_path=potential_html)
        
        result.reports = {
            "confirmed_json": str(confirmed_json),
            "confirmed_html": str(confirmed_html),
            "potential_json": str(potential_json),
            "potential_html": str(potential_html)
        }
        
        # result.reports is set above
        logger.info(f"📄 All outputs saved to: {scan_folder}")
        
        # Final stats
        result.duration_seconds = (datetime.now() - start_time).total_seconds()
        
        # Save complete result
        self._save_result(result, scan_folder)
        
        # Generate Specs and Hooks in scan folder
        self.spec_generator.output_dir = scan_folder
        self.hook_generator.output_dir = scan_folder
        self.spec_generator.generate(final_findings, domain)
        self.hook_generator.generate(domain)
        
        # ========== PHASE 8: GRAPH DATABASE EXPORT ==========
        logger.info(phase_header("GRAPH DATABASE EXPORT", "8"))
        
        try:
            # Add files to graph
            for js_path in js_files:
                try:
                    with open(js_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                    self.graph_exporter.add_file(
                        file_path=str(js_path),
                        lines=content.count('\n') + 1
                    )
                except Exception:
                    self.graph_exporter.add_file(file_path=str(js_path))
            
            # Add findings to graph
            findings_added = self.graph_exporter.add_findings(final_findings)
            
            # Export graph
            cypher_path = self.graph_exporter.export_cypher(f"graph_{domain}.cypher")
            json_graph_path = self.graph_exporter.export_json(f"graph_{domain}.json")
            
            result.reports["graph_cypher"] = str(cypher_path)
            result.reports["graph_json"] = str(json_graph_path)
            
            graph_summary = self.graph_exporter.get_summary()
            result.stats["graph_nodes"] = graph_summary["total_nodes"]
            result.stats["graph_relationships"] = graph_summary["total_relationships"]
            
            logger.info(f"Graph exported: {graph_summary['total_nodes']} nodes, {graph_summary['total_relationships']} relationships")
            logger.info(f"Cypher script: {cypher_path}")
            logger.info(f"JSON graph: {json_graph_path}")
            
            # Log example query for finding taint paths
            example_query = self.graph_exporter.generate_query("location.search", "eval")
            logger.debug(f"Example Cypher query for taint path analysis:\n{example_query[:200]}...")
            
        except Exception as e:
            logger.warning(f"Graph export failed: {e}")
        
        # Print summary
        self._print_summary(result)
        
        return result
    
    def scan_files(
        self,
        target: str,
        recursive: bool = True,
        resume: bool = False
    ) -> ScanResult:
        """
        Scan local JavaScript files.
        
        Args:
            target: File or directory path
            recursive: Scan subdirectories
        
        Returns:
            ScanResult
        """
        start_time = datetime.now()
        result = ScanResult(domain="local")
        
        self._print_banner()
        
        # Create unique scan folder
        target_name = Path(target).stem if Path(target).is_file() else Path(target).name
        scan_folder = self._create_scan_folder(f"local_{target_name}")
        result.stats["scan_folder"] = str(scan_folder)
        
        target_path = Path(target)
        
        if target_path.is_file():
            js_files = [target_path]
        elif target_path.is_dir():
            pattern = "**/*.js" if recursive else "*.js"
            js_files = list(target_path.glob(pattern))
            # Filter node_modules and tests
            js_files = [f for f in js_files 
                       if 'node_modules' not in str(f) 
                       and 'test' not in str(f).lower()]
        else:
            logger.error(f"Invalid target: {target}")
            return result
        
        # Reconstruct maps here too
        new_files = []
        for js_path in js_files:
             try:
                 reconstructed = self.source_reconstructor.process_file(str(js_path))
                 if reconstructed:
                    new_files.extend([Path(p) for p in reconstructed])
             except Exception as e:
                 logger.debug(f"Source map reconstruction error for {js_path}: {e}")
        if new_files:
            logger.info(f"Reconstructed {len(new_files)} original source files from maps")
            js_files.extend(new_files)
            
        # PHASE 5: Incremental scanning - only scan changed files
        if getattr(self.config, 'enable_incremental', True) and len(js_files) > 1:
            try:
                from jsanalyzer.collection.incremental import IncrementalScanner
                incremental = IncrementalScanner()
                file_paths = [str(f) for f in js_files]
                changed_paths = incremental.get_changed_files(file_paths)

                if len(changed_paths) < len(file_paths):
                    logger.info(
                        f"Incremental scan: {len(changed_paths)}/{len(file_paths)} files changed"
                    )
                    js_files = [Path(p) for p in changed_paths]

                    # Save cache after scan completes (deferred)
                    self._incremental_scanner = incremental
                else:
                    self._incremental_scanner = incremental
            except Exception as e:
                logger.debug(f"Incremental scanning unavailable: {e}")
                self._incremental_scanner = None
        else:
            self._incremental_scanner = None

        result.js_files_scanned = len(js_files)
        logger.info(f"Scanning {len(js_files)} JavaScript files...")
        
        # ========== URL & SUBDOMAIN EXTRACTION (local scan) ==========
        logger.info(phase_header("URL & SUBDOMAIN EXTRACTION"))
        
        # Get target domain from scope filter if available
        target_domain = getattr(self.scope_filter, 'target_domain', None)
        
        try:
            url_extractor = URLExtractor(target_domain=target_domain)
            url_extraction_result = extract_urls_from_files(
                [str(f) for f in js_files], 
                target_domain=target_domain
            )
            
            # Save extracted URLs to scan folder
            saved_files = url_extractor.save_results(url_extraction_result, str(scan_folder))
            
            result.stats["urls_extracted"] = len(url_extraction_result.urls)
            result.stats["subdomains_from_js"] = len(url_extraction_result.subdomains)
            result.stats["endpoints_extracted"] = len(url_extraction_result.endpoints)
            result.stats["out_of_scope_urls"] = len(url_extraction_result.out_of_scope)
            
            logger.info(f"📍 URLs found: {len(url_extraction_result.urls)}")
            logger.info(f"🌐 Subdomains: {len(url_extraction_result.subdomains)}")
            logger.info(f"🔗 API endpoints: {len(url_extraction_result.endpoints)}")
            
            if target_domain:
                logger.info(f"🚫 Out-of-scope filtered: {len(url_extraction_result.out_of_scope)}")
            else:
                logger.info("   ℹ️  No target domain set - all URLs included")
                logger.info("   Tip: Use --scope example.com to filter third-party URLs")
                
            if saved_files.get('subdomains'):
                logger.info(f"   Saved to: {saved_files['subdomains']}")
            if saved_files.get('endpoints'):
                logger.info(f"   Endpoints: {saved_files['endpoints']}")
            if saved_files.get('html_report'):
                logger.info(f"   HTML Report: {saved_files['html_report']}")
                
        except Exception as e:
            logger.warning(f"URL extraction error: {e}")
            result.stats["urls_extracted"] = 0
        
        all_findings: List[Finding] = []
        
        # Run parallel analysis
        # For local scan we can just mock the list of dicts
        files_to_scan = []
        from jsanalyzer.core.state_manager import StateManager
        state_manager = StateManager(str(self.output_dir), "local")
        
        processed_hashes = set()
        if resume:
            processed_hashes = state_manager.get_processed_hashes()
            
        for js_path in progress_bar(js_files, desc="📋 Hashing files", unit="file"):
            try:
                with open(js_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                f_hash = StateManager.compute_hash(content)
                state_manager.add_file(str(js_path), f_hash)

                if f_hash not in processed_hashes:
                    files_to_scan.append({'path': str(js_path), 'hash': f_hash})
            except Exception as e:
                logger.warning(f"Failed to process file {js_path} for scanning: {e}")
        
        state_manager.close()
        all_findings = self.run_parallel_analysis(files_to_scan, "local")

        # ========== INTER-FILE TAINT ANALYSIS (Phase 3) ==========
        if self.deep_mode or self.cross_file:
            logger.info(phase_header("INTER-FILE TAINT ANALYSIS (scan_files)", "3.5"))
            try:
                file_contents = {}
                for f_info in files_to_scan:
                    fpath = f_info['path'] if isinstance(f_info, dict) else str(f_info)
                    try:
                        with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
                            file_contents[fpath] = f.read()
                    except Exception as e:
                        logger.warning(f"Failed to read {fpath} for inter-file analysis: {e}")

                cross_file_flows = self.inter_file_analyzer.analyze_files(file_contents)

                for flow in cross_file_flows:
                    cross_file_finding = Finding(
                        vulnerability_type=VulnerabilityType.DOM_XSS,
                        severity=Severity.HIGH,
                        title=f"Cross-File Taint Flow: {flow.source_export} → {flow.sink_expression}",
                        description=(
                            f"**Inter-Module Vulnerability Detected**\n\n"
                            f"**Source:** `{flow.source_file}` (line {flow.source_line})\n"
                            f"- Export: `{flow.source_export}`\n\n"
                            f"**Sink:** `{flow.sink_file}` (line {flow.sink_line})\n"
                            f"- Expression: `{flow.sink_expression}`\n\n"
                            f"**Import Chain:** {' → '.join(flow.import_chain)}"
                        ),
                        location=Location(
                            file_path=flow.sink_file,
                            line_start=flow.sink_line,
                            line_end=flow.sink_line
                        ),
                        ast_score=flow.confidence / 100.0,
                        context_score=0.8,
                        exploit_score=0.85
                    )
                    cross_file_finding.metadata['cross_file'] = True
                    cross_file_finding.metadata['source_file'] = flow.source_file
                    all_findings.append(cross_file_finding)

                inter_file_report = self.inter_file_analyzer.get_report()
                result.stats["inter_file_flows"] = len(cross_file_flows)
                result.stats["tainted_exports"] = inter_file_report.get("tainted_exports", 0)
                logger.info(f"Cross-file flows detected: {len(cross_file_flows)}")
            except Exception as e:
                logger.warning(f"Inter-file analysis failed: {e}")
                result.stats["inter_file_flows"] = 0

        # ========== EARLY DEDUPLICATION (Before AI to save API credits!) ==========
        # CRITICAL: Deduplicate BEFORE AI validation to avoid:
        # - Sending 22,114 findings to AI when 99.96% are duplicates
        # - Wasting API credits on duplicate findings
        # - Iterating through 22k findings just to check cache
        # - Hitting rate limits unnecessarily
        logger.info(phase_header("DEDUPLICATION (Before AI Validation)"))
        try:
            from jsanalyzer.collection.finding_deduplicator import FindingDeduplicator
            early_dedup = FindingDeduplicator()
            pre_dedup = len(all_findings)
            all_findings = early_dedup.deduplicate_within_scan(all_findings)
            logger.info(f"✅ Deduplication: {pre_dedup} -> {len(all_findings)} findings")
            logger.info(f"   Saved {pre_dedup - len(all_findings)} duplicate AI API calls")
        except Exception as e:
            logger.warning(f"Early deduplication failed: {e}")

        # UPGRADE: Use Next-Gen AI Validation Engine with Chain-of-Thought
        logger.info(phase_header("NEXT-GEN AI VALIDATION (Chain-of-Thought)", "4"))
        
        ai_engine = AIValidationEngine()
        if self.ai_enabled and self.ai_api_key and ai_engine.is_enabled():
            logger.info("🧠 AI Engine Active: Analyzing findings with Step-by-Step Reasoning...")
            logger.info(f"   Providers: {[p.name for p in ai_engine.available_providers]}")
            
            # Use smart batching for efficiency
            ai_results = ai_engine.validate_findings_batch(all_findings)
            
            validated = []
            for finding in all_findings:
                # Find matching result
                f_id = getattr(finding, 'id', 'unknown')
                result = next((r for r in ai_results if r.finding_id == f_id), None)
                
                if result:
                    # Enrich finding with AI insights
                    finding.ai_score = result.confidence
                    finding.metadata['ai_validation'] = {
                        "is_valid": result.is_valid,
                        "confidence": result.confidence,
                        "reasoning": result.reasoning,
                        "source": result.source_identified,
                        "sink": result.sink_identified,
                        "sanitization": result.sanitization_found,
                        "remediation": result.remediation
                    }
                    
                    # If AI confirms it's valid (High Confidence)
                    if result.is_valid and result.confidence >= 0.7:
                        validated.append(finding)
                    # Use fallback if AI is unsure? For now, strict mode.
                else:
                    # No AI result, keep if high confidence from static analysis
                    if finding.confidence >= 80:
                        validated.append(finding)
            
            logger.info(f"✅ AI Validation Complete: {len(validated)} confirmed exploitable findings")
        else:
             # Fallback to legacy Three-Gate if AI not enabled
             logger.info("ℹ️  AI Validation disabled/unavailable. Using Standard Three-Gate Validation.")
             validated = self.validation_manager.validate_all(all_findings)

        # NOTE: Deduplication now happens EARLY (before AI validation) to save API credits
        # and avoid processing thousands of duplicates through expensive operations

        # ========== PHASE 7: WEAPONIZATION (Exploitability + Smart Payloads) ==========
        logger.info(phase_header("WEAPONIZATION (Exploitability Scoring + Smart Payloads)", "7"))
        
        # Import Phase 7 modules
        from jsanalyzer.analysis.exploitability_scorer import score_findings
        from jsanalyzer.payloads.smart_payloads import enrich_findings_with_payloads
        
        # Calculate exploitability scores (0-10)
        logger.info("🎯 Calculating Exploitability Scores...")
        validated = score_findings(validated)
        
        # Generate context-aware payloads
        logger.info("💣 Generating Smart Payloads...")
        validated = enrich_findings_with_payloads(validated)
        
        logger.info(f"✅ Weaponization Complete: {len(validated)} findings enriched")
        
        # Exploit Chain Discovery for Local Scan
        logger.info("Running Exploit Chain Discovery...")
        chain_detector = ExploitChainDetector()
        chains = chain_detector.detect_chains(validated)
        if chains:
            logger.info(f"🔥 Discovered {len(chains)} EXPLOIT CHAINS!")
            validated.extend(chains)
        
        # ========== PHASE 8: ATTACK SURFACE MAPPING ==========
        logger.info(phase_header("ATTACK SURFACE MAPPING", "8"))
        
        # Import Phase 8 modules
        from jsanalyzer.analysis.flow_graph_analyzer import analyze_flow_graph
        from jsanalyzer.analysis.auth_context_simulator import simulate_auth_contexts
        
        # Build flow graph
        logger.info("📊 Building Business Logic Flow Graph...")
        # Convert file dicts to objects with .content attribute for flow_graph_analyzer
        parsed_for_graph = []
        for f_info in files_to_scan:
            try:
                fpath = f_info['path'] if isinstance(f_info, dict) else str(f_info)
                with open(fpath, 'r', encoding='utf-8', errors='ignore') as fh:
                    content = fh.read()
                from types import SimpleNamespace
                parsed_for_graph.append(SimpleNamespace(content=content, url=fpath, file_path=fpath))
            except Exception as e:
                logger.debug(f"Failed to read {f_info} for flow graph: {e}")
        flow_graph = analyze_flow_graph(parsed_for_graph)
        flow_graph_path = scan_folder / "flow_graph.md"
        flow_graph.save_mermaid(flow_graph_path)
        logger.info(f"   Flow graph saved: {flow_graph_path.name}")
        
        # Simulate auth contexts
        logger.info("🔐 Simulating Auth Contexts (Unauth/User/Admin)...")
        auth_report = simulate_auth_contexts(parsed_for_graph)
        auth_report_path = scan_folder / "auth_context_report.md"
        auth_report.save(auth_report_path)
        logger.info(f"   Auth report saved: {auth_report_path.name}")
        
        # Add privilege escalation risks to findings
        for risk in auth_report.privilege_escalation_risks:
            # FIXED: Use proper Finding constructor with location parameter
            validated.append(Finding(
                title=risk['title'],
                description=risk['description'],
                severity=Severity.HIGH if risk['severity'] == 'HIGH' else Severity.CRITICAL,
                ast_score=0.85,  # Use score fields instead of 'confidence'
                context_score=0.85,
                vulnerability_type=VulnerabilityType.AUTH_BYPASS,
                location=Location(
                    file_path=risk['file'],
                    line_start=risk['line'],
                    line_end=risk['line']
                )
            ))
        
        logger.info(f"✅ Attack Surface Mapping Complete")

        # ========== CONFIDENCE CALIBRATION (scan_files) ==========
        try:
            calibrator = ConfidenceCalibrator()
            calibrated = []
            for finding in validated:
                calibrated.append(calibrator.calibrate(finding))
            validated = calibrated
            logger.info(f"Confidence calibration applied to {len(validated)} findings")
        except Exception as e:
            logger.debug(f"Confidence calibration failed: {e}")

        # NOTE: Within-scan deduplication now happens EARLY (after AI validation, before weaponization)
        # to avoid processing thousands of duplicates through expensive operations

        final_findings = self.fp_filter.filter(validated)
        
        # ========== ACTIVE VERIFICATION (if enabled) ==========
        if self.verify_enabled:
            logger.info(phase_header("ACTIVE VERIFICATION"))
            
            if not self.base_url:
                logger.warning("⚠️  --base-url not provided. Endpoint verification skipped.")
                logger.warning("   Secrets will still be verified if they are verifiable types.")
                logger.info("   Tip: Use --base-url https://target.com to verify endpoints")
            
            final_findings = self._run_verification(
                final_findings,
                base_url=self.base_url
            )
            
            verified_count = sum(
                1 for f in final_findings 
                if hasattr(f, 'metadata') and f.metadata.get('badge')
            )
            logger.info(f"Verified findings with badges: {verified_count}")
        
        result.findings = final_findings
        result.stats = {
            "files_scanned": len(js_files),
            "raw_findings": len(all_findings),
            "validated": len(validated),
            "final": len(final_findings),
            "scan_folder": str(scan_folder)
        }
        
        # ========== POC GENERATION ==========
        logger.info(phase_header("POC GENERATION"))
        
        poc_count = 0
        for finding in progress_bar(final_findings, desc="🧪 Generating POCs", unit="poc"):
            try:
                self.poc_generator.generate(finding)
                poc_count += 1
            except Exception as e:
                logger.debug(f"POC error for {finding.title}: {e}")
        
        result.stats["pocs_generated"] = poc_count
        logger.info(f"POCs generated: {poc_count} (saved to {self.poc_generator.output_dir})")
        
        # Reports - Two-Tier Generation
        # Tier 1: Confirmed (Zero False Positive)
        confirmed_json = scan_folder / "confirmed_report.json"
        confirmed_html = scan_folder / "confirmed_report.html"
        
        self.reporter.generate(final_findings, result.stats, "json", output_path=confirmed_json)
        self.reporter.generate(final_findings, result.stats, "html", output_path=confirmed_html)
        
        # Tier 2: Potential (High Recall)
        # Use RAW findings (all_findings) to ensure we capture EVERYTHING
        potential_json = scan_folder / "potential_bug_report.json"
        potential_html = scan_folder / "potential_bug_report.html"
        
        potential_stats = result.stats.copy()
        potential_stats['total_scan_findings'] = len(all_findings)
        
        self.reporter.generate(all_findings, potential_stats, "json", output_path=potential_json)
        self.reporter.generate(all_findings, potential_stats, "html", output_path=potential_html)

        result.reports = {
            "confirmed_json": str(confirmed_json),
            "confirmed_html": str(confirmed_html),
            "potential_json": str(potential_json),
            "potential_html": str(potential_html)
        }

        # PHASE 6: PDF report generation
        if getattr(self.config, 'enable_pdf_export', False):
            try:
                from jsanalyzer.reporting.pdf_exporter import PDFReportGenerator
                pdf_gen = PDFReportGenerator()
                pdf_path = scan_folder / "security_report.pdf"
                pdf_result = pdf_gen.generate(
                    findings=final_findings,
                    output_path=str(pdf_path),
                    target_name=target_name,
                )
                if pdf_result:
                    result.reports["pdf"] = pdf_result
                    logger.info(f"PDF report generated: {Path(pdf_result).name}")
            except Exception as e:
                logger.debug(f"PDF generation failed: {e}")

        # Generate Specs and Hooks in scan folder
        self.spec_generator.output_dir = scan_folder
        self.hook_generator.output_dir = scan_folder
        self.spec_generator.generate(final_findings, "local_scan")
        self.hook_generator.generate("local")

        result.duration_seconds = (datetime.now() - start_time).total_seconds()

        # Save complete result to scan folder
        self._save_result(result, scan_folder)

        # PHASE 5: Save incremental scan cache
        if getattr(self, '_incremental_scanner', None):
            try:
                self._incremental_scanner.save()
            except Exception as e:
                logger.debug(f"Failed to save incremental cache: {e}")

        logger.info(f"\n📂 All outputs saved to: {scan_folder}")

        # PHASE 6: Rich dashboard summary
        try:
            from jsanalyzer.reporting.dashboard import ScanDashboard
            dashboard = ScanDashboard()
            dashboard.show_findings_table(final_findings)
            dashboard.show_summary(
                final_findings,
                files_scanned=len(js_files),
                scan_duration=result.duration_seconds,
                extra_stats={
                    "Raw Findings": len(all_findings),
                    "Validated": len(validated),
                }
            )
        except Exception as e:
            logger.debug(f"Dashboard display failed: {e}")
            self._print_summary(result)

        return result
    
    def scan_urls(
        self,
        urls: List[str],
        download: bool = True,
        threads: int = 10
    ) -> ScanResult:
        """
        Scan JavaScript files from URL list.
        
        Args:
            urls: List of JS file URLs to scan
            download: Download files (False = use cached)
            threads: Number of download threads
        
        Returns:
            ScanResult
        """
        import hashlib
        import requests
        from concurrent.futures import ThreadPoolExecutor, as_completed
        
        start_time = datetime.now()
        result = ScanResult(domain="url_scan")
        
        self._print_banner()
        logger.info(f"🔗 Scanning {len(urls)} JS URLs")
        
        # Create js_files directory
        js_dir = self.output_dir / "js_files"
        js_dir.mkdir(parents=True, exist_ok=True)
        
        downloaded_files = []
        
        if download:
            logger.info(f"📥 Downloading JS files with {threads} threads...")
            
            def download_js(url: str) -> tuple:
                """Download single JS file (with path traversal protection)."""
                try:
                    # Create safe filename from URL
                    url_hash = hashlib.md5(url.encode()).hexdigest()[:8]
                    safe_name = url.replace('https://', '').replace('http://', '')
                    # SECURITY: Remove path traversal sequences
                    safe_name = safe_name.replace('..', '').replace('\\', '_')
                    safe_name = safe_name.replace('/', '_').replace('?', '_')
                    # SECURITY: Remove null bytes and other dangerous characters
                    safe_name = safe_name.replace('\x00', '').replace(':', '_')
                    safe_name = safe_name[:100]
                    filename = f"{safe_name}_{url_hash}.js"
                    filepath = js_dir / filename
                    
                    # SECURITY: Verify path stays in js_dir
                    resolved = filepath.resolve()
                    if not str(resolved).startswith(str(js_dir.resolve())):
                        logger.error(f"Path traversal attempt in URL: {url[:50]}")
                        return (None, url, "path traversal blocked")
                    
                    # Skip if already downloaded
                    if filepath.exists():
                        return (str(filepath), url, "cached")
                    
                    resp = requests.get(url, timeout=30, headers={
                        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                    })
                    resp.raise_for_status()
                    
                    with open(filepath, 'w', encoding='utf-8') as f:
                        f.write(resp.text)
                    
                    return (str(filepath), url, "downloaded")
                except Exception as e:
                    return (None, url, str(e))
            
            with ThreadPoolExecutor(max_workers=threads) as executor:
                futures = {executor.submit(download_js, url): url for url in urls}
                pbar = progress_counter(len(urls), desc="📥 Downloading JS", unit="file")
                for future in as_completed(futures):
                    filepath, url, status = future.result()
                    if filepath:
                        downloaded_files.append(filepath)
                        if status == "downloaded":
                            logger.debug(f"✓ {url}")
                    else:
                        logger.warning(f"✗ {url}: {status}")
                    pbar.update(1)
                pbar.close()
            
            logger.info(f"📥 Downloaded {len(downloaded_files)}/{len(urls)} files")
        else:
            # Use existing cached files
            downloaded_files = [str(f) for f in js_dir.glob("*.js")]
            logger.info(f"📂 Using {len(downloaded_files)} cached files")
        
        if not downloaded_files:
            logger.warning("No JS files to scan!")
            return result
        
        result.js_files_scanned = len(downloaded_files)
        
        # Prepare files for scanning
        from jsanalyzer.core.state_manager import StateManager
        state_manager = StateManager(str(self.output_dir), "url_scan")
        
        files_to_scan = []
        for js_path in downloaded_files:
            try:
                with open(js_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                f_hash = StateManager.compute_hash(content)
                state_manager.add_file(js_path, f_hash)
                files_to_scan.append({'path': js_path, 'hash': f_hash})
            except Exception as e:
                logger.debug(f"Error reading {js_path}: {e}")
        
        state_manager.close()
        
        logger.info(f"🔍 Analyzing {len(files_to_scan)} files...")
        
        # Run parallel analysis
        all_findings = self.run_parallel_analysis(files_to_scan, "url_scan")
        
        result.stats["raw_findings"] = len(all_findings)
        logger.info(f"Raw findings: {len(all_findings)}")

        # ========== INTER-FILE TAINT ANALYSIS (Phase 3) ==========
        if self.deep_mode or self.cross_file:
            logger.info(phase_header("INTER-FILE TAINT ANALYSIS (scan_urls)", "3.5"))
            try:
                file_contents = {}
                for f_info in files_to_scan:
                    fpath = f_info['path'] if isinstance(f_info, dict) else str(f_info)
                    try:
                        with open(fpath, 'r', encoding='utf-8', errors='ignore') as f:
                            file_contents[fpath] = f.read()
                    except Exception as e:
                        logger.warning(f"Failed to read {fpath} for inter-file analysis: {e}")

                cross_file_flows = self.inter_file_analyzer.analyze_files(file_contents)

                for flow in cross_file_flows:
                    cross_file_finding = Finding(
                        vulnerability_type=VulnerabilityType.DOM_XSS,
                        severity=Severity.HIGH,
                        title=f"Cross-File Taint Flow: {flow.source_export} → {flow.sink_expression}",
                        description=(
                            f"**Inter-Module Vulnerability Detected**\n\n"
                            f"**Source:** `{flow.source_file}` (line {flow.source_line})\n"
                            f"- Export: `{flow.source_export}`\n\n"
                            f"**Sink:** `{flow.sink_file}` (line {flow.sink_line})\n"
                            f"- Expression: `{flow.sink_expression}`\n\n"
                            f"**Import Chain:** {' → '.join(flow.import_chain)}"
                        ),
                        location=Location(
                            file_path=flow.sink_file,
                            line_start=flow.sink_line,
                            line_end=flow.sink_line
                        ),
                        ast_score=flow.confidence / 100.0,
                        context_score=0.8,
                        exploit_score=0.85
                    )
                    cross_file_finding.metadata['cross_file'] = True
                    cross_file_finding.metadata['source_file'] = flow.source_file
                    all_findings.append(cross_file_finding)

                inter_file_report = self.inter_file_analyzer.get_report()
                result.stats["inter_file_flows"] = len(cross_file_flows)
                result.stats["tainted_exports"] = inter_file_report.get("tainted_exports", 0)
                logger.info(f"Cross-file flows detected: {len(cross_file_flows)}")
            except Exception as e:
                logger.warning(f"Inter-file analysis failed: {e}")
                result.stats["inter_file_flows"] = 0
        
        # Validate and filter
        logger.info("Running Three-Gate validation...")
        validated = self.validation_manager.validate_all(all_findings)
        result.stats["after_validation"] = len(validated)
        logger.info(f"After validation: {len(validated)}")
        
        # AI validation if enabled
        if self.ai_enabled and self.ai_api_key:
            logger.info("Running AI validation...")
            ai_manager = ValidationManager(ai_enabled=True, api_key=self.ai_api_key, ai_mode=self.ai_mode)
            validated = ai_manager.validate_all(validated)
            result.stats["after_ai"] = len(validated)
            logger.info(f"After AI: {len(validated)}")

        # Confidence calibration + within-scan dedup
        try:
            calibrator = ConfidenceCalibrator()
            validated = [calibrator.calibrate(f) for f in validated]
        except Exception:
            pass
        try:
            from jsanalyzer.collection.finding_deduplicator import FindingDeduplicator
            validated = FindingDeduplicator().deduplicate_within_scan(validated)
        except Exception:
            pass

        final_findings = self.fp_filter.filter(validated)
        result.findings = final_findings
        result.stats["final_findings"] = len(final_findings)
        
        logger.info(f"Final findings: {len(final_findings)}")
        
        # Generate reports
        json_path = self.reporter.generate(final_findings, result.stats, "json")
        html_path = self.reporter.generate(final_findings, result.stats, "html")
        result.reports = {"json": json_path, "html": html_path}
        
        result.duration_seconds = (datetime.now() - start_time).total_seconds()
        
        self._print_summary(result)
        
        return result
    
    def _analyze_code(self, code: str, file_path: str) -> List[Finding]:
        """Run all detectors on code."""
        findings: List[Finding] = []
        
        # FIXED: Create ParsedFile instead of passing raw string
        from jsanalyzer.analysis.ast_parser import ASTParser
        parser = ASTParser()
        parsed_file = parser.parse(code, file_path=file_path)
        
        for detector in self.detectors:
            try:
                results = detector.detect(parsed_file, file_path)
                findings.extend(results)
            except Exception as e:
                logger.debug(f"{detector.__class__.__name__} error: {e}")
        
        return findings
    
    def _print_banner(self) -> None:
        """Print ASCII banner."""
        banner = """
╔════════════════════════════════════════════════════════════════════╗
║   ██╗███████╗ █████╗ ███╗   ██╗ █████╗ ██╗  ██╗   ██╗███████╗███████╗██████╗  ║
║   ██║██╔════╝██╔══██╗████╗  ██║██╔══██╗██║  ╚██╗ ██╔╝╚══███╔╝██╔════╝██╔══██╗ ║
║   ██║███████╗███████║██╔██╗ ██║███████║██║   ╚████╔╝   ███╔╝ █████╗  ██████╔╝ ║
║   ██║╚════██║██╔══██║██║╚██╗██║██╔══██║██║    ╚██╔╝   ███╔╝  ██╔══╝  ██╔══██╗ ║
║██╗██║███████║██║  ██║██║ ╚████║██║  ██║███████╗██║   ███████╗███████╗██║  ██║ ║
║╚═╝╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝╚═╝   ╚══════╝╚══════╝╚═╝  ╚═╝ ║
║                                                                              ║
║              Ultimate JavaScript Security Scanner v1.0.0                     ║
║                    Zero False Positive Architecture                          ║
║                          19 Vulnerability Detectors                          ║
╚════════════════════════════════════════════════════════════════════╝
        """
        print(banner)
    
    def _run_verification(
        self,
        findings: List[Finding],
        base_url: Optional[str] = None
    ) -> List[Finding]:
        """
        Run active verification on findings.
        
        Verifies:
        1. Secrets (Google API keys, Slack webhooks, etc.)
        2. Endpoints (check if they exist on the target)
        
        Args:
            findings: List of findings to verify
            base_url: Base URL for endpoint verification
            
        Returns:
            Updated findings with verification badges
        """
        try:
            # Create verifier
            verifier = ActiveVerifier(
                base_url=base_url or self.base_url,
                rate_limit=self.verify_rate_limit,
                timeout=10,
                max_concurrent=3  # Conservative to avoid WAF
            )
            
            # Collect verifiable findings
            secrets_to_verify = []
            endpoints_to_verify = []
            
            for finding in findings:
                metadata = getattr(finding, 'metadata', {})
                vuln_type = str(getattr(finding, 'vulnerability_type', '')).lower()
                
                # Check if this is a secret finding
                if 'secret' in vuln_type or metadata.get('secret_value'):
                    secret_value = metadata.get('secret_value', metadata.get('value', ''))
                    secret_type = metadata.get('secret_type', 'unknown')
                    if secret_value:
                        secrets_to_verify.append((secret_value, secret_type, finding.id))
                
                # Check if this is an endpoint finding
                elif 'endpoint' in vuln_type or metadata.get('endpoint'):
                    endpoint = metadata.get('endpoint') or metadata.get('orphaned_endpoint', '')
                    if endpoint:
                        endpoints_to_verify.append((endpoint, finding.id))
            
            logger.info(f"Verifying {len(secrets_to_verify)} secrets, {len(endpoints_to_verify)} endpoints...")
            
            # Run async verification
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            
            try:
                # Verify secrets
                if secrets_to_verify:
                    secret_results = loop.run_until_complete(
                        verifier.verify_secrets_batch(secrets_to_verify)
                    )
                    
                    # Map results to findings
                    for result in secret_results:
                        for finding in findings:
                            if finding.id == result.finding_id:
                                add_verification_badge(finding, result)
                                if result.is_active:
                                    logger.info(f"  ✅ [VERIFIED ACTIVE] Secret in {finding.id[:8]}")
                                break
                
                # Verify endpoints
                if endpoints_to_verify and base_url:
                    endpoint_results = loop.run_until_complete(
                        verifier.verify_endpoints_batch(endpoints_to_verify)
                    )
                    
                    # Map results to findings
                    for result in endpoint_results:
                        for finding in findings:
                            if finding.id == result.finding_id:
                                add_verification_badge(finding, result)
                                if result.is_gold:
                                    logger.info(f"  🥇 [GOLD] Endpoint exists: {result.endpoint}")
                                break
            finally:
                loop.close()
            
            # Log summary
            summary = verifier.get_summary()
            logger.info(f"Verification complete: {summary['secrets']['active']} active secrets, "
                       f"{summary['endpoints']['gold']} GOLD endpoints")
            
            return findings
            
        except Exception as e:
            logger.error(f"Verification error: {e}")
            return findings  # Return unmodified on error
    
    def _run_blind_verification(
        self,
        findings: List[Finding],
        base_url: str = None
    ) -> List[Finding]:
        """
        Run blind/OOB vulnerability verification.
        
        Detects blind vulnerabilities where the server or browser doesn't respond
        immediately - using Out-of-Band (OOB) callback techniques.
        
        Blind vulnerability types detected:
        - Blind XSS (stored XSS that triggers later)
        - Blind SSRF (server fetches attacker URL)
        - Blind XXE (XML parser fetches external entities)
        - Blind RCE (command injection with OOB callback)
        
        Args:
            findings: List of findings to check for blind vulns
            base_url: Base URL for payload injection
            
        Returns:
            Updated findings with blind verification results
        """
        try:
            from jsanalyzer.validation.active_poc_verifier import (
                OOBInteractionHandler, OOBProvider, ActivePoCVerifier, 
                VerificationConfig, ExploitabilityLevel
            )
            from jsanalyzer.poc_generator.hook_generator import BlindPayloadGenerator
            
            # Map provider string to enum
            provider_map = {
                'mock': OOBProvider.MOCK,
                'interactsh': OOBProvider.INTERACTSH,
                'burp': OOBProvider.BURP_COLLABORATOR,
                'custom': OOBProvider.CUSTOM
            }
            oob_provider = provider_map.get(self.oob_provider, OOBProvider.MOCK)
            
            logger.info(f"Starting blind/OOB verification with {oob_provider.value} provider...")
            
            # Filter for blind-verifiable findings (XSS, SSRF)
            blind_findings = []
            for finding in findings:
                vuln_type = str(getattr(finding, 'vulnerability_type', '')).lower()
                if any(t in vuln_type for t in ['xss', 'ssrf', 'xxe', 'rce', 'injection']):
                    blind_findings.append(finding)
            
            if not blind_findings:
                logger.info("No findings eligible for blind verification")
                return findings
            
            logger.info(f"Found {len(blind_findings)} findings eligible for blind verification")
            
            # Run async blind verification
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            
            try:
                async def run_blind_detection():
                    config = VerificationConfig(
                        enabled=True,
                        base_url=base_url or self.base_url or '',
                        rate_limit_rps=self.verify_rate_limit,
                        enable_blind_detection=True,
                        oob_provider=oob_provider,
                        oob_api_key=self.oob_api_key,
                        oob_server_url=self.oob_server,
                        oob_max_wait_time=self.oob_wait_time
                    )
                    
                    async with ActivePoCVerifier(config) as verifier:
                        # Inject blind payloads for each finding
                        for finding in blind_findings:
                            try:
                                result = await verifier.verify_finding_blind(
                                    finding, inject_payload=True
                                )
                                logger.debug(f"Registered blind check for {finding.id[:8]}")
                            except Exception as e:
                                logger.warning(f"Blind payload injection failed for {finding.id[:8]}: {e}")
                        
                        # Wait for OOB callbacks
                        logger.info(f"Waiting up to {self.oob_wait_time}s for OOB callbacks...")
                        confirmed = await verifier.wait_for_oob_callbacks(
                            timeout_seconds=self.oob_wait_time
                        )
                        
                        return confirmed, verifier.get_pending_blind_findings()
                
                confirmed_results, pending = loop.run_until_complete(run_blind_detection())
                
                # Update findings with blind verification results
                confirmed_count = 0
                for result in confirmed_results:
                    for finding in findings:
                        if finding.id == result.finding_id:
                            # Mark as CRITICAL - blind vuln confirmed!
                            finding.severity = Severity.CRITICAL
                            if not hasattr(finding, 'metadata'):
                                finding.metadata = {}
                            finding.metadata['blind_verified'] = True
                            finding.metadata['oob_triggered'] = True
                            finding.metadata['oob_canary_url'] = result.oob_canary_url
                            finding.metadata['oob_interaction_time'] = str(result.oob_interaction_time)
                            finding.metadata['badge'] = '🔴 BLIND CONFIRMED'
                            
                            # Update title to highlight blind confirmation
                            finding.title = f"🔴 BLIND {finding.title}"
                            
                            confirmed_count += 1
                            logger.warning(f"🔴 BLIND VULN CONFIRMED: {finding.id}")
                            break
                
                logger.info(f"Blind verification: {confirmed_count} confirmed, {len(pending)} pending")
                
            finally:
                loop.close()
            
            return findings
            
        except ImportError as e:
            logger.warning(f"Blind verification not available: {e}")
            return findings
        except Exception as e:
            logger.error(f"Blind verification error: {e}")
            return findings
    
    def _print_summary(self, result: ScanResult) -> None:
        """Print final summary."""
        summary = result.get_summary()
        
        print("\n" + "=" * 60)
        print("🎯 SCAN COMPLETE")
        print("=" * 60)
        print(f"⏱️  Duration: {result.duration_seconds:.1f}s")
        print(f"🌐 Subdomains: {len(result.subdomains)}")
        print(f"📄 JS Files: {result.js_files_scanned}")
        print(f"📚 Libraries: {len(result.libraries_detected)}")
        print()
        print("🔍 VULNERABILITIES FOUND:")
        print(f"   🔴 Critical: {summary['critical']}")
        print(f"   🟠 High:     {summary['high']}")
        print(f"   🟡 Medium:   {summary['medium']}")
        print(f"   🟢 Low:      {summary['low']}")
        print(f"   📊 Total:    {summary['total']}")
        print()
        
        if result.findings:
            print("🚨 TOP FINDINGS:")
            for i, f in enumerate(result.findings[:10], 1):
                print(f"   {i}. [{f.severity.value}] {f.title}")
        
        print()
        print(f"📁 Reports: {result.reports.get('html', 'N/A')}")
        print("=" * 60)
    
    def _save_result(self, result: ScanResult, scan_folder: Optional[Path] = None) -> None:
        """Save complete result to JSON."""
        output = {
            "domain": result.domain,
            "timestamp": result.timestamp,
            "duration_seconds": result.duration_seconds,
            "summary": result.get_summary(),
            "stats": result.stats,
            "subdomains": list(result.subdomains),
            "libraries": result.libraries_detected,
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity.value,
                    "type": f.vulnerability_type.value,
                    "confidence": f.confidence,
                    "file": f.source_url,
                    "line": f.location.line_start if f.location else None
                }
                for f in result.findings
            ],
            "reports": result.reports
        }
        
        # Save to scan folder if provided, otherwise to output_dir
        output_dir = scan_folder if scan_folder else self.output_dir
        output_file = output_dir / "scan_result.json"
        with open(output_file, 'w') as f:
            json.dump(output, f, indent=2)
        
        logger.info(f"Complete result saved: {output_file}")


# Convenience function
def scan(
    target: str,
    cookies: Optional[str] = None,
    ai_key: Optional[str] = None
) -> ScanResult:
    """
    Quick scan function.
    
    Args:
        target: Domain or file/directory path
        cookies: Optional cookies file
        ai_key: Optional AI API key
    
    Returns:
        ScanResult
    """
    analyzer = UltimateJSAnalyzer(
        ai_enabled=ai_key is not None,
        ai_api_key=ai_key
    )
    
    # Check if target is a domain or file
    target_path = Path(target)
    if target_path.exists():
        return analyzer.scan_files(target)
    else:
        return analyzer.scan_domain(target, cookies_file=cookies)
