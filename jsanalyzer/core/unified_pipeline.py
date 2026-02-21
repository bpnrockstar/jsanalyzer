"""
Unified Scanning Pipeline - Production Grade Architecture
Combines best of scanner.py and ultimate.py into coherent phases.

Supports 5 scan profiles:
- quick: Regex patterns only (~30 seconds)
- standard: AST + taint analysis (~5 minutes)  
- deep: Full pipeline with AI validation (~30 minutes)
- recon-only: Collection without analysis
- active: With fuzzing and verification
"""

import logging
from pathlib import Path
from typing import List, Dict, Any, Optional, Set
from dataclasses import dataclass, field
from enum import Enum
import time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed

from jsanalyzer.core.finding import Finding, Severity
from jsanalyzer.core.detector_isolation import DetectorCircuitBreaker, apply_error_isolation
from jsanalyzer.core.safe_file_manager import SafeFileManager
from jsanalyzer.progress import PhaseTimer, progress_bar, phase_header

logger = logging.getLogger(__name__)


class ScanProfile(str, Enum):
    """Scan profiles optimized for different use cases."""
    QUICK = "quick"           # 30s - Regex only, high confidence patterns
    STANDARD = "standard"     # 5m - AST + taint, production default
    DEEP = "deep"             # 30m - Full pipeline + AI validation
    RECON_ONLY = "recon"      # Variable - Collection only, no analysis
    ACTIVE = "active"         # Variable - With active fuzzing/verification


@dataclass
class ProfileConfig:
    """Configuration for a scan profile."""
    name: str
    description: str
    
    # Phase toggles
    enable_recon: bool = True
    enable_preprocessing: bool = True
    enable_ast_analysis: bool = True
    enable_taint_tracking: bool = True
    enable_business_logic: bool = True
    enable_ai_validation: bool = False
    enable_active_verification: bool = False
    enable_cross_file: bool = False
    
    # Detector selection
    detector_groups: List[str] = field(default_factory=list)  # ['core', 'extended', 'experimental']
    
    # Performance
    max_file_size: int = 50 * 1024 * 1024  # 50MB
    parallel_workers: int = 4
    timeout_per_file: int = 300  # 5 minutes
    
    # Confidence threshold
    min_confidence: float = 0.70
    
    # Output
    generate_pocs: bool = True
    generate_reports: bool = True
    
    @classmethod
    def quick(cls) -> 'ProfileConfig':
        """Quick scan - regex patterns only, high confidence."""
        return cls(
            name="quick",
            description="Fast regex-based scan for high-confidence patterns (30s)",
            enable_ast_analysis=False,
            enable_taint_tracking=False,
            enable_business_logic=False,
            enable_cross_file=False,
            detector_groups=['regex_only'],
            parallel_workers=8,
            timeout_per_file=30,
            min_confidence=0.85,
            generate_pocs=False
        )
    
    @classmethod
    def standard(cls) -> 'ProfileConfig':
        """Standard scan - AST + taint analysis, production default."""
        return cls(
            name="standard",
            description="Production scan with AST and taint analysis (5m)",
            enable_ast_analysis=True,
            enable_taint_tracking=True,
            enable_business_logic=True,
            enable_cross_file=False,
            detector_groups=['core'],
            parallel_workers=4,
            timeout_per_file=300,
            min_confidence=0.70
        )
    
    @classmethod
    def deep(cls) -> 'ProfileConfig':
        """Deep scan - full pipeline with AI validation."""
        return cls(
            name="deep",
            description="Comprehensive scan with AI validation and graph analysis (30m)",
            enable_ast_analysis=True,
            enable_taint_tracking=True,
            enable_business_logic=True,
            enable_ai_validation=True,
            enable_cross_file=True,
            detector_groups=['core', 'extended'],
            parallel_workers=2,
            timeout_per_file=900,
            min_confidence=0.60
        )
    
    @classmethod
    def recon_only(cls) -> 'ProfileConfig':
        """Recon only - collect JS files without analysis."""
        return cls(
            name="recon",
            description="Collection and preprocessing only, no vulnerability detection",
            enable_recon=True,
            enable_preprocessing=True,
            enable_ast_analysis=False,
            enable_taint_tracking=False,
            enable_business_logic=False,
            detector_groups=[],
            parallel_workers=8,
            min_confidence=0.0,
            generate_pocs=False
        )
    
    @classmethod
    def active(cls) -> 'ProfileConfig':
        """Active scan - includes fuzzing and verification."""
        return cls(
            name="active",
            description="Active testing with fuzzing and PoC verification",
            enable_ast_analysis=True,
            enable_taint_tracking=True,
            enable_business_logic=True,
            enable_active_verification=True,
            detector_groups=['core', 'active_fuzzers'],
            parallel_workers=2,
            timeout_per_file=600,
            min_confidence=0.75
        )


@dataclass
class ScanResult:
    """Result of a complete scan."""
    findings: List[Finding] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    reports: Dict[str, str] = field(default_factory=dict)
    execution_time: float = 0.0
    profile: Optional[ProfileConfig] = None
    
    def get_by_severity(self, severity: Severity) -> List[Finding]:
        """Filter findings by severity."""
        return [f for f in self.findings if f.severity == severity]
    
    def get_confirmed(self) -> List[Finding]:
        """Get only confirmed findings (high confidence)."""
        return [f for f in self.findings if f.calculate_confidence() >= 85.0]
    
    def summary(self) -> Dict[str, int]:
        """Get finding count summary."""
        return {
            'total': len(self.findings),
            'critical': len(self.get_by_severity(Severity.CRITICAL)),
            'high': len(self.get_by_severity(Severity.HIGH)),
            'medium': len(self.get_by_severity(Severity.MEDIUM)),
            'low': len(self.get_by_severity(Severity.LOW)),
            'info': len(self.get_by_severity(Severity.INFO)),
            'confirmed': len(self.get_confirmed())
        }


class UnifiedScanPipeline:
    """
    Unified scanning pipeline combining best practices from all scanners.
    
    Architecture:
    1. Recon Phase - Domain enumeration, JS collection
    2. Preprocessing - Deduplication, deobfuscation, source maps
    3. Analysis - AST parsing, taint tracking, detectors
    4. Validation - Confidence calibration, FP filtering
    5. Enrichment - AI validation, exploit chains, CVSS
    6. Verification - Active testing (if enabled)
    7. Reporting - Multi-format output
    
    Focus: 10-15 high-quality detectors, not 35+ shallow ones.
    """
    
    # Core detector set (10 high-quality detectors)
    CORE_DETECTORS = [
        'dom_xss',              # Best detector - sophisticated taint analysis
        'eval_injection',       # 16 issue types, framework-aware
        'prototype_pollution',  # NEW - will build with gadget detection
        'open_redirect',        # NEW - framework-aware redirect tracking
        'ssrf',                 # NEW - URL construction taint analysis
        'business_logic',       # Price, auth bypass, race conditions
        'jwt_vulnerabilities',  # NEW - algorithm confusion, weak secrets
        'auth_bypass',          # Client-side auth, route guards
        'sensitive_data',       # Hardcoded secrets, PII exposure
        'dependency_audit'      # NEW - CVE scanning with OSV
    ]
    
    # Extended detectors (add depth to core findings)
    EXTENDED_DETECTORS = [
        'cors',                 # Will upgrade from stub
        'csrf',                 # Will rewrite AST-based
        'websocket',            # NEW - origin checks, message injection
        'graphql',              # NEW - depth limits, introspection
        'exploit_chains'        # Attack chain correlation
    ]
    
    # Active fuzzers (for active profile)
    ACTIVE_FUZZERS = [
        'idor_fuzzer',          # Will implement HTTP requests
        'graphql_prober',       # Will implement actual probing
        'postmessage_fuzzer'    # Enhanced with payloads
    ]
    
    def __init__(
        self,
        profile: ScanProfile = ScanProfile.STANDARD,
        config: Optional[ProfileConfig] = None,
        output_dir: Optional[Path] = None
    ):
        """
        Initialize unified scanning pipeline.
        
        Args:
            profile: Scan profile enum
            config: Custom profile config (overrides profile)
            output_dir: Output directory for reports/PoCs
        """
        # Load profile config
        if config:
            self.config = config
        else:
            self.config = self._load_profile(profile)
        
        # File manager for safe I/O
        self.file_manager = SafeFileManager(workspace_root=output_dir)
        
        # Circuit breaker for fault tolerance
        self.circuit_breaker = DetectorCircuitBreaker(
            failure_threshold=3,
            timeout_threshold=self.config.timeout_per_file
        )
        
        # Timer for performance tracking
        self.timer = PhaseTimer()
        
        # Initialize detectors based on profile
        self.detectors = self._initialize_detectors()
        
        logger.info(f"Initialized {self.config.name} profile with {len(self.detectors)} detectors")
    
    def _load_profile(self, profile: ScanProfile) -> ProfileConfig:
        """Load profile configuration."""
        configs = {
            ScanProfile.QUICK: ProfileConfig.quick(),
            ScanProfile.STANDARD: ProfileConfig.standard(),
            ScanProfile.DEEP: ProfileConfig.deep(),
            ScanProfile.RECON_ONLY: ProfileConfig.recon_only(),
            ScanProfile.ACTIVE: ProfileConfig.active()
        }
        return configs.get(profile, ProfileConfig.standard())
    
    def _initialize_detectors(self) -> List[Any]:
        """
        Initialize detectors based on profile configuration.
        Only loads detectors needed for the selected profile.
        """
        detectors = []
        
        # Determine which detector groups to load
        groups = set(self.config.detector_groups)
        
        if 'regex_only' in groups:
            # Quick profile - only regex-based detectors
            detectors.extend(self._load_regex_detectors())
        
        if 'core' in groups:
            # Load 10 core high-quality detectors
            detectors.extend(self._load_core_detectors())
        
        if 'extended' in groups:
            # Load 5 extended detectors
            detectors.extend(self._load_extended_detectors())
        
        if 'active_fuzzers' in groups:
            # Load active fuzzing modules
            detectors.extend(self._load_active_fuzzers())
        
        # Wrap all detectors with error isolation
        detectors = [
            apply_error_isolation(d, self.circuit_breaker)
            for d in detectors
        ]
        
        return detectors
    
    def _load_regex_detectors(self) -> List[Any]:
        """Load regex-only detectors for quick scan."""
        from jsanalyzer.analysis.detector import VulnerabilityDetector
        
        # Simple regex patterns with high confidence
        return [VulnerabilityDetector()]
    
    def _load_core_detectors(self) -> List[Any]:
        """Load 10 core high-quality detectors."""
        detectors = []
        
        try:
            from jsanalyzer.analysis.dom_xss_detector import DOMXSSDetector
            detectors.append(DOMXSSDetector())
        except ImportError:
            logger.warning("DOMXSSDetector not available")
        
        try:
            from jsanalyzer.analysis.eval_detector import EvalDetector
            detectors.append(EvalDetector())
        except ImportError:
            logger.warning("EvalDetector not available")
        
        try:
            from jsanalyzer.analysis.business_logic_detector import BusinessLogicDetector
            detectors.append(BusinessLogicDetector())
        except ImportError:
            logger.warning("BusinessLogicDetector not available")
        
        try:
            from jsanalyzer.analysis.auth_bypass_detector import AuthBypassDetector
            detectors.append(AuthBypassDetector())
        except ImportError:
            logger.warning("AuthBypassDetector not available")
        
        # TODO: Add new detectors as they're built:
        # - PrototypePollutionDetector
        # - OpenRedirectDetector
        # - SSRFDetector
        # - JWTDetector
        # - SensitiveDataDetector
        # - DependencyAuditor (with CVE scanning)
        
        logger.info(f"Loaded {len(detectors)} core detectors")
        return detectors
    
    def _load_extended_detectors(self) -> List[Any]:
        """Load 5 extended detectors."""
        detectors = []
        
        try:
            from jsanalyzer.analysis.cors_detector import CORSDetector
            detectors.append(CORSDetector())
        except ImportError:
            pass
        
        try:
            from jsanalyzer.analysis.csrf_detector import CSRFDetector
            detectors.append(CSRFDetector())
        except ImportError:
            pass
        
        try:
            from jsanalyzer.analysis.exploit_chain_detector import ExploitChainDetector
            detectors.append(ExploitChainDetector())
        except ImportError:
            pass
        
        logger.info(f"Loaded {len(detectors)} extended detectors")
        return detectors
    
    def _load_active_fuzzers(self) -> List[Any]:
        """Load active fuzzing modules."""
        fuzzers = []
        
        try:
            from jsanalyzer.active.idor_fuzzer import IDORFuzzer
            fuzzers.append(IDORFuzzer())
        except ImportError:
            pass
        
        try:
            from jsanalyzer.active.graphql_prober import GraphQLProber
            fuzzers.append(GraphQLProber())
        except ImportError:
            pass
        
        try:
            from jsanalyzer.active.postmessage_fuzzer import PostMessageFuzzer
            fuzzers.append(PostMessageFuzzer())
        except ImportError:
            pass
        
        logger.info(f"Loaded {len(fuzzers)} active fuzzers")
        return fuzzers
    
    def scan_domain(self, domain: str) -> ScanResult:
        """
        Scan a domain with full recon pipeline.
        
        Phases:
        1. Recon - Subdomain enum, JS collection
        2. Preprocessing - Dedup, deobfuscate, source maps
        3. Analysis - Run detectors
        4. Validation - Calibrate confidence, filter FPs
        5. Enrichment - AI, exploit chains, CVSS
        6. Verification - Active testing (if enabled)
        7. Reporting - Generate outputs
        """
        logger.info(phase_header(f"SCANNING DOMAIN: {domain}", "DOMAIN SCAN"))
        logger.info(f"Profile: {self.config.name.upper()} | Detectors: {len(self.detectors)}")
        
        start_time = time.time()
        result = ScanResult(profile=self.config)
        
        # Phase 1: Recon
        if self.config.enable_recon:
            with self.timer.phase("recon"):
                js_urls = self._run_recon(domain)
                result.stats['js_urls_found'] = len(js_urls)
                logger.info(f"Found {len(js_urls)} JavaScript files")
        else:
            js_urls = []
        
        # Phase 2: Preprocessing  
        if self.config.enable_preprocessing and js_urls:
            with self.timer.phase("preprocessing"):
                js_files = self._run_preprocessing(js_urls)
                result.stats['js_files_processed'] = len(js_files)
        else:
            js_files = []
        
        # Phase 3-7: Analysis pipeline (if not recon-only)
        if js_files and self.config.detector_groups:
            findings = self._run_analysis_pipeline(js_files)
            result.findings = findings
        
        # Final stats
        result.execution_time = time.time() - start_time
        result.stats['total_findings'] = len(result.findings)
        result.stats.update(result.summary())
        
        # Print summary
        self._print_summary(result)
        
        # Print circuit breaker stats
        self.circuit_breaker.print_summary()
        
        return result
    
    def scan_files(self, file_paths: List[Path]) -> ScanResult:
        """
        Scan local JavaScript files.
        Skips recon phase, goes straight to analysis.
        """
        logger.info(phase_header(f"SCANNING {len(file_paths)} FILES", "FILE SCAN"))
        logger.info(f"Profile: {self.config.name.upper()} | Detectors: {len(self.detectors)}")
        
        start_time = time.time()
        result = ScanResult(profile=self.config)
        
        # Run analysis pipeline
        findings = self._run_analysis_pipeline(file_paths)
        result.findings = findings
        
        # Stats
        result.execution_time = time.time() - start_time
        result.stats['files_scanned'] = len(file_paths)
        result.stats['total_findings'] = len(findings)
        result.stats.update(result.summary())
        
        self._print_summary(result)
        self.circuit_breaker.print_summary()
        
        return result
    
    def _run_recon(self, domain: str) -> List[str]:
        """Run reconnaissance to collect JS URLs."""
        from jsanalyzer.core.safe_subprocess import ReconRunner
        
        runner = ReconRunner()
        all_urls = set()
        
        try:
            gau_urls = runner.run_gau(domain, include_subs=True)
            all_urls.update(gau_urls)
        except Exception as e:
            logger.warning(f"GAU failed: {e}")
        
        try:
            wayback_urls = runner.run_waybackurls(domain)
            all_urls.update(wayback_urls)
        except Exception as e:
            logger.warning(f"Waybackurls failed: {e}")
        
        try:
            gospider_result = runner.run_gospider(domain)
            all_urls.update(gospider_result['js_files'])
        except Exception as e:
            logger.warning(f"Gospider failed: {e}")
        
        # Filter for JS files
        js_urls = [url for url in all_urls if url.endswith('.js')]
        
        return list(js_urls)
    
    def _run_preprocessing(self, js_urls: List[str]) -> List[Path]:
        """Download and preprocess JS files."""
        import requests
        from jsanalyzer.analysis.bundled_js_preprocessor import BundledJSPreprocessor
        
        preprocessor = BundledJSPreprocessor()
        js_files = []
        
        for url in progress_bar(js_urls, desc="Downloading JS", unit="file"):
            try:
                response = requests.get(url, timeout=30)
                if response.status_code == 200:
                    # Save with safe file manager
                    file_path = self.file_manager.download_file(
                        url,
                        response.text,
                        file_type='js'
                    )
                    js_files.append(file_path)
            except Exception as e:
                logger.debug(f"Failed to download {url}: {e}")
        
        return js_files
    
    def _run_analysis_pipeline(self, file_paths: List[Path]) -> List[Finding]:
        """
        Run full analysis pipeline on files.
        Phases: AST -> Taint -> Detectors -> Validation -> Enrichment
        """
        all_findings = []
        
        # Phase 3: Analysis (parallel)
        with self.timer.phase("analysis"):
            findings = self._parallel_analysis(file_paths)
            all_findings.extend(findings)
        
        # Phase 4: Validation
        with self.timer.phase("validation"):
            validated = self._validate_findings(all_findings)
        
        # Phase 5: Enrichment
        if self.config.enable_ai_validation or self.config.enable_cross_file:
            with self.timer.phase("enrichment"):
                enriched = self._enrich_findings(validated)
        else:
            enriched = validated
        
        # Phase 6: Active verification
        if self.config.enable_active_verification:
            with self.timer.phase("verification"):
                verified = self._verify_findings(enriched)
        else:
            verified = enriched
        
        # Phase 7: Reporting
        if self.config.generate_reports:
            with self.timer.phase("reporting"):
                self._generate_reports(verified)
        
        return verified
    
    def _parallel_analysis(self, file_paths: List[Path]) -> List[Finding]:
        """Run detectors in parallel across files."""
        from jsanalyzer.analysis.ast_parser import ASTParser
        
        parser = ASTParser()
        all_findings = []
        
        for file_path in progress_bar(file_paths, desc="Analyzing files", unit="file"):
            try:
                # Parse once
                code = file_path.read_text(encoding='utf-8', errors='ignore')
                parsed_file = parser.parse(code, file_path=str(file_path))
                
                # Run all detectors
                for detector in self.detectors:
                    findings = detector.detect(parsed_file, str(file_path))
                    all_findings.extend(findings)
            
            except Exception as e:
                logger.error(f"Analysis failed for {file_path}: {e}")
        
        return all_findings
    
    def _validate_findings(self, findings: List[Finding]) -> List[Finding]:
        """Confidence calibration and FP filtering."""
        from jsanalyzer.analysis.confidence_calibrator import ConfidenceCalibrator
        
        calibrator = ConfidenceCalibrator()
        
        validated = []
        for finding in findings:
            # Re-calibrate confidence
            adjusted_conf = calibrator.calibrate(finding)
            
            # Filter by threshold
            if adjusted_conf >= self.config.min_confidence:
                validated.append(finding)
        
        logger.info(f"Validated: {len(validated)}/{len(findings)} findings above {self.config.min_confidence:.0%} confidence")
        return validated
    
    def _enrich_findings(self, findings: List[Finding]) -> List[Finding]:
        """AI validation and exploit chain detection."""
        # TODO: Implement AI validation
        # TODO: Implement exploit chain correlation
        return findings
    
    def _verify_findings(self, findings: List[Finding]) -> List[Finding]:
        """Active verification of findings."""
        # TODO: Implement active verification
        return findings
    
    def _generate_reports(self, findings: List[Finding]):
        """Generate multi-format reports."""
        from jsanalyzer.reporting.reporter import Reporter
        
        reporter = Reporter(output_dir=self.file_manager.reports_dir)
        
        try:
            reporter.generate_json(findings, "scan_results.json")
            reporter.generate_html(findings, "scan_results.html")
            logger.info(f"Reports generated in {self.file_manager.reports_dir}")
        except Exception as e:
            logger.error(f"Report generation failed: {e}")
    
    def _print_summary(self, result: ScanResult):
        """Print scan summary."""
        summary = result.summary()
        
        logger.info("\n" + "="*80)
        logger.info("SCAN SUMMARY")
        logger.info("="*80)
        logger.info(f"Profile:         {self.config.name.upper()}")
        logger.info(f"Execution Time:  {result.execution_time:.1f}s")
        logger.info(f"Total Findings:  {summary['total']}")
        logger.info(f"  Critical:      {summary['critical']}")
        logger.info(f"  High:          {summary['high']}")
        logger.info(f"  Medium:        {summary['medium']}")
        logger.info(f"  Low:           {summary['low']}")
        logger.info(f"  Info:          {summary['info']}")
        logger.info(f"Confirmed:       {summary['confirmed']} (≥85% confidence)")
        logger.info("="*80)
