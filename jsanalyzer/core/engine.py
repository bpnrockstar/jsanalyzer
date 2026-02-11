"""
ScannerEngine - Main orchestrator for the JavaScript Security Scanner.
Implements Zero False Positive Architecture.
"""

import logging
from typing import List, Optional, Dict, Any
from pathlib import Path
from datetime import datetime

from jsanalyzer.core.config import Config
from jsanalyzer.core.finding import Finding


logger = logging.getLogger(__name__)


from enum import Enum


class ScanProfile(Enum):
    """
    Scanning profiles with different confidence thresholds.
    
    STRICT: Zero False Positive mode (70% threshold)
    HUNTER: Bug Bounty mode (40% threshold) - prioritizes recall over precision
    """
    STRICT = "strict"
    HUNTER = "hunter"


class ScannerEngine:
    """
    Main scanner engine implementing Zero False Positive Architecture.
    
    Pipeline: Collection → Analysis → Three-Gate Validation → POC → Report
    
    The engine orchestrates all modules to ensure findings are thoroughly
    validated before being reported, achieving zero false positives.
    """
    
    def __init__(self, config: Optional[Config] = None, profile: ScanProfile = ScanProfile.STRICT):
        """
        Initialize the Scanner Engine.
        
        Args:
            config: Configuration object, uses defaults if not provided
            profile: Scanning profile (STRICT or HUNTER)
        """
        self.config = config or Config()
        self.config.validate()
        self.profile = profile
        
        # Module instances (lazy loaded)
        self._collector = None
        self._analyzer = None
        self._validator = None
        self._poc_generator = None
        self._reporter = None
        
        # Scan state
        self.findings: List[Finding] = []
        self.scan_stats: Dict[str, Any] = {}
        
        logger.info(
            f"ScannerEngine initialized with {profile.value.upper()} profile "
            f"(threshold: {self._get_confidence_threshold()}%)"
        )
    
    def _get_confidence_threshold(self) -> float:
        """
        Get confidence threshold based on scanning profile.
        
        Returns:
            float: Confidence threshold percentage (0-100)
        """
        thresholds = {
            ScanProfile.STRICT: 70.0,  # Zero FP mode
            ScanProfile.HUNTER: 40.0   # Bug bounty mode
        }
        return thresholds.get(self.profile, 70.0)
    
    @property
    def collector(self):
        """Lazy load the collector module."""
        if self._collector is None:
            from jsanalyzer.collection import Collector
            self._collector = Collector(self.config.collection)
        return self._collector
    
    @property
    def analyzer(self):
        """Lazy load the analyzer module."""
        if self._analyzer is None:
            from jsanalyzer.analysis import Analyzer
            self._analyzer = Analyzer()
        return self._analyzer
    
    @property
    def validator(self):
        """Lazy load the validator module."""
        if self._validator is None:
            from jsanalyzer.validation import ThreeGateValidator
            self._validator = ThreeGateValidator(self.config.validation)
        return self._validator
    
    @property
    def poc_generator(self):
        """Lazy load the POC generator module."""
        if self._poc_generator is None:
            from jsanalyzer.poc_generator import POCGenerator
            self._poc_generator = POCGenerator()
        return self._poc_generator
    
    @property
    def reporter(self):
        """Lazy load the reporter module."""
        if self._reporter is None:
            from jsanalyzer.reporting import Reporter
            self._reporter = Reporter(self.config.reporting)
        return self._reporter
    
    @property
    def ai_validator(self):
        """Lazy load the AI validation manager."""
        if not hasattr(self, '_ai_validator') or self._ai_validator is None:
            from jsanalyzer.validation import ValidationManager
            import os
            
            # Load Gemini API keys with rotation support (GEMINI_API_KEY_1 through GEMINI_API_KEY_10)
            gemini_keys = []
            
            # First check for single key (backward compatible)
            single_key = self.config.validation.ai_api_key or os.getenv("GEMINI_API_KEY")
            if single_key:
                gemini_keys.append(single_key)
            
            # Then load numbered keys for rotation
            for i in range(1, 11):  # GEMINI_API_KEY_1 to GEMINI_API_KEY_10
                key = os.getenv(f"GEMINI_API_KEY_{i}")
                if key and key.strip():
                    gemini_keys.append(key.strip())
            
            # Deduplicate while preserving order
            seen = set()
            unique_keys = []
            for k in gemini_keys:
                if k not in seen:
                    seen.add(k)
                    unique_keys.append(k)
            
            self._ai_validator = ValidationManager(
                groq_api_key=os.getenv("GROQ_API_KEY"),
                gemini_api_key=unique_keys if unique_keys else None,
                openai_api_key=os.getenv("OPENAI_API_KEY"),
                anthropic_api_key=os.getenv("ANTHROPIC_API_KEY"),
                rpm=15,
                min_confidence_threshold=0.7
            )
        return self._ai_validator
    
    async def scan_async(self, target: str, scan_type: str = "full") -> List[Finding]:
        """
        Perform a security scan with AI validation (async version).
        
        Args:
            target: URL or path to scan
            scan_type: Type of scan - 'full', 'passive', 'active', 'dynamic'
        
        Returns:
            List of AI-validated findings
        """
        logger.info(f"Starting {scan_type} scan on target: {target}")
        start_time = datetime.now()
        
        self.findings = []
        self.scan_stats = {
            "target": target,
            "scan_type": scan_type,
            "start_time": start_time.isoformat(),
            "js_files_collected": 0,
            "raw_findings": 0,
            "validated_findings": 0,
            "ai_validated_findings": 0,
            "reportable_findings": 0,
            "gates_passed": {"gate1": 0, "gate2": 0, "gate3": 0}
        }
        
        try:
            # Step 1: Collection
            logger.info("Step 1: Collecting JavaScript files...")
            js_files = self._collect(target, scan_type)
            self.scan_stats["js_files_collected"] = len(js_files)
            
            # Step 2: Analysis
            logger.info("Step 2: Analyzing for vulnerabilities...")
            raw_findings = self._analyze(js_files)
            self.scan_stats["raw_findings"] = len(raw_findings)
            
            # Step 3: Three-Gate Validation
            logger.info("Step 3: Running Three-Gate Validation...")
            validated_findings = self._validate(raw_findings)
            self.scan_stats["validated_findings"] = len(validated_findings)
            
            # Step 4: AI Validation (for high confidence findings)
            logger.info("Step 4: Running AI Validation for exploitability proof...")
            high_confidence = [f for f in validated_findings if f.confidence >= 70]
            ai_validated = await self.ai_validator.validate_findings(high_confidence)
            self.scan_stats["ai_validated_findings"] = len(ai_validated)
            self.scan_stats["ai_validation"] = self.ai_validator.get_stats()
            
            # Step 5: POC Generation
            logger.info("Step 5: Generating Proof of Concepts...")
            findings_with_poc = self._generate_pocs(ai_validated)
            
            # Step 5.5: Exploit Chain Discovery (PHASE 5)
            logger.info("Step 5.5: Discovery Exploit Chains 🔗...")
            from jsanalyzer.analysis.exploit_chain_detector import ExploitChainDetector
            chain_detector = ExploitChainDetector()
            chains = chain_detector.detect_chains(findings_with_poc)
            if chains:
                logger.info(f"🔥 Discovered {len(chains)} EXPLOIT CHAINS!")
                findings_with_poc.extend(chains)
            
            # Step 6: Filter by confidence threshold
            logger.info("Step 6: Filtering by confidence threshold...")
            reportable = [f for f in findings_with_poc if f.is_reportable()]
            self.scan_stats["reportable_findings"] = len(reportable)
            
            self.findings = reportable
            
            end_time = datetime.now()
            self.scan_stats["end_time"] = end_time.isoformat()
            self.scan_stats["duration_seconds"] = (end_time - start_time).total_seconds()
            
            logger.info(f"Scan complete: {len(reportable)} reportable findings")
            
            return self.findings
            
        except Exception as e:
            logger.error(f"Scan failed: {e}")
            self.scan_stats["error"] = str(e)
            raise
    
    def scan(self, target: str, scan_type: str = "full") -> List[Finding]:
        """
        Perform a security scan on the target.
        
        Args:
            target: URL or path to scan
            scan_type: Type of scan - 'full', 'passive', 'active', 'dynamic'
        
        Returns:
            List of validated findings that meet the confidence threshold
        """
        logger.info(f"Starting {scan_type} scan on target: {target}")
        start_time = datetime.now()
        
        self.findings = []
        self.scan_stats = {
            "target": target,
            "scan_type": scan_type,
            "start_time": start_time.isoformat(),
            "js_files_collected": 0,
            "raw_findings": 0,
            "validated_findings": 0,
            "reportable_findings": 0,
            "gates_passed": {"gate1": 0, "gate2": 0, "gate3": 0}
        }
        
        try:
            # Step 1: Collection
            logger.info("Step 1: Collecting JavaScript files...")
            js_files = self._collect(target, scan_type)
            self.scan_stats["js_files_collected"] = len(js_files)
            logger.info(f"Collected {len(js_files)} JavaScript files")
            
            # Step 2: Analysis
            logger.info("Step 2: Analyzing for vulnerabilities...")
            raw_findings = self._analyze(js_files)
            self.scan_stats["raw_findings"] = len(raw_findings)
            logger.info(f"Found {len(raw_findings)} potential vulnerabilities")
            
            # Step 3: Three-Gate Validation
            logger.info("Step 3: Running Three-Gate Validation...")
            validated_findings = self._validate(raw_findings)
            self.scan_stats["validated_findings"] = len(validated_findings)
            logger.info(f"{len(validated_findings)} findings passed validation")
            
            # Step 4: POC Generation
            logger.info("Step 4: Generating Proof of Concepts...")
            findings_with_poc = self._generate_pocs(validated_findings)
            
            # Step 4.5: Exploit Chain Discovery (PHASE 5)
            logger.info("Step 4.5: Discovery Exploit Chains 🔗...")
            from jsanalyzer.analysis.exploit_chain_detector import ExploitChainDetector
            chain_detector = ExploitChainDetector()
            chains = chain_detector.detect_chains(findings_with_poc)
            if chains:
                logger.info(f"🔥 Discovered {len(chains)} EXPLOIT CHAINS!")
                findings_with_poc.extend(chains)
            
            # Step 5: Filter by confidence threshold
            logger.info("Step 5: Filtering by confidence threshold...")
            reportable = [f for f in findings_with_poc if f.is_reportable()]
            self.scan_stats["reportable_findings"] = len(reportable)
            
            self.findings = reportable
            
            # Calculate scan duration
            end_time = datetime.now()
            self.scan_stats["end_time"] = end_time.isoformat()
            self.scan_stats["duration_seconds"] = (end_time - start_time).total_seconds()
            
            logger.info(
                f"Scan complete: {len(reportable)} reportable findings "
                f"(>= {self._get_confidence_threshold()}% confidence)"
            )
            
            return self.findings
            
        except Exception as e:
            logger.error(f"Scan failed: {e}")
            self.scan_stats["error"] = str(e)
            raise
    
    def _collect(self, target: str, scan_type: str) -> List[Dict[str, Any]]:
        """
        Collect JavaScript files using appropriate collection methods.
        
        Args:
            target: URL or path to collect from
            scan_type: Type of collection to perform
        
        Returns:
            List of collected JS file metadata
        """
        js_files = []
        
        if scan_type in ["full", "passive"]:
            passive_files = self.collector.collect_passive(target)
            js_files.extend(passive_files)
        
        if scan_type in ["full", "active"]:
            active_files = self.collector.collect_active(target)
            js_files.extend(active_files)
        
        if scan_type in ["full", "dynamic"]:
            dynamic_files = self.collector.collect_dynamic(target)
            js_files.extend(dynamic_files)
        
        # Deduplicate
        js_files = self.collector.deduplicate(js_files)
        
        return js_files
    
    def _analyze(self, js_files: List[Dict[str, Any]]) -> List[Finding]:
        """
        Analyze JavaScript files for vulnerabilities.
        
        Args:
            js_files: List of JS file metadata
        
        Returns:
            List of raw findings
        """
        findings = []
        for js_file in js_files:
            file_findings = self.analyzer.analyze(js_file)
            findings.extend(file_findings)
        return findings
    
    def _validate(self, findings: List[Finding]) -> List[Finding]:
        """
        Run Three-Gate Validation on findings.
        
        Args:
            findings: Raw findings to validate
        
        Returns:
            List of validated findings
        """
        validated = []
        threshold = self._get_confidence_threshold()
        
        for finding in findings:
            validated_finding = self.validator.validate(finding)
            
            # Track gate statistics
            if validated_finding.ast_score > 0.5:
                self.scan_stats["gates_passed"]["gate1"] += 1
            if validated_finding.context_score > 0.5:
                self.scan_stats["gates_passed"]["gate2"] += 1
            if validated_finding.exploit_score > 0.5:
                self.scan_stats["gates_passed"]["gate3"] += 1
            
            # CRITICAL FIX: Filter by overall confidence, not just AST score
            # This allows findings that bypassed AST validation (secrets) to pass through
            if validated_finding.confidence >= threshold:
                validated.append(validated_finding)
            else:
                logger.debug(
                    f"Filtered finding {validated_finding.id[:8]}: "
                    f"confidence {validated_finding.confidence}% < threshold {threshold}%"
                )
        
        return validated
    
    def _generate_pocs(self, findings: List[Finding]) -> List[Finding]:
        """
        Generate Proof of Concepts for findings.
        
        Args:
            findings: Validated findings
        
        Returns:
            Findings with POCs attached
        """
        for finding in findings:
            if finding.exploit_score > 0.5:
                poc = self.poc_generator.generate(finding)
                finding.poc = poc.get("poc_code")
                finding.poc_steps = poc.get("steps", [])
        
        return findings
    
    def generate_report(
        self,
        output_format: str = "json",
        output_path: Optional[Path] = None
    ) -> str:
        """
        Generate a report of the scan findings.
        
        Args:
            output_format: Format of report (json, html, markdown)
            output_path: Path to save the report
        
        Returns:
            Path to the generated report
        """
        return self.reporter.generate(
            findings=self.findings,
            stats=self.scan_stats,
            output_format=output_format,
            output_path=output_path
        )
    
    def get_stats(self) -> Dict[str, Any]:
        """Get scan statistics."""
        return self.scan_stats
    
    def get_findings_summary(self) -> Dict[str, Any]:
        """Get a summary of findings by type and severity."""
        summary = {
            "total": len(self.findings),
            "by_severity": {},
            "by_type": {},
            "average_confidence": 0.0
        }
        
        if not self.findings:
            return summary
        
        confidences = []
        for finding in self.findings:
            # Count by severity
            severity = finding.severity.value
            summary["by_severity"][severity] = summary["by_severity"].get(severity, 0) + 1
            
            # Count by type
            vuln_type = finding.vulnerability_type.value
            summary["by_type"][vuln_type] = summary["by_type"].get(vuln_type, 0) + 1
            
            confidences.append(finding.confidence)
        
        summary["average_confidence"] = round(sum(confidences) / len(confidences), 2)
        
        return summary
