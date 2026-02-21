"""
JSAnalyzer Enterprise - Main Scanner Orchestrator.
Ties together all components for full JavaScript security analysis.

Features:
- Parallel detector execution via ThreadPoolExecutor
- AST cached and shared across all detectors
"""

import logging
import os
import inspect
from typing import List, Dict, Any, Optional
from pathlib import Path
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from jsanalyzer.progress import progress_bar, progress_counter
from jsanalyzer.core.finding import Finding, VulnerabilityType, Severity, Location
from jsanalyzer.core.config import Config
from jsanalyzer.analysis import (
    DOMXSSDetector, SecretsDetector, AuthBypassDetector,
    BusinessLogicDetector, PrototypePollutionDetector,
    OpenRedirectDetector, LibraryCVEScanner, CORSDetector,
    JWTDetector, TemplateInjectionDetector, InfoDisclosureDetector,
    CSRFDetector, ReDoSDetector, WeakCryptoDetector,
    WebSocketDetector, SRIDetector, TabnabbingDetector,
    ClickjackingDetector, FalsePositiveFilter,
    # NEW HIGH-VALUE DETECTORS
    IDORDetector, GraphQLDetector, RaceConditionDetector,
    PostMessageDetector, SSRFDetector, OAuthDetector, EvalDetector,
    SensitiveDataFlowDetector, AttributeInjectionDetector, ExploitChainDetector,
    BusinessLogicFuzzer,
    # ADVANCED DETECTORS (Expert-Level)
    NoSQLInjectionDetector, ServerSideJSInjectionDetector,
    # P2: Mass Assignment Detector
    MassAssignmentDetector,
    # CONFIDENCE CALIBRATION
    ConfidenceCalibrator, calibrate_findings
)
from jsanalyzer.validation import ValidationManager
from jsanalyzer.poc_generator import POCGenerator
from jsanalyzer.reporting import Reporter

# PHASE 9: Claude-style semantic reasoning engine
from jsanalyzer.analysis import ClaudeStyleEngine

# PHASE 16: Framework-specific detectors
from jsanalyzer.analysis.react_detector import ReactSecurityDetector
from jsanalyzer.analysis.nextjs_detector import NextJSSecurityDetector
from jsanalyzer.analysis.vue_detector import VueSecurityDetector

# PHASE 10: Advanced semantic analysis components
from jsanalyzer.analysis.semantic_taint_analyzer import SemanticTaintAnalyzer
from jsanalyzer.analysis.unified_reasoning_layer import UnifiedReasoningLayer
from jsanalyzer.analysis.enhanced_fp_filter import EnhancedFalsePositiveFilter
from jsanalyzer.analysis.semantic_findings_converter import SemanticFindingsConverter
from jsanalyzer.analysis.interprocedural_analyzer import InterProceduralAnalyzer
from jsanalyzer.analysis.performance_optimizer import PerformanceOptimizer

# PERFORMANCE: Hash-based caching and parallel file processing
from jsanalyzer.analysis.performance_cache import (
    FileHashCache, IncrementalAnalyzer, ParallelWorkScheduler, ChunkedFileReader
)

# SYMBOLIC EXECUTION ENGINE
from jsanalyzer.analysis.symbolic_executor import SymbolicExecutor, ExecutionState

# WORKFLOW ANALYSIS ENGINE (Business Logic Vulnerability Detection)
from jsanalyzer.analysis.workflow_analyzer import WorkflowAnalyzer

# ADVANCED BUSINESS LOGIC ANALYZER (Expert-level business workflow understanding)
from jsanalyzer.analysis.advanced_business_logic_analyzer import (
    AdvancedBusinessLogicAnalyzer, BusinessFlowType, LogicFlaw
)

# Shared AST parser (single instance for reuse)
from jsanalyzer.analysis.ast_parser import ASTParser

# PERFORMANCE: Unified AST Index (single-pass, eliminates redundant walks)
from jsanalyzer.analysis.ast_index import ASTIndex

# PHASE 3: New detection depth detectors
from jsanalyzer.analysis.dom_clobbering_detector import DOMClobberingDetector
from jsanalyzer.analysis.csp_bypass_detector import CSPBypassDetector
from jsanalyzer.analysis.service_worker_detector import ServiceWorkerDetector
from jsanalyzer.analysis.finding_deduplicator import FindingDeduplicator
from jsanalyzer.analysis.circuit_breaker import CircuitBreaker

logger = logging.getLogger(__name__)


class JSAnalyzer:
    """
    Main scanner orchestrator.
    
    Workflow:
    1. Collection: Gather JS from target (passive/active/dynamic)
    2. Analysis: Run 27 AST-based detectors
    3. Validation: Three-Gate + AI validation
    4. Filtering: Remove false positives (85% threshold)
    5. POC Generation: Create working exploits
    6. Reporting: Generate JSON + HTML reports
    """
    
    def __init__(self, config: Optional[Config] = None):
        self.config = config or Config()
        self.stats: Dict[str, Any] = {}
        self.start_time: Optional[datetime] = None
        
        # Initialize all detectors (29 total - added NoSQL + SSJI)
        self.detectors = [
            # Original Core Detectors
            DOMXSSDetector(),
            SecretsDetector(),
            AuthBypassDetector(),
            BusinessLogicDetector(),
            PrototypePollutionDetector(),
            OpenRedirectDetector(),
            LibraryCVEScanner(),
            CORSDetector(),
            JWTDetector(),
            TemplateInjectionDetector(),
            InfoDisclosureDetector(),
            CSRFDetector(),
            ReDoSDetector(),
            WeakCryptoDetector(),
            WebSocketDetector(),
            SRIDetector(),
            TabnabbingDetector(),
            ClickjackingDetector(),
            # High-Value Bug Bounty Detectors
            IDORDetector(),
            GraphQLDetector(),
            RaceConditionDetector(),
            PostMessageDetector(),
            SSRFDetector(),
            OAuthDetector(),
            EvalDetector(),
            SensitiveDataFlowDetector(),
            AttributeInjectionDetector(),
            BusinessLogicFuzzer(),
            # Expert-Level Advanced Detectors
            NoSQLInjectionDetector(),
            ServerSideJSInjectionDetector(),
            # P2: Mass Assignment Detector (critical for Node.js apps)
            MassAssignmentDetector(),
            # PHASE 16: Framework-Specific Detectors
            ReactSecurityDetector(),
            NextJSSecurityDetector(),
            VueSecurityDetector(),
            # PHASE 3: Deep detection detectors
            DOMClobberingDetector(),
            CSPBypassDetector(),
            ServiceWorkerDetector(),
        ]
        
        # Initialize confidence calibrator
        self.confidence_calibrator = ConfidenceCalibrator()
        
        # Initialize finding deduplicator
        self._deduplicator = FindingDeduplicator()
        
        # Initialize circuit breaker for detector fault tolerance
        self._circuit_breaker = CircuitBreaker(failure_threshold=3, recovery_timeout=60.0)
        
        # Initialize Claude-style semantic reasoning engine
        self.claude_engine = ClaudeStyleEngine(
            enable_parallel=True,
            max_workers=int(os.environ.get("JSANALYZER_WORKERS", 4))
        )
        
        # Initialize advanced semantic components (PHASE 10)
        self.semantic_taint_analyzer = SemanticTaintAnalyzer()
        self.unified_reasoning = UnifiedReasoningLayer()
        self.enhanced_fp_filter = EnhancedFalsePositiveFilter()
        self.semantic_converter = SemanticFindingsConverter()
        self.interprocedural_analyzer = InterProceduralAnalyzer()
        self.performance_optimizer = PerformanceOptimizer()
        
        # PERFORMANCE: Shared AST parser (parse once, reuse everywhere)
        self._shared_parser = ASTParser()
        
        # PERFORMANCE: Hash-based caching (SQLite-backed)
        self.file_hash_cache = FileHashCache()
        self.incremental_analyzer = IncrementalAnalyzer(self.file_hash_cache)
        self.parallel_scheduler = ParallelWorkScheduler(
            max_workers=int(os.environ.get("JSANALYZER_WORKERS", 4))
        )
        logger.info("Performance: hash cache, incremental analysis, parallel scheduler initialized")
        
        # PERFORMANCE: Cache inspect.signature() results (avoid per-detector-per-file reflection)
        self._detector_signatures = {}
        for det in self.detectors:
            try:
                self._detector_signatures[id(det)] = inspect.signature(det.detect)
            except (ValueError, TypeError):
                self._detector_signatures[id(det)] = None
        
        # Initialize symbolic executor (INTEGRATION)
        self.symbolic_executor = SymbolicExecutor()
        logger.info("Symbolic execution engine initialized (with constraint propagation)")
        
        # Initialize workflow analyzer (Business Logic Detection)
        self.workflow_analyzer = WorkflowAnalyzer(self._shared_parser)
        logger.info("Workflow analyzer initialized (payment bypass, auth skip, temporal rules, race conditions)")
        
        # PHASE 2A: Initialize advanced business logic analyzer (expert-level workflow analysis)
        self.advanced_bl_analyzer = AdvancedBusinessLogicAnalyzer()
        logger.info("Advanced business logic analyzer initialized (deep flow analysis, state machine validation)")
        
        # Initialize components
        self.fp_filter = FalsePositiveFilter(min_confidence=85.0)
        self.validation_manager = ValidationManager()
        self.poc_generator = POCGenerator()
        self.reporter = Reporter(config)
    
    def scan_code(self, code: str, file_path: str = "unknown") -> List[Finding]:
        """
        Scan JavaScript code through all detectors.
        
        Args:
            code: JavaScript source code
            file_path: Path to the source file
        
        Returns:
            List of validated findings
        """
        import inspect
        from jsanalyzer.core.parsed_file import ParsedFile

        all_findings: List[Finding] = []
        
        logger.info(f"Scanning: {file_path}")

        # Create ParsedFile with pre-parsed AST so every detector
        # receives structured data instead of raw strings.
        try:
            parsed_file = ParsedFile(content=code, url=file_path, file_path=file_path)
        except (ValueError, TypeError) as e:
            logger.warning(f"ParsedFile creation failed for {file_path}: {e}, using fallback")
            parsed_file = type('_Fallback', (), {
                'content': code, 'url': file_path, 'file_path': file_path,
                'ast': None, 'lines': code.split('\n'), 'parsing_error': str(e),
            })()
        except Exception as e:
            logger.error(f"Unexpected error creating ParsedFile for {file_path}: {e}", exc_info=True)
            parsed_file = type('_Fallback', (), {
                'content': code, 'url': file_path, 'file_path': file_path,
                'ast': None, 'lines': code.split('\n'), 'parsing_error': str(e),
            })()

        # Build AnalyzabilityContext for minification-aware detectors
        context = None
        try:
            from jsanalyzer.collection.file_classifier import FileClassifier
            classifier = FileClassifier()
            context = classifier.analyze(file_path, code)
        except ImportError as e:
            logger.debug(f"FileClassifier not available: {e}")
        except (ValueError, TypeError) as e:
            logger.warning(f"File classification failed for {file_path}: {e}")
        except Exception as e:
            logger.error(f"Unexpected file classification error: {e}", exc_info=True)
        
        # ── Parse AST ONCE and reuse everywhere (performance fix) ──────
        shared_ast = None
        try:
            # Check AST cache first
            cached_ast = self.performance_optimizer.get_cached_ast(file_path, code)
            if cached_ast:
                shared_ast = cached_ast
                logger.debug(f"AST cache hit for {file_path}")
            else:
                shared_ast = self._shared_parser.parse(code)
                self.performance_optimizer.cache_ast(file_path, code, shared_ast)
                logger.debug(f"AST parsed and cached for {file_path}")
        except (ValueError, TypeError) as e:
            logger.warning(f"AST parsing failed for {file_path}: {e}")
        except Exception as e:
            logger.error(f"Unexpected AST parsing error for {file_path}: {e}", exc_info=True)
        
        # ── Build Unified AST Index (single-pass, shared by all engines) ──
        ast_index = None
        try:
            if shared_ast:
                ast_index = ASTIndex.build(self._shared_parser, shared_ast, code)
                parsed_file._ast_index = ast_index
                logger.debug(f"AST Index: {ast_index.stats}")
            else:
                parsed_file._ast_index = None
        except Exception as e:
            logger.warning(f"AST indexing failed for {file_path}: {e}")
            parsed_file._ast_index = None
        
        # ── Early bailout for clean files ──────────────────────────
        # If the file has no known sinks AND no known sources, skip heavy analysis
        _skip_heavy_analysis = False
        if ast_index:
            try:
                from jsanalyzer.analysis.taint_engine import TAINT_SINKS, TAINT_SOURCES
                sink_names = set(TAINT_SINKS.keys()) if isinstance(TAINT_SINKS, dict) else set()
                source_names = set(TAINT_SOURCES.keys()) if isinstance(TAINT_SOURCES, dict) else set()
                
                if sink_names and source_names:
                    has_sinks = ast_index.has_any_sinks(sink_names)
                    has_sources = ast_index.has_any_sources(source_names)
                    if not has_sinks and not has_sources:
                        _skip_heavy_analysis = True
                        logger.debug(f"Early bailout: {file_path} has no sinks or sources, skipping heavy analysis")
            except ImportError:
                pass
            except Exception as e:
                logger.debug(f"Early bailout check failed: {e}")
        
        # ── Run symbolic execution (using shared AST) ──────
        symbolic_state = None
        try:
            if shared_ast and not _skip_heavy_analysis:
                symbolic_state = self.symbolic_executor.execute(shared_ast, code)
                logger.debug(f"Symbolic execution: {len(symbolic_state.memory)} variables, "
                           f"{len(symbolic_state.tainted_vars)} tainted")
            parsed_file._symbolic_state = symbolic_state
        except (ValueError, KeyError, AttributeError) as e:
            logger.warning(f"Symbolic execution failed for {file_path}: {e}")
            parsed_file._symbolic_state = None
        except Exception as e:
            logger.error(f"Unexpected symbolic execution error: {e}", exc_info=True)
            parsed_file._symbolic_state = None
        
        # ── Pre-compute taint flows (shared by all detectors) ──────
        try:
            if not _skip_heavy_analysis:
                from jsanalyzer.analysis.inverse_taint_engine import InverseTaintEngine
                _taint_engine = InverseTaintEngine()
                parsed_file._taint_flows = _taint_engine.analyze(parsed_file, context=context)
                logger.debug(f"Pre-computed {len(parsed_file._taint_flows)} taint flows")
            else:
                parsed_file._taint_flows = []
        except ImportError as e:
            logger.debug(f"Taint engine not available: {e}")
            parsed_file._taint_flows = []
        except (ValueError, TypeError, AttributeError) as e:
            logger.debug(f"Taint pre-computation failed: {e}")
            parsed_file._taint_flows = []
        except Exception as e:
            logger.error(f"Unexpected taint analysis error: {e}", exc_info=True)
            parsed_file._taint_flows = []
        
        # ── Run workflow analysis (using shared AST — no re-parsing) ──
        try:
            if shared_ast:
                workflow_findings = self.workflow_analyzer.analyze_file(shared_ast, code)
            else:
                workflow_findings = []
            
            if workflow_findings:
                logger.info(f"Workflow analyzer detected {len(workflow_findings)} business logic issues")
                
                # Convert workflow findings to Finding objects
                for wf in workflow_findings:
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.BUSINESS_LOGIC,
                        title=wf.get('title', 'Workflow Violation'),
                        description=wf.get('description', 'Business logic vulnerability detected'),
                        severity=Severity.HIGH if wf.get('severity') == 'high' else Severity.MEDIUM,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=wf.get('line', 1),
                            line_end=wf.get('line', 1)
                        ),
                        context_score=wf.get('confidence', 70),
                        metadata={
                            'workflow_type': wf.get('type', 'unknown'),
                            'evidence': wf.get('evidence', ''),
                            'impact': wf.get('impact', ''),
                            'workflow_enhanced': True
                        }
                    )
                    all_findings.append(finding)
        except ImportError as e:
            logger.debug(f"Workflow analyzer not available: {e}")
        except (ValueError, KeyError) as e:
            logger.warning(f"Workflow analysis failed for {file_path}: {e}")
        except Exception as e:
            logger.error(f"Unexpected workflow analysis error: {e}", exc_info=True)
        
        # ── PHASE 2A: Advanced Business Logic Analysis (expert-level) ──
        try:
            logger.debug("Running advanced business logic analysis...")
            
            # Build function map from AST for deeper analysis
            function_map = None
            if shared_ast:
                try:
                    function_map = self._extract_function_map(shared_ast, code)
                except Exception:
                    pass
            
            # Run comprehensive business logic analysis
            bl_result = self.advanced_bl_analyzer.analyze_business_logic(
                code=code,
                function_map=function_map
            )
            
            if bl_result and bl_result.get('logic_flaws'):
                logger.info(f"Advanced BL analyzer: {len(bl_result['logic_flaws'])} logic flaws found, "
                           f"risk_score={bl_result.get('risk_score', 0):.1f}")
                
                # Convert LogicFlaw objects to Finding objects
                for flaw in bl_result['logic_flaws']:
                    # Map severity to Severity enum
                    sev_map = {
                        'critical': Severity.CRITICAL,
                        'high': Severity.HIGH,
                        'medium': Severity.MEDIUM,
                        'low': Severity.LOW
                    }
                    severity = sev_map.get(flaw.severity.lower(), Severity.MEDIUM)
                    
                    finding = Finding(
                        vulnerability_type=VulnerabilityType.BUSINESS_LOGIC,
                        title=f"Business Logic Flaw: {flaw.flaw_type}",
                        description=f"{flaw.description}\n\n**Attack Scenario**: {flaw.attack_scenario}\n\n"
                                   f"**Business Impact**: {flaw.business_impact}",
                        severity=severity,
                        source_url=file_path,
                        location=Location(
                            file_path=file_path,
                            line_start=1,
                            line_end=1,
                            code_snippet=code[:200] if code else ''
                        ),
                        context_score=90 if severity == Severity.CRITICAL else 80,
                        metadata={
                            'flaw_type': flaw.flaw_type,
                            'affected_flow': flaw.affected_flow,
                            'affected_steps': flaw.affected_steps,
                            'business_impact': flaw.business_impact,
                            'remediation': flaw.remediation,
                            'cwe': flaw.cwe,
                            'detected_flows': bl_result.get('detected_flows', []),
                            'risk_score': bl_result.get('risk_score', 0),
                            'advanced_bl_enhanced': True
                        }
                    )
                    all_findings.append(finding)
        except Exception as e:
            logger.warning(f"Advanced business logic analysis failed: {e}", exc_info=True)

        # ── Parallel detector execution ────────────────────────────
        max_workers = int(os.environ.get("JSANALYZER_WORKERS", 4))
        
        def _run_detector(detector):
            """Run a single detector with circuit-breaker protection."""
            det_name = detector.__class__.__name__
            
            # Circuit breaker: skip detectors that are consistently failing
            if not self._circuit_breaker.should_execute(det_name):
                logger.debug(f"Circuit open for {det_name}, skipping")
                return []
            
            try:
                sig = self._detector_signatures.get(id(detector))
                
                # Check if detector supports symbolic_state parameter
                if sig and 'symbolic_state' in sig.parameters and symbolic_state:
                    findings = detector.detect(parsed_file, symbolic_state=symbolic_state, context=context)
                elif sig and 'context' in sig.parameters and context is not None:
                    findings = detector.detect(parsed_file, context=context)
                else:
                    findings = detector.detect(parsed_file)
                logger.debug(f"{det_name}: {len(findings)} findings")
                self._circuit_breaker.record_success(det_name)
                return findings
            except Exception as e:
                self._circuit_breaker.record_failure(det_name, str(e))
                logger.error(f"{det_name} error: {e}")
                return []
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(_run_detector, det): det for det in self.detectors}
            pbar = progress_counter(len(self.detectors), desc="  ⚡ Detectors", unit="det")
            for future in as_completed(futures):
                try:
                    all_findings.extend(future.result())
                except Exception as e:
                    det = futures[future]
                    logger.error(f"{det.__class__.__name__} future error: {e}")
                pbar.update(1)
            pbar.close()
        
        # ── PHASE 9: Claude-style semantic enhancement ────────────────
        try:
            logger.debug("Running Claude-style semantic analysis...")
            
            # Check cache first (performance optimization)
            cached_model = self.performance_optimizer.get_cached_flows(file_path, code)
            
            if cached_model:
                logger.debug(f"Using cached behavior model for {file_path}")
                behavior_model = cached_model
            else:
                # First, run semantic taint analysis to build behavior model
                logger.debug("Building program behavior model...")
                behavior_model = self.semantic_taint_analyzer.analyze_file(file_path, code)
                logger.debug(f"Behavior model: {len(behavior_model.flows)} flows, "
                            f"{len(behavior_model.sources)} sources, {len(behavior_model.sinks)} sinks")
                
                # Cache the results
                self.performance_optimizer.cache_flows(file_path, code, behavior_model)
            
            # Store behavior model for later use
            parsed_file._behavior_model = behavior_model
            
            # Convert semantic flows to Finding objects
            semantic_findings = self.semantic_converter.convert_flows_to_findings(behavior_model, file_path)
            logger.info(f"Semantic analysis generated {len(semantic_findings)} findings from data flows")
            
            # Add semantic findings to all_findings
            all_findings.extend(semantic_findings)
            
            # Then run Claude analysis with traditional findings
            claude_result = self.claude_engine.analyze_file(
                file_path=file_path,
                content=code,
                traditional_findings=all_findings
            )
            
            # FIXED: Merge semantic findings instead of replacing all_findings
            # Original code overwrote all detector + workflow + business logic findings
            if claude_result and hasattr(claude_result, 'semantic_findings'):
                all_findings.extend(claude_result.semantic_findings)
            
            # Add business logic findings
            for bl_finding in claude_result.business_logic_findings:
                all_findings.append(Finding(
                    vulnerability_type=VulnerabilityType.BUSINESS_LOGIC,
                    title=bl_finding.vulnerability_class.value,
                    description=bl_finding.description,
                    severity=Severity.CRITICAL if bl_finding.severity == 'critical' else Severity.HIGH,
                    source_url=file_path,
                    location=Location(file_path=file_path, line_start=1, line_end=1),
                    context_score=bl_finding.confidence,  # Use context_score instead of confidence
                    ai_score=bl_finding.confidence,       # Also set AI score for semantic analysis
                    metadata={
                        'business_impact': bl_finding.business_impact,
                        'exploitation_scenario': bl_finding.exploitation_scenario,
                        'evidence': bl_finding.evidence,
                        'claude_enhanced': True,
                        'confidence': bl_finding.confidence  # Store original confidence in metadata
                    }
                ))
            
            logger.info(f"Claude analysis: {claude_result.analyzed_functions}/{claude_result.total_functions} functions analyzed in {claude_result.execution_time:.2f}s")
            
        except Exception as e:
            logger.warning(f"Claude-style analysis failed: {e}", exc_info=True)
            # Continue with traditional findings if Claude analysis fails
        
        # ── PHASE 13: Attack Chain Correlation ──
        try:
            from jsanalyzer.analysis.attack_chain_correlator import AttackChainCorrelator
            chain_correlator = AttackChainCorrelator()
            attack_chains = chain_correlator.correlate(all_findings)
            
            if attack_chains:
                logger.info(f"🔗 Attack chains: {len(attack_chains)} multi-step exploitation scenarios detected")
                
                # Add attack chains as high-priority findings
                for chain in attack_chains:
                    chain_finding = Finding(
                        vulnerability_type=VulnerabilityType.OTHER,
                        title=f"🔗 ATTACK CHAIN: {chain.title}",
                        description=(
                            f"**Multi-Step Attack Chain ({len(chain.steps)} steps)**\n\n"
                            f"{chain.attack_scenario}\n\n"
                            f"**Business Impact**: {chain.business_impact}\n\n"
                            f"**Estimated Bounty**: ${chain.estimated_bounty[0]:,} - ${chain.estimated_bounty[1]:,}\n\n"
                            f"**Remediation**:\n{chain.remediation}"
                        ),
                        severity=chain.total_severity,
                        source_url=chain.steps[0].finding.source_url,
                        location=chain.steps[0].finding.location,
                        context_score=95,
                        metadata={
                            'attack_chain': True,
                            'chain_id': chain.chain_id,
                            'chain_length': len(chain.steps),
                            'combined_confidence': chain.combined_confidence,
                            'remediation_priority': chain.remediation_priority,
                            'estimated_bounty_min': chain.estimated_bounty[0],
                            'estimated_bounty_max': chain.estimated_bounty[1],
                            'steps': [
                                {'phase': step.phase.value, 'description': step.description}
                                for step in chain.steps
                            ]
                        }
                    )
                    all_findings.append(chain_finding)
        except Exception as e:
            logger.warning(f"Attack chain correlation failed: {e}", exc_info=True)
        
        # ── Deduplicate findings ──────────────────────────────────────
        all_findings = self._deduplicator.deduplicate(all_findings)
        
        return all_findings
    
    def scan_file(self, file_path: Path) -> List[Finding]:
        """Scan a single JavaScript file with incremental caching."""
        try:
            str_path = str(file_path)
            
            # ── PHASE 4: INCREMENTAL SCANNING ──
            # Check if file changed since last scan
            file_hash = self.file_hash_cache.get_file_hash(str_path)
            cached_findings = self.file_hash_cache.get_cached_findings(str_path, file_hash)
            
            if cached_findings is not None:
                logger.info(f"✓ Using cached results for {file_path.name} (unchanged)")
                return cached_findings
            
            logger.info(f"→ Scanning {file_path.name} (new or modified)")
            
            # Check if file is too large for in-memory processing
            if ChunkedFileReader.should_stream(str_path, max_size_mb=10):
                logger.info(f"Large file detected ({file_path}), streaming analysis")
                # For very large files, read in chunks (basic support)
                chunks = list(ChunkedFileReader.read_chunked(str_path))
                code = ''.join(chunks)
            else:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    code = f.read()
            
            # Check if file has changed since last scan (incremental analysis)
            if not self.performance_optimizer.is_file_changed(str_path, code):
                cached = self.performance_optimizer.get_cached_flows(str_path, code)
                if cached:
                    logger.debug(f"Incremental skip: {file_path} (unchanged)")
                    # Note: We still need to run scan_code for full analysis,
                    # but the cached behavior model speeds up Claude analysis significantly
            
            # Run full scan
            findings = self.scan_code(code, str_path)
            
            # ── PHASE 4: CACHE RESULTS FOR INCREMENTAL SCANNING ──
            self.file_hash_cache.cache_findings(str_path, file_hash, findings)
            
            return findings
        except Exception as e:
            logger.error(f"Error reading {file_path}: {e}")
            return []
    
    def scan_directory(self, directory: Path) -> List[Finding]:
        """Scan all JavaScript files in a directory with parallel processing."""
        all_findings: List[Finding] = []
        
        js_files = list(directory.rglob("*.js"))
        logger.info(f"Found {len(js_files)} JavaScript files")
        
        # Filter out node_modules and tests
        js_files = [
            f for f in js_files
            if 'node_modules' not in str(f) and
            not any(t in str(f).lower() for t in ['test', 'spec'])
        ]
        logger.info(f"Scanning {len(js_files)} files (excluded node_modules/tests)")
        
        # Use parallel processing for multi-file scans
        if len(js_files) > 1:
            try:
                def _scan_file_wrapper(file_path_str):
                    return self.scan_file(Path(file_path_str))
                
                # Priority: larger files first (they take longest)
                def _file_priority(path_str):
                    try:
                        return Path(path_str).stat().st_size
                    except Exception:
                        return 0
                
                results = self.parallel_scheduler.process_files(
                    file_paths=[str(f) for f in js_files],
                    process_func=_scan_file_wrapper,
                    priority_func=_file_priority
                )
                
                for result in results:
                    if result:
                        all_findings.extend(result)
                
                # Log cache statistics
                cache_stats = self.incremental_analyzer.get_stats()
                logger.info(f"Cache stats: {cache_stats.get('cache_hit_rate_percent', 0):.0f}% hit rate, "
                           f"{cache_stats.get('files_skipped', 0)} files skipped")
                
            except Exception as e:
                logger.warning(f"Parallel scan failed, falling back to sequential: {e}")
                for js_file in progress_bar(js_files, desc="🔍 Scanning files", unit="file"):
                    findings = self.scan_file(js_file)
                    all_findings.extend(findings)
        else:
            for js_file in progress_bar(js_files, desc="🔍 Scanning files", unit="file"):
                findings = self.scan_file(js_file)
                all_findings.extend(findings)
        
        return all_findings
    
    def run_full_scan(
        self,
        target: str,
        use_ai: bool = False,
        ai_api_key: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Run complete scan workflow.
        
        Args:
            target: File path, directory, or URL
            use_ai: Whether to use AI validation
            ai_api_key: API key for AI provider
        
        Returns:
            Complete scan results
        """
        self.start_time = datetime.now()
        
        logger.info("=" * 60)
        logger.info("JSAnalyzer Enterprise - Zero False Positive Scanner")
        logger.info("=" * 60)
        
        # Step 1: Collect JavaScript
        logger.info("[1/6] Collecting JavaScript...")
        target_path = Path(target)
        
        if target_path.is_file():
            raw_findings = self.scan_file(target_path)
            self.stats['files_scanned'] = 1
        elif target_path.is_dir():
            raw_findings = self.scan_directory(target_path)
            self.stats['files_scanned'] = len(list(target_path.rglob("*.js")))
        else:
            logger.error(f"Invalid target: {target}")
            return {"error": "Invalid target"}
        
        self.stats['raw_findings'] = len(raw_findings)
        logger.info(f"   Raw findings: {len(raw_findings)}")
        
        # Step 2: Three-Gate Validation
        logger.info("[2/6] Applying Three-Gate Validation...")
        validated_findings = self.validation_manager.validate_all(raw_findings)
        self.stats['after_three_gate'] = len(validated_findings)
        logger.info(f"   After Three-Gate: {len(validated_findings)}")
        
        # Step 3: AI Validation (optional)
        if use_ai and ai_api_key:
            logger.info("[3/6] Running AI Validation...")
            # Use ValidationManager with AI provider
            ai_manager = ValidationManager(ai_enabled=True, api_key=ai_api_key)
            validated_findings = ai_manager.validate_all(validated_findings)
            self.stats['after_ai'] = len(validated_findings)
            logger.info(f"   After AI: {len(validated_findings)}")
        else:
            logger.info("[3/6] Skipping AI Validation (not configured)")
        
        # Step 4.5: Exploit Chain Discovery (PHASE 5)
        logger.info("[3.5/6] Discovery Exploit Chains 🔗...")
        # Note: We use validated_findings (before filtering) to find chain components that might be low/medium severity
        chain_detector = ExploitChainDetector()
        chains = chain_detector.detect_chains(validated_findings)
        
        if chains:
            logger.info(f"🔥 Discovered {len(chains)} EXPLOIT CHAINS!")
            # Add chains to validated findings
            validated_findings.extend(chains)
            self.stats['chains_found'] = len(chains)
        
        # Step 3.75: Unified Reasoning & Correlation
        logger.info("[3.75/6] Running Unified Reasoning Layer...")
        # Collect all behavior models from scanned files
        behavior_model = None  # In multi-file scan, would aggregate models
        
        reasoning_result = self.unified_reasoning.analyze(validated_findings, behavior_model)
        self.stats['correlations_found'] = len(reasoning_result['correlations'])
        self.stats['exploit_chains_found'] = len(reasoning_result['exploit_chains'])
        self.stats['clusters_found'] = len(reasoning_result['vulnerability_clusters'])
        
        logger.info(f"   Correlations: {len(reasoning_result['correlations'])}")
        logger.info(f"   Exploit chains: {len(reasoning_result['exploit_chains'])}")
        logger.info(f"   Vulnerability clusters: {self.stats['clusters_found']}")
        
        # Use prioritized findings from unified reasoning
        validated_findings = reasoning_result['prioritized_findings']
        
        # Step 4: Enhanced False Positive Filter (Evidence-Based)
        logger.info("[4/6] Filtering False Positives (Evidence-Based)...")
        
        # First use enhanced filter with behavior model
        enhanced_filtered = self.enhanced_fp_filter.filter(validated_findings, behavior_model)
        filter_report = self.enhanced_fp_filter.generate_filter_report(validated_findings, enhanced_filtered)
        
        logger.info(f"   Enhanced filter: {len(validated_findings)} -> {len(enhanced_filtered)} "
                   f"(FP rate: {filter_report['false_positive_rate']:.1%})")
        
        # Then use traditional filter for additional cleanup
        final_findings = self.fp_filter.filter(enhanced_filtered)
        
        self.stats['final_findings'] = len(final_findings)
        self.stats['enhanced_filter_stats'] = filter_report
        self.stats['fp_stats'] = self.fp_filter.get_stats()
        logger.info(f"   Final findings: {len(final_findings)}")
        
        # Step 5: Generate POCs
        logger.info("[5/6] Generating POCs...")
        for finding in progress_bar(final_findings, desc="🧪 Generating POCs", unit="poc"):
            try:
                self.poc_generator.generate(finding)
            except Exception as e:
                logger.debug(f"POC generation error: {e}")
        
        # Step 6: Generate Reports (Two-Tier System)
        logger.info("[6/6] Generating Reports (Confirmed vs Potential)...")
        self.reporter.set_excluded_findings(self.fp_filter.get_excluded())
        
        timestamp = self.start_time.strftime("%Y%m%d_%H%M%S")
        report_dir = self.reporter.report_dir
        
        # Tier 1: Confirmed Reports (Zero False Positive target)
        confirmed_json = report_dir / f"confirmed_report_{timestamp}.json"
        confirmed_html = report_dir / f"confirmed_report_{timestamp}.html"
        
        self.reporter.generate(final_findings, self.stats, "json", confirmed_json)
        self.reporter.generate(final_findings, self.stats, "html", confirmed_html)
        
        # Tier 2: Potential Bug Reports (High Recall)
        # Use validated_findings to catch bugs that might have been filtered out by strict confidence threshold
        potential_json = report_dir / f"potential_bug_report_{timestamp}.json"
        potential_html = report_dir / f"potential_bug_report_{timestamp}.html"
        
        # For potential report, we might want to calculate stats specifically for this set
        potential_stats = self.stats.copy()
        potential_stats['total_potential_findings'] = len(validated_findings)
        
        self.reporter.generate(validated_findings, potential_stats, "json", potential_json)
        self.reporter.generate(validated_findings, potential_stats, "html", potential_html)
        
        # Calculate duration
        duration = (datetime.now() - self.start_time).total_seconds()
        self.stats['duration_seconds'] = duration
        
        # Summary
        logger.info("=" * 60)
        logger.info("SCAN COMPLETE")
        logger.info(f"Duration: {duration:.1f}s")
        logger.info(f"Files scanned: {self.stats.get('files_scanned', 0)}")
        logger.info(f"Confirmed Validated Findings: {len(final_findings)}")
        logger.info(f"Total Potential Findings: {len(validated_findings)}")
        logger.info(f"Confirmed Reports: {confirmed_json}, {confirmed_html}")
        logger.info(f"Potential Reports: {potential_json}, {potential_html}")
        logger.info("=" * 60)
        
        return {
            "success": True,
            "findings": final_findings,
            "potential_findings": validated_findings,
            "stats": self.stats,
            "reports": {
                "confirmed": {
                    "json": str(confirmed_json),
                    "html": str(confirmed_html)
                },
                "potential": {
                    "json": str(potential_json),
                    "html": str(potential_html)
                }
            }
        }
    
    def get_findings_summary(self, findings: List[Finding]) -> Dict[str, int]:
        """Get summary by severity."""
        from jsanalyzer.core.finding import Severity
        return {
            "critical": sum(1 for f in findings if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in findings if f.severity == Severity.HIGH),
            "medium": sum(1 for f in findings if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in findings if f.severity == Severity.LOW)
        }
    
    def _extract_function_map(self, ast: Any, code: str) -> Dict[str, Any]:
        """Extract function definitions from AST for advanced business logic analysis.
        
        Args:
            ast: Parsed AST tree
            code: Source code
            
        Returns:
            Dictionary mapping function names to their metadata (params, body, etc.)
        """
        function_map = {}
        
        try:
            for node in self._shared_parser.walk(ast):
                # Function declarations: function foo() {}
                if node.type == 'FunctionDeclaration':
                    func_name = None
                    # Get function name from identifier child
                    for child in getattr(node, 'children', []):
                        if child.type == 'Identifier':
                            func_name = child.text
                            break
                    
                    if func_name:
                        function_map[func_name] = {
                            'type': 'function',
                            'line': node.line,
                            'text': node.text[:500] if node.text else '',
                        }
                
                # Arrow functions assigned to variables: const foo = () => {}
                elif node.type == 'VariableDeclarator':
                    var_name = None
                    is_function = False
                    
                    for child in getattr(node, 'children', []):
                        if child.type == 'Identifier' and not var_name:
                            var_name = child.text
                        elif child.type in ('ArrowFunction', 'FunctionExpression'):
                            is_function = True
                    
                    if var_name and is_function:
                        function_map[var_name] = {
                            'type': 'arrow',
                            'line': node.line,
                            'text': node.text[:500] if node.text else '',
                        }
        except Exception as e:
            logger.debug(f"Function map extraction failed: {e}")
        
        return function_map

