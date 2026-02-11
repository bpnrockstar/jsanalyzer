"""
Enhanced Analysis Pipeline with Multiprocessing.

Integrates all advanced analysis features:
1. Interprocedural Taint Analysis
2. AI-Powered Validation
3. Active PoC Verification
4. Source Map Reconstruction

PERFORMANCE OPTIMIZATION:
- Uses multiprocessing.Pool for CPU-bound AST parsing (bypasses GIL)
- Keeps network I/O async for efficiency
- Merges multiprocessing results back into async loop

This module provides a unified interface to run the enhanced analysis pipeline.
"""

import asyncio
import logging
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from multiprocessing import cpu_count
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import traceback

logger = logging.getLogger(__name__)

# Import all enhanced modules
try:
    from jsanalyzer.analysis.interprocedural_taint import (
        InterproceduralTaintEngine,
        InterproceduralFlow
    )
    HAS_INTERPROCEDURAL = True
except ImportError:
    HAS_INTERPROCEDURAL = False

try:
    from jsanalyzer.validation.ai_validation_engine import (
        AIValidationEngine,
        AIValidationResult
    )
    HAS_AI_VALIDATION = True
except ImportError:
    HAS_AI_VALIDATION = False

try:
    from jsanalyzer.validation.active_poc_verifier import (
        ActivePoCVerifier,
        VerificationConfig,
        ActiveVerificationResult
    )
    HAS_ACTIVE_VERIFICATION = True
except ImportError:
    HAS_ACTIVE_VERIFICATION = False

try:
    from jsanalyzer.recon.source_map_enhanced import (
        EnhancedSourceReconstructor,
        JavaScriptDeobfuscator,
        ReconstructedSource
    )
    HAS_SOURCE_RECONSTRUCTION = True
except ImportError:
    HAS_SOURCE_RECONSTRUCTION = False


@dataclass
class EnhancedAnalysisConfig:
    """Configuration for enhanced analysis."""
    # Interprocedural taint
    enable_interprocedural: bool = True
    max_call_depth: int = 10
    
    # AI validation
    enable_ai_validation: bool = False  # Requires API key
    ai_cache_dir: str = ".ai_cache"
    
    # Active verification
    enable_active_verification: bool = False  # Requires --verify flag
    target_base_url: str = ""
    rate_limit_rps: float = 2.0
    safe_mode: bool = False  # Use global rate limiter
    
    # Source reconstruction
    enable_source_reconstruction: bool = True
    beautify_output: bool = True
    fetch_remote_maps: bool = True
    
    # Output
    output_dir: str = "output"
    
    # Multiprocessing settings
    enable_multiprocessing: bool = True
    max_workers: Optional[int] = None  # None = cpu_count() - 1


@dataclass
class EnhancedAnalysisResult:
    """Result of enhanced analysis."""
    # From interprocedural taint
    cross_function_flows: List[Any] = field(default_factory=list)
    
    # From AI validation
    ai_validated_findings: List[Dict] = field(default_factory=list)
    ai_rejected_findings: List[Dict] = field(default_factory=list)
    
    # From active verification
    verified_findings: List[Dict] = field(default_factory=list)
    unverified_findings: List[Dict] = field(default_factory=list)
    
    # From source reconstruction
    reconstructed_sources: List[str] = field(default_factory=list)
    
    # Stats
    stats: Dict[str, Any] = field(default_factory=dict)


# =============================================================================
# Multiprocessing Worker Functions (must be top-level for pickle)
# =============================================================================

def _parse_single_file_worker(file_path: str, source_code: str) -> Tuple[str, Optional[Any], Optional[str]]:
    """
    Parse a single JavaScript file in a worker process.
    
    This function runs in a separate process to bypass GIL for CPU-bound parsing.
    
    Args:
        file_path: Path to the JS file
        source_code: JavaScript source code
        
    Returns:
        Tuple of (file_path, parsed_ast_dict, error_message)
    """
    try:
        from jsanalyzer.analysis.ast_parser import ASTParser
        
        parser = ASTParser()
        ast = parser.parse(source_code, tolerant=True)
        
        if ast is None:
            return (file_path, None, "Parse returned None")
        
        # We can't pickle tree-sitter objects, so we extract essential info
        # and return serializable data structure
        ast_info = {
            'parsed': True,
            'has_errors': getattr(ast, 'root_node', None) and getattr(ast.root_node, 'has_error', False),
            'backend': parser.backend,
        }
        
        return (file_path, ast_info, None)
        
    except Exception as e:
        return (file_path, None, str(e))


def _analyze_single_file_worker(
    file_path: str, 
    source_code: str,
    run_taint: bool = True,
    max_call_depth: int = 10
) -> Tuple[str, Dict[str, Any]]:
    """
    Analyze a single JavaScript file in a worker process.
    
    Performs:
    1. AST Parsing
    2. Taint Analysis (optional)
    
    Args:
        file_path: Path to the JS file
        source_code: JavaScript source code
        run_taint: Whether to run taint analysis
        max_call_depth: Max depth for interprocedural analysis
        
    Returns:
        Tuple of (file_path, analysis_result_dict)
    """
    result: Dict[str, Any] = {
        'file_path': file_path,
        'success': False,
        'ast_info': None,
        'taint_flows': [],
        'error': None
    }
    
    try:
        from jsanalyzer.analysis.ast_parser import ASTParser
        
        parser = ASTParser()
        ast = parser.parse(source_code, tolerant=True)
        
        if ast is None:
            result['error'] = "Parse returned None"
            return (file_path, result)
        
        result['ast_info'] = {
            'parsed': True,
            'has_errors': getattr(ast, 'root_node', None) and getattr(ast.root_node, 'has_error', False),
            'backend': parser.backend,
        }
        result['success'] = True
        
        # Run taint analysis if interprocedural module available
        if run_taint:
            try:
                from jsanalyzer.analysis.interprocedural_taint import InterproceduralTaintEngine
                
                taint_engine = InterproceduralTaintEngine(max_depth=max_call_depth)
                flows = taint_engine.analyze(ast, file_path)
                
                # Serialize flows for IPC
                result['taint_flows'] = [
                    {
                        'source': str(getattr(f, 'source', '')),
                        'sink': str(getattr(f, 'sink', '')),
                        'path': [str(p) for p in getattr(f, 'path', [])],
                        'confidence': getattr(f, 'confidence', 0.5)
                    }
                    for f in flows
                ]
            except ImportError:
                pass  # Interprocedural taint not available
            except Exception as e:
                result['taint_error'] = str(e)
                
    except Exception as e:
        result['error'] = f"{type(e).__name__}: {str(e)}"
        result['traceback'] = traceback.format_exc()
    
    return (file_path, result)


class EnhancedAnalysisPipeline:
    """
    Runs all enhanced analysis modules in sequence.
    
    Supports multiprocessing for CPU-bound operations:
    - AST parsing runs in worker pool
    - Network operations remain async
    - Results merge back into main async loop
    
    Usage:
        pipeline = EnhancedAnalysisPipeline(config)
        result = await pipeline.analyze(js_files, initial_findings)
    """
    
    def __init__(self, config: Optional[EnhancedAnalysisConfig] = None):
        self.config = config or EnhancedAnalysisConfig()
        
        # Initialize available modules
        self.interprocedural_engine = None
        self.ai_validator = None
        self.active_verifier = None
        self.source_reconstructor = None
        
        # Multiprocessing pool
        self._executor: Optional[ProcessPoolExecutor] = None
        self._max_workers = self.config.max_workers or max(1, cpu_count() - 1)
        
        self._init_modules()
    
    def _init_modules(self):
        """Initialize available analysis modules."""
        if self.config.enable_interprocedural and HAS_INTERPROCEDURAL:
            self.interprocedural_engine = InterproceduralTaintEngine(
                max_depth=self.config.max_call_depth
            )
            logger.info("Interprocedural taint analysis enabled")
        
        if self.config.enable_ai_validation and HAS_AI_VALIDATION:
            self.ai_validator = AIValidationEngine(
                cache_dir=self.config.ai_cache_dir
            )
            if self.ai_validator.available_providers:
                logger.info(f"AI validation enabled with providers: "
                           f"{[p.name for p in self.ai_validator.available_providers]}")
            else:
                logger.warning("AI validation enabled but no providers available")
                self.ai_validator = None
        
        if self.config.enable_source_reconstruction and HAS_SOURCE_RECONSTRUCTION:
            self.source_reconstructor = EnhancedSourceReconstructor(
                output_dir=self.config.output_dir,
                beautify=self.config.beautify_output,
                fetch_remote=self.config.fetch_remote_maps
            )
            logger.info("Source reconstruction enabled")
    
    def _get_executor(self) -> ProcessPoolExecutor:
        """Get or create a process pool executor."""
        if self._executor is None:
            self._executor = ProcessPoolExecutor(max_workers=self._max_workers)
            logger.info(f"Created process pool with {self._max_workers} workers")
        return self._executor
    
    def _shutdown_executor(self):
        """Shutdown the process pool executor."""
        if self._executor is not None:
            self._executor.shutdown(wait=True)
            self._executor = None
    
    async def analyze(
        self,
        js_files: List[str],
        initial_findings: List[Any],
        ast_cache: Optional[Dict] = None,
        file_contents: Optional[Dict[str, str]] = None
    ) -> EnhancedAnalysisResult:
        """
        Run the enhanced analysis pipeline.
        
        Args:
            js_files: List of JavaScript file paths
            initial_findings: Findings from initial analysis
            ast_cache: Optional cache of parsed ASTs
            file_contents: Optional dict of file_path -> source_code
            
        Returns:
            EnhancedAnalysisResult
        """
        result = EnhancedAnalysisResult()
        result.stats = {
            'input_findings': len(initial_findings),
            'js_files': len(js_files),
            'multiprocessing_enabled': self.config.enable_multiprocessing,
            'workers': self._max_workers if self.config.enable_multiprocessing else 1
        }
        
        # Phase 1: Source Reconstruction
        if self.source_reconstructor:
            logger.info("Phase 1: Reconstructing sources...")
            for js_file in js_files:
                try:
                    sources = self.source_reconstructor.process_file(js_file)
                    result.reconstructed_sources.extend(
                        [s.output_path for s in sources]
                    )
                except Exception as e:
                    logger.debug(f"Source reconstruction failed for {js_file}: {e}")
            
            result.stats['sources_reconstructed'] = len(result.reconstructed_sources)
            logger.info(f"Reconstructed {len(result.reconstructed_sources)} source files")
        
        # Phase 2: AST Parsing + Interprocedural Taint Analysis (MULTIPROCESSING)
        if self.config.enable_multiprocessing and file_contents:
            logger.info(f"Phase 2: Running parallel AST analysis with {self._max_workers} workers...")
            mp_results = await self._run_multiprocessing_analysis(file_contents)
            
            # Collect cross-function flows from multiprocessing results
            for file_path, analysis_result in mp_results.items():
                if analysis_result.get('success'):
                    for flow in analysis_result.get('taint_flows', []):
                        result.cross_function_flows.append(flow)
            
            result.stats['mp_files_processed'] = len(mp_results)
            result.stats['mp_success'] = sum(1 for r in mp_results.values() if r.get('success'))
            logger.info(f"Parallel analysis: {result.stats['mp_success']}/{len(mp_results)} files succeeded")
        
        # Fallback: Sequential interprocedural analysis if ast_cache provided
        elif self.interprocedural_engine and ast_cache:
            logger.info("Phase 2: Running sequential interprocedural taint analysis...")
            for file_path, ast in ast_cache.items():
                try:
                    flows = self.interprocedural_engine.analyze(ast, file_path)
                    result.cross_function_flows.extend(flows)
                except Exception as e:
                    logger.debug(f"Interprocedural analysis failed for {file_path}: {e}")
            
            result.stats['cross_function_flows'] = len(result.cross_function_flows)
            logger.info(f"Found {len(result.cross_function_flows)} cross-function flows")
        
        # Phase 3: AI Validation
        if self.ai_validator and initial_findings:
            logger.info("Phase 3: Running AI validation...")
            for finding in initial_findings:
                try:
                    ai_result = self.ai_validator.validate_finding(finding)
                    finding_dict = self._finding_to_dict(finding)
                    finding_dict['ai_validation'] = {
                        'is_valid': ai_result.is_valid,
                        'confidence': ai_result.confidence,
                        'reasoning': ai_result.reasoning
                    }
                    
                    if ai_result.is_valid and ai_result.confidence >= 0.7:
                        result.ai_validated_findings.append(finding_dict)
                    else:
                        result.ai_rejected_findings.append(finding_dict)
                        
                except Exception as e:
                    logger.debug(f"AI validation failed for finding: {e}")
                    result.ai_validated_findings.append(self._finding_to_dict(finding))
            
            result.stats['ai_validated'] = len(result.ai_validated_findings)
            result.stats['ai_rejected'] = len(result.ai_rejected_findings)
            logger.info(f"AI validated {len(result.ai_validated_findings)} findings, "
                       f"rejected {len(result.ai_rejected_findings)}")
        
        # Phase 4: Active Verification
        if self.config.enable_active_verification and HAS_ACTIVE_VERIFICATION:
            if self.config.target_base_url:
                logger.info("Phase 4: Running active verification...")
                
                verify_config = VerificationConfig(
                    enabled=True,
                    base_url=self.config.target_base_url,
                    rate_limit_rps=self.config.rate_limit_rps
                )
                
                findings_to_verify = (
                    result.ai_validated_findings 
                    if result.ai_validated_findings 
                    else [self._finding_to_dict(f) for f in initial_findings]
                )
                
                async with ActivePoCVerifier(verify_config) as verifier:
                    for finding in findings_to_verify:
                        try:
                            verify_result = await verifier.verify_finding(finding)
                            finding['active_verification'] = {
                                'verified': verify_result.verified,
                                'exploitability': verify_result.exploitability.value,
                                'confidence': verify_result.confidence,
                                'details': verify_result.details
                            }
                            
                            if verify_result.verified:
                                result.verified_findings.append(finding)
                            else:
                                result.unverified_findings.append(finding)
                                
                        except Exception as e:
                            logger.debug(f"Active verification failed: {e}")
                
                result.stats['actively_verified'] = len(result.verified_findings)
                logger.info(f"Actively verified {len(result.verified_findings)} findings")
        
        return result
    
    async def _run_multiprocessing_analysis(
        self,
        file_contents: Dict[str, str]
    ) -> Dict[str, Dict[str, Any]]:
        """
        Run CPU-bound analysis in process pool.
        
        Args:
            file_contents: Dict mapping file_path -> source_code
            
        Returns:
            Dict mapping file_path -> analysis_result
        """
        results: Dict[str, Dict[str, Any]] = {}
        loop = asyncio.get_event_loop()
        executor = self._get_executor()
        
        # Submit all tasks to the process pool
        futures_map: Dict[Any, str] = {}
        for file_path, source_code in file_contents.items():
            future = loop.run_in_executor(
                executor,
                _analyze_single_file_worker,
                file_path,
                source_code,
                self.config.enable_interprocedural,
                self.config.max_call_depth
            )
            futures_map[future] = file_path
        
        # Gather results
        if futures_map:
            completed_futures = await asyncio.gather(*futures_map.keys(), return_exceptions=True)
            
            for i, (future, file_path) in enumerate(zip(completed_futures, futures_map.values())):
                if isinstance(future, Exception):
                    results[file_path] = {
                        'file_path': file_path,
                        'success': False,
                        'error': str(future)
                    }
                elif isinstance(future, tuple) and len(future) == 2:
                    fp, res = future
                    results[fp] = res
                else:
                    results[file_path] = {
                        'file_path': file_path,
                        'success': False,
                        'error': f"Unexpected result type: {type(future)}"
                    }
        
        return results
    
    def _finding_to_dict(self, finding: Any) -> Dict:
        """Convert a finding object to a dictionary."""
        if isinstance(finding, dict):
            return finding
        
        return {
            'id': getattr(finding, 'id', 'unknown'),
            'type': str(getattr(finding, 'vulnerability_type', 'unknown')),
            'severity': str(getattr(finding, 'severity', 'medium')),
            'title': getattr(finding, 'title', ''),
            'description': getattr(finding, 'description', ''),
            'file': getattr(finding, 'file_path', ''),
            'line': getattr(finding, 'line', 0),
            'confidence': getattr(finding, 'confidence', 0.5),
            'metadata': getattr(finding, 'metadata', {})
        }
    
    def __del__(self):
        """Cleanup process pool on destruction."""
        self._shutdown_executor()


# Convenience function
async def run_enhanced_analysis(
    js_files: List[str],
    findings: List[Any],
    config: Optional[EnhancedAnalysisConfig] = None,
    ast_cache: Optional[Dict] = None,
    file_contents: Optional[Dict[str, str]] = None
) -> EnhancedAnalysisResult:
    """
    Run enhanced analysis pipeline.
    
    Example:
        result = await run_enhanced_analysis(
            js_files=['/path/to/app.js'],
            findings=detector_findings,
            config=EnhancedAnalysisConfig(
                enable_ai_validation=True,
                enable_active_verification=True,
                target_base_url='https://example.com'
            ),
            file_contents={'app.js': 'source code here...'}
        )
        
        print(f"Verified: {len(result.verified_findings)}")
        print(f"Cross-function flows: {len(result.cross_function_flows)}")
    """
    pipeline = EnhancedAnalysisPipeline(config)
    try:
        return await pipeline.analyze(js_files, findings, ast_cache, file_contents)
    finally:
        pipeline._shutdown_executor()
