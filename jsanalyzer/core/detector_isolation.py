"""
Detector error isolation and fault tolerance.
Prevents single detector crashes from failing entire scans.
"""

import logging
import traceback
import time
from typing import List, Callable, Any, Optional
from dataclasses import dataclass, field
from functools import wraps

from jsanalyzer.core.finding import Finding

logger = logging.getLogger(__name__)


@dataclass
class DetectorStats:
    """Statistics for a detector's execution."""
    detector_name: str
    total_runs: int = 0
    successful_runs: int = 0
    failed_runs: int = 0
    total_findings: int = 0
    total_execution_time: float = 0.0
    last_error: Optional[str] = None
    consecutive_failures: int = 0
    is_disabled: bool = False
    
    @property
    def success_rate(self) -> float:
        """Calculate success rate percentage."""
        if self.total_runs == 0:
            return 0.0
        return (self.successful_runs / self.total_runs) * 100
    
    @property
    def average_execution_time(self) -> float:
        """Calculate average execution time in seconds."""
        if self.successful_runs == 0:
            return 0.0
        return self.total_execution_time / self.successful_runs


class DetectorCircuitBreaker:
    """
    Circuit breaker pattern for detectors.
    Automatically disables detectors that crash repeatedly.
    
    States:
    - CLOSED: Normal operation
    - OPEN: Detector disabled after too many failures
    - HALF_OPEN: Testing if detector has recovered
    """
    
    def __init__(
        self,
        failure_threshold: int = 3,
        timeout_threshold: float = 300.0,  # 5 minutes
        recovery_timeout: int = 600  # 10 minutes before trying again
    ):
        """
        Initialize circuit breaker.
        
        Args:
            failure_threshold: Number of consecutive failures before opening circuit
            timeout_threshold: Max execution time before considering it a failure
            recovery_timeout: Seconds to wait before trying half-open state
        """
        self.failure_threshold = failure_threshold
        self.timeout_threshold = timeout_threshold
        self.recovery_timeout = recovery_timeout
        self.stats: dict[str, DetectorStats] = {}
        self.last_failure_time: dict[str, float] = {}
    
    def get_stats(self, detector_name: str) -> DetectorStats:
        """Get or create stats for a detector."""
        if detector_name not in self.stats:
            self.stats[detector_name] = DetectorStats(detector_name=detector_name)
        return self.stats[detector_name]
    
    def is_open(self, detector_name: str) -> bool:
        """Check if circuit is open (detector disabled)."""
        stats = self.get_stats(detector_name)
        
        if not stats.is_disabled:
            return False
        
        # Check if enough time has passed for recovery attempt
        if detector_name in self.last_failure_time:
            time_since_failure = time.time() - self.last_failure_time[detector_name]
            if time_since_failure > self.recovery_timeout:
                logger.info(f"Circuit breaker: Attempting recovery for {detector_name}")
                stats.is_disabled = False
                stats.consecutive_failures = 0
                return False
        
        return True
    
    def record_success(
        self,
        detector_name: str,
        findings_count: int,
        execution_time: float
    ):
        """Record successful detector execution."""
        stats = self.get_stats(detector_name)
        stats.total_runs += 1
        stats.successful_runs += 1
        stats.total_findings += findings_count
        stats.total_execution_time += execution_time
        stats.consecutive_failures = 0
        stats.last_error = None
    
    def record_failure(
        self,
        detector_name: str,
        error: Exception,
        execution_time: float
    ):
        """Record failed detector execution."""
        stats = self.get_stats(detector_name)
        stats.total_runs += 1
        stats.failed_runs += 1
        stats.consecutive_failures += 1
        stats.last_error = str(error)
        self.last_failure_time[detector_name] = time.time()
        
        # Open circuit if threshold exceeded
        if stats.consecutive_failures >= self.failure_threshold:
            stats.is_disabled = True
            logger.error(
                f"Circuit breaker OPEN for {detector_name} after "
                f"{stats.consecutive_failures} consecutive failures. "
                f"Last error: {error}"
            )
    
    def get_all_stats(self) -> List[DetectorStats]:
        """Get stats for all detectors."""
        return list(self.stats.values())
    
    def print_summary(self):
        """Print execution summary for all detectors."""
        logger.info("\n" + "="*80)
        logger.info("DETECTOR EXECUTION SUMMARY")
        logger.info("="*80)
        
        for stats in sorted(self.stats.values(), key=lambda s: s.total_runs, reverse=True):
            status = "🔴 DISABLED" if stats.is_disabled else "🟢 ACTIVE"
            logger.info(
                f"{status} {stats.detector_name:40s} | "
                f"Runs: {stats.total_runs:3d} | "
                f"Success: {stats.success_rate:5.1f}% | "
                f"Findings: {stats.total_findings:4d} | "
                f"Avg Time: {stats.average_execution_time:6.3f}s"
            )
            
            if stats.last_error:
                logger.info(f"     Last Error: {stats.last_error}")
        
        logger.info("="*80)


def isolated_detector(circuit_breaker: DetectorCircuitBreaker):
    """
    Decorator that wraps detector methods with error isolation.
    
    Usage:
        @isolated_detector(circuit_breaker)
        def detect(self, parsed_file, file_path):
            # detector logic
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(self, *args, **kwargs) -> List[Finding]:
            detector_name = self.__class__.__name__
            
            # Check circuit breaker
            if circuit_breaker.is_open(detector_name):
                logger.debug(f"Skipping {detector_name} (circuit breaker OPEN)")
                return []
            
            start_time = time.time()
            
            try:
                # Execute detector
                findings = func(self, *args, **kwargs)
                execution_time = time.time() - start_time
                
                # Validate findings is a list
                if not isinstance(findings, list):
                    logger.warning(
                        f"{detector_name} returned {type(findings)} instead of list, converting"
                    )
                    findings = list(findings) if findings else []
                
                # Record success
                circuit_breaker.record_success(
                    detector_name,
                    len(findings),
                    execution_time
                )
                
                if findings:
                    logger.debug(
                        f"✓ {detector_name} found {len(findings)} findings "
                        f"in {execution_time:.3f}s"
                    )
                
                return findings
                
            except Exception as e:
                execution_time = time.time() - start_time
                
                # Log detailed error
                logger.error(
                    f"✗ {detector_name} crashed after {execution_time:.3f}s: {e}"
                )
                logger.debug(f"Traceback:\n{traceback.format_exc()}")
                
                # Record failure
                circuit_breaker.record_failure(detector_name, e, execution_time)
                
                # Return empty list instead of crashing
                return []
        
        return wrapper
    return decorator


def apply_error_isolation(detector_instance: Any, circuit_breaker: DetectorCircuitBreaker):
    """
    Apply error isolation to a detector instance at runtime.
    
    Args:
        detector_instance: Detector instance to wrap
        circuit_breaker: Circuit breaker to use
        
    Returns:
        Wrapped detector with isolated detect method
    """
    original_detect = detector_instance.detect
    
    def isolated_detect(*args, **kwargs) -> List[Finding]:
        detector_name = detector_instance.__class__.__name__
        
        # Check circuit breaker
        if circuit_breaker.is_open(detector_name):
            logger.debug(f"Skipping {detector_name} (circuit breaker OPEN)")
            return []
        
        start_time = time.time()
        
        try:
            findings = original_detect(*args, **kwargs)
            execution_time = time.time() - start_time
            
            # Validate findings
            if not isinstance(findings, list):
                findings = list(findings) if findings else []
            
            circuit_breaker.record_success(
                detector_name,
                len(findings),
                execution_time
            )
            
            if findings:
                logger.debug(
                    f"✓ {detector_name} found {len(findings)} findings "
                    f"in {execution_time:.3f}s"
                )
            
            return findings
            
        except Exception as e:
            execution_time = time.time() - start_time
            
            logger.error(f"✗ {detector_name} crashed after {execution_time:.3f}s: {e}")
            logger.debug(f"Traceback:\n{traceback.format_exc()}")
            
            circuit_breaker.record_failure(detector_name, e, execution_time)
            
            return []
    
    # Replace detect method
    detector_instance.detect = isolated_detect
    return detector_instance
