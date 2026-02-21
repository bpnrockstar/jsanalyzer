"""
Circuit Breaker for Detector Execution.

Prevents a single failing detector from degrading the entire scan.
Tracks per-detector failure counts and health state, automatically
disabling detectors that consistently crash.

States:
  CLOSED   → detector runs normally
  OPEN     → detector is disabled (too many recent failures)
  HALF_OPEN → detector tries one test run; success → CLOSED, failure → OPEN
"""

import time
import logging
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


class CircuitState(Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class DetectorHealth:
    """Health state of a single detector."""
    name: str
    state: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    total_failures: int = 0
    total_runs: int = 0
    last_failure_time: float = 0.0
    last_error: str = ""
    
    @property
    def failure_rate(self) -> float:
        if self.total_runs == 0:
            return 0.0
        return self.total_failures / self.total_runs
    
    @property 
    def is_healthy(self) -> bool:
        return self.state == CircuitState.CLOSED


class CircuitBreaker:
    """
    Circuit breaker that wraps detector execution.
    
    Configuration:
        failure_threshold: consecutive failures before opening circuit (default: 3)
        recovery_timeout: seconds before trying half-open (default: 60)
        half_open_max_failures: failures in half-open before re-opening (default: 1)
    """
    
    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout: float = 60.0,
        half_open_max_failures: int = 1,
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max_failures = half_open_max_failures
        self._health: Dict[str, DetectorHealth] = {}
    
    def get_health(self, detector_name: str) -> DetectorHealth:
        """Get or create health record for a detector."""
        if detector_name not in self._health:
            self._health[detector_name] = DetectorHealth(name=detector_name)
        return self._health[detector_name]
    
    def should_execute(self, detector_name: str) -> bool:
        """Check if a detector should be allowed to run."""
        health = self.get_health(detector_name)
        
        if health.state == CircuitState.CLOSED:
            return True
        
        if health.state == CircuitState.OPEN:
            # Check if recovery timeout has elapsed
            elapsed = time.time() - health.last_failure_time
            if elapsed >= self.recovery_timeout:
                health.state = CircuitState.HALF_OPEN
                logger.info(f"Circuit half-open for {detector_name} (recovery attempt)")
                return True
            return False
        
        if health.state == CircuitState.HALF_OPEN:
            return True
        
        return False
    
    def record_success(self, detector_name: str):
        """Record a successful detector run."""
        health = self.get_health(detector_name)
        health.total_runs += 1
        health.consecutive_failures = 0
        
        if health.state == CircuitState.HALF_OPEN:
            health.state = CircuitState.CLOSED
            logger.info(f"Circuit closed for {detector_name} (recovered)")
    
    def record_failure(self, detector_name: str, error: str):
        """Record a failed detector run."""
        health = self.get_health(detector_name)
        health.total_runs += 1
        health.total_failures += 1
        health.consecutive_failures += 1
        health.last_failure_time = time.time()
        health.last_error = error
        
        if health.state == CircuitState.HALF_OPEN:
            health.state = CircuitState.OPEN
            logger.warning(f"Circuit re-opened for {detector_name}: {error}")
        elif health.consecutive_failures >= self.failure_threshold:
            health.state = CircuitState.OPEN
            logger.warning(
                f"Circuit opened for {detector_name} "
                f"({health.consecutive_failures} consecutive failures): {error}"
            )
    
    def get_status(self) -> Dict[str, Any]:
        """Get health status of all detectors."""
        return {
            name: {
                "state": h.state.value,
                "failures": h.total_failures,
                "runs": h.total_runs,
                "failure_rate": f"{h.failure_rate:.1%}",
                "last_error": h.last_error[:100] if h.last_error else "",
            }
            for name, h in self._health.items()
        }
    
    def get_unhealthy(self) -> List[str]:
        """Get names of detectors with open circuits."""
        return [
            name for name, h in self._health.items()
            if h.state != CircuitState.CLOSED
        ]
