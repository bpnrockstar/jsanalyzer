"""
Detector Timeout Wrapper.

Adds timeout protection to individual detector executions to prevent 
hanging on large or pathological inputs.

This is especially important for regex-heavy detectors that can 
experience catastrophic backtracking.
"""

import logging
import signal
import functools
from typing import Any, List, Optional, Callable
from contextlib import contextmanager

logger = logging.getLogger(__name__)


class TimeoutError(Exception):
    """Raised when a detector exceeds its execution timeout."""
    pass


@contextmanager
def timeout(seconds: int, detector_name: str = "detector"):
    """Context manager for setting execution timeout using signals (Unix/Linux only)."""
    def timeout_handler(signum, frame):
        raise TimeoutError(f"{detector_name} exceeded {seconds}s timeout")
    
    # Only works on Unix/Linux
    import platform
    if platform.system() == 'Windows':
        # Windows doesn't support SIGALRM - just yield without timeout
        yield
        return
        
    old_handler = signal.signal(signal.SIGALRM, timeout_handler)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)


def detector_with_timeout(timeout_seconds: int = 30):
    """
    Decorator to add timeout to detector methods.
    
    Usage:
        @detector_with_timeout(timeout_seconds=30)
        def detect(self, parsed_file):
            ...
    """
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(self, *args, **kwargs):
            detector_name = self.__class__.__name__
            try:
                import platform
                if platform.system() != 'Windows':
                    # Use signal-based timeout on Unix/Linux
                    with timeout(timeout_seconds, detector_name):
                        return func(self, *args, **kwargs)
                else:
                    # Windows: no timeout available, just run
                    return func(self, *args, **kwargs)
            except TimeoutError as e:
                logger.warning(f"⏱️ {detector_name} timeout: {e}")
                # Return empty findings list on timeout
                return []
            except Exception as e:
                logger.error(f"❌ {detector_name} error: {e}", exc_info=False)
                raise
        return wrapper
    return decorator


class QuickTimeoutDetector:
    """
    Mixin for detectors that should run with a timeout.
    
    Include this in detector classes to get automatic timeout protection.
    
    Usage:
        class MyDetector(QuickTimeoutDetector):
            TIMEOUT_SECONDS = 30
            
            def detect(self, parsed_file):
                ...
    """
    
    TIMEOUT_SECONDS = 30  # Override in subclass
    
    def detect_with_timeout(self, parsed_file: Any, *args, **kwargs) -> List:
        """
        Wrapper around detect() that enforces timeout.
        
        Call this instead of detect() if you want automatic timeout.
        """
        detector_name = self.__class__.__name__
        
        try:
            import platform
            if platform.system() != 'Windows':
                with timeout(self.TIMEOUT_SECONDS, detector_name):
                    return self.detect(parsed_file, *args, **kwargs)
            else:
                # Windows: no timeout
                return self.detect(parsed_file, *args, **kwargs)
        except TimeoutError as e:
            logger.warning(f"⏱️ {detector_name} timeout after {self.TIMEOUT_SECONDS}s: {e}")
            return []
        except Exception as e:
            logger.error(f"❌ {detector_name} error: {e}", exc_info=False)
            raise


class AdaptiveDetectorTimeout:
    """
    Adaptive timeout that adjusts based on file size.
    
    Larger files get more time to analyze.
    """
    
    # Base timeout: 30 seconds for files < 100KB
    BASE_TIMEOUT = 30
    
    # Scale factor: add 1 second per 50KB of file size
    SCALE_FACTOR = 1 / 50000
    
    # Maximum timeout: 5 minutes
    MAX_TIMEOUT = 300
    
    @staticmethod
    def get_timeout_for_file(file_size_bytes: int) -> int:
        """
        Calculate adaptive timeout based on file size.
        
        Args:
            file_size_bytes: Size of file being analyzed
            
        Returns:
            Timeout in seconds (between BASE_TIMEOUT and MAX_TIMEOUT)
        """
        timeout = AdaptiveDetectorTimeout.BASE_TIMEOUT + (file_size_bytes * AdaptiveDetectorTimeout.SCALE_FACTOR)
        return int(min(timeout, AdaptiveDetectorTimeout.MAX_TIMEOUT))


if __name__ == "__main__":
    # Example usage
    print("Testing detector timeout...")
    
    def slow_function():
        import time
        time.sleep(5)
    
    import platform
    if platform.system() != 'Windows':
        try:
            with timeout(2, "test"):
                slow_function()
        except TimeoutError as e:
            print(f"✓ Caught timeout: {e}")
    else:
        print("⚠️  Timeout not supported on Windows")
