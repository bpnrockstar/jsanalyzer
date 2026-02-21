import signal
import threading
import time
import logging
import platform
from functools import wraps
from typing import Any, Callable

logger = logging.getLogger(__name__)

class DetectorTimeoutError(Exception):
    """Exception raised when a detector exceeds its time limit."""
    pass

def timeout(seconds: int = 60):
    """
    Decorator to add a timeout to a function.
    Uses threading for cross-platform compatibility (works on Windows).
    """
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            result = [DetectorTimeoutError(f"Function {func.__name__} timed out after {seconds}s")]
            
            def target():
                try:
                    result[0] = func(*args, **kwargs)
                except Exception as e:
                    result[0] = e

            t = threading.Thread(target=target)
            t.daemon = True
            t.start()
            t.join(timeout=seconds)

            if t.is_alive():
                # Thread is still running implies timeout
                # We can't kill threads in Python easily, so we just return default/partial
                logger.warning(f"⏳ Detector {func.__name__} timed out after {seconds}s - Skipping remaining analysis for this file")
                
                # Special handling for detector return types
                # If it's a detector, it usually returns a list of findings
                return []
            
            if isinstance(result[0], Exception):
                raise result[0]
            
            return result[0]
        return wrapper
    return decorator
