"""Core module containing engine, finding, and configuration."""

from jsanalyzer.core.engine import ScannerEngine
from jsanalyzer.core.finding import Finding
from jsanalyzer.core.config import Config
from jsanalyzer.core.safe_subprocess import SafeSubprocessManager, ReconRunner, ProcessSecurityError
from jsanalyzer.core.safe_file_manager import SafeFileManager, FileSecurityError
from jsanalyzer.core.safe_config_manager import SafeConfigManager, ConfigSecurityError
from jsanalyzer.core.detector_isolation import DetectorCircuitBreaker, isolated_detector, apply_error_isolation
from jsanalyzer.core.unified_pipeline import UnifiedScanPipeline, ScanProfile, ProfileConfig
from jsanalyzer.core.http_client import RateLimitedHTTPClient
from jsanalyzer.core.finding_deduplicator import FindingDeduplicator, CrossScanDeduplicator
from jsanalyzer.core.unified_logging import UnifiedLogger, LogLevel, ScanPhase, get_logger, configure_logging
from jsanalyzer.core.scope_filter import ScopeFilter, ScopeRule, ScopeViolationError
from jsanalyzer.core.temp_manager import TempFileManager, ScanWorkspace, get_temp_manager, cleanup_on_exit

__all__ = [
    "ScannerEngine", "Finding", "Config",
    "SafeSubprocessManager", "ReconRunner", "ProcessSecurityError",
    "SafeFileManager", "FileSecurityError",
    "SafeConfigManager", "ConfigSecurityError",
    "DetectorCircuitBreaker", "isolated_detector", "apply_error_isolation",
    "UnifiedScanPipeline", "ScanProfile", "ProfileConfig",
    "RateLimitedHTTPClient",
    "FindingDeduplicator", "CrossScanDeduplicator",
    "UnifiedLogger", "LogLevel", "ScanPhase", "get_logger", "configure_logging",
    "ScopeFilter", "ScopeRule", "ScopeViolationError",
    "TempFileManager", "ScanWorkspace", "get_temp_manager", "cleanup_on_exit"
]
