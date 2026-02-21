"""
Unified logging system for JSAnalyzer.

Consolidates:
- print() scattered across modules
- Rich console.print() for colored output
- Python logging with different levels
- File logging to audit trail

Design:
- Single Logger instance (singleton)
- Structured logging with context (scan_id, phase, detector)
- Console output uses Rich for colors/progress
- File output uses JSON for machine parsing
- Log levels: DEBUG, INFO, WARNING, ERROR, CRITICAL
"""

import logging
import sys
import json
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, Any
from enum import Enum

try:
    from rich.console import Console
    from rich.logging import RichHandler
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


class LogLevel(Enum):
    """Log levels."""
    DEBUG = logging.DEBUG
    INFO = logging.INFO
    WARNING = logging.WARNING
    ERROR = logging.ERROR
    CRITICAL = logging.CRITICAL


class ScanPhase(Enum):
    """Scan phases for structured logging."""
    RECON = "recon"
    PREPROCESSING = "preprocessing"
    ANALYSIS = "analysis"
    VALIDATION = "validation"
    ENRICHMENT = "enrichment"
    VERIFICATION = "verification"
    REPORTING = "reporting"


class UnifiedLogger:
    """
    Unified logging system with console and file output.
    
    Features:
    - Colored console output (if Rich available)
    - Structured JSON file logging
    - Context injection (scan_id, phase, detector)
    - Progress bars for long-running tasks
    - Quiet/verbose modes
    
    Usage:
        logger = UnifiedLogger.get_instance()
        logger.info("Starting scan", phase=ScanPhase.RECON)
        logger.error("Detector crashed", detector="dom_xss", exception=e)
    """
    
    _instance: Optional['UnifiedLogger'] = None
    
    def __init__(
        self, 
        log_level: LogLevel = LogLevel.INFO,
        log_file: Optional[Path] = None,
        quiet: bool = False,
        verbose: bool = False,
        enable_colors: bool = True
    ):
        """
        Initialize unified logger.
        
        Args:
            log_level: Minimum log level to display
            log_file: Path to log file (None = no file logging)
            quiet: Quiet mode (only errors)
            verbose: Verbose mode (debug output)
            enable_colors: Enable colored console output
        """
        # Determine log level
        if quiet:
            log_level = LogLevel.ERROR
        elif verbose:
            log_level = LogLevel.DEBUG
        
        self.log_level = log_level
        self.log_file = log_file
        self.quiet = quiet
        self.verbose = verbose
        self.enable_colors = enable_colors and RICH_AVAILABLE
        
        # Context for structured logging
        self.context: Dict[str, Any] = {}
        
        # Initialize Rich console if available
        if self.enable_colors:
            self.console = Console(stderr=True)  # Use stderr to separate from scan output
        else:
            self.console = None
        
        # Initialize Python logger
        self._setup_python_logger()
        
        # Initialize file logger
        if log_file:
            self._setup_file_logger()
    
    @classmethod
    def get_instance(cls, **kwargs) -> 'UnifiedLogger':
        """
        Get singleton logger instance.
        
        Args:
            **kwargs: Arguments for logger initialization (first call only)
        
        Returns:
            UnifiedLogger instance
        """
        if cls._instance is None:
            cls._instance = cls(**kwargs)
        return cls._instance
    
    @classmethod
    def configure(cls, **kwargs):
        """
        Configure the global logger instance.
        
        Args:
            **kwargs: Configuration options (log_level, quiet, verbose, etc.)
        """
        cls._instance = cls(**kwargs)
    
    def _setup_python_logger(self):
        """Setup Python logging with Rich handler."""
        # Create logger
        self.logger = logging.getLogger('jsanalyzer')
        self.logger.setLevel(self.log_level.value)
        
        # Remove existing handlers
        self.logger.handlers.clear()
        
        # Add Rich handler if available
        if self.enable_colors:
            handler = RichHandler(
                console=self.console,
                show_time=True,
                show_level=True,
                show_path=False,
                markup=True,
                rich_tracebacks=True
            )
        else:
            handler = logging.StreamHandler(sys.stderr)
            formatter = logging.Formatter(
                '%(asctime)s | %(levelname)-8s | %(message)s',
                datefmt='%H:%M:%S'
            )
            handler.setFormatter(formatter)
        
        handler.setLevel(self.log_level.value)
        self.logger.addHandler(handler)
    
    def _setup_file_logger(self):
        """Setup JSON file logger for audit trail."""
        if not self.log_file:
            return
        
        # Create log directory
        self.log_file.parent.mkdir(parents=True, exist_ok=True)
        
        # Add file handler
        file_handler = logging.FileHandler(self.log_file, mode='a')
        file_handler.setLevel(logging.DEBUG)  # Log everything to file
        
        # JSON formatter for structured logging
        class JSONFormatter(logging.Formatter):
            def format(self, record):
                log_entry = {
                    'timestamp': datetime.utcnow().isoformat(),
                    'level': record.levelname,
                    'message': record.getMessage(),
                    'logger': record.name,
                    'module': record.module,
                    'function': record.funcName,
                    'line': record.lineno
                }
                
                # Add context if available
                if hasattr(record, 'context'):
                    log_entry['context'] = record.context
                
                return json.dumps(log_entry)
        
        file_handler.setFormatter(JSONFormatter())
        self.logger.addHandler(file_handler)
    
    def set_context(self, **kwargs):
        """
        Set logging context for structured logs.
        
        Args:
            **kwargs: Context key-value pairs (scan_id, phase, detector, etc.)
        
        Example:
            logger.set_context(scan_id="abc123", phase=ScanPhase.ANALYSIS)
        """
        self.context.update(kwargs)
    
    def clear_context(self):
        """Clear all logging context."""
        self.context.clear()
    
    def _log(self, level: LogLevel, message: str, **kwargs):
        """
        Internal logging method with context injection.
        
        Args:
            level: Log level
            message: Log message
            **kwargs: Additional context
        """
        # Merge kwargs with instance context
        full_context = {**self.context, **kwargs}
        
        # Convert enums to strings
        for key, value in full_context.items():
            if isinstance(value, Enum):
                full_context[key] = value.value
        
        # Format message with context if present
        if full_context:
            context_str = ' | '.join(f"{k}={v}" for k, v in full_context.items())
            full_message = f"{message} [{context_str}]"
        else:
            full_message = message
        
        # Log to Python logger
        self.logger.log(level.value, full_message, extra={'context': full_context})
    
    def debug(self, message: str, **kwargs):
        """Log debug message."""
        self._log(LogLevel.DEBUG, message, **kwargs)
    
    def info(self, message: str, **kwargs):
        """Log info message."""
        self._log(LogLevel.INFO, message, **kwargs)
    
    def warning(self, message: str, **kwargs):
        """Log warning message."""
        self._log(LogLevel.WARNING, message, **kwargs)
    
    def error(self, message: str, **kwargs):
        """Log error message."""
        self._log(LogLevel.ERROR, message, **kwargs)
    
    def critical(self, message: str, **kwargs):
        """Log critical message."""
        self._log(LogLevel.CRITICAL, message, **kwargs)
    
    def success(self, message: str, **kwargs):
        """Log success message (INFO level with green color)."""
        if self.console:
            self.console.print(f"✅ {message}", style="green")
        else:
            self.info(f"✅ {message}", **kwargs)
    
    def banner(self, message: str):
        """Print a banner/header."""
        if self.console:
            self.console.rule(f"[bold]{message}[/bold]")
        else:
            print(f"\n{'='*60}")
            print(f"  {message}")
            print(f"{'='*60}\n")
    
    def progress(self, description: str = "Processing..."):
        """
        Create a progress context manager.
        
        Args:
            description: Progress bar description
        
        Returns:
            Rich Progress context manager (or dummy if Rich unavailable)
        
        Example:
            with logger.progress("Scanning files") as progress:
                task = progress.add_task("Scan", total=100)
                for i in range(100):
                    progress.update(task, advance=1)
        """
        if self.console and RICH_AVAILABLE:
            return Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                console=self.console
            )
        else:
            # Dummy progress for non-Rich environments
            class DummyProgress:
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    pass
                def add_task(self, description, total=None):
                    return 0
                def update(self, task_id, advance=None, completed=None):
                    pass
            
            return DummyProgress()
    
    def print_table(self, headers: list, rows: list):
        """
        Print a formatted table.
        
        Args:
            headers: Column headers
            rows: List of row data (each row is a list matching header count)
        """
        if self.console and RICH_AVAILABLE:
            from rich.table import Table
            
            table = Table(show_header=True, header_style="bold magenta")
            for header in headers:
                table.add_column(header)
            
            for row in rows:
                table.add_row(*[str(cell) for cell in row])
            
            self.console.print(table)
        else:
            # Fallback to simple text table
            col_widths = [max(len(str(row[i])) for row in [headers] + rows) for i in range(len(headers))]
            
            # Print headers
            header_row = " | ".join(str(h).ljust(w) for h, w in zip(headers, col_widths))
            print(header_row)
            print("-" * len(header_row))
            
            # Print rows
            for row in rows:
                print(" | ".join(str(cell).ljust(w) for cell, w in zip(row, col_widths)))


# Global logger instance convenience functions
def get_logger() -> UnifiedLogger:
    """Get the global logger instance."""
    return UnifiedLogger.get_instance()


def configure_logging(**kwargs):
    """
    Configure the global logger.
    
    Args:
        **kwargs: Logger configuration options
    
    Example:
        configure_logging(verbose=True, log_file=Path("scan.log"))
    """
    UnifiedLogger.configure(**kwargs)
