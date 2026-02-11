"""
JSAnalyzer Enterprise - Zero False Positive JavaScript Security Scanner.

Usage:
    python -m jsanalyzer recon example.com
    python -m jsanalyzer scan ./target.js
    python -m jsanalyzer list
"""

__version__ = "1.0.0"
__author__ = "JSAnalyzer Team"

from jsanalyzer.core.engine import ScannerEngine
from jsanalyzer.core.finding import Finding
from jsanalyzer.core.config import Config
from jsanalyzer.scanner import JSAnalyzer
from jsanalyzer.ultimate import UltimateJSAnalyzer, scan, ScanResult

__all__ = [
    "ScannerEngine", "Finding", "Config", 
    "JSAnalyzer", "UltimateJSAnalyzer", 
    "scan", "ScanResult",
    "__version__"
]
