"""
Collection module for JavaScript file gathering.

Sub-modules:
- passive: Wayback Machine and GAU for historical JS URLs
- active: Katana integration for active crawling
- dynamic: Playwright-based headless browser collection
- deduplication: SHA256 and SSDeep fuzzy hashing
- scope_filter: Intelligent scope filtering with blocklists
- library_detector: Library detection and version extraction
"""

from jsanalyzer.collection.collector import Collector
from jsanalyzer.collection.passive import PassiveCollector
from jsanalyzer.collection.active import ActiveCollector
from jsanalyzer.collection.dynamic import DynamicCollector
from jsanalyzer.collection.deduplication import Deduplicator, JSFile
from jsanalyzer.collection.scope_filter import ScopeFilter, ScopeDecision
from jsanalyzer.collection.library_detector import LibraryDetector, DetectedLibrary
from jsanalyzer.collection.file_classifier import FileClassifier, FileCategory
from jsanalyzer.collection.incremental import IncrementalScanner

__all__ = [
    "Collector",
    "PassiveCollector",
    "ActiveCollector",
    "DynamicCollector",
    "Deduplicator",
    "JSFile",
    "ScopeFilter",
    "ScopeDecision",
    "LibraryDetector",
    "DetectedLibrary",
    "FileClassifier",
    "FileCategory",
    "IncrementalScanner",
]

