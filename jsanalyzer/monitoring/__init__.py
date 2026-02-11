"""
Monitoring module for JSAnalyzer.

Tracks changes in JavaScript files over time.
"""

from jsanalyzer.monitoring.js_diff_tracker import (
    JSDiffTracker,
    FileSnapshot,
    FileChange,
    Baseline,
    track_js_changes
)

__all__ = [
    "JSDiffTracker",
    "FileSnapshot",
    "FileChange",
    "Baseline",
    "track_js_changes"
]
