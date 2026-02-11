"""
Distributed scanning module for JSAnalyzer.

Provides Redis-based task queue, worker nodes, and coordinator
for distributing scan work across multiple processes/machines.
"""

from jsanalyzer.distributed.queue import ScanQueue, ScanTask, ScanTaskResult
from jsanalyzer.distributed.worker import ScanWorker
from jsanalyzer.distributed.coordinator import ScanCoordinator

__all__ = [
    "ScanQueue",
    "ScanTask",
    "ScanTaskResult",
    "ScanWorker",
    "ScanCoordinator",
]
