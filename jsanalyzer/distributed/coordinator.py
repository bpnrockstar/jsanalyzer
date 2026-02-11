"""
Distributed scan coordinator for JSAnalyzer.

The coordinator splits scanning work across multiple workers,
monitors progress, and collects results.
"""

import logging
import time
from typing import List, Optional, Dict, Any
from pathlib import Path

from jsanalyzer.distributed.queue import ScanQueue, ScanTask, ScanTaskResult

logger = logging.getLogger(__name__)


class ScanCoordinator:
    """
    Coordinates distributed scanning across multiple workers.

    The coordinator:
    1. Accepts a list of files to scan
    2. Creates tasks and pushes them to the queue
    3. Monitors progress
    4. Collects and aggregates results

    Usage:
        coordinator = ScanCoordinator(redis_url="redis://localhost:6379")
        results = coordinator.distribute_and_collect(
            files=["/path/to/app.js", "/path/to/main.js"],
            detector_names=["DOMXSSDetector", "SecretsDetector"]
        )
    """

    def __init__(self, redis_url: Optional[str] = None):
        self.queue = ScanQueue(redis_url=redis_url)
        self._task_ids: List[str] = []

    def distribute_scan(
        self,
        files: List[str],
        detector_names: Optional[List[str]] = None,
        priority: int = 0,
        batch_size: int = 1,
    ) -> List[str]:
        """
        Distribute files to workers for scanning.

        Args:
            files: List of file paths to scan
            detector_names: Specific detectors to run (None = all)
            priority: Task priority (higher = processed first)
            batch_size: Number of files per task (1 = one task per file)

        Returns:
            List of task IDs for tracking
        """
        tasks = []

        if batch_size <= 1:
            # One task per file
            for file_path in files:
                task = ScanTask(
                    file_path=file_path,
                    detector_names=detector_names or [],
                    priority=priority,
                )
                tasks.append(task)
        else:
            # Batch files into groups
            for i in range(0, len(files), batch_size):
                batch = files[i : i + batch_size]
                # For batched mode, use first file as primary
                # Workers should check for comma-separated paths
                task = ScanTask(
                    file_path=",".join(batch),
                    detector_names=detector_names or [],
                    priority=priority,
                )
                tasks.append(task)

        self._task_ids = self.queue.push_tasks(tasks)

        logger.info(
            f"Distributed {len(files)} files across {len(tasks)} tasks "
            f"(backend: {'redis' if self.queue.is_distributed else 'memory'})"
        )

        return self._task_ids

    def collect_results(
        self,
        task_ids: Optional[List[str]] = None,
        timeout: int = 300,
        poll_interval: float = 0.5,
    ) -> List[ScanTaskResult]:
        """
        Wait for and collect all results.

        Args:
            task_ids: Task IDs to wait for (None = all distributed tasks)
            timeout: Max wait time in seconds
            poll_interval: Seconds between progress checks

        Returns:
            List of task results
        """
        ids = task_ids or self._task_ids
        if not ids:
            return []

        start_time = time.time()
        collected: Dict[str, ScanTaskResult] = {}

        while time.time() - start_time < timeout:
            # Check for new results
            remaining_ids = [tid for tid in ids if tid not in collected]

            if not remaining_ids:
                break

            results = self.queue.get_all_results(remaining_ids)
            for result in results:
                collected[result.task_id] = result

            # Log progress
            done = len(collected)
            total = len(ids)
            if done > 0 and done % 10 == 0:
                elapsed = time.time() - start_time
                rate = done / elapsed if elapsed > 0 else 0
                eta = (total - done) / rate if rate > 0 else 0
                logger.info(
                    f"Progress: {done}/{total} tasks "
                    f"({rate:.1f} tasks/sec, ETA: {eta:.0f}s)"
                )

            if len(collected) >= len(ids):
                break

            time.sleep(poll_interval)

        elapsed = time.time() - start_time
        logger.info(
            f"Collected {len(collected)}/{len(ids)} results in {elapsed:.1f}s"
        )

        # Warn about missing results
        missing = [tid for tid in ids if tid not in collected]
        if missing:
            logger.warning(f"{len(missing)} tasks did not complete within timeout")

        return list(collected.values())

    def distribute_and_collect(
        self,
        files: List[str],
        detector_names: Optional[List[str]] = None,
        timeout: int = 300,
        priority: int = 0,
    ) -> List[Dict[str, Any]]:
        """
        Distribute scan tasks and collect all results.

        Convenience method that combines distribute_scan + collect_results.

        Returns:
            Aggregated list of finding dicts from all workers.
        """
        task_ids = self.distribute_scan(
            files=files,
            detector_names=detector_names,
            priority=priority,
        )

        results = self.collect_results(task_ids=task_ids, timeout=timeout)

        # Aggregate findings from all results
        all_findings = []
        errors = []
        total_duration = 0.0

        for result in results:
            if result.error:
                errors.append(
                    f"Task {result.task_id}: {result.error}"
                )
            else:
                all_findings.extend(result.findings)
            total_duration += result.duration_ms

        if errors:
            logger.warning(f"{len(errors)} tasks had errors")
            for err in errors[:5]:  # Show first 5 errors
                logger.warning(f"  {err}")

        logger.info(
            f"Distributed scan complete: "
            f"{len(all_findings)} findings from {len(results)} tasks "
            f"(total time: {total_duration:.0f}ms)"
        )

        return all_findings

    def get_progress(self) -> Dict[str, Any]:
        """Get current scan progress."""
        stats = self.queue.get_stats()
        total = len(self._task_ids)
        completed = stats.get("completed", 0)

        return {
            "total_tasks": total,
            "completed": completed,
            "pending": stats.get("pending", 0),
            "processing": stats.get("processing", 0),
            "failed": stats.get("failed", 0),
            "progress_pct": (completed / total * 100) if total > 0 else 0,
            "backend": stats.get("backend", "unknown"),
        }

    def cleanup(self):
        """Clean up queue data after scan."""
        self.queue.clear()
        self._task_ids.clear()
