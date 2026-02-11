"""
Redis-based distributed task queue for JSAnalyzer.

Manages scan tasks across multiple worker processes.
Falls back to in-memory queue if Redis is unavailable.
"""

import json
import hashlib
import logging
import time
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any
from datetime import datetime

logger = logging.getLogger(__name__)

# Try to import Redis
try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    redis = None
    REDIS_AVAILABLE = False


@dataclass
class ScanTask:
    """A single scan task to be processed by a worker."""
    task_id: str = ""
    file_path: str = ""
    detector_names: List[str] = field(default_factory=list)
    priority: int = 0  # Higher = more important
    created_at: str = ""
    status: str = "pending"  # pending, processing, completed, failed
    worker_id: Optional[str] = None
    retries: int = 0
    max_retries: int = 3

    def __post_init__(self):
        if not self.task_id:
            self.task_id = hashlib.sha256(
                f"{self.file_path}:{time.time()}".encode()
            ).hexdigest()[:12]
        if not self.created_at:
            self.created_at = datetime.now().isoformat()

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, data: str) -> "ScanTask":
        return cls(**json.loads(data))


@dataclass
class ScanTaskResult:
    """Result of a completed scan task."""
    task_id: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    duration_ms: float = 0.0
    worker_id: str = ""
    completed_at: str = ""

    def __post_init__(self):
        if not self.completed_at:
            self.completed_at = datetime.now().isoformat()

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, data: str) -> "ScanTaskResult":
        return cls(**json.loads(data))


class ScanQueue:
    """
    Distributed task queue for scan operations.

    Uses Redis when available, falls back to in-memory queue.
    Supports priority ordering, task tracking, and result collection.
    """

    QUEUE_KEY = "jsanalyzer:scan_queue"
    PROCESSING_KEY = "jsanalyzer:processing"
    RESULTS_PREFIX = "jsanalyzer:results:"
    STATS_KEY = "jsanalyzer:stats"
    RESULT_TTL = 3600  # 1 hour

    def __init__(self, redis_url: Optional[str] = None):
        self._redis = None
        self._memory_queue: List[ScanTask] = []
        self._memory_results: Dict[str, ScanTaskResult] = {}
        self._memory_processing: Dict[str, ScanTask] = {}

        if redis_url and REDIS_AVAILABLE:
            try:
                self._redis = redis.from_url(redis_url, decode_responses=True)
                self._redis.ping()
                logger.info(f"Connected to Redis at {redis_url}")
            except Exception as e:
                logger.warning(f"Redis connection failed ({e}), using in-memory queue")
                self._redis = None
        elif redis_url and not REDIS_AVAILABLE:
            logger.warning("Redis not installed (pip install redis), using in-memory queue")

    @property
    def is_distributed(self) -> bool:
        return self._redis is not None

    def push_task(self, task: ScanTask) -> str:
        """Add a scan task to the queue. Returns task_id."""
        if self._redis:
            # Use sorted set for priority ordering
            self._redis.zadd(
                self.QUEUE_KEY,
                {task.to_json(): task.priority}
            )
        else:
            self._memory_queue.append(task)
            # Sort by priority (higher first)
            self._memory_queue.sort(key=lambda t: t.priority, reverse=True)

        return task.task_id

    def push_tasks(self, tasks: List[ScanTask]) -> List[str]:
        """Add multiple tasks efficiently. Returns list of task_ids."""
        task_ids = []
        if self._redis:
            pipeline = self._redis.pipeline()
            for task in tasks:
                pipeline.zadd(
                    self.QUEUE_KEY,
                    {task.to_json(): task.priority}
                )
                task_ids.append(task.task_id)
            pipeline.execute()
        else:
            for task in tasks:
                task_ids.append(self.push_task(task))
        return task_ids

    def pop_task(self, worker_id: str = "", timeout: int = 5) -> Optional[ScanTask]:
        """
        Get next task from queue (blocking).

        Returns None if queue is empty after timeout.
        """
        if self._redis:
            # Pop highest priority item
            result = self._redis.bzpopmax(self.QUEUE_KEY, timeout=timeout)
            if result:
                _, task_json, _ = result
                task = ScanTask.from_json(task_json)
                task.status = "processing"
                task.worker_id = worker_id

                # Track in processing set
                self._redis.hset(
                    self.PROCESSING_KEY,
                    task.task_id,
                    task.to_json()
                )
                return task
            return None
        else:
            if self._memory_queue:
                task = self._memory_queue.pop(0)
                task.status = "processing"
                task.worker_id = worker_id
                self._memory_processing[task.task_id] = task
                return task
            return None

    def complete_task(self, task_id: str, result: ScanTaskResult) -> None:
        """Mark task as completed and store result."""
        if self._redis:
            # Remove from processing
            self._redis.hdel(self.PROCESSING_KEY, task_id)

            # Store result with TTL
            result_key = f"{self.RESULTS_PREFIX}{task_id}"
            self._redis.setex(result_key, self.RESULT_TTL, result.to_json())

            # Update stats
            self._redis.hincrby(self.STATS_KEY, "completed", 1)
            self._redis.hincrbyfloat(
                self.STATS_KEY, "total_duration_ms", result.duration_ms
            )
        else:
            self._memory_processing.pop(task_id, None)
            self._memory_results[task_id] = result

    def fail_task(self, task: ScanTask, error: str) -> None:
        """Mark task as failed; requeue if retries remaining."""
        task.retries += 1

        if task.retries < task.max_retries:
            task.status = "pending"
            task.worker_id = None
            self.push_task(task)
            logger.warning(
                f"Task {task.task_id} failed (retry {task.retries}/{task.max_retries}): {error}"
            )
        else:
            # Max retries exceeded - store failure result
            fail_result = ScanTaskResult(
                task_id=task.task_id,
                error=error,
                worker_id=task.worker_id or ""
            )
            self.complete_task(task.task_id, fail_result)
            logger.error(f"Task {task.task_id} permanently failed: {error}")

        if self._redis:
            self._redis.hdel(self.PROCESSING_KEY, task.task_id)
            self._redis.hincrby(self.STATS_KEY, "failed", 1)
        else:
            self._memory_processing.pop(task.task_id, None)

    def get_result(self, task_id: str) -> Optional[ScanTaskResult]:
        """Retrieve result for a completed task."""
        if self._redis:
            result_key = f"{self.RESULTS_PREFIX}{task_id}"
            data = self._redis.get(result_key)
            if data:
                return ScanTaskResult.from_json(data)
            return None
        else:
            return self._memory_results.get(task_id)

    def get_all_results(self, task_ids: List[str]) -> List[ScanTaskResult]:
        """Retrieve results for multiple tasks."""
        results = []
        if self._redis:
            pipeline = self._redis.pipeline()
            for tid in task_ids:
                pipeline.get(f"{self.RESULTS_PREFIX}{tid}")
            raw_results = pipeline.execute()
            for data in raw_results:
                if data:
                    results.append(ScanTaskResult.from_json(data))
        else:
            for tid in task_ids:
                r = self._memory_results.get(tid)
                if r:
                    results.append(r)
        return results

    def queue_size(self) -> int:
        """Get number of pending tasks."""
        if self._redis:
            return self._redis.zcard(self.QUEUE_KEY)
        return len(self._memory_queue)

    def processing_count(self) -> int:
        """Get number of tasks being processed."""
        if self._redis:
            return self._redis.hlen(self.PROCESSING_KEY)
        return len(self._memory_processing)

    def get_stats(self) -> Dict[str, Any]:
        """Get queue statistics."""
        if self._redis:
            stats = self._redis.hgetall(self.STATS_KEY)
            return {
                "pending": self.queue_size(),
                "processing": self.processing_count(),
                "completed": int(stats.get("completed", 0)),
                "failed": int(stats.get("failed", 0)),
                "total_duration_ms": float(stats.get("total_duration_ms", 0)),
                "backend": "redis"
            }
        return {
            "pending": len(self._memory_queue),
            "processing": len(self._memory_processing),
            "completed": len(self._memory_results),
            "failed": sum(1 for r in self._memory_results.values() if r.error),
            "total_duration_ms": sum(
                r.duration_ms for r in self._memory_results.values()
            ),
            "backend": "memory"
        }

    def clear(self) -> None:
        """Clear all queue data."""
        if self._redis:
            self._redis.delete(
                self.QUEUE_KEY,
                self.PROCESSING_KEY,
                self.STATS_KEY
            )
            # Delete result keys
            for key in self._redis.scan_iter(f"{self.RESULTS_PREFIX}*"):
                self._redis.delete(key)
        else:
            self._memory_queue.clear()
            self._memory_processing.clear()
            self._memory_results.clear()
