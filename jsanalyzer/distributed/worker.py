"""
Distributed scan worker for JSAnalyzer.

Each worker pulls tasks from the queue, runs detectors,
and stores results back. Can run as a standalone process.
"""

import logging
import signal
import time
import os
from typing import List, Optional, Dict, Any
from pathlib import Path

from jsanalyzer.distributed.queue import ScanQueue, ScanTask, ScanTaskResult

logger = logging.getLogger(__name__)


class ScanWorker:
    """
    Worker that processes scan tasks from the distributed queue.

    Usage:
        worker = ScanWorker(redis_url="redis://localhost:6379")
        worker.start()  # Blocking - processes until stopped
    """

    def __init__(
        self,
        redis_url: Optional[str] = None,
        worker_id: Optional[str] = None,
        poll_interval: float = 1.0,
    ):
        self.queue = ScanQueue(redis_url=redis_url)
        self.worker_id = worker_id or f"worker-{os.getpid()}"
        self.poll_interval = poll_interval
        self._running = False
        self._detectors = None
        self._parser = None
        self._tasks_processed = 0

    def _init_detectors(self):
        """Lazily initialize detectors (heavy imports)."""
        if self._detectors is not None:
            return

        from jsanalyzer.analysis.ast_parser import ASTParser
        self._parser = ASTParser()

        # Import all detectors
        from jsanalyzer.analysis import (
            DOMXSSDetector, SecretsDetector, AuthBypassDetector,
            BusinessLogicDetector, PrototypePollutionDetector,
            OpenRedirectDetector, CORSDetector, JWTDetector,
            TemplateInjectionDetector, InfoDisclosureDetector,
            CSRFDetector, ReDoSDetector, WeakCryptoDetector,
            WebSocketDetector, SRIDetector, TabnabbingDetector,
            ClickjackingDetector, PostMessageDetector,
            EndpointDetector, IDORDetector, GraphQLDetector,
            RaceConditionDetector, OAuthDetector, EvalDetector,
            SSRFDetector, NoSQLInjectionDetector,
            HTTPParameterPollutionDetector, CSSInjectionDetector,
            MassAssignmentDetector, PathTraversalDetector,
        )

        self._detector_map = {
            "DOMXSSDetector": DOMXSSDetector,
            "SecretsDetector": SecretsDetector,
            "AuthBypassDetector": AuthBypassDetector,
            "BusinessLogicDetector": BusinessLogicDetector,
            "PrototypePollutionDetector": PrototypePollutionDetector,
            "OpenRedirectDetector": OpenRedirectDetector,
            "CORSDetector": CORSDetector,
            "JWTDetector": JWTDetector,
            "TemplateInjectionDetector": TemplateInjectionDetector,
            "InfoDisclosureDetector": InfoDisclosureDetector,
            "CSRFDetector": CSRFDetector,
            "ReDoSDetector": ReDoSDetector,
            "WeakCryptoDetector": WeakCryptoDetector,
            "WebSocketDetector": WebSocketDetector,
            "SRIDetector": SRIDetector,
            "TabnabbingDetector": TabnabbingDetector,
            "ClickjackingDetector": ClickjackingDetector,
            "PostMessageDetector": PostMessageDetector,
            "EndpointDetector": EndpointDetector,
            "IDORDetector": IDORDetector,
            "GraphQLDetector": GraphQLDetector,
            "RaceConditionDetector": RaceConditionDetector,
            "OAuthDetector": OAuthDetector,
            "EvalDetector": EvalDetector,
            "SSRFDetector": SSRFDetector,
            "NoSQLInjectionDetector": NoSQLInjectionDetector,
            "HTTPParameterPollutionDetector": HTTPParameterPollutionDetector,
            "CSSInjectionDetector": CSSInjectionDetector,
            "MassAssignmentDetector": MassAssignmentDetector,
            "PathTraversalDetector": PathTraversalDetector,
        }

        # Pre-instantiate all detectors
        self._detectors = {
            name: cls() for name, cls in self._detector_map.items()
        }

        logger.info(
            f"Worker {self.worker_id} initialized with "
            f"{len(self._detectors)} detectors"
        )

    def start(self):
        """Start processing tasks (blocking)."""
        self._running = True
        self._init_detectors()

        # Handle graceful shutdown
        signal.signal(signal.SIGINT, self._handle_shutdown)
        signal.signal(signal.SIGTERM, self._handle_shutdown)

        logger.info(f"Worker {self.worker_id} started, waiting for tasks...")

        while self._running:
            task = self.queue.pop_task(
                worker_id=self.worker_id,
                timeout=int(self.poll_interval)
            )

            if task:
                self._process_task(task)
            # No sleep needed - pop_task blocks for poll_interval

        logger.info(
            f"Worker {self.worker_id} stopped. "
            f"Processed {self._tasks_processed} tasks."
        )

    def stop(self):
        """Stop the worker gracefully."""
        self._running = False

    def process_single(self, task: ScanTask) -> ScanTaskResult:
        """Process a single task (non-blocking, for testing)."""
        self._init_detectors()
        return self._process_task(task)

    def _process_task(self, task: ScanTask) -> ScanTaskResult:
        """Process a scan task and return results."""
        start_time = time.time()
        findings_dicts = []

        try:
            # Read the file
            file_path = task.file_path
            if not Path(file_path).exists():
                raise FileNotFoundError(f"File not found: {file_path}")

            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            # Parse the AST once
            ast = self._parser.parse(content)

            # Create a parsed file object
            from types import SimpleNamespace
            parsed_file = SimpleNamespace(
                content=content,
                ast=ast,
                url=file_path,
                file_path=file_path
            )

            # Run requested detectors (or all if none specified)
            detector_names = task.detector_names or list(self._detectors.keys())

            for name in detector_names:
                detector = self._detectors.get(name)
                if not detector:
                    continue

                try:
                    results = detector.detect(parsed_file)
                    for finding in results:
                        findings_dicts.append(
                            finding.to_dict() if hasattr(finding, "to_dict")
                            else {"title": str(finding)}
                        )
                except Exception as e:
                    logger.debug(
                        f"Detector {name} failed on {file_path}: {e}"
                    )

            duration_ms = (time.time() - start_time) * 1000

            result = ScanTaskResult(
                task_id=task.task_id,
                findings=findings_dicts,
                duration_ms=duration_ms,
                worker_id=self.worker_id,
            )

            self.queue.complete_task(task.task_id, result)
            self._tasks_processed += 1

            logger.debug(
                f"Task {task.task_id} completed: "
                f"{len(findings_dicts)} findings in {duration_ms:.0f}ms"
            )

            return result

        except Exception as e:
            duration_ms = (time.time() - start_time) * 1000
            error_msg = f"{type(e).__name__}: {e}"

            self.queue.fail_task(task, error_msg)

            return ScanTaskResult(
                task_id=task.task_id,
                error=error_msg,
                duration_ms=duration_ms,
                worker_id=self.worker_id,
            )

    def _handle_shutdown(self, signum, frame):
        """Handle shutdown signals."""
        logger.info(f"Worker {self.worker_id} received signal {signum}, shutting down...")
        self._running = False
