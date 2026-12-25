"""Runtime event processing pipeline for KernelGuard."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable

from kernelguard.models import SecurityEvent
from kernelguard.runtime_detection import (
    RuntimeThreatDetector,
    ThreatFinding,
)

logger = logging.getLogger("kernelguard.runtime_pipeline")

FindingCallback = Callable[[SecurityEvent, ThreatFinding], None]


class RuntimeDetectionPipeline:
    """Coordinate detection, finding callbacks, batch processing and metrics."""

    def __init__(
        self,
        detector: RuntimeThreatDetector | None = None,
        on_finding: FindingCallback | None = None,
    ) -> None:
        self._detector = detector or RuntimeThreatDetector()
        self._on_finding = on_finding
        self._lock = threading.RLock()
        self._metrics = {
            "events_processed": 0,
            "findings_emitted": 0,
            "callback_errors": 0,
        }

    def process_event(self, event: SecurityEvent) -> list[ThreatFinding]:
        """Analyze one event and notify the configured finding callback."""
        with self._lock:
            findings = self._detector.analyze(event)
            self._metrics["events_processed"] += 1
            self._metrics["findings_emitted"] += len(findings)

        if self._on_finding is not None:
            for finding in findings:
                try:
                    self._on_finding(event, finding)
                except Exception:
                    with self._lock:
                        self._metrics["callback_errors"] += 1
                    logger.exception(
                        "Runtime finding callback failed for PID %d",
                        finding.pid,
                    )

        return findings

    def process_batch(
        self,
        events: Iterable[SecurityEvent],
    ) -> list[ThreatFinding]:
        """Process an iterable of events and return all new findings."""
        findings: list[ThreatFinding] = []
        for event in events:
            findings.extend(self.process_event(event))
        return findings

    def get_findings(self) -> list[ThreatFinding]:
        """Return a snapshot of all findings retained by the detector."""
        with self._lock:
            return self._detector.get_findings()

    def get_process_events(self, pid: int) -> list[SecurityEvent]:
        """Return the recent event history for a process."""
        with self._lock:
            return self._detector.get_process_events(pid)

    def get_metrics(self) -> dict[str, int]:
        """Return pipeline metrics together with detector metrics."""
        with self._lock:
            result = dict(self._metrics)
            detector_metrics = self._detector.get_metrics()

        result.update({
            f"detector_{key}": value
            for key, value in detector_metrics.items()
        })
        return result

    def reset(self) -> None:
        """Reset retained findings and pipeline counters."""
        with self._lock:
            self._detector.clear_findings()
            for key in self._metrics:
                self._metrics[key] = 0
