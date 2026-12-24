"""Runtime threat detection and security event correlation engine."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from time import monotonic
from typing import Final

from kernelguard.models import SecurityEvent


@dataclass(frozen=True, slots=True)
class ThreatFinding:
    """Represents a detected runtime security threat."""

    category: str
    severity: str
    risk_score: int
    description: str
    pid: int
    process_name: str
    evidence: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Convert threat finding into a JSON-compatible dictionary."""
        return {
            "category": self.category,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "description": self.description,
            "pid": self.pid,
            "process_name": self.process_name,
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True, slots=True)
class DetectionConfig:
    """Configuration for runtime threat detection."""

    event_window_seconds: float = 60.0
    max_events_per_process: int = 500
    suspicious_exec_score: int = 35
    sensitive_file_score: int = 30
    network_activity_score: int = 20
    burst_threshold: int = 20
    critical_threshold: int = 85
    high_threshold: int = 60
    medium_threshold: int = 30

    def __post_init__(self) -> None:
        if self.event_window_seconds <= 0:
            raise ValueError("event_window_seconds must be positive")
        if self.max_events_per_process <= 0:
            raise ValueError("max_events_per_process must be positive")
        if self.burst_threshold <= 0:
            raise ValueError("burst_threshold must be positive")


class RuntimeThreatDetector:
    """Analyze runtime events and identify suspicious process behaviour."""

    SENSITIVE_PATHS: Final[tuple[str, ...]] = (
        "/etc/shadow",
        "/etc/passwd",
        "/etc/sudoers",
        "/root/.ssh/",
        "/etc/ssh/",
    )

    SUSPICIOUS_EXECUTABLES: Final[tuple[str, ...]] = (
        "nc",
        "netcat",
        "ncat",
        "nmap",
        "socat",
    )

    def __init__(
        self,
        config: DetectionConfig | None = None,
    ) -> None:
        self.config = config or DetectionConfig()

        self._events: dict[int, deque[tuple[float, SecurityEvent]]] = (
            defaultdict(
                lambda: deque(maxlen=self.config.max_events_per_process)
            )
        )

        self._findings: list[ThreatFinding] = []
        self._seen: set[tuple[int, str, str]] = set()

        self._metrics: dict[str, int] = {
            "events_analyzed": 0,
            "threats_detected": 0,
            "critical_threats": 0,
            "high_threats": 0,
            "medium_threats": 0,
            "low_threats": 0,
            "duplicate_findings": 0,
        }

    def analyze(self, event: SecurityEvent) -> list[ThreatFinding]:
        """Analyze one event and return newly identified threats."""

        now = monotonic()
        self._metrics["events_analyzed"] += 1

        self._events[event.pid].append((now, event))
        self._expire_old_events(now)

        findings: list[ThreatFinding] = []

        checks = (
            self._check_suspicious_execution,
            self._check_sensitive_file_access,
            self._check_network_activity,
            self._check_process_event_burst,
        )

        for check in checks:
            finding = check(event)

            if finding is not None and self._register(finding):
                findings.append(finding)

        return findings

    def _check_suspicious_execution(
        self,
        event: SecurityEvent,
    ) -> ThreatFinding | None:
        """Identify execution of potentially suspicious utilities."""

        executable = event.path.lower().rsplit("/", maxsplit=1)[-1]
        command = event.args.lower()

        suspicious = (
            executable in self.SUSPICIOUS_EXECUTABLES
            or any(
                item in command
                for item in ("reverse shell", "/dev/tcp/", "mkfifo")
            )
        )

        if not suspicious:
            return None

        score = self.config.suspicious_exec_score

        if "reverse shell" in command or "/dev/tcp/" in command:
            score += 35

        return self._finding(
            event,
            "suspicious_execution",
            score,
            "Potentially suspicious executable or command detected.",
            (event.path, event.args),
        )

    def _check_sensitive_file_access(
        self,
        event: SecurityEvent,
    ) -> ThreatFinding | None:
        """Detect access attempts involving sensitive system files."""

        target = event.path.lower()

        if not any(path in target for path in self.SENSITIVE_PATHS):
            return None

        score = self.config.sensitive_file_score

        if event.action.lower() in {"write", "modify", "delete"}:
            score += 35

        if event.retval < 0:
            score += 10

        return self._finding(
            event,
            "sensitive_file_access",
            score,
            "Sensitive system file access detected.",
            (event.path, event.action),
        )

    def _check_network_activity(
        self,
        event: SecurityEvent,
    ) -> ThreatFinding | None:
        """Identify potentially suspicious network destinations."""

        if event.dst_port <= 0:
            return None

        score = self.config.network_activity_score

        suspicious_ports = {4444, 5555, 6667, 31337}

        if event.dst_port in suspicious_ports:
            score += 40

        if event.dst_port < 1024 and event.dst_port not in {
            22, 53, 80, 443,
        }:
            score += 15

        if score <= self.config.network_activity_score:
            return None

        return self._finding(
            event,
            "suspicious_network_activity",
            score,
            "Network activity involving a potentially suspicious port.",
            (event.dst_addr, str(event.dst_port)),
        )

    def _check_process_event_burst(
        self,
        event: SecurityEvent,
    ) -> ThreatFinding | None:
        """Detect unusually high event frequency for one process."""

        recent = self._events[event.pid]

        if len(recent) < self.config.burst_threshold:
            return None

        return self._finding(
            event,
            "process_event_burst",
            45,
            "Process generated an unusually high number of events.",
            (f"event_count={len(recent)}",),
        )

    def _finding(
        self,
        event: SecurityEvent,
        category: str,
        score: int,
        description: str,
        evidence: tuple[str, ...],
    ) -> ThreatFinding:
        """Build a normalized threat finding."""

        risk_score = max(0, min(100, score))

        if risk_score >= self.config.critical_threshold:
            severity = "CRITICAL"
        elif risk_score >= self.config.high_threshold:
            severity = "HIGH"
        elif risk_score >= self.config.medium_threshold:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        return ThreatFinding(
            category=category,
            severity=severity,
            risk_score=risk_score,
            description=description,
            pid=event.pid,
            process_name=event.comm,
            evidence=evidence,
        )

    def _register(self, finding: ThreatFinding) -> bool:
        """Register a finding while preventing duplicate alerts."""

        key = (
            finding.pid,
            finding.category,
            "|".join(finding.evidence),
        )

        if key in self._seen:
            self._metrics["duplicate_findings"] += 1
            return False

        self._seen.add(key)
        self._findings.append(finding)

        self._metrics["threats_detected"] += 1

        metric = f"{finding.severity.lower()}_threats"
        self._metrics[metric] += 1

        return True

    def _expire_old_events(self, now: float) -> None:
        """Remove events outside the configured correlation window."""

        cutoff = now - self.config.event_window_seconds

        for pid in list(self._events):
            events = self._events[pid]

            while events and events[0][0] < cutoff:
                events.popleft()

            if not events:
                del self._events[pid]

    def get_findings(self) -> list[ThreatFinding]:
        """Return a snapshot of detected security findings."""

        return list(self._findings)

    def get_process_events(
        self,
        pid: int,
    ) -> list[SecurityEvent]:
        """Return recent events associated with a process."""

        return [
            event
            for _, event in self._events.get(pid, ())
        ]

    def get_metrics(self) -> dict[str, int]:
        """Return detection engine performance counters."""

        return dict(self._metrics)

    def clear_findings(self) -> None:
        """Clear findings and deduplication state."""

        self._findings.clear()
        self._seen.clear()

        for key in self._metrics:
            if key != "events_analyzed":
                self._metrics[key] = 0
