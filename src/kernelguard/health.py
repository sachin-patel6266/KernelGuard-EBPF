"""Runtime component health monitoring and watchdog for KernelGuard."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum


class HealthState(str, Enum):
    UNKNOWN = "unknown"
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


@dataclass(frozen=True)
class ComponentHealth:
    name: str
    state: HealthState
    registered_at: float
    last_heartbeat: float
    consecutive_failures: int
    total_failures: int
    total_successes: int
    last_error: str | None
    heartbeat_age_seconds: float


@dataclass
class _ComponentRecord:
    registered_at: float
    last_heartbeat: float
    consecutive_failures: int = 0
    total_failures: int = 0
    total_successes: int = 0
    last_error: str | None = None


class RuntimeHealthMonitor:
    """Thread-safe health registry for KernelGuard runtime components.

    Components report heartbeats and operation outcomes. The monitor derives
    health states without executing component code or changing enforcement.
    """

    def __init__(
        self,
        heartbeat_timeout_seconds: float = 30.0,
        failure_threshold: int = 3,
        degraded_threshold: int = 1,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if heartbeat_timeout_seconds <= 0:
            raise ValueError("heartbeat_timeout_seconds must be positive")
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be at least 1")
        if not 0 <= degraded_threshold < failure_threshold:
            raise ValueError(
                "degraded_threshold must be non-negative and below "
                "failure_threshold"
            )

        self._timeout = heartbeat_timeout_seconds
        self._failure_threshold = failure_threshold
        self._degraded_threshold = degraded_threshold
        self._clock = clock
        self._records: dict[str, _ComponentRecord] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _validate_name(name: str) -> str:
        normalized = name.strip()
        if not normalized:
            raise ValueError("Component name cannot be empty")
        return normalized

    def register(self, name: str) -> ComponentHealth:
        """Register a component or return its current health."""
        name = self._validate_name(name)
        now = self._clock()

        with self._lock:
            if name not in self._records:
                self._records[name] = _ComponentRecord(
                    registered_at=now,
                    last_heartbeat=now,
                )
            return self._snapshot_locked(name, now)

    def unregister(self, name: str) -> bool:
        """Remove a component from health tracking."""
        with self._lock:
            return self._records.pop(name, None) is not None

    def heartbeat(self, name: str) -> ComponentHealth:
        """Record a heartbeat from a registered component."""
        name = self._validate_name(name)
        now = self._clock()

        with self._lock:
            record = self._require_component(name)
            record.last_heartbeat = now
            return self._snapshot_locked(name, now)

    def record_success(self, name: str) -> ComponentHealth:
        """Record a successful operation and clear consecutive failures."""
        name = self._validate_name(name)
        now = self._clock()

        with self._lock:
            record = self._require_component(name)
            record.last_heartbeat = now
            record.consecutive_failures = 0
            record.total_successes += 1
            record.last_error = None
            return self._snapshot_locked(name, now)

    def record_failure(
        self,
        name: str,
        error: str,
    ) -> ComponentHealth:
        """Record a component failure without raising the supplied error."""
        name = self._validate_name(name)
        now = self._clock()

        with self._lock:
            record = self._require_component(name)
            record.last_heartbeat = now
            record.consecutive_failures += 1
            record.total_failures += 1
            record.last_error = str(error)[:500]
            return self._snapshot_locked(name, now)

    def _require_component(self, name: str) -> _ComponentRecord:
        try:
            return self._records[name]
        except KeyError as exc:
            raise KeyError(f"Unregistered component: {name}") from exc

    def _state_locked(
        self,
        record: _ComponentRecord,
        now: float,
    ) -> HealthState:
        age = max(0.0, now - record.last_heartbeat)

        if age > self._timeout:
            return HealthState.UNHEALTHY

        if record.consecutive_failures >= self._failure_threshold:
            return HealthState.UNHEALTHY

        if record.consecutive_failures > self._degraded_threshold:
            return HealthState.DEGRADED

        return HealthState.HEALTHY

    def _snapshot_locked(
        self,
        name: str,
        now: float,
    ) -> ComponentHealth:
        record = self._records[name]
        return ComponentHealth(
            name=name,
            state=self._state_locked(record, now),
            registered_at=record.registered_at,
            last_heartbeat=record.last_heartbeat,
            consecutive_failures=record.consecutive_failures,
            total_failures=record.total_failures,
            total_successes=record.total_successes,
            last_error=record.last_error,
            heartbeat_age_seconds=max(0.0, now - record.last_heartbeat),
        )

    def get_component(self, name: str) -> ComponentHealth:
        """Return one component snapshot."""
        now = self._clock()
        with self._lock:
            self._require_component(name)
            return self._snapshot_locked(name, now)

    def snapshot(self) -> dict[str, ComponentHealth]:
        """Return a consistent snapshot of all registered components."""
        now = self._clock()
        with self._lock:
            return {
                name: self._snapshot_locked(name, now)
                for name in sorted(self._records)
            }

    def is_healthy(self) -> bool:
        """Return True only when at least one component exists and all are healthy."""
        components = self.snapshot()
        return bool(components) and all(
            item.state is HealthState.HEALTHY
            for item in components.values()
        )

    def get_metrics(self) -> dict[str, int]:
        """Return aggregate component and failure metrics."""
        components = self.snapshot()
        states = [item.state for item in components.values()]

        return {
            "components_total": len(components),
            "components_healthy": states.count(HealthState.HEALTHY),
            "components_degraded": states.count(HealthState.DEGRADED),
            "components_unhealthy": states.count(HealthState.UNHEALTHY),
            "components_unknown": states.count(HealthState.UNKNOWN),
            "total_failures": sum(
                item.total_failures for item in components.values()
            ),
            "total_successes": sum(
                item.total_successes for item in components.values()
            ),
        }

    def reset_counters(self, name: str) -> ComponentHealth:
        """Reset operation counters while preserving component registration."""
        name = self._validate_name(name)
        now = self._clock()

        with self._lock:
            record = self._require_component(name)
            record.consecutive_failures = 0
            record.total_failures = 0
            record.total_successes = 0
            record.last_error = None
            record.last_heartbeat = now
            return self._snapshot_locked(name, now)
