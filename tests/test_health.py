"""Tests for KernelGuard runtime health monitoring."""

from __future__ import annotations

import pytest

from kernelguard.health import HealthState, RuntimeHealthMonitor


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_monitor(
    clock: FakeClock,
    timeout: float = 10.0,
) -> RuntimeHealthMonitor:
    return RuntimeHealthMonitor(
        heartbeat_timeout_seconds=timeout,
        failure_threshold=3,
        degraded_threshold=1,
        clock=clock,
    )


def test_register_component_is_healthy() -> None:
    clock = FakeClock()
    monitor = make_monitor(clock)

    result = monitor.register("event-collector")

    assert result.state is HealthState.HEALTHY
    assert result.name == "event-collector"


def test_empty_component_name_is_rejected() -> None:
    monitor = make_monitor(FakeClock())

    with pytest.raises(ValueError, match="empty"):
        monitor.register("  ")


def test_unregistered_component_operation_fails() -> None:
    monitor = make_monitor(FakeClock())

    with pytest.raises(KeyError):
        monitor.heartbeat("missing")


def test_failure_threshold_changes_health_state() -> None:
    monitor = make_monitor(FakeClock())
    monitor.register("database")

    first = monitor.record_failure("database", "temporary error")
    second = monitor.record_failure("database", "connection lost")
    third = monitor.record_failure("database", "connection refused")

    assert first.state is HealthState.HEALTHY
    assert second.state is HealthState.DEGRADED
    assert third.state is HealthState.UNHEALTHY


def test_success_recovers_component() -> None:
    monitor = make_monitor(FakeClock())
    monitor.register("alert-dispatcher")

    monitor.record_failure("alert-dispatcher", "delivery failed")
    monitor.record_failure("alert-dispatcher", "delivery failed")
    result = monitor.record_success("alert-dispatcher")

    assert result.state is HealthState.HEALTHY
    assert result.consecutive_failures == 0
    assert result.total_failures == 2
    assert result.total_successes == 1
    assert result.last_error is None


def test_stale_heartbeat_marks_component_unhealthy() -> None:
    clock = FakeClock()
    monitor = make_monitor(clock, timeout=5.0)
    monitor.register("event-worker")

    clock.advance(6.0)

    assert monitor.get_component("event-worker").state is HealthState.UNHEALTHY


def test_heartbeat_refreshes_component_liveness() -> None:
    clock = FakeClock()
    monitor = make_monitor(clock, timeout=5.0)
    monitor.register("event-worker")

    clock.advance(4.0)
    result = monitor.heartbeat("event-worker")

    assert result.state is HealthState.HEALTHY
    assert result.heartbeat_age_seconds == 0.0


def test_snapshot_is_sorted_and_complete() -> None:
    monitor = make_monitor(FakeClock())
    monitor.register("storage")
    monitor.register("collector")

    result = monitor.snapshot()

    assert list(result) == ["collector", "storage"]


def test_metrics_aggregate_component_states() -> None:
    monitor = make_monitor(FakeClock())
    monitor.register("healthy")
    monitor.register("degraded")
    monitor.register("unhealthy")

    monitor.record_failure("degraded", "failure")
    monitor.record_failure("degraded", "failure")

    for _ in range(3):
        monitor.record_failure("unhealthy", "failure")

    metrics = monitor.get_metrics()

    assert metrics["components_total"] == 3
    assert metrics["components_healthy"] == 1
    assert metrics["components_degraded"] == 1
    assert metrics["components_unhealthy"] == 1
    assert metrics["total_failures"] == 5


def test_unregister_component() -> None:
    monitor = make_monitor(FakeClock())
    monitor.register("temporary")

    assert monitor.unregister("temporary") is True
    assert monitor.unregister("temporary") is False
    assert monitor.snapshot() == {}


def test_reset_counters_preserves_registration() -> None:
    monitor = make_monitor(FakeClock())
    monitor.register("database")
    monitor.record_failure("database", "failure")
    monitor.record_failure("database", "failure")

    result = monitor.reset_counters("database")

    assert result.state is HealthState.HEALTHY
    assert result.total_failures == 0
    assert result.consecutive_failures == 0


def test_invalid_monitor_configuration_is_rejected() -> None:
    with pytest.raises(ValueError, match="heartbeat_timeout_seconds"):
        RuntimeHealthMonitor(heartbeat_timeout_seconds=0)

    with pytest.raises(ValueError, match="failure_threshold"):
        RuntimeHealthMonitor(failure_threshold=0)

    with pytest.raises(ValueError, match="degraded_threshold"):
        RuntimeHealthMonitor(
            failure_threshold=2,
            degraded_threshold=2,
        )


def test_health_status_requires_registered_components() -> None:
    monitor = make_monitor(FakeClock())

    assert monitor.is_healthy() is False

    monitor.register("collector")

    assert monitor.is_healthy() is True
