"""Tests for KernelGuard runtime threat detection."""

import pytest

from kernelguard.models import SecurityEvent
from kernelguard.runtime_detection import (
    DetectionConfig,
    RuntimeThreatDetector,
)


def make_event(
    *,
    pid: int = 1001,
    comm: str = "test-process",
    path: str = "",
    args: str = "",
    action: str = "exec",
    dst_port: int = 0,
    dst_addr: str = "",
    retval: int = 0,
) -> SecurityEvent:
    """Create a reusable security event for detection tests."""
    return SecurityEvent(
        event_type=1,
        event_name="EXEC",
        action=action,
        timestamp_ns=1000000,
        wall_time_utc="2026-12-24T10:00:00Z",
        pid=pid,
        tid=pid,
        ppid=1,
        uid=1000,
        gid=1000,
        cgroup_id=1,
        comm=comm,
        path=path,
        args=args,
        retval=retval,
        dst_port=dst_port,
        dst_addr=dst_addr,
    )


def test_detect_suspicious_executable() -> None:
    detector = RuntimeThreatDetector()

    findings = detector.analyze(
        make_event(path="/usr/bin/nc")
    )

    assert len(findings) == 1
    assert findings[0].category == "suspicious_execution"
    assert findings[0].risk_score > 0


def test_detect_reverse_shell_command() -> None:
    detector = RuntimeThreatDetector()

    findings = detector.analyze(
        make_event(
            path="/bin/bash",
            args="reverse shell /dev/tcp/",
        )
    )

    assert findings
    assert findings[0].severity == "HIGH"


def test_detect_sensitive_file_access() -> None:
    detector = RuntimeThreatDetector()

    findings = detector.analyze(
        make_event(
            path="/etc/shadow",
            action="read",
        )
    )

    assert findings
    assert findings[0].category == "sensitive_file_access"


def test_detect_sensitive_file_modification() -> None:
    detector = RuntimeThreatDetector()

    findings = detector.analyze(
        make_event(
            path="/etc/passwd",
            action="write",
        )
    )

    assert findings
    assert findings[0].risk_score == 65


def test_detect_suspicious_network_port() -> None:
    detector = RuntimeThreatDetector()

    findings = detector.analyze(
        make_event(
            action="connect",
            dst_addr="192.0.2.10",
            dst_port=4444,
        )
    )

    assert findings
    assert findings[0].category == "suspicious_network_activity"
    assert findings[0].risk_score == 60


def test_ignore_normal_network_activity() -> None:
    detector = RuntimeThreatDetector()

    findings = detector.analyze(
        make_event(
            action="connect",
            dst_addr="192.0.2.10",
            dst_port=443,
        )
    )

    assert findings == []


def test_prevent_duplicate_findings() -> None:
    detector = RuntimeThreatDetector()
    event = make_event(path="/usr/bin/nc")

    first = detector.analyze(event)
    second = detector.analyze(event)

    assert len(first) == 1
    assert second == []
    assert detector.get_metrics()["duplicate_findings"] == 1


def test_risk_score_is_bounded() -> None:
    detector = RuntimeThreatDetector()

    finding = detector._finding(
        make_event(),
        "test",
        150,
        "Test finding",
        ("evidence",),
    )

    assert 0 <= finding.risk_score <= 100
    assert finding.risk_score == 100


def test_severity_classification() -> None:
    detector = RuntimeThreatDetector()
    event = make_event()

    assert detector._finding(
        event, "test", 20, "Low", ()
    ).severity == "LOW"

    assert detector._finding(
        event, "test", 40, "Medium", ()
    ).severity == "MEDIUM"

    assert detector._finding(
        event, "test", 70, "High", ()
    ).severity == "HIGH"

    assert detector._finding(
        event, "test", 90, "Critical", ()
    ).severity == "CRITICAL"


def test_metrics_tracking() -> None:
    detector = RuntimeThreatDetector()

    detector.analyze(make_event(path="/usr/bin/nc"))

    metrics = detector.get_metrics()

    assert metrics["events_analyzed"] == 1
    assert metrics["threats_detected"] == 1
    assert metrics["medium_threats"] == 1


def test_get_process_events() -> None:
    detector = RuntimeThreatDetector()

    event = make_event(path="/usr/bin/python")
    detector.analyze(event)

    events = detector.get_process_events(1001)

    assert len(events) == 1
    assert events[0].pid == 1001


def test_clear_findings() -> None:
    detector = RuntimeThreatDetector()

    detector.analyze(make_event(path="/usr/bin/nc"))
    detector.clear_findings()

    assert detector.get_findings() == []
    assert detector.get_metrics()["threats_detected"] == 0


def test_invalid_event_window() -> None:
    with pytest.raises(ValueError, match=r".+"):
        DetectionConfig(event_window_seconds=0)


def test_invalid_event_capacity() -> None:
    with pytest.raises(ValueError, match=r".+"):
        DetectionConfig(max_events_per_process=0)


def test_invalid_burst_threshold() -> None:
    with pytest.raises(ValueError, match=r".+"):
        DetectionConfig(burst_threshold=0)

