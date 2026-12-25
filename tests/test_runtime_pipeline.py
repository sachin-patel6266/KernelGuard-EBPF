"""Tests for the integrated runtime detection pipeline."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from kernelguard.config import KernelGuardConfig
from kernelguard.controller import RuntimeController
from kernelguard.runtime_pipeline import RuntimeDetectionPipeline
from tests.conftest import FakeBPFBackend


def suspicious_event(event, pid: int = 7777):
    return replace(
        event,
        pid=pid,
        path="/usr/bin/nc",
        args="nc -e /bin/sh",
    )


def test_process_single_event_and_callback(sample_exec_event):
    received = []
    pipeline = RuntimeDetectionPipeline(
        on_finding=lambda event, finding: received.append((event, finding))
    )

    findings = pipeline.process_event(suspicious_event(sample_exec_event))

    assert len(findings) == 1
    assert findings[0].category == "suspicious_execution"
    assert len(received) == 1


def test_process_batch(sample_exec_event):
    pipeline = RuntimeDetectionPipeline()
    events = [
        suspicious_event(sample_exec_event, pid=1001),
        suspicious_event(sample_exec_event, pid=1002),
    ]

    findings = pipeline.process_batch(events)

    assert len(findings) == 2
    assert pipeline.get_metrics()["events_processed"] == 2


def test_normal_event_does_not_emit_finding(sample_exec_event):
    pipeline = RuntimeDetectionPipeline()
    event = replace(
        sample_exec_event,
        path="/usr/bin/ls",
        args="ls -la",
    )

    assert pipeline.process_event(event) == []
    assert pipeline.get_metrics()["findings_emitted"] == 0


def test_callback_failure_is_counted(sample_exec_event):
    def failing_callback(event, finding):
        raise RuntimeError("simulated callback failure")

    pipeline = RuntimeDetectionPipeline(on_finding=failing_callback)
    pipeline.process_event(suspicious_event(sample_exec_event))

    assert pipeline.get_metrics()["callback_errors"] == 1
    assert pipeline.get_metrics()["findings_emitted"] == 1


def test_empty_batch(sample_exec_event):
    pipeline = RuntimeDetectionPipeline()

    assert pipeline.process_batch([]) == []
    assert pipeline.get_metrics()["events_processed"] == 0


def test_process_event_history(sample_exec_event):
    pipeline = RuntimeDetectionPipeline()
    event = suspicious_event(sample_exec_event)

    pipeline.process_event(event)

    assert event in pipeline.get_process_events(event.pid)


def test_reset_clears_pipeline_state(sample_exec_event):
    pipeline = RuntimeDetectionPipeline()
    pipeline.process_event(suspicious_event(sample_exec_event))

    pipeline.reset()

    assert pipeline.get_findings() == []
    assert pipeline.get_metrics()["events_processed"] == 0
    assert pipeline.get_metrics()["findings_emitted"] == 0


def test_controller_dispatches_runtime_finding(
    tmp_path: Path,
    sample_exec_event,
):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps({
            "schema_version": "1.0",
            "name": "runtime-integration",
            "default_action": "audit",
            "enforcement_mode": "monitor",
            "rules": [],
        }),
        encoding="utf-8",
    )

    alert_file = tmp_path / "runtime-alerts.jsonl"
    config = KernelGuardConfig(
        mode="monitor",
        policy_path=policy_path,
        audit_db_path=tmp_path / "audit.db",
        alert_jsonl_path=alert_file,
        emit_alerts_to_stderr=False,
        poll_timeout_ms=10,
        db_flush_interval_seconds=0.05,
    )

    backend = FakeBPFBackend(
        queued_events=[suspicious_event(sample_exec_event)]
    )
    controller = RuntimeController(config, backend=backend)
    stats = controller.run(
        duration_seconds=0.2,
        install_signal_handlers=False,
    )

    assert stats.processed_events == 1
    assert alert_file.exists()

    records = [
        json.loads(line)
        for line in alert_file.read_text(encoding="utf-8").splitlines()
    ]
    runtime_records = [
        record for record in records
        if record["rule_id"] == "runtime:suspicious_execution"
    ]

    assert len(runtime_records) == 1
    assert runtime_records[0]["severity"] == "medium"
    assert runtime_records[0]["enforced_in_kernel"] is False

    metrics = controller.get_runtime_detection_metrics()
    assert metrics["events_processed"] == 1
    assert metrics["findings_emitted"] == 1
