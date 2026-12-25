"""Integration tests for RuntimeController using test-only FakeBPFBackend."""

from __future__ import annotations

import json
from pathlib import Path

from kernelguard.config import KernelGuardConfig
from kernelguard.controller import RuntimeController
from kernelguard.models import SecurityEvent
from kernelguard.storage.audit_db import AuditDatabase
from tests.conftest import FakeBPFBackend


def test_controller_end_to_end_pipeline_and_cleanup(
    tmp_path: Path,
    sample_exec_event: SecurityEvent,
    sample_tcp_event: SecurityEvent,
    sample_write_event: SecurityEvent,
) -> None:
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "name": "int-test",
                "default_action": "audit",
                "enforcement_mode": "enforce",
                "rules": [
                    {
                        "id": "block-nc",
                        "event": "execve",
                        "action": "block",
                        "severity": "critical",
                        "priority": 900,
                        "match": {"path_exact": ["/usr/bin/nc"]},
                    },
                    {
                        "id": "alert-shadow",
                        "event": "file_write",
                        "action": "alert",
                        "severity": "critical",
                        "priority": 900,
                        "match": {"path_exact": ["/etc/shadow"]},
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    db_path = tmp_path / "audit.db"
    alert_file = tmp_path / "alerts.jsonl"
    cfg = KernelGuardConfig(
        mode="enforce",
        policy_path=policy_path,
        audit_db_path=db_path,
        alert_jsonl_path=alert_file,
        emit_alerts_to_stderr=False,
        poll_timeout_ms=10,
        db_flush_interval_seconds=0.05,
    )
    fake_backend = FakeBPFBackend(
        queued_events=[sample_exec_event, sample_tcp_event, sample_write_event]
    )
    controller = RuntimeController(cfg, backend=fake_backend)
    stats = controller.run(duration_seconds=0.25, install_signal_handlers=False)

    assert fake_backend.started is True
    assert fake_backend.closed is True
    assert stats.processed_events == 3
    assert stats.stored_events == 3
    assert stats.alerts_emitted == 5
    assert stats.exec_events == 3  # read from fake_backend.read_stats()

    # Verify persistence after controller closed DB cleanly
    db = AuditDatabase(db_path)
    try:
        summary = db.summary_stats()
        assert summary["total_events"] == 3
        assert summary["total_alerts"] == 5
    finally:
        db.close()

    # Verify hot policy reload pushes updated state
    new_policy_path = tmp_path / "policy2.json"
    new_policy_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "name": "int-test-v2",
                "default_action": "audit",
                "enforcement_mode": "enforce",
                "rules": [
                    {
                        "id": "block-port",
                        "event": "tcp_connect",
                        "action": "block",
                        "severity": "high",
                        "priority": 900,
                        "match": {"dst_ports": [5555]},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    fake_backend2 = FakeBPFBackend()
    controller2 = RuntimeController(cfg, backend=fake_backend2)
    report = controller2.reload_policy(str(new_policy_path))
    assert report.kernel_ports == 1
    assert len(fake_backend2.synced_states) == 1
