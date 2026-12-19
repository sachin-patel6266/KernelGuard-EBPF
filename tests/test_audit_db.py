"""Tests for SQLite AuditDatabase WAL storage, filtering, pruning, and safe export."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from kernelguard.models import AlertRecord, PolicyDecision, SecurityEvent
from kernelguard.storage.audit_db import AuditDatabase


def test_audit_db_crud_sqli_safety_and_exports(
    tmp_path: Path,
    sample_exec_event: SecurityEvent,
    sample_tcp_event: SecurityEvent,
) -> None:
    db = AuditDatabase(tmp_path / "audit.db")
    try:
        dec_block = PolicyDecision(
            verdict="block",
            matched_rule_id="r-exec",
            severity="critical",
            reason="Blocked nc",
            enforced_in_kernel=True,
            should_alert=True,
        )
        # Include potential CSV formula injection payload in args
        evil_event = SecurityEvent(
            **{**sample_exec_event.to_dict(), "args": "=CMD|' /C calc'!A0"}
        )
        inserted = db.record_events_batch(
            [(evil_event, dec_block), (sample_tcp_event, PolicyDecision(verdict="audit"))]
        )
        assert inserted == 2

        db.record_alert(
            AlertRecord(
                wall_time_utc=sample_exec_event.wall_time_utc,
                severity="critical",
                rule_id="r-exec",
                reason="Blocked nc",
                event_name="execve",
                action="block",
                pid=1234,
                uid=1000,
                cgroup_id=42,
                comm="nc",
                target="/usr/bin/nc",
                enforced_in_kernel=True,
            )
        )

        # SQLi attempt treated strictly as literal parameter value
        sqli = db.query_events(event_name="execve' OR '1'='1")
        assert sqli == []

        exec_rows = db.query_events(event_name="execve", severity="critical")
        assert len(exec_rows) == 1
        assert exec_rows[0]["rule_id"] == "r-exec"

        alerts = db.query_alerts(severity="critical")
        assert len(alerts) == 1

        stats = db.summary_stats()
        assert stats["total_events"] == 2
        assert stats["total_alerts"] == 1

        json_out = tmp_path / "events.json"
        assert db.export_events(json_out, fmt="json") == 2
        parsed = json.loads(json_out.read_text(encoding="utf-8"))
        assert len(parsed) == 2

        csv_out = tmp_path / "events.csv"
        assert db.export_events(csv_out, fmt="csv") == 2
        with csv_out.open(encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        assert rows[0]["args"].startswith("'=CMD")

        ev_del, al_del = db.prune_older_than(1)
        assert ev_del == 0
        assert al_del == 0
    finally:
        db.close()
