"""End-to-end CLI tests covering non-privileged commands and truthful check exit code."""

from __future__ import annotations

import json
from pathlib import Path

from kernelguard.cli import main
from kernelguard.models import PolicyDecision, SecurityEvent
from kernelguard.storage.audit_db import AuditDatabase

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_cli_init_config_and_validate_policy(tmp_path: Path, capsys: object) -> None:
    cfg_out = tmp_path / "kg.json"
    assert main(["init-config", "--output", str(cfg_out)]) == 0
    assert cfg_out.is_file()
    assert main(["init-config", "--output", str(cfg_out)]) == 1  # refuse overwrite
    assert main(["init-config", "--output", str(cfg_out), "--force"]) == 0
    capsys.readouterr()  # type: ignore[attr-defined]

    policy_path = REPO_ROOT / "configs" / "policies" / "strict-sandbox.json"
    assert main(["validate-policy", str(policy_path), "--show-bpf-map", "--json"]) == 0
    out = capsys.readouterr().out  # type: ignore[attr-defined]
    parsed = json.loads(out)
    assert parsed["valid"] is True
    assert parsed["bpf_map_preview"]["enforce_mode"] is True


def test_cli_db_commands(
    tmp_path: Path,
    sample_exec_event: SecurityEvent,
    capsys: object,
) -> None:
    db_path = tmp_path / "cli.db"
    db = AuditDatabase(db_path)
    try:
        db.record_events_batch(
            [(sample_exec_event, PolicyDecision(verdict="block", should_alert=True))]
        )
    finally:
        db.close()

    assert main(["events", "--db", str(db_path), "--json"]) == 0
    events = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert len(events) == 1

    assert main(["stats", "--db", str(db_path), "--json"]) == 0
    stats = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert stats["total_events"] == 1

    exp_path = tmp_path / "out.csv"
    assert main(["export", "--db", str(db_path), "--format", "csv", "--output", str(exp_path)]) == 0
    assert exp_path.is_file()

    assert main(["prune", "--db", str(db_path), "--days", "30"]) == 0


def test_cli_check_truthful_on_windows(monkeypatch: object, capsys: object) -> None:
    monkeypatch.setattr("platform.system", lambda: "Windows")  # type: ignore[attr-defined]
    rc = main(["check", "--json"])
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert payload["can_monitor"] is False
    assert payload["can_enforce_lsm"] is False


def test_cli_benchmark_userspace(capsys: object) -> None:
    assert main(["benchmark-userspace", "--iterations", "200", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert payload["abi_decode"]["throughput_eps"] > 0
    assert payload["policy_eval"]["throughput_eps"] > 0
