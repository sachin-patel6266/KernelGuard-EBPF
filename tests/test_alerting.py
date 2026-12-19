"""Tests for AlertDispatcher deduplication, rate limiting, JSONL sink, and SSRF guard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kernelguard.alerting.dispatcher import AlertDispatcher
from kernelguard.exceptions import AlertError
from kernelguard.models import PolicyDecision, SecurityEvent


def test_alert_dedup_rate_limit_and_jsonl(
    tmp_path: Path,
    sample_exec_event: SecurityEvent,
) -> None:
    jsonl = tmp_path / "alerts.jsonl"
    disp = AlertDispatcher(
        jsonl_path=jsonl,
        rate_limit_per_min=2,
        dedup_window_seconds=60.0,
        emit_to_stderr=False,
    )
    dec = PolicyDecision(
        verdict="block",
        matched_rule_id="r1",
        severity="critical",
        reason="blocked",
        enforced_in_kernel=True,
        should_alert=True,
    )
    # First emits, duplicate suppressed
    assert disp.dispatch(sample_exec_event, dec) is not None
    assert disp.dispatch(sample_exec_event, dec) is None
    assert disp.emitted_count == 1
    assert disp.suppressed_count == 1

    # Different PID emits #2, third hits rate limit
    ev2 = SecurityEvent(**{**sample_exec_event.to_dict(), "pid": 2222})
    ev3 = SecurityEvent(**{**sample_exec_event.to_dict(), "pid": 3333})
    assert disp.dispatch(ev2, dec) is not None
    assert disp.dispatch(ev3, dec) is None
    assert disp.emitted_count == 2
    assert disp.suppressed_count == 2

    lines = jsonl.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    record = json.loads(lines[0])
    assert record["type"] == "kernelguard_alert"
    assert record["enforced_in_kernel"] is True


def test_webhook_ssrf_and_scheme_guard() -> None:
    with pytest.raises(AlertError, match="disallowed"):
        AlertDispatcher(webhook_url="http://example.com/alerts", emit_to_stderr=False)
    with pytest.raises(AlertError, match="SSRF"):
        AlertDispatcher(
            webhook_url="https://169.254.169.254/latest/meta-data",
            emit_to_stderr=False,
        )
    with pytest.raises(AlertError, match="SSRF"):
        AlertDispatcher(webhook_url="https://127.0.0.1/hook", emit_to_stderr=False)
