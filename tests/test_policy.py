"""Tests for JSON policy schema validation and rule evaluation."""

from __future__ import annotations

from pathlib import Path

import pytest

from kernelguard.exceptions import PolicyError
from kernelguard.models import SecurityEvent
from kernelguard.policy.engine import PolicyEngine, SecurityPolicy
from kernelguard.policy.schema import validate_policy_dict

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "policy_name",
    ["default-monitor.json", "strict-sandbox.json", "container-guard.json"],
)
def test_shipped_policies_are_valid(policy_name: str) -> None:
    path = REPO_ROOT / "configs" / "policies" / policy_name
    policy = SecurityPolicy.from_file(path)
    assert policy.schema_version == "1.0"
    assert policy.rules


def test_schema_rejects_invalid_policies() -> None:
    with pytest.raises(PolicyError, match="schema_version"):
        validate_policy_dict({"schema_version": "9.9", "name": "bad", "rules": []})
    with pytest.raises(PolicyError, match="Duplicate rule id"):
        validate_policy_dict(
            {
                "schema_version": "1.0",
                "name": "dup",
                "rules": [
                    {"id": "r1", "event": "execve", "action": "alert", "match": {"comm": ["nc"]}},
                    {"id": "r1", "event": "execve", "action": "block", "match": {"comm": ["nc"]}},
                ],
            }
        )
    with pytest.raises(PolicyError, match="CIDR"):
        validate_policy_dict(
            {
                "schema_version": "1.0",
                "name": "bad-cidr",
                "rules": [
                    {
                        "id": "r1",
                        "event": "tcp_connect",
                        "action": "block",
                        "match": {"dst_cidrs": ["999.0.0.1/24"]},
                    }
                ],
            }
        )
    with pytest.raises(PolicyError, match="absolute path"):
        validate_policy_dict(
            {
                "schema_version": "1.0",
                "name": "rel-path",
                "rules": [
                    {
                        "id": "r1",
                        "event": "file_write",
                        "action": "block",
                        "match": {"path_prefixes": ["etc/passwd"]},
                    }
                ],
            }
        )


def test_precedence_and_boundary_prefix_matching(
    sample_exec_event: SecurityEvent,
    sample_tcp_event: SecurityEvent,
    sample_write_event: SecurityEvent,
) -> None:
    policy = SecurityPolicy.from_dict(
        {
            "schema_version": "1.0",
            "name": "eval-test",
            "default_action": "audit",
            "enforcement_mode": "enforce",
            "rules": [
                {
                    "id": "low-allow",
                    "event": "execve",
                    "action": "allow",
                    "priority": 100,
                    "match": {"path_exact": ["/usr/bin/nc"]},
                },
                {
                    "id": "high-block",
                    "event": "execve",
                    "action": "block",
                    "severity": "critical",
                    "priority": 100,
                    "match": {"path_exact": ["/usr/bin/nc"]},
                },
                {
                    "id": "cidr-block",
                    "event": "tcp_connect",
                    "action": "block",
                    "severity": "high",
                    "priority": 500,
                    "match": {"dst_cidrs": ["198.51.100.0/24"], "dst_ports": [4444]},
                },
                {
                    "id": "shadow-prefix",
                    "event": "file_write",
                    "action": "alert",
                    "severity": "critical",
                    "priority": 500,
                    "match": {"path_prefixes": ["/etc/shadow"]},
                },
            ],
        }
    )
    engine = PolicyEngine(policy)

    # Tie at priority 100 breaks in favor of stronger action (block > allow).
    dec_exec = engine.evaluate(sample_exec_event)
    assert dec_exec.verdict == "block"
    assert dec_exec.matched_rule_id == "high-block"

    dec_tcp = engine.evaluate(sample_tcp_event)
    assert dec_tcp.verdict == "block"
    assert dec_tcp.matched_rule_id == "cidr-block"

    dec_write = engine.evaluate(sample_write_event)
    assert dec_write.verdict == "alert"
    assert dec_write.matched_rule_id == "shadow-prefix"

    # Boundary safety: /etc/shadow.bak must NOT match /etc/shadow prefix.
    sibling_write = SecurityEvent(
        **{**sample_write_event.to_dict(), "path": "/etc/shadow.bak"}
    )
    dec_sibling = engine.evaluate(sibling_write)
    assert dec_sibling.matched_rule_id is None
    assert dec_sibling.verdict == "audit"
