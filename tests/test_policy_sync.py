"""Tests for truthful policy -> BPF map compilation."""

from __future__ import annotations

import ipaddress

from kernelguard.config import KernelGuardConfig
from kernelguard.constants import FilterMode
from kernelguard.policy.engine import SecurityPolicy
from kernelguard.policy.sync import compile_policy_for_bpf


def test_compile_policy_dual_gate_and_warnings() -> None:
    policy = SecurityPolicy.from_dict(
        {
            "schema_version": "1.0",
            "name": "sync-test",
            "default_action": "audit",
            "enforcement_mode": "enforce",
            "filters": {"pids": [1001]},
            "rules": [
                {
                    "id": "k-exec",
                    "event": "execve",
                    "action": "block",
                    "match": {"path_exact": ["/usr/bin/nc"]},
                },
                {
                    "id": "k-tcp-cidr",
                    "event": "tcp_connect",
                    "action": "block",
                    "match": {
                        "dst_cidrs": [
                            "10.0.0.0/8",
                            "2001:db8::/32",
                        ]
                    },
                },
                {
                    "id": "k-tcp-port",
                    "event": "tcp_connect",
                    "action": "block",
                    "match": {"dst_ports": [4444]},
                },
                {
                    "id": "unsafe-compound",
                    "event": "tcp_connect",
                    "action": "block",
                    "match": {
                        "dst_cidrs": ["192.168.0.0/16"],
                        "dst_ports": [8080],
                    },
                },
                {
                    "id": "u-only-glob",
                    "event": "execve",
                    "action": "block",
                    "match": {"path_globs": ["/tmp/*.sh"]},
                },
                {
                    "id": "too-long-path",
                    "event": "file_write",
                    "action": "block",
                    "match": {"path_exact": ["/" + "a" * 60]},
                },
            ],
        }
    )

    cfg_monitor = KernelGuardConfig(mode="monitor")

    rep_mon = compile_policy_for_bpf(
        policy,
        cfg_monitor,
        self_pid=999,
        resolve_cgroups=False,
    )

    assert rep_mon.compiled_state.enforce_mode is False
    assert rep_mon.compiled_state.filter_mode == FilterMode.ALLOWLIST
    assert 999 in rep_mon.compiled_state.excluded_pids
    assert 1001 in rep_mon.compiled_state.filter_pids

    cfg_enforce = KernelGuardConfig(mode="enforce")

    rep_enf = compile_policy_for_bpf(
        policy,
        cfg_enforce,
        self_pid=999,
        resolve_cgroups=False,
    )

    assert rep_enf.compiled_state.enforce_mode is True

    assert rep_enf.kernel_exec_rules == 1
    assert rep_enf.kernel_ipv4_cidrs == 1
    assert rep_enf.kernel_ipv6_cidrs == 1
    assert rep_enf.kernel_ports == 1

    assert len(rep_enf.warnings) == 3

    assert any("userspace-only" in warning for warning in rep_enf.warnings)

    assert any("exceeds 47 bytes" in warning for warning in rep_enf.warnings)

    assert any(
        "CIDR and port predicates requiring AND semantics" in warning
        for warning in rep_enf.warnings
    )

    # The unsafe compound CIDR + port rule must not enter kernel maps.
    unsafe_network = (
        16,
        ipaddress.ip_address("192.168.0.0").packed,
    )
    assert unsafe_network not in rep_enf.compiled_state.blocked_ipv4_cidrs
