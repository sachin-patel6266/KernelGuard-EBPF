"""Tests for kernel capability probing and truthful platform refusal."""

from __future__ import annotations

from pathlib import Path

import pytest

from kernelguard.bpf.loader import BCCBPFBackend, CompiledBPFState
from kernelguard.capabilities import (
    _is_cgroup_v2_mounted,
    _read_active_lsms,
    _read_effective_caps,
    parse_kernel_version,
    probe_capabilities,
)
from kernelguard.exceptions import UnsupportedPlatformError


def test_parse_kernel_version() -> None:
    assert parse_kernel_version("6.8.0-45-generic") == (6, 8, 0)
    assert parse_kernel_version("5.15.131-1-lts") == (5, 15, 131)
    assert parse_kernel_version("6.1") == (6, 1, 0)
    assert parse_kernel_version("invalid") == (0, 0, 0)


def test_read_caps_lsm_and_cgroup_parsers(tmp_path: Path) -> None:
    status = tmp_path / "status"
    status.write_text("Name:\tpython3\nCapEff:\t000000c000200000\n", encoding="utf-8")
    caps = _read_effective_caps(status)
    assert bool(caps & (1 << 21))  # CAP_SYS_ADMIN
    assert bool(caps & (1 << 38))  # CAP_PERFMON
    assert bool(caps & (1 << 39))  # CAP_BPF

    lsm = tmp_path / "lsm"
    lsm.write_text("lockdown,capability,landlock,apparmor,bpf\n", encoding="utf-8")
    assert "bpf" in _read_active_lsms(lsm)

    mounts = tmp_path / "mounts"
    mounts.write_text("cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid 0 0\n", encoding="utf-8")
    assert _is_cgroup_v2_mounted(mounts) is True


def test_non_linux_refuses_truthfully(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("platform.system", lambda: "Windows")
    caps = probe_capabilities()
    assert caps.is_linux is False
    assert caps.can_monitor is False
    assert caps.can_enforce_lsm is False
    assert caps.issues

    backend = BCCBPFBackend()
    with pytest.raises(UnsupportedPlatformError):
        backend.start(
            state=CompiledBPFState(),
            perf_page_cnt=16,
            on_event=lambda _e: None,
            attach_lsm=False,
        )
