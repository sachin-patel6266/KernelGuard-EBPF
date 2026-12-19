"""Tests for cgroup v2 path validation and parsing."""

from __future__ import annotations

from pathlib import Path

import pytest

from kernelguard.cgroup import (
    get_pid_cgroup_path,
    parse_proc_cgroup_v2,
    resolve_cgroup_id,
    validate_cgroup_path,
)
from kernelguard.exceptions import ConfigError


def test_parse_proc_cgroup_v2() -> None:
    content = "0::/system.slice/docker-abc.scope\n"
    assert parse_proc_cgroup_v2(content) == "/system.slice/docker-abc.scope"
    assert parse_proc_cgroup_v2("1:name=systemd:/init.scope\n") is None


def test_validate_cgroup_path_blocks_traversal(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="traversal"):
        validate_cgroup_path("../etc/passwd", root=tmp_path)
    with pytest.raises(ConfigError, match="must reside under"):
        validate_cgroup_path(str(tmp_path.parent), root=tmp_path)
    with pytest.raises(ConfigError, match="Invalid"):
        validate_cgroup_path("/bad\x00path", root=tmp_path)


def test_resolve_cgroup_id_and_pid_lookup(tmp_path: Path) -> None:
    cg_root = tmp_path / "cgroup"
    slice_dir = cg_root / "sandbox.slice"
    slice_dir.mkdir(parents=True)
    ino = resolve_cgroup_id("sandbox.slice", root=cg_root)
    assert ino > 0

    proc_root = tmp_path / "proc"
    pid_dir = proc_root / "123"
    pid_dir.mkdir(parents=True)
    (pid_dir / "cgroup").write_text("0::/sandbox.slice\n", encoding="utf-8")
    resolved = get_pid_cgroup_path(123, proc_root=proc_root, cgroup_root=cg_root)
    assert resolved == slice_dir.resolve()
