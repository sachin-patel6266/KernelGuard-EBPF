"""Tests for KernelGuard configuration loading, validation, and env overrides."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kernelguard.config import KernelGuardConfig, load_config
from kernelguard.constants import KG_VFS_WRITE_DISABLED_MASK
from kernelguard.exceptions import ConfigError


def test_default_config_is_secure_and_valid() -> None:
    cfg = KernelGuardConfig()
    cfg.validate()
    assert cfg.mode == "monitor"
    assert cfg.fail_closed is False
    assert cfg.allow_insecure_webhook is False
    assert cfg.effective_vfs_write_mask == KG_VFS_WRITE_DISABLED_MASK


def test_load_example_config_and_env_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_file = tmp_path / "cfg.json"
    cfg_file.write_text(
        json.dumps(
            {
                "mode": "monitor",
                "perf_page_cnt": 32,
                "enable_vfs_write": True,
                "vfs_write_sample_mask": 15,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("KG_MODE", "enforce")
    cfg = load_config(cfg_file)
    assert cfg.mode == "enforce"
    assert cfg.perf_page_cnt == 32
    assert cfg.effective_vfs_write_mask == 15


def test_invalid_configs_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="power of two"):
        KernelGuardConfig(perf_page_cnt=10).validate()
    with pytest.raises(ConfigError, match="scheme"):
        KernelGuardConfig(webhook_url="http://example.com/hook").validate()
    with pytest.raises(ConfigError, match="traversal"):
        KernelGuardConfig(filter_cgroup_paths=("/sys/fs/cgroup/../../etc",)).validate()

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"unknown_key": 1}), encoding="utf-8")
    with pytest.raises(ConfigError, match="Unknown configuration keys"):
        load_config(bad)
