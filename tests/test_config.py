"""Tests for KernelGuard configuration loading, validation, and env overrides."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kernelguard.config import (
    KernelGuardConfig,
    load_config,
    validate_boolean,
    validate_non_empty_string,
    validate_positive_integer,
)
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


@pytest.mark.parametrize("value", [1, 10, 100, 65535])
def test_valid_positive_integer(value):
    assert validate_positive_integer("port", value) == value


@pytest.mark.parametrize("value", [0, -1, 65536])
def test_invalid_positive_integer(value):
    with pytest.raises(ValueError, match="between 1 and 65535"):
        validate_positive_integer("port", value)


@pytest.mark.parametrize("value", ["", "   ", None])
def test_invalid_non_empty_string(value):
    with pytest.raises(ValueError, match="non-empty string"):
        validate_non_empty_string("name", value)


def test_valid_non_empty_string():
    assert validate_non_empty_string("name", " KernelGuard ") == "KernelGuard"


@pytest.mark.parametrize("value", [True, False])
def test_valid_boolean(value):
    assert validate_boolean("enabled", value) is value


@pytest.mark.parametrize("value", [1, 0, "true", None])
def test_invalid_boolean(value):
    with pytest.raises(ValueError, match="must be a boolean"):
        validate_boolean("enabled", value)
