"""Typed runtime configuration loader with validation, env overrides, and secure defaults."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kernelguard.constants import KG_VFS_WRITE_DISABLED_MASK, MAX_CONFIG_BYTES, MAX_EVENT_QUEUE_SIZE
from kernelguard.exceptions import ConfigError

_VALID_MODES = frozenset({"monitor", "enforce"})
_VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
_VALID_LOG_FORMATS = frozenset({"json", "text"})


@dataclass(frozen=True, slots=True)
class KernelGuardConfig:
    """Validated runtime configuration for KernelGuard."""

    mode: str = "monitor"
    policy_path: Path = field(default_factory=lambda: Path("configs/policies/default-monitor.json"))
    audit_db_path: Path = field(default_factory=lambda: Path("var/kernelguard_audit.db"))
    alert_jsonl_path: Path | None = None
    webhook_url: str | None = None
    allow_insecure_webhook: bool = False
    webhook_timeout_seconds: float = 3.0
    alert_rate_limit_per_min: int = 120
    alert_dedup_window_seconds: float = 10.0

    monitor_exec: bool = True
    monitor_tcp: bool = True
    monitor_write: bool = True
    enable_vfs_write: bool = False
    vfs_write_sample_mask: int = 0x3F  # 1 in 64 writes when enabled

    filter_pids: tuple[int, ...] = ()
    excluded_pids: tuple[int, ...] = ()
    filter_cgroup_paths: tuple[str, ...] = ()
    filter_cgroup_ids: tuple[int, ...] = ()

    perf_page_cnt: int = 64
    poll_timeout_ms: int = 100
    event_queue_size: int = 4096
    db_batch_size: int = 64
    db_flush_interval_seconds: float = 0.5
    retention_days: int = 30
    fail_closed: bool = False

    log_level: str = "INFO"
    log_format: str = "json"
    log_file: Path | None = None
    emit_alerts_to_stderr: bool = True

    def validate(self) -> None:
        """Validate configuration invariants and raise ConfigError on misuse."""
        if self.mode not in _VALID_MODES:
            raise ConfigError(f"Invalid mode {self.mode!r}; expected one of {sorted(_VALID_MODES)}")
        if self.log_level not in _VALID_LOG_LEVELS:
            raise ConfigError(f"Invalid log_level {self.log_level!r}")
        if self.log_format not in _VALID_LOG_FORMATS:
            raise ConfigError(f"Invalid log_format {self.log_format!r}")
        if self.perf_page_cnt <= 0 or (self.perf_page_cnt & (self.perf_page_cnt - 1)) != 0:
            raise ConfigError("perf_page_cnt must be a positive power of two (e.g., 16, 32, 64)")
        if not (10 <= self.poll_timeout_ms <= 5000):
            raise ConfigError("poll_timeout_ms must be between 10 and 5000")
        if not (64 <= self.event_queue_size <= MAX_EVENT_QUEUE_SIZE):
            raise ConfigError(f"event_queue_size must be between 64 and {MAX_EVENT_QUEUE_SIZE}")
        if not (1 <= self.db_batch_size <= 2048):
            raise ConfigError("db_batch_size must be between 1 and 2048")
        if not (0.05 <= self.db_flush_interval_seconds <= 30.0):
            raise ConfigError("db_flush_interval_seconds must be between 0.05 and 30.0")
        if not (1 <= self.retention_days <= 3650):
            raise ConfigError("retention_days must be between 1 and 3650")
        if not (0.5 <= self.webhook_timeout_seconds <= 30.0):
            raise ConfigError("webhook_timeout_seconds must be between 0.5 and 30.0")
        if not (1 <= self.alert_rate_limit_per_min <= 10000):
            raise ConfigError("alert_rate_limit_per_min must be between 1 and 10000")
        if not (0.0 <= self.alert_dedup_window_seconds <= 3600.0):
            raise ConfigError("alert_dedup_window_seconds must be between 0.0 and 3600.0")
        if not (0 <= self.vfs_write_sample_mask <= 0xFFFF):
            raise ConfigError("vfs_write_sample_mask must be between 0 and 65535")
        for pid in (*self.filter_pids, *self.excluded_pids):
            if pid <= 0 or pid > 4_194_304:
                raise ConfigError(f"Invalid PID {pid}; must be between 1 and 4194304")
        for cgid in self.filter_cgroup_ids:
            if cgid <= 0:
                raise ConfigError(f"Invalid cgroup ID {cgid}; must be positive")
        for path_str in self.filter_cgroup_paths:
            if "\x00" in path_str:
                raise ConfigError("filter_cgroup_paths must not contain null bytes")
            if ".." in Path(path_str).parts:
                raise ConfigError(f"Path traversal not allowed in cgroup path: {path_str!r}")
        if self.webhook_url is not None:
            _validate_webhook_url_syntax(
                self.webhook_url,
                allow_insecure=self.allow_insecure_webhook,
            )

    @property
    def effective_vfs_write_mask(self) -> int:
        """Return the kernel sample mask or disabled sentinel for vfs_write."""
        if not self.enable_vfs_write:
            return KG_VFS_WRITE_DISABLED_MASK
        return self.vfs_write_sample_mask

    def to_dict(self) -> dict[str, Any]:
        """Serialize configuration to a JSON-safe dictionary."""
        return {
            "mode": self.mode,
            "policy_path": str(self.policy_path),
            "audit_db_path": str(self.audit_db_path),
            "alert_jsonl_path": str(self.alert_jsonl_path) if self.alert_jsonl_path else None,
            "webhook_url": self.webhook_url,
            "allow_insecure_webhook": self.allow_insecure_webhook,
            "webhook_timeout_seconds": self.webhook_timeout_seconds,
            "alert_rate_limit_per_min": self.alert_rate_limit_per_min,
            "alert_dedup_window_seconds": self.alert_dedup_window_seconds,
            "monitor_exec": self.monitor_exec,
            "monitor_tcp": self.monitor_tcp,
            "monitor_write": self.monitor_write,
            "enable_vfs_write": self.enable_vfs_write,
            "vfs_write_sample_mask": self.vfs_write_sample_mask,
            "filter_pids": list(self.filter_pids),
            "excluded_pids": list(self.excluded_pids),
            "filter_cgroup_paths": list(self.filter_cgroup_paths),
            "filter_cgroup_ids": list(self.filter_cgroup_ids),
            "perf_page_cnt": self.perf_page_cnt,
            "poll_timeout_ms": self.poll_timeout_ms,
            "event_queue_size": self.event_queue_size,
            "db_batch_size": self.db_batch_size,
            "db_flush_interval_seconds": self.db_flush_interval_seconds,
            "retention_days": self.retention_days,
            "fail_closed": self.fail_closed,
            "log_level": self.log_level,
            "log_format": self.log_format,
            "log_file": str(self.log_file) if self.log_file else None,
            "emit_alerts_to_stderr": self.emit_alerts_to_stderr,
        }


def _validate_webhook_url_syntax(url: str, *, allow_insecure: bool) -> None:
    from urllib.parse import urlparse

    parsed = urlparse(url)
    allowed_schemes = {"https", "http"} if allow_insecure else {"https"}
    if parsed.scheme not in allowed_schemes:
        raise ConfigError(
            f"Webhook URL scheme {parsed.scheme!r} rejected; "
            f"allowed={sorted(allowed_schemes)}"
        )
    if not parsed.netloc or not parsed.hostname:
        raise ConfigError("Webhook URL must include a valid hostname")


def _as_bool(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ConfigError(f"Config field {name!r} must be a boolean")


def _as_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"Config field {name!r} must be an integer")
    return value


def _as_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"Config field {name!r} must be a number")
    return float(value)


def _as_int_tuple(value: Any, name: str) -> tuple[int, ...]:
    if not isinstance(value, list):
        raise ConfigError(f"Config field {name!r} must be a list of integers")
    return tuple(_as_int(item, f"{name}[]") for item in value)


def _as_str_tuple(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ConfigError(f"Config field {name!r} must be a list of strings")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"Config field {name}[] must be a non-empty string")
        result.append(item.strip())
    return tuple(result)


_ALLOWED_CONFIG_KEYS = frozenset(
    {
        "mode",
        "policy_path",
        "audit_db_path",
        "alert_jsonl_path",
        "webhook_url",
        "allow_insecure_webhook",
        "webhook_timeout_seconds",
        "alert_rate_limit_per_min",
        "alert_dedup_window_seconds",
        "monitor_exec",
        "monitor_tcp",
        "monitor_write",
        "enable_vfs_write",
        "vfs_write_sample_mask",
        "filter_pids",
        "excluded_pids",
        "filter_cgroup_paths",
        "filter_cgroup_ids",
        "perf_page_cnt",
        "poll_timeout_ms",
        "event_queue_size",
        "db_batch_size",
        "db_flush_interval_seconds",
        "retention_days",
        "fail_closed",
        "log_level",
        "log_format",
        "log_file",
        "emit_alerts_to_stderr",
    }
)


def load_config(path: Path | str | None = None, *, use_env: bool = True) -> KernelGuardConfig:
    """Load and validate configuration from JSON file with optional KG_* env overrides."""
    raw: dict[str, Any] = {}
    if path is not None:
        cfg_path = Path(path)
        if not cfg_path.is_file():
            raise ConfigError(f"Configuration file not found: {cfg_path}")
        size = cfg_path.stat().st_size
        if size > MAX_CONFIG_BYTES:
            raise ConfigError(f"Configuration file exceeds {MAX_CONFIG_BYTES} bytes: {cfg_path}")
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"Failed to parse config file {cfg_path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError("Configuration root must be a JSON object")
        unknown = set(loaded.keys()) - _ALLOWED_CONFIG_KEYS
        if unknown:
            raise ConfigError(f"Unknown configuration keys: {sorted(unknown)}")
        raw = loaded

    def get(key: str, default: Any) -> Any:
        return raw.get(key, default)

    mode = str(get("mode", "monitor"))
    policy_path = Path(str(get("policy_path", "configs/policies/default-monitor.json")))
    audit_db_path = Path(str(get("audit_db_path", "var/kernelguard_audit.db")))
    alert_jsonl_raw = get("alert_jsonl_path", None)
    alert_jsonl_path = Path(str(alert_jsonl_raw)) if alert_jsonl_raw else None
    webhook_raw = get("webhook_url", None)
    webhook_url = str(webhook_raw) if webhook_raw else None
    log_file_raw = get("log_file", None)
    log_file = Path(str(log_file_raw)) if log_file_raw else None
    log_level = str(get("log_level", "INFO")).upper()
    log_format = str(get("log_format", "json")).lower()

    if use_env:
        mode = os.environ.get("KG_MODE", mode)
        if env_policy := os.environ.get("KG_POLICY_PATH"):
            policy_path = Path(env_policy)
        if env_db := os.environ.get("KG_AUDIT_DB_PATH"):
            audit_db_path = Path(env_db)
        if env_alert := os.environ.get("KG_ALERT_JSONL_PATH"):
            alert_jsonl_path = Path(env_alert)
        if env_webhook := os.environ.get("KG_WEBHOOK_URL"):
            webhook_url = env_webhook
        if env_level := os.environ.get("KG_LOG_LEVEL"):
            log_level = env_level.upper()
        if env_fmt := os.environ.get("KG_LOG_FORMAT"):
            log_format = env_fmt.lower()

    cfg = KernelGuardConfig(
        mode=mode,
        policy_path=policy_path,
        audit_db_path=audit_db_path,
        alert_jsonl_path=alert_jsonl_path,
        webhook_url=webhook_url,
        allow_insecure_webhook=_as_bool(
            get("allow_insecure_webhook", False), "allow_insecure_webhook"
        ),
        webhook_timeout_seconds=_as_float(
            get("webhook_timeout_seconds", 3.0), "webhook_timeout_seconds"
        ),
        alert_rate_limit_per_min=_as_int(
            get("alert_rate_limit_per_min", 120), "alert_rate_limit_per_min"
        ),
        alert_dedup_window_seconds=_as_float(
            get("alert_dedup_window_seconds", 10.0), "alert_dedup_window_seconds"
        ),
        monitor_exec=_as_bool(get("monitor_exec", True), "monitor_exec"),
        monitor_tcp=_as_bool(get("monitor_tcp", True), "monitor_tcp"),
        monitor_write=_as_bool(get("monitor_write", True), "monitor_write"),
        enable_vfs_write=_as_bool(get("enable_vfs_write", False), "enable_vfs_write"),
        vfs_write_sample_mask=_as_int(
            get("vfs_write_sample_mask", 0x3F), "vfs_write_sample_mask"
        ),
        filter_pids=_as_int_tuple(get("filter_pids", []), "filter_pids"),
        excluded_pids=_as_int_tuple(get("excluded_pids", []), "excluded_pids"),
        filter_cgroup_paths=_as_str_tuple(get("filter_cgroup_paths", []), "filter_cgroup_paths"),
        filter_cgroup_ids=_as_int_tuple(get("filter_cgroup_ids", []), "filter_cgroup_ids"),
        perf_page_cnt=_as_int(get("perf_page_cnt", 64), "perf_page_cnt"),
        poll_timeout_ms=_as_int(get("poll_timeout_ms", 100), "poll_timeout_ms"),
        event_queue_size=_as_int(get("event_queue_size", 4096), "event_queue_size"),
        db_batch_size=_as_int(get("db_batch_size", 64), "db_batch_size"),
        db_flush_interval_seconds=_as_float(
            get("db_flush_interval_seconds", 0.5), "db_flush_interval_seconds"
        ),
        retention_days=_as_int(get("retention_days", 30), "retention_days"),
        fail_closed=_as_bool(get("fail_closed", False), "fail_closed"),
        log_level=log_level,
        log_format=log_format,
        log_file=log_file,
        emit_alerts_to_stderr=_as_bool(
            get("emit_alerts_to_stderr", True), "emit_alerts_to_stderr"
        ),
    )
    cfg.validate()
    return cfg


def validate_positive_integer(
    name: str,
    value: int,
    minimum: int = 1,
    maximum: int = 65535,
) -> int:
    """Validate an integer configuration value."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")

    if not minimum <= value <= maximum:
        raise ValueError(
            f"{name} must be between {minimum} and {maximum}"
        )

    return value


def validate_non_empty_string(name: str, value: str) -> str:
    """Validate a required non-empty string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")

    return value.strip()


def validate_boolean(name: str, value: bool) -> bool:
    """Validate a boolean configuration value."""
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a boolean")

    return value
