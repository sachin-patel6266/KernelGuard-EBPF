"""Immutable domain models for KernelGuard runtime events, decisions, and telemetry."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    """Decoded kernel event enriched with host wall-clock timestamp."""

    event_type: int
    event_name: str
    action: str
    timestamp_ns: int
    wall_time_utc: str
    pid: int
    tid: int
    ppid: int
    uid: int
    gid: int
    cgroup_id: int
    comm: str
    path: str = ""
    args: str = ""
    retval: int = 0
    family: int = 0
    ip_version: int = 0
    src_addr: str = ""
    dst_addr: str = ""
    src_port: int = 0
    dst_port: int = 0
    byte_count: int = 0
    flags: int = 0
    source: str = "monitor"

    def to_dict(self) -> dict[str, Any]:
        """Serialize event to a JSON-safe dictionary."""
        return {
            "event_type": self.event_type,
            "event_name": self.event_name,
            "action": self.action,
            "timestamp_ns": self.timestamp_ns,
            "wall_time_utc": self.wall_time_utc,
            "pid": self.pid,
            "tid": self.tid,
            "ppid": self.ppid,
            "uid": self.uid,
            "gid": self.gid,
            "cgroup_id": self.cgroup_id,
            "comm": self.comm,
            "path": self.path,
            "args": self.args,
            "retval": self.retval,
            "family": self.family,
            "ip_version": self.ip_version,
            "src_addr": self.src_addr,
            "dst_addr": self.dst_addr,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "byte_count": self.byte_count,
            "flags": self.flags,
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Result of evaluating a SecurityEvent against the active JSON policy."""

    verdict: str  # "allow", "audit", "alert", "block"
    matched_rule_id: str | None = None
    severity: str = "info"
    reason: str = ""
    enforced_in_kernel: bool = False
    should_alert: bool = False


@dataclass(frozen=True, slots=True)
class AlertRecord:
    """Structured real-time security alert record."""

    wall_time_utc: str
    severity: str
    rule_id: str
    reason: str
    event_name: str
    action: str
    pid: int
    uid: int
    cgroup_id: int
    comm: str
    target: str
    enforced_in_kernel: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize alert to a JSON-safe dictionary."""
        return {
            "wall_time_utc": self.wall_time_utc,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "event_name": self.event_name,
            "action": self.action,
            "pid": self.pid,
            "uid": self.uid,
            "cgroup_id": self.cgroup_id,
            "comm": self.comm,
            "target": self.target,
            "enforced_in_kernel": self.enforced_in_kernel,
        }


@dataclass(frozen=True, slots=True)
class KernelCapabilities:
    """Truthful probe report of Linux kernel / BCC / LSM runtime support."""

    platform: str
    is_linux: bool
    kernel_release: str
    kernel_version: tuple[int, int, int]
    architecture: str
    is_root: bool
    has_cap_bpf: bool
    has_cap_perfmon: bool
    has_cap_sys_admin: bool
    has_btf: bool
    bpf_lsm_enabled: bool
    active_lsms: tuple[str, ...]
    cgroup_v2_mounted: bool
    bcc_available: bool
    bcc_version: str
    clang_available: bool
    kernel_headers_available: bool
    can_monitor: bool
    can_enforce_lsm: bool
    issues: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        """Serialize capability report to JSON-safe dict."""
        return {
            "platform": self.platform,
            "is_linux": self.is_linux,
            "kernel_release": self.kernel_release,
            "kernel_version": list(self.kernel_version),
            "architecture": self.architecture,
            "is_root": self.is_root,
            "has_cap_bpf": self.has_cap_bpf,
            "has_cap_perfmon": self.has_cap_perfmon,
            "has_cap_sys_admin": self.has_cap_sys_admin,
            "has_btf": self.has_btf,
            "bpf_lsm_enabled": self.bpf_lsm_enabled,
            "active_lsms": list(self.active_lsms),
            "cgroup_v2_mounted": self.cgroup_v2_mounted,
            "bcc_available": self.bcc_available,
            "bcc_version": self.bcc_version,
            "clang_available": self.clang_available,
            "kernel_headers_available": self.kernel_headers_available,
            "can_monitor": self.can_monitor,
            "can_enforce_lsm": self.can_enforce_lsm,
            "issues": list(self.issues),
        }


@dataclass(frozen=True, slots=True)
class RuntimeStats:
    """Aggregated kernel and userspace pipeline counters."""

    exec_events: int = 0
    tcp_events: int = 0
    file_events: int = 0
    write_events: int = 0
    blocked_exec: int = 0
    blocked_tcp: int = 0
    blocked_file: int = 0
    perf_drops: int = 0
    filtered_out: int = 0
    queue_drops: int = 0
    processed_events: int = 0
    stored_events: int = 0
    alerts_emitted: int = 0
    alerts_suppressed: int = 0
    policy_eval_errors: int = 0

    def to_dict(self) -> dict[str, int]:
        """Serialize stats to JSON-safe dict."""
        return {
            "exec_events": self.exec_events,
            "tcp_events": self.tcp_events,
            "file_events": self.file_events,
            "write_events": self.write_events,
            "blocked_exec": self.blocked_exec,
            "blocked_tcp": self.blocked_tcp,
            "blocked_file": self.blocked_file,
            "perf_drops": self.perf_drops,
            "filtered_out": self.filtered_out,
            "queue_drops": self.queue_drops,
            "processed_events": self.processed_events,
            "stored_events": self.stored_events,
            "alerts_emitted": self.alerts_emitted,
            "alerts_suppressed": self.alerts_suppressed,
            "policy_eval_errors": self.policy_eval_errors,
        }
