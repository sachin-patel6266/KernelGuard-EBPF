"""Shared ABI constants and enumerations matching kernelguard_events.h 1:1."""

from __future__ import annotations

from enum import IntEnum

# String and BPF table bounds (must match src/kernelguard/bpf/kernelguard_events.h)
KG_COMM_LEN = 16
KG_PATH_LEN = 160
KG_ARG_SLOT_LEN = 24
KG_MAX_ARGV = 4
KG_ARGS_LEN = KG_ARG_SLOT_LEN * KG_MAX_ARGV  # 96

KG_PATH_RULE_LEN = 48
KG_MAX_PATH_RULES = 16
KG_MAX_FILTER_IDS = 1024
KG_MAX_BLOCK_IPS = 256
KG_MAX_BLOCK_PORTS = 256

# Sentinel disabling vfs_write sampling while keeping openat active
KG_VFS_WRITE_DISABLED_MASK = 0xFFFFFFFF

# Address families (Linux UAPI values)
AF_INET = 2
AF_INET6 = 10

# Event flag bitmask
KG_EVT_FLAG_WRITE_INTENT = 1 << 0
KG_EVT_FLAG_TRUNC = 1 << 1
KG_EVT_FLAG_CREAT = 1 << 2
KG_EVT_FLAG_APPEND = 1 << 3
KG_EVT_FLAG_DRY_RUN = 1 << 4
KG_EVT_FLAG_FAIL_CLOSED = 1 << 5

# Path rule flag bitmask
KG_RULE_FLAG_EXACT = 1 << 0
KG_RULE_FLAG_PREFIX_RAW = 1 << 1

# Minimum Linux kernel versions
MIN_MONITOR_KERNEL = (5, 4, 0)
MIN_BPF_LSM_KERNEL = (5, 7, 0)
MIN_D_PATH_KERNEL = (5, 10, 0)

# Safe operational limits
MAX_POLICY_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_CONFIG_BYTES = 256 * 1024  # 256 KiB
MAX_WEBHOOK_PAYLOAD_BYTES = 16 * 1024
MAX_EVENT_QUEUE_SIZE = 16384


class EventType(IntEnum):
    """Numeric event type values emitted by eBPF programs."""

    EXEC = 1
    TCP_CONNECT = 2
    FILE_OPEN = 3
    VFS_WRITE = 4
    LSM_EXEC_BLOCK = 5
    LSM_TCP_BLOCK = 6
    LSM_FILE_BLOCK = 7


class Action(IntEnum):
    """Security verdict / action values."""

    AUDIT = 0
    BLOCK = 1


class FilterMode(IntEnum):
    """Kernel-side PID/cgroup filtering modes."""

    ALL = 0
    ALLOWLIST = 1


class StatIndex(IntEnum):
    """Per-CPU BPF statistics array indices."""

    EXEC_EVENTS = 0
    TCP_EVENTS = 1
    FILE_EVENTS = 2
    WRITE_EVENTS = 3
    BLOCKED_EXEC = 4
    BLOCKED_TCP = 5
    BLOCKED_FILE = 6
    PERF_DROPS = 7
    FILTERED_OUT = 8
    MAX = 9


EVENT_TYPE_LABELS: dict[int, str] = {
    EventType.EXEC: "execve",
    EventType.TCP_CONNECT: "tcp_connect",
    EventType.FILE_OPEN: "file_open_write",
    EventType.VFS_WRITE: "vfs_write",
    EventType.LSM_EXEC_BLOCK: "lsm_exec_block",
    EventType.LSM_TCP_BLOCK: "lsm_tcp_block",
    EventType.LSM_FILE_BLOCK: "lsm_file_block",
}
