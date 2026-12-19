"""ctypes ABI definitions matching src/kernelguard/bpf/kernelguard_events.h 1:1."""

from __future__ import annotations

import ctypes
import socket
from datetime import datetime, timezone

from kernelguard.constants import (
    AF_INET,
    AF_INET6,
    EVENT_TYPE_LABELS,
    KG_ARG_SLOT_LEN,
    KG_ARGS_LEN,
    KG_COMM_LEN,
    KG_MAX_ARGV,
    KG_PATH_LEN,
    KG_PATH_RULE_LEN,
    Action,
)
from kernelguard.models import SecurityEvent


class KgRuntimeConfig(ctypes.Structure):
    """Exact mirror of `struct kg_runtime_config` (32 bytes)."""

    _fields_ = [
        ("filter_mode", ctypes.c_uint32),
        ("self_pid", ctypes.c_uint32),
        ("enforce_mode", ctypes.c_uint32),
        ("fail_closed", ctypes.c_uint32),
        ("monitor_exec", ctypes.c_uint32),
        ("monitor_tcp", ctypes.c_uint32),
        ("monitor_write", ctypes.c_uint32),
        ("sample_write_mask", ctypes.c_uint32),
    ]


class KgPathRule(ctypes.Structure):
    """Exact mirror of `struct kg_path_rule` (56 bytes)."""

    _fields_ = [
        ("len", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("prefix", ctypes.c_char * KG_PATH_RULE_LEN),
    ]


class KgLpmV4Key(ctypes.Structure):
    """Exact mirror of `struct kg_lpm_v4_key` (8 bytes)."""

    _fields_ = [
        ("prefixlen", ctypes.c_uint32),
        ("data", ctypes.c_uint8 * 4),
    ]


class KgLpmV6Key(ctypes.Structure):
    """Exact mirror of `struct kg_lpm_v6_key` (20 bytes)."""

    _fields_ = [
        ("prefixlen", ctypes.c_uint32),
        ("data", ctypes.c_uint8 * 16),
    ]


class KgEvent(ctypes.Structure):
    """Exact mirror of `struct kg_event` (376 bytes)."""

    _fields_ = [
        ("timestamp_ns", ctypes.c_uint64),
        ("cgroup_id", ctypes.c_uint64),
        ("event_type", ctypes.c_uint32),
        ("action", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("tid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("retval", ctypes.c_int32),
        ("family", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("src_port", ctypes.c_uint16),
        ("dst_port", ctypes.c_uint16),
        ("ip_version", ctypes.c_uint32),
        ("src_addr", ctypes.c_uint8 * 16),
        ("dst_addr", ctypes.c_uint8 * 16),
        ("byte_count", ctypes.c_uint64),
        ("comm", ctypes.c_char * KG_COMM_LEN),
        ("path", ctypes.c_char * KG_PATH_LEN),
        ("args", ctypes.c_char * KG_ARGS_LEN),
    ]


KG_EVENT_SIZE = ctypes.sizeof(KgEvent)
KG_RUNTIME_CONFIG_SIZE = ctypes.sizeof(KgRuntimeConfig)
KG_PATH_RULE_SIZE = ctypes.sizeof(KgPathRule)
KG_LPM_V4_KEY_SIZE = ctypes.sizeof(KgLpmV4Key)
KG_LPM_V6_KEY_SIZE = ctypes.sizeof(KgLpmV6Key)


def _decode_cstr(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    if nul != -1:
        raw = raw[:nul]
    return raw.decode("utf-8", errors="replace")


def _decode_argv_slots(raw: bytes) -> str:
    """Join fixed-width NUL-terminated argv slots populated by sys_enter_execve."""
    parts: list[str] = []
    for i in range(KG_MAX_ARGV):
        start = i * KG_ARG_SLOT_LEN
        slot = raw[start : start + KG_ARG_SLOT_LEN]
        text = _decode_cstr(slot)
        if text:
            parts.append(text)
    return " ".join(parts)


def _decode_ip(raw_addr: ctypes.Array[ctypes.c_uint8], ip_version: int) -> str:
    data = bytes(raw_addr)
    if ip_version == 4:
        return socket.inet_ntop(socket.AF_INET, data[:4])
    if ip_version == 6:
        return socket.inet_ntop(socket.AF_INET6, data[:16])
    return ""


def decode_event(raw: KgEvent, *, source: str = "monitor") -> SecurityEvent:
    """Convert a ctypes KgEvent struct into an immutable SecurityEvent model."""
    ev_type = int(raw.event_type)
    ev_name = EVENT_TYPE_LABELS.get(ev_type, f"unknown_{ev_type}")
    action_label = "block" if int(raw.action) == Action.BLOCK else "audit"
    wall_time = datetime.now(tz=timezone.utc).isoformat()
    ip_ver = int(raw.ip_version)
    if ip_ver == 0:
        if int(raw.family) == AF_INET:
            ip_ver = 4
        elif int(raw.family) == AF_INET6:
            ip_ver = 6

    base_addr = ctypes.addressof(raw)
    comm_bytes = ctypes.string_at(base_addr + KgEvent.comm.offset, KG_COMM_LEN)
    path_bytes = ctypes.string_at(base_addr + KgEvent.path.offset, KG_PATH_LEN)
    args_bytes = ctypes.string_at(base_addr + KgEvent.args.offset, KG_ARGS_LEN)

    return SecurityEvent(
        event_type=ev_type,
        event_name=ev_name,
        action=action_label,
        timestamp_ns=int(raw.timestamp_ns),
        wall_time_utc=wall_time,
        pid=int(raw.pid),
        tid=int(raw.tid),
        ppid=int(raw.ppid),
        uid=int(raw.uid),
        gid=int(raw.gid),
        cgroup_id=int(raw.cgroup_id),
        comm=_decode_cstr(comm_bytes),
        path=_decode_cstr(path_bytes),
        args=_decode_argv_slots(args_bytes),
        retval=int(raw.retval),
        family=int(raw.family),
        ip_version=ip_ver,
        src_addr=_decode_ip(raw.src_addr, ip_ver),
        dst_addr=_decode_ip(raw.dst_addr, ip_ver),
        src_port=int(raw.src_port),
        dst_port=int(raw.dst_port),
        byte_count=int(raw.byte_count),
        flags=int(raw.flags),
        source=source,
    )


def decode_event_bytes(buffer: bytes, *, source: str = "monitor") -> SecurityEvent:
    """Decode raw perf buffer bytes directly into a SecurityEvent."""
    if len(buffer) < KG_EVENT_SIZE:
        raise ValueError(f"Event buffer too short: got {len(buffer)}, expected >= {KG_EVENT_SIZE}")
    evt = KgEvent.from_buffer_copy(buffer[:KG_EVENT_SIZE])
    return decode_event(evt, source=source)
