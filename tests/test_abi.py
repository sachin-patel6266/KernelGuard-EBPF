"""Exact binary ABI layout tests verifying Python ctypes structs against C header."""

from __future__ import annotations

import ctypes
import json
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from kernelguard.bpf.abi import (
    KG_EVENT_SIZE,
    KG_LPM_V4_KEY_SIZE,
    KG_LPM_V6_KEY_SIZE,
    KG_PATH_RULE_SIZE,
    KG_RUNTIME_CONFIG_SIZE,
    KgEvent,
    decode_event_bytes,
)
from kernelguard.constants import AF_INET, AF_INET6, KG_ARG_SLOT_LEN, Action, EventType

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_struct_sizes() -> None:
    assert KG_RUNTIME_CONFIG_SIZE == 32
    assert KG_PATH_RULE_SIZE == 56
    assert KG_LPM_V4_KEY_SIZE == 8
    assert KG_LPM_V6_KEY_SIZE == 20
    assert KG_EVENT_SIZE == 376


def test_ctypes_field_offsets_match_header_spec() -> None:
    expected_offsets = {
        "timestamp_ns": 0,
        "cgroup_id": 8,
        "event_type": 16,
        "action": 20,
        "pid": 24,
        "tid": 28,
        "ppid": 32,
        "uid": 36,
        "gid": 40,
        "retval": 44,
        "family": 48,
        "flags": 52,
        "src_port": 56,
        "dst_port": 58,
        "ip_version": 60,
        "src_addr": 64,
        "dst_addr": 80,
        "byte_count": 96,
        "comm": 104,
        "path": 120,
        "args": 280,
    }
    for field_name, expected in expected_offsets.items():
        actual = getattr(KgEvent, field_name).offset
        assert actual == expected, f"{field_name}: got {actual}, expected {expected}"


@pytest.mark.skipif(shutil.which("gcc") is None, reason="gcc not installed")
def test_c_header_abi_matches_python_ctypes(tmp_path: Path) -> None:
    exe = tmp_path / "abi_layout_check"
    src = REPO_ROOT / "tests" / "abi_layout_check.c"
    inc = REPO_ROOT / "src" / "kernelguard" / "bpf"
    try:
        subprocess.run(
            [
                "gcc",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-std=c11",
                "-DKG_USERSPACE",
                f"-I{inc}",
                str(src),
                "-o",
                str(exe),
            ],
            check=True,
        )
    except OSError as exc:
        pytest.skip(f"Local gcc binary cannot execute in this environment: {exc}")
    out = subprocess.check_output([str(exe)], text=True)
    c_layout = json.loads(out)

    assert c_layout["kg_runtime_config"] == KG_RUNTIME_CONFIG_SIZE
    assert c_layout["kg_path_rule"] == KG_PATH_RULE_SIZE
    assert c_layout["kg_lpm_v4_key"] == KG_LPM_V4_KEY_SIZE
    assert c_layout["kg_lpm_v6_key"] == KG_LPM_V6_KEY_SIZE
    assert c_layout["kg_event"] == KG_EVENT_SIZE

    for field_name, c_offset in c_layout["offsets"].items():
        py_offset = getattr(KgEvent, field_name).offset
        assert py_offset == c_offset, (
            f"offset mismatch for {field_name}: C={c_offset}, Py={py_offset}"
        )


def test_decode_exec_event_with_argv_slots() -> None:
    evt = KgEvent()
    evt.timestamp_ns = 99999
    evt.cgroup_id = 777
    evt.event_type = int(EventType.EXEC)
    evt.action = int(Action.BLOCK)
    evt.pid = 400
    evt.tid = 401
    evt.ppid = 1
    evt.uid = 1000
    evt.gid = 1000
    evt.retval = -1
    evt.comm = b"curl"
    evt.path = b"/usr/bin/curl"

    slots = [b"curl", b"-s", b"https://example.com"]
    raw_args = bytearray(KG_ARG_SLOT_LEN * 4)
    for i, item in enumerate(slots):
        raw_args[i * KG_ARG_SLOT_LEN : i * KG_ARG_SLOT_LEN + len(item)] = item
    ctypes.memmove(ctypes.addressof(evt) + KgEvent.args.offset, bytes(raw_args), len(raw_args))

    buf = ctypes.string_at(ctypes.addressof(evt), ctypes.sizeof(evt))
    decoded = decode_event_bytes(buf, source="lsm")
    assert decoded.event_name == "execve"
    assert decoded.action == "block"
    assert decoded.retval == -1
    assert decoded.path == "/usr/bin/curl"
    assert decoded.args == "curl -s https://example.com"
    assert decoded.source == "lsm"


def test_decode_tcp_ipv4_and_ipv6_events() -> None:
    evt4 = KgEvent(
        event_type=int(EventType.TCP_CONNECT), family=AF_INET, ip_version=4, dst_port=443
    )
    addr4 = socket.inet_pton(socket.AF_INET, "203.0.113.7")
    for i in range(4):
        evt4.dst_addr[i] = addr4[i]
    dec4 = decode_event_bytes(ctypes.string_at(ctypes.addressof(evt4), ctypes.sizeof(evt4)))
    assert dec4.dst_addr == "203.0.113.7"
    assert dec4.dst_port == 443

    evt6 = KgEvent(
        event_type=int(EventType.TCP_CONNECT), family=AF_INET6, ip_version=6, dst_port=8443
    )
    addr6 = socket.inet_pton(socket.AF_INET6, "2001:db8::42")
    for i in range(16):
        evt6.dst_addr[i] = addr6[i]
    dec6 = decode_event_bytes(ctypes.string_at(ctypes.addressof(evt6), ctypes.sizeof(evt6)))
    assert dec6.dst_addr == "2001:db8::42"
    assert dec6.dst_port == 8443


def test_decode_rejects_short_buffer() -> None:
    with pytest.raises(ValueError, match="too short"):
        decode_event_bytes(b"\x00" * 10)
