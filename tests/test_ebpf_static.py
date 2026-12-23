"""Static verification of KernelGuard eBPF C sources and constant parity."""

from __future__ import annotations

import re
from pathlib import Path

from kernelguard import constants

BPF_DIR = Path(__file__).resolve().parents[1] / "src" / "kernelguard" / "bpf"


def _extract_c_define(header: str, name: str) -> int:
    match = re.search(rf"^#define\s+{re.escape(name)}\s+(\d+)", header, re.MULTILINE)
    assert match is not None, f"Missing #define {name}"
    return int(match.group(1))


def test_header_constants_match_python() -> None:
    header = (BPF_DIR / "kernelguard_events.h").read_text(encoding="utf-8")
    assert _extract_c_define(header, "KG_COMM_LEN") == constants.KG_COMM_LEN
    assert _extract_c_define(header, "KG_PATH_LEN") == constants.KG_PATH_LEN
    assert _extract_c_define(header, "KG_ARG_SLOT_LEN") == constants.KG_ARG_SLOT_LEN
    assert _extract_c_define(header, "KG_MAX_ARGV") == constants.KG_MAX_ARGV
    assert _extract_c_define(header, "KG_PATH_RULE_LEN") == constants.KG_PATH_RULE_LEN
    assert _extract_c_define(header, "KG_MAX_PATH_RULES") == constants.KG_MAX_PATH_RULES
    assert _extract_c_define(header, "KG_MAX_FILTER_IDS") == constants.KG_MAX_FILTER_IDS
    assert _extract_c_define(header, "KG_MAX_BLOCK_IPS") == constants.KG_MAX_BLOCK_IPS
    assert _extract_c_define(header, "KG_MAX_BLOCK_PORTS") == constants.KG_MAX_BLOCK_PORTS
    assert _extract_c_define(header, "KG_EVENT_EXEC") == int(constants.EventType.EXEC)
    assert _extract_c_define(header, "KG_EVENT_TCP_CONNECT") == int(constants.EventType.TCP_CONNECT)
    assert _extract_c_define(header, "KG_EVENT_FILE_OPEN") == int(constants.EventType.FILE_OPEN)
    assert _extract_c_define(header, "KG_EVENT_VFS_WRITE") == int(constants.EventType.VFS_WRITE)
    assert _extract_c_define(header, "KG_STAT_MAX") == int(constants.StatIndex.MAX)


def test_monitor_program_verifier_and_hook_invariants() -> None:
    src = (BPF_DIR / "kernelguard_monitor.c").read_text(encoding="utf-8")
    assert "TRACEPOINT_PROBE(syscalls, sys_enter_execve)" in src
    assert "kprobe__tcp_v4_connect" in src
    assert "kretprobe__tcp_v4_connect" in src
    assert "kprobe__tcp_v6_connect" in src
    assert "kretprobe__tcp_v6_connect" in src
    assert "TRACEPOINT_PROBE(syscalls, sys_enter_openat)" in src
    assert "kprobe__vfs_write" in src
    assert "BPF_PERCPU_ARRAY(kg_event_scratch, struct kg_event, 1)" in src
    assert "bpf_get_current_cgroup_id()" in src
    assert "self_pid" in src
    # Never allocate oversized struct kg_event directly on the 512-byte BPF stack.
    assert re.search(r"struct kg_event\s+\w+\s*=", src) is None
    assert "bpf_send_signal" not in src


def test_lsm_program_verifier_and_hook_invariants() -> None:
    src = (BPF_DIR / "kernelguard_lsm.c").read_text(encoding="utf-8")
    assert "LSM_PROBE(bprm_check_security" in src
    assert "LSM_PROBE(socket_connect" in src
    assert "LSM_PROBE(file_open" in src
    assert "bpf_d_path(" in src
    assert 'BPF_F_TABLE("lpm_trie", struct kg_lpm_v4_key' in src
    assert 'BPF_F_TABLE("lpm_trie", struct kg_lpm_v6_key' in src
    assert "kg_blocked_ports" in src
    assert "kg_blocked_exec_paths" in src
    assert "kg_blocked_write_paths" in src
    assert "BPF_PERCPU_ARRAY(kg_lsm_scratch, struct kg_event, 1)" in src
    assert "return -EPERM;" in src
    assert "if (len == 0 || len >= KG_PATH_RULE_LEN)" in src
    assert "len &= (KG_PATH_RULE_LEN - 1);" not in src
    assert re.search(r"struct kg_event\s+\w+\s*=", src) is None
    assert "bpf_send_signal" not in src
