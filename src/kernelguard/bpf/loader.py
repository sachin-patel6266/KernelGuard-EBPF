"""Real BCC eBPF loader, map synchronizer, and graceful lifecycle manager."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import os
import platform
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from kernelguard.bpf.abi import (
    KgLpmV4Key,
    KgLpmV6Key,
    KgPathRule,
    KgRuntimeConfig,
    decode_event_bytes,
)
from kernelguard.capabilities import probe_capabilities
from kernelguard.constants import (
    KG_MAX_PATH_RULES,
    KG_PATH_RULE_LEN,
    FilterMode,
    StatIndex,
)
from kernelguard.exceptions import (
    BPFRuntimeError,
    BPFUnavailableError,
    InsufficientPrivilegeError,
    UnsupportedPlatformError,
)
from kernelguard.models import SecurityEvent

logger = logging.getLogger("kernelguard.bpf")

BPF_SOURCE_DIR = Path(__file__).resolve().parent
MONITOR_SOURCE_PATH = BPF_SOURCE_DIR / "kernelguard_monitor.c"
LSM_SOURCE_PATH = BPF_SOURCE_DIR / "kernelguard_lsm.c"


@dataclass(frozen=True, slots=True)
class CompiledBPFState:
    """Kernel BPF map state compiled from config + policy."""

    filter_mode: FilterMode = FilterMode.ALL
    enforce_mode: bool = False
    fail_closed: bool = False
    monitor_exec: bool = True
    monitor_tcp: bool = True
    monitor_write: bool = True
    sample_write_mask: int = 0xFFFFFFFF
    self_pid: int = 0
    filter_pids: frozenset[int] = field(default_factory=frozenset)
    excluded_pids: frozenset[int] = field(default_factory=frozenset)
    filter_cgroups: frozenset[int] = field(default_factory=frozenset)
    blocked_exec_rules: tuple[tuple[bytes, int], ...] = ()
    blocked_write_rules: tuple[tuple[bytes, int], ...] = ()
    blocked_ipv4_cidrs: tuple[tuple[int, bytes], ...] = ()
    blocked_ipv6_cidrs: tuple[tuple[int, bytes], ...] = ()
    blocked_ports: frozenset[int] = field(default_factory=frozenset)


class BPFBackend(Protocol):
    """Protocol separating the controller from the concrete Linux BCC backend."""

    @property
    def lsm_attached(self) -> bool:
        """Return True if BPF LSM active enforcement hooks are attached."""
        ...

    def start(
        self,
        *,
        state: CompiledBPFState,
        perf_page_cnt: int,
        on_event: Callable[[SecurityEvent], None],
        attach_lsm: bool,
    ) -> None:
        """Compile, load, sync maps, and attach eBPF programs."""
        ...

    def sync_state(self, state: CompiledBPFState) -> None:
        """Push updated filter and enforcement rules into kernel BPF maps."""
        ...

    def poll(self, timeout_ms: int) -> None:
        """Poll perf ring buffers for up to `timeout_ms` milliseconds."""
        ...

    def read_stats(self) -> dict[str, int]:
        """Read aggregated per-CPU statistics counters from BPF maps."""
        ...

    def close(self) -> None:
        """Detach probes, release perf buffers, and close BPF file descriptors."""
        ...


def _build_runtime_config(state: CompiledBPFState, *, enforce_flag: bool) -> KgRuntimeConfig:
    return KgRuntimeConfig(
        filter_mode=int(state.filter_mode),
        self_pid=int(state.self_pid or os.getpid()),
        enforce_mode=1 if enforce_flag else 0,
        fail_closed=1 if state.fail_closed else 0,
        monitor_exec=1 if state.monitor_exec else 0,
        monitor_tcp=1 if state.monitor_tcp else 0,
        monitor_write=1 if state.monitor_write else 0,
        sample_write_mask=int(state.sample_write_mask),
    )


def _sync_id_hash_map(bpf_map: Any, desired: frozenset[int], key_type: type[Any]) -> None:
    desired_set = {int(v) for v in desired if int(v) > 0}
    existing = {int(k.value) for k in bpf_map.keys()}  # noqa: SIM118 - BCC BPF table API
    for old_key in existing - desired_set:
        with contextlib.suppress(KeyError):
            del bpf_map[key_type(old_key)]
    val = ctypes.c_uint32(1)
    for new_key in desired_set - existing:
        bpf_map[key_type(new_key)] = val


def _sync_path_rules_array(bpf_map: Any, rules: tuple[tuple[bytes, int], ...]) -> None:
    for idx in range(KG_MAX_PATH_RULES):
        key = ctypes.c_uint32(idx)
        if idx < len(rules):
            prefix_bytes, flags = rules[idx]
            clipped = prefix_bytes[: KG_PATH_RULE_LEN - 1]
            entry = KgPathRule(
                len=len(clipped),
                flags=int(flags),
                prefix=clipped.ljust(KG_PATH_RULE_LEN, b"\x00"),
            )
        else:
            entry = KgPathRule(len=0, flags=0, prefix=b"\x00" * KG_PATH_RULE_LEN)
        bpf_map[key] = entry


def _sync_lpm_v4_map(bpf_map: Any, cidrs: tuple[tuple[int, bytes], ...]) -> None:
    desired: set[tuple[int, bytes]] = {(int(plen), bytes(addr[:4])) for plen, addr in cidrs}
    existing: set[tuple[int, bytes]] = set()
    for key in list(bpf_map.keys()):
        existing.add((int(key.prefixlen), bytes(key.data)))

    for plen, addr in existing - desired:
        k = KgLpmV4Key(prefixlen=plen)
        for i in range(4):
            k.data[i] = addr[i]
        with contextlib.suppress(KeyError):
            del bpf_map[k]

    val = ctypes.c_uint32(1)
    for plen, addr in desired - existing:
        k = KgLpmV4Key(prefixlen=plen)
        for i in range(4):
            k.data[i] = addr[i]
        bpf_map[k] = val


def _sync_lpm_v6_map(bpf_map: Any, cidrs: tuple[tuple[int, bytes], ...]) -> None:
    desired: set[tuple[int, bytes]] = {(int(plen), bytes(addr[:16])) for plen, addr in cidrs}
    existing: set[tuple[int, bytes]] = set()
    for key in list(bpf_map.keys()):
        existing.add((int(key.prefixlen), bytes(key.data)))

    for plen, addr in existing - desired:
        k = KgLpmV6Key(prefixlen=plen)
        for i in range(16):
            k.data[i] = addr[i]
        with contextlib.suppress(KeyError):
            del bpf_map[k]

    val = ctypes.c_uint32(1)
    for plen, addr in desired - existing:
        k = KgLpmV6Key(prefixlen=plen)
        for i in range(16):
            k.data[i] = addr[i]
        bpf_map[k] = val


def _sum_percpu_stat(bpf_map: Any, index: int) -> int:
    try:
        values = bpf_map[ctypes.c_uint32(index)]
    except KeyError:
        return 0
    if isinstance(values, int):
        return values
    return int(sum(int(v) for v in values))


class BCCBPFBackend:
    """Production Linux eBPF backend powered by BCC (`python3-bpfcc`)."""

    def __init__(self) -> None:
        self._monitor_bpf: Any | None = None
        self._lsm_bpf: Any | None = None
        self._on_event: Callable[[SecurityEvent], None] | None = None
        self._lsm_attached = False
        self._decode_errors = 0

    @property
    def lsm_attached(self) -> bool:
        return self._lsm_attached

    def start(
        self,
        *,
        state: CompiledBPFState,
        perf_page_cnt: int,
        on_event: Callable[[SecurityEvent], None],
        attach_lsm: bool,
    ) -> None:
        if platform.system() != "Linux":
            raise UnsupportedPlatformError(
                f"KernelGuard live eBPF backend requires Linux; current OS is {platform.system()}. "
                "Run `kernelguard check` for environment diagnostics."
            )

        caps = probe_capabilities()
        if not caps.bcc_available:
            raise BPFUnavailableError(
                "Python BCC (`python3-bpfcc`) is not installed or not importable."
            )
        if not caps.kernel_headers_available:
            raise BPFUnavailableError(
                f"Linux kernel headers missing for {caps.kernel_release}. "
                "Run scripts/install_ubuntu.sh."
            )
        if not (caps.has_cap_sys_admin or (caps.has_cap_bpf and caps.has_cap_perfmon)):
            raise InsufficientPrivilegeError(
                "Insufficient privileges to load eBPF programs; run with sudo or grant "
                "CAP_BPF + CAP_PERFMON (+ CAP_SYS_ADMIN for kprobes)."
            )
        if not caps.can_monitor:
            raise BPFUnavailableError(
                f"Host does not meet monitoring prerequisites: {'; '.join(caps.issues)}"
            )
        if attach_lsm and not caps.can_enforce_lsm:
            raise BPFUnavailableError(
                "Active enforcement requested, but BPF LSM is unavailable on this kernel. "
                f"Details: {'; '.join(caps.issues)}"
            )

        try:
            from bcc import BPF
        except ImportError as exc:
            raise BPFUnavailableError(f"Failed to import bcc: {exc}") from exc

        self._on_event = on_event
        cflags = [f"-I{BPF_SOURCE_DIR}", "-Wno-macro-redefined", "-O2"]

        try:
            monitor_src = MONITOR_SOURCE_PATH.read_text(encoding="utf-8")
            logger.info("Compiling and attaching eBPF monitor program via BCC")
            self._monitor_bpf = BPF(text=monitor_src, cflags=cflags)

            if attach_lsm:
                lsm_src = LSM_SOURCE_PATH.read_text(encoding="utf-8")
                logger.info("Compiling and attaching BPF LSM enforcement program via BCC")
                self._lsm_bpf = BPF(text=lsm_src, cflags=cflags)
                # BCC created the LSM object and registered its LSM_PROBE hooks.
                # This remains false if construction or hook attachment raises.
                self._lsm_attached = True

            self.sync_state(state)

            self._monitor_bpf["kg_events"].open_perf_buffer(
                self._make_perf_callback("monitor"),
                page_cnt=perf_page_cnt,
            )
            if self._lsm_bpf is not None:
                self._lsm_bpf["kg_lsm_events"].open_perf_buffer(
                    self._make_perf_callback("lsm"),
                    page_cnt=perf_page_cnt,
                )
        except Exception as exc:
            self.close()
            raise BPFRuntimeError(f"Failed to load/attach eBPF programs: {exc}") from exc

    def _make_perf_callback(self, source: str) -> Callable[[int, Any, int], None]:
        def _callback(_cpu: int, data: Any, size: int) -> None:
            if self._on_event is None:
                return
            try:
                raw_bytes = ctypes.string_at(data, size)
                event = decode_event_bytes(raw_bytes, source=source)
            except Exception:
                self._decode_errors += 1
                logger.warning(
                    "Failed to decode perf buffer event (size=%d, source=%s)", size, source
                )
                return
            self._on_event(event)

        return _callback

    def sync_state(self, state: CompiledBPFState) -> None:
        if self._monitor_bpf is None:
            raise BPFRuntimeError("Monitor BPF program is not loaded")

        self._monitor_bpf["kg_config"][ctypes.c_uint32(0)] = _build_runtime_config(
            state,
            enforce_flag=False,
        )
        _sync_id_hash_map(self._monitor_bpf["kg_filter_pids"], state.filter_pids, ctypes.c_uint32)
        excluded_with_self = state.excluded_pids | frozenset({state.self_pid or os.getpid()})
        _sync_id_hash_map(
            self._monitor_bpf["kg_excluded_pids"], excluded_with_self, ctypes.c_uint32
        )
        _sync_id_hash_map(
            self._monitor_bpf["kg_filter_cgroups"], state.filter_cgroups, ctypes.c_uint64
        )

        if self._lsm_bpf is not None:
            self._lsm_bpf["kg_lsm_config"][ctypes.c_uint32(0)] = _build_runtime_config(
                state,
                enforce_flag=state.enforce_mode,
            )
            _sync_id_hash_map(
                self._lsm_bpf["kg_lsm_filter_pids"], state.filter_pids, ctypes.c_uint32
            )
            _sync_id_hash_map(
                self._lsm_bpf["kg_lsm_excluded_pids"], excluded_with_self, ctypes.c_uint32
            )
            _sync_id_hash_map(
                self._lsm_bpf["kg_lsm_filter_cgroups"], state.filter_cgroups, ctypes.c_uint64
            )
            _sync_path_rules_array(
                self._lsm_bpf["kg_blocked_exec_paths"], state.blocked_exec_rules
            )
            _sync_path_rules_array(
                self._lsm_bpf["kg_blocked_write_paths"], state.blocked_write_rules
            )
            _sync_lpm_v4_map(self._lsm_bpf["kg_blocked_ipv4"], state.blocked_ipv4_cidrs)
            _sync_lpm_v6_map(self._lsm_bpf["kg_blocked_ipv6"], state.blocked_ipv6_cidrs)
            _sync_id_hash_map(
                self._lsm_bpf["kg_blocked_ports"], state.blocked_ports, ctypes.c_uint16
            )

    def poll(self, timeout_ms: int) -> None:
        if self._monitor_bpf is None:
            raise BPFRuntimeError("Monitor BPF program is not loaded")
        if self._lsm_bpf is not None:
            half = max(5, timeout_ms // 2)
            self._monitor_bpf.perf_buffer_poll(timeout=half)
            self._lsm_bpf.perf_buffer_poll(timeout=half)
        else:
            self._monitor_bpf.perf_buffer_poll(timeout=timeout_ms)

    def read_stats(self) -> dict[str, int]:
        stats = {
            "exec_events": 0,
            "tcp_events": 0,
            "file_events": 0,
            "write_events": 0,
            "blocked_exec": 0,
            "blocked_tcp": 0,
            "blocked_file": 0,
            "perf_drops": 0,
            "filtered_out": 0,
            "decode_errors": self._decode_errors,
        }
        if self._monitor_bpf is not None:
            mon_map = self._monitor_bpf["kg_stats"]
            stats["exec_events"] += _sum_percpu_stat(mon_map, StatIndex.EXEC_EVENTS)
            stats["tcp_events"] += _sum_percpu_stat(mon_map, StatIndex.TCP_EVENTS)
            stats["file_events"] += _sum_percpu_stat(mon_map, StatIndex.FILE_EVENTS)
            stats["write_events"] += _sum_percpu_stat(mon_map, StatIndex.WRITE_EVENTS)
            stats["perf_drops"] += _sum_percpu_stat(mon_map, StatIndex.PERF_DROPS)
            stats["filtered_out"] += _sum_percpu_stat(mon_map, StatIndex.FILTERED_OUT)
        if self._lsm_bpf is not None:
            lsm_map = self._lsm_bpf["kg_lsm_stats"]
            stats["blocked_exec"] += _sum_percpu_stat(lsm_map, StatIndex.BLOCKED_EXEC)
            stats["blocked_tcp"] += _sum_percpu_stat(lsm_map, StatIndex.BLOCKED_TCP)
            stats["blocked_file"] += _sum_percpu_stat(lsm_map, StatIndex.BLOCKED_FILE)
            stats["perf_drops"] += _sum_percpu_stat(lsm_map, StatIndex.PERF_DROPS)
        return stats

    def close(self) -> None:
        for label, bpf_obj in (("lsm", self._lsm_bpf), ("monitor", self._monitor_bpf)):
            if bpf_obj is not None:
                try:
                    bpf_obj.cleanup()
                except Exception as exc:
                    logger.warning("Error cleaning up %s BPF object: %s", label, exc)
        self._lsm_bpf = None
        self._monitor_bpf = None
        self._lsm_attached = False
        self._on_event = None
