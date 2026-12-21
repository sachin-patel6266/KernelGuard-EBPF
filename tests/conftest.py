"""Shared test fixtures including an explicit test-only BPFBackend double."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from kernelguard.bpf.loader import CompiledBPFState
from kernelguard.constants import EventType
from kernelguard.models import SecurityEvent

REPO_ROOT = Path(__file__).resolve().parents[1]


class FakeBPFBackend:
    """Explicit test double used ONLY inside tests/ to verify controller orchestration."""

    def __init__(self, queued_events: list[SecurityEvent] | None = None) -> None:
        self.queued_events = list(queued_events or [])
        self.started = False
        self.closed = False
        self.synced_states: list[CompiledBPFState] = []
        self._on_event: Callable[[SecurityEvent], None] | None = None
        self._lsm_attached = False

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
        _ = perf_page_cnt
        self.started = True
        self._lsm_attached = attach_lsm
        self._on_event = on_event
        self.synced_states.append(state)

    def sync_state(self, state: CompiledBPFState) -> None:
        self.synced_states.append(state)

    def poll(self, timeout_ms: int) -> None:
        _ = timeout_ms
        if self._on_event is None or not self.queued_events:
            return
        event = self.queued_events.pop(0)
        self._on_event(event)

    def read_stats(self) -> dict[str, int]:
        return {
            "exec_events": 3,
            "tcp_events": 2,
            "file_events": 1,
            "write_events": 0,
            "blocked_exec": 1,
            "blocked_tcp": 0,
            "blocked_file": 0,
            "perf_drops": 0,
            "filtered_out": 4,
        }

    def close(self) -> None:
        self.closed = True
        self._lsm_attached = False


@pytest.fixture
def sample_exec_event() -> SecurityEvent:
    return SecurityEvent(
        event_type=int(EventType.EXEC),
        event_name="execve",
        action="audit",
        timestamp_ns=1000,
        wall_time_utc="datetime.now(timezone.utc).isoformat()",
        pid=1234,
        tid=1234,
        ppid=1,
        uid=1000,
        gid=1000,
        cgroup_id=42,
        comm="nc",
        path="/usr/bin/nc",
        args="nc 198.51.100.1 4444",
        source="monitor",
    )


@pytest.fixture
def sample_tcp_event() -> SecurityEvent:
    return SecurityEvent(
        event_type=int(EventType.TCP_CONNECT),
        event_name="tcp_connect",
        action="audit",
        timestamp_ns=2000,
        wall_time_utc="datetime.now(timezone.utc).isoformat()",
        pid=2345,
        tid=2345,
        ppid=1,
        uid=1000,
        gid=1000,
        cgroup_id=42,
        comm="curl",
        family=2,
        ip_version=4,
        src_addr="10.0.0.5",
        dst_addr="198.51.100.10",
        src_port=51234,
        dst_port=4444,
        source="monitor",
    )


@pytest.fixture
def sample_write_event() -> SecurityEvent:
    return SecurityEvent(
        event_type=int(EventType.FILE_OPEN),
        event_name="file_open_write",
        action="audit",
        timestamp_ns=3000,
        wall_time_utc="datetime.now(timezone.utc).isoformat()",
        pid=3456,
        tid=3456,
        ppid=1,
        uid=0,
        gid=0,
        cgroup_id=99,
        comm="vi",
        path="/etc/shadow",
        flags=1,
        source="monitor",
    )
