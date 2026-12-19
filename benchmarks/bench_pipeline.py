"""Micro-benchmarks for KernelGuard's userspace event pipeline.

Measures real wall-clock throughput and p50/p95/p99 latency for:
  1. ABI event decoding (raw 376-byte packed buffer -> SecurityEvent)
  2. SecurityPolicy rule evaluation (execve, TCP CIDR, file write)
  3. SQLite WAL batch insertion (AuditDatabase)
  4. End-to-end AlertDispatcher throughput with dedup disabled
"""

from __future__ import annotations

import argparse
import ctypes
import json
import socket
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

from kernelguard.alerting.dispatcher import AlertDispatcher
from kernelguard.bpf.abi import KgEvent, decode_event_bytes
from kernelguard.constants import AF_INET, KG_EVT_FLAG_WRITE_INTENT, Action, EventType
from kernelguard.policy.engine import PolicyEngine, SecurityPolicy
from kernelguard.storage.audit_db import AuditDatabase


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, int(len(sorted_values) * pct))
    return sorted_values[idx]


def _make_sample_bytes() -> bytes:
    evt = KgEvent()
    evt.timestamp_ns = 1_234_567_890
    evt.cgroup_id = 4096
    evt.event_type = int(EventType.TCP_CONNECT)
    evt.action = int(Action.AUDIT)
    evt.pid = 4242
    evt.tid = 4242
    evt.ppid = 1
    evt.uid = 1000
    evt.gid = 1000
    evt.family = AF_INET
    evt.ip_version = 4
    evt.dst_port = 4444
    evt.src_port = 51234
    evt.flags = KG_EVT_FLAG_WRITE_INTENT
    dst = socket.inet_pton(socket.AF_INET, "198.51.100.42")
    for i in range(4):
        evt.dst_addr[i] = dst[i]
    evt.comm = b"curl"
    evt.path = b"/usr/bin/curl"
    return ctypes.string_at(ctypes.addressof(evt), ctypes.sizeof(evt))


def _sample_policy() -> SecurityPolicy:
    return SecurityPolicy.from_dict(
        {
            "schema_version": "1.0",
            "name": "bench-policy",
            "default_action": "audit",
            "enforcement_mode": "enforce",
            "rules": [
                {
                    "id": "b1",
                    "event": "execve",
                    "action": "block",
                    "severity": "critical",
                    "priority": 900,
                    "match": {"path_exact": ["/usr/bin/nc", "/bin/nc", "/usr/bin/socat"]},
                },
                {
                    "id": "b2",
                    "event": "file_write",
                    "action": "block",
                    "severity": "critical",
                    "priority": 850,
                    "match": {"path_prefixes": ["/etc/ssh", "/etc/cron.d"]},
                },
                {
                    "id": "b3",
                    "event": "tcp_connect",
                    "action": "block",
                    "severity": "high",
                    "priority": 800,
                    "match": {
                        "dst_cidrs": ["10.0.0.0/8", "198.51.100.0/24"],
                        "dst_ports": [4444, 5555, 1337],
                    },
                },
            ],
        }
    )


def run_benchmarks(*, iterations: int = 2000) -> dict[str, dict[str, Any]]:
    raw = _make_sample_bytes()
    decode_latencies_us: list[float] = []
    t0 = time.perf_counter()
    for _ in range(iterations):
        s = time.perf_counter_ns()
        ev = decode_event_bytes(raw, source="monitor")
        decode_latencies_us.append((time.perf_counter_ns() - s) / 1000.0)
    decode_total = time.perf_counter() - t0
    decode_latencies_us.sort()

    engine = PolicyEngine(_sample_policy())
    eval_latencies_us: list[float] = []
    t1 = time.perf_counter()
    for _ in range(iterations):
        s = time.perf_counter_ns()
        dec = engine.evaluate(ev)
        eval_latencies_us.append((time.perf_counter_ns() - s) / 1000.0)
    eval_total = time.perf_counter() - t1
    eval_latencies_us.sort()

    with tempfile.TemporaryDirectory(prefix="kg-bench-") as tmpdir:
        db = AuditDatabase(Path(tmpdir) / "bench.db")
        try:
            batch = [(ev, dec)] * 64
            t2 = time.perf_counter()
            inserted = 0
            while inserted < iterations:
                chunk = batch[: min(64, iterations - inserted)]
                inserted += db.record_events_batch(chunk)
            db_total = time.perf_counter() - t2
        finally:
            db.close()

        alert_file = Path(tmpdir) / "alerts.jsonl"
        dispatcher = AlertDispatcher(
            jsonl_path=alert_file,
            rate_limit_per_min=100_000,
            dedup_window_seconds=0.0,
            emit_to_stderr=False,
        )
        t3 = time.perf_counter()
        for _ in range(min(iterations, 1000)):
            dispatcher.dispatch(ev, dec)
        alert_total = time.perf_counter() - t3
        alert_count = min(iterations, 1000)

    return {
        "abi_decode": {
            "iterations": iterations,
            "throughput_eps": round(iterations / decode_total, 1),
            "mean_us": round(statistics.mean(decode_latencies_us), 3),
            "p50_us": round(_percentile(decode_latencies_us, 0.50), 3),
            "p95_us": round(_percentile(decode_latencies_us, 0.95), 3),
            "p99_us": round(_percentile(decode_latencies_us, 0.99), 3),
        },
        "policy_eval": {
            "iterations": iterations,
            "throughput_eps": round(iterations / eval_total, 1),
            "mean_us": round(statistics.mean(eval_latencies_us), 3),
            "p50_us": round(_percentile(eval_latencies_us, 0.50), 3),
            "p95_us": round(_percentile(eval_latencies_us, 0.95), 3),
            "p99_us": round(_percentile(eval_latencies_us, 0.99), 3),
        },
        "sqlite_batch_64": {
            "iterations": iterations,
            "throughput_eps": round(iterations / db_total, 1),
            "total_ms": round(db_total * 1000.0, 2),
        },
        "alert_dispatch_jsonl": {
            "iterations": alert_count,
            "throughput_eps": round(alert_count / alert_total, 1),
            "total_ms": round(alert_total * 1000.0, 2),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark KernelGuard userspace pipeline")
    parser.add_argument("--iterations", type=int, default=2000)
    args = parser.parse_args()
    print(json.dumps(run_benchmarks(iterations=max(100, args.iterations)), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
