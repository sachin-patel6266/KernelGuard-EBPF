"""Secure command-line interface for KernelGuard."""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from kernelguard import __version__
from kernelguard.capabilities import probe_capabilities
from kernelguard.config import KernelGuardConfig, load_config
from kernelguard.controller import RuntimeController
from kernelguard.exceptions import KernelGuardError
from kernelguard.logging_setup import configure_logging
from kernelguard.policy.engine import SecurityPolicy
from kernelguard.policy.sync import compile_policy_for_bpf
from kernelguard.storage.audit_db import AuditDatabase


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kernelguard",
        description="KernelGuard: eBPF-Powered Runtime Security Sandbox for Linux",
    )
    parser.add_argument("--version", action="version", version=f"kernelguard {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Probe Linux kernel, BTF, BPF LSM, cgroup v2, and BCC")
    p_check.add_argument("--json", action="store_true", help="Emit JSON output")

    p_init = sub.add_parser("init-config", help="Write a secure default configuration JSON file")
    p_init.add_argument("--output", required=True, help="Destination JSON file path")
    p_init.add_argument("--force", action="store_true", help="Overwrite if destination exists")

    p_val = sub.add_parser("validate-policy", help="Validate a JSON security policy file")
    p_val.add_argument("policy_path", help="Path to policy JSON file")
    p_val.add_argument(
        "--show-bpf-map",
        action="store_true",
        help="Show kernel BPF LSM map compilation summary and warnings",
    )
    p_val.add_argument(
        "--mode",
        choices=("monitor", "enforce"),
        default="enforce",
        help="Mode used when previewing BPF map compilation",
    )
    p_val.add_argument("--json", action="store_true", help="Emit JSON output")

    p_run = sub.add_parser("run", help="Start live eBPF monitoring/enforcement sandbox")
    p_run.add_argument("--config", help="Optional JSON config file path")
    p_run.add_argument("--policy", help="Override policy JSON path")
    p_run.add_argument("--mode", choices=("monitor", "enforce"), help="Override runtime mode")
    p_run.add_argument("--db", help="Override SQLite audit DB path")
    p_run.add_argument("--alert-file", help="Override JSONL alert output file path")
    p_run.add_argument("--pid", type=int, action="append", help="Filter to specific PID(s)")
    p_run.add_argument("--cgroup", action="append", help="Filter to specific cgroup v2 path(s)")
    p_run.add_argument("--duration", type=float, help="Optional run duration in seconds")
    p_run.add_argument("--log-level", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    p_run.add_argument("--log-format", choices=("json", "text"))

    p_events = sub.add_parser("events", help="Query recorded security events from SQLite")
    p_events.add_argument("--db", required=True, help="Path to KernelGuard SQLite DB")
    p_events.add_argument("--limit", type=int, default=50)
    p_events.add_argument("--event-name")
    p_events.add_argument("--action", choices=("audit", "block"))
    p_events.add_argument("--verdict", choices=("allow", "audit", "alert", "block"))
    p_events.add_argument("--severity", choices=("info", "low", "medium", "high", "critical"))
    p_events.add_argument("--pid", type=int)
    p_events.add_argument("--cgroup-id", type=int)
    p_events.add_argument("--json", action="store_true")

    p_alerts = sub.add_parser("alerts", help="Query recorded real-time alerts from SQLite")
    p_alerts.add_argument("--db", required=True, help="Path to KernelGuard SQLite DB")
    p_alerts.add_argument("--limit", type=int, default=50)
    p_alerts.add_argument("--severity", choices=("info", "low", "medium", "high", "critical"))
    p_alerts.add_argument("--json", action="store_true")

    p_stats = sub.add_parser("stats", help="Show aggregated statistics from SQLite audit DB")
    p_stats.add_argument("--db", required=True, help="Path to KernelGuard SQLite DB")
    p_stats.add_argument("--json", action="store_true")

    p_exp = sub.add_parser("export", help="Export audit events to JSON or CSV")
    p_exp.add_argument("--db", required=True, help="Path to KernelGuard SQLite DB")
    p_exp.add_argument("--format", choices=("json", "csv"), required=True)
    p_exp.add_argument("--output", required=True, help="Output file path")

    p_prune = sub.add_parser("prune", help="Prune old audit records from SQLite DB")
    p_prune.add_argument("--db", required=True, help="Path to KernelGuard SQLite DB")
    p_prune.add_argument("--days", type=int, default=30)

    p_bench = sub.add_parser(
        "benchmark-userspace",
        help="Run userspace ABI decode, policy engine, and SQLite throughput benchmarks",
    )
    p_bench.add_argument("--iterations", type=int, default=2000)
    p_bench.add_argument("--json", action="store_true")

    return parser


def _print_json(data: Any) -> None:
    sys.stdout.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def _cmd_check(args: argparse.Namespace) -> int:
    caps = probe_capabilities()
    if args.json:
        _print_json(caps.to_dict())
    else:
        print(f"Platform:               {caps.platform} ({caps.architecture})")
        print(f"Linux kernel:           {caps.kernel_release} (parsed={caps.kernel_version})")
        print(
            f"Root / CAP_BPF/PERFMON: root={caps.is_root} bpf={caps.has_cap_bpf} "
            f"perfmon={caps.has_cap_perfmon} sys_admin={caps.has_cap_sys_admin}"
        )
        print(f"BTF available:          {caps.has_btf}")
        lsms = ",".join(caps.active_lsms) or "none"
        print(f"BPF LSM enabled:        {caps.bpf_lsm_enabled} (active={lsms})")
        print(f"cgroup v2 mounted:      {caps.cgroup_v2_mounted}")
        print(f"BCC available:          {caps.bcc_available} {caps.bcc_version}".rstrip())
        print(f"Clang available:        {caps.clang_available}")
        print(f"Kernel headers:         {caps.kernel_headers_available}")
        print(f"Can monitor (eBPF):     {caps.can_monitor}")
        print(f"Can enforce (BPF LSM):  {caps.can_enforce_lsm}")
        if caps.issues:
            print("Issues:")
            for issue in caps.issues:
                print(f"  - {issue}")
    return 0 if caps.can_monitor else 2


def _cmd_init_config(args: argparse.Namespace) -> int:
    out = Path(args.output)
    if out.exists() and not args.force:
        print(
            f"Refusing to overwrite existing file {out}; pass --force to replace.",
            file=sys.stderr,
        )
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    cfg = KernelGuardConfig()
    out.write_text(json.dumps(cfg.to_dict(), indent=2) + "\n", encoding="utf-8")
    print(f"Wrote default secure config to {out}")
    return 0


def _cmd_validate_policy(args: argparse.Namespace) -> int:
    policy = SecurityPolicy.from_file(args.policy_path)
    result: dict[str, Any] = {
        "valid": True,
        "name": policy.name,
        "schema_version": policy.schema_version,
        "default_action": policy.default_action,
        "enforcement_mode": policy.enforcement_mode,
        "rule_count": len(policy.rules),
        "enabled_rule_count": sum(1 for r in policy.rules if r.enabled),
    }
    if args.show_bpf_map:
        cfg = KernelGuardConfig(mode=args.mode, policy_path=Path(args.policy_path))
        report = compile_policy_for_bpf(policy, cfg, resolve_cgroups=False)
        result["bpf_map_preview"] = {
            "enforce_mode": report.compiled_state.enforce_mode,
            "filter_mode": report.compiled_state.filter_mode.name.lower(),
            "kernel_exec_rules": report.kernel_exec_rules,
            "kernel_write_rules": report.kernel_write_rules,
            "kernel_ipv4_cidrs": report.kernel_ipv4_cidrs,
            "kernel_ipv6_cidrs": report.kernel_ipv6_cidrs,
            "kernel_ports": report.kernel_ports,
            "warnings": list(report.warnings),
        }

    if args.json:
        _print_json(result)
    else:
        print(f"Policy VALID: {policy.name} (schema {policy.schema_version})")
        print(
            f"  default_action={policy.default_action} "
            f"enforcement_mode={policy.enforcement_mode}"
        )
        print(f"  rules={result['rule_count']} (enabled={result['enabled_rule_count']})")
        if "bpf_map_preview" in result:
            bp = result["bpf_map_preview"]
            print(
                f"  BPF LSM map preview: exec={bp['kernel_exec_rules']} "
                f"write={bp['kernel_write_rules']} ipv4={bp['kernel_ipv4_cidrs']} "
                f"ipv6={bp['kernel_ipv6_cidrs']} ports={bp['kernel_ports']} "
                f"enforce={bp['enforce_mode']}"
            )
            for warn in bp["warnings"]:
                print(f"  WARNING: {warn}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config) if args.config else load_config(None)
    updates: dict[str, Any] = {}
    if args.policy:
        updates["policy_path"] = Path(args.policy)
    if args.mode:
        updates["mode"] = args.mode
    if args.db:
        updates["audit_db_path"] = Path(args.db)
    if args.alert_file:
        updates["alert_jsonl_path"] = Path(args.alert_file)
    if args.pid:
        updates["filter_pids"] = tuple(dict.fromkeys((*cfg.filter_pids, *args.pid)))
    if args.cgroup:
        updates["filter_cgroup_paths"] = tuple(
            dict.fromkeys((*cfg.filter_cgroup_paths, *args.cgroup))
        )
    if args.log_level:
        updates["log_level"] = args.log_level
    if args.log_format:
        updates["log_format"] = args.log_format

    if updates:
        cfg = dataclasses.replace(cfg, **updates)
        cfg.validate()

    configure_logging(level=cfg.log_level, log_format=cfg.log_format, log_file=cfg.log_file)
    controller = RuntimeController(cfg)
    stats = controller.run(duration_seconds=args.duration)
    _print_json(stats.to_dict())
    return 0


def _cmd_events(args: argparse.Namespace) -> int:
    db = AuditDatabase(args.db)
    try:
        rows = db.query_events(
            limit=args.limit,
            event_name=args.event_name,
            action=args.action,
            verdict=args.verdict,
            pid=args.pid,
            cgroup_id=args.cgroup_id,
            severity=args.severity,
        )
    finally:
        db.close()

    if args.json:
        _print_json(rows)
    else:
        for row in rows:
            target = row["path"] or (
                f"{row['dst_addr']}:{row['dst_port']}" if row["dst_addr"] else ""
            )
            print(
                f"{row['wall_time_utc']} [{row['verdict'].upper()}/{row['severity']}] "
                f"{row['event_name']} pid={row['pid']} comm={row['comm']} target={target}"
            )
        if not rows:
            print("No matching events.")
    return 0


def _cmd_alerts(args: argparse.Namespace) -> int:
    db = AuditDatabase(args.db)
    try:
        rows = db.query_alerts(limit=args.limit, severity=args.severity)
    finally:
        db.close()

    if args.json:
        _print_json(rows)
    else:
        for row in rows:
            print(
                f"{row['wall_time_utc']} [{row['severity'].upper()}] rule={row['rule_id']} "
                f"action={row['action']} pid={row['pid']} comm={row['comm']} "
                f"target={row['target']} kernel={bool(row['enforced_in_kernel'])}"
            )
        if not rows:
            print("No matching alerts.")
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    db = AuditDatabase(args.db)
    try:
        summary = db.summary_stats()
    finally:
        db.close()
    if args.json:
        _print_json(summary)
    else:
        print(f"Total events:   {summary['total_events']}")
        print(f"Blocked events: {summary['blocked_events']}")
        print(f"Total alerts:   {summary['total_alerts']}")
        print(f"By event type:  {summary['events_by_type']}")
        print(f"By verdict:     {summary['events_by_verdict']}")
        print(f"By severity:    {summary['alerts_by_severity']}")
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    db = AuditDatabase(args.db)
    try:
        count = db.export_events(args.output, fmt=args.format)
    finally:
        db.close()
    print(f"Exported {count} event(s) to {args.output} ({args.format})")
    return 0


def _cmd_prune(args: argparse.Namespace) -> int:
    db = AuditDatabase(args.db)
    try:
        ev_del, al_del = db.prune_older_than(args.days)
    finally:
        db.close()
    print(f"Pruned {ev_del} event(s) and {al_del} alert(s) older than {args.days} day(s)")
    return 0


def _cmd_benchmark_userspace(args: argparse.Namespace) -> int:
    import importlib.util

    bench_path = Path(__file__).resolve().parents[2] / "benchmarks" / "bench_pipeline.py"
    if not bench_path.is_file():
        print(f"Benchmark script not found at {bench_path}", file=sys.stderr)
        return 1
    spec = importlib.util.spec_from_file_location("kernelguard_bench_pipeline", bench_path)
    if spec is None or spec.loader is None:
        return 1
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    results = module.run_benchmarks(iterations=max(100, args.iterations))
    if args.json:
        _print_json(results)
    else:
        for name, metrics in results.items():
            print(f"{name}: {metrics}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        dispatch = {
            "check": _cmd_check,
            "init-config": _cmd_init_config,
            "validate-policy": _cmd_validate_policy,
            "run": _cmd_run,
            "events": _cmd_events,
            "alerts": _cmd_alerts,
            "stats": _cmd_stats,
            "export": _cmd_export,
            "prune": _cmd_prune,
            "benchmark-userspace": _cmd_benchmark_userspace,
        }
        return dispatch[args.command](args)
    except KernelGuardError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
