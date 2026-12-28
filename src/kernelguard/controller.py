"""Main KernelGuard runtime controller coordinating eBPF backend, policy, DB, and alerts."""

from __future__ import annotations

import contextlib
import logging
import os
import queue
import signal
import threading
import time
from types import FrameType

from kernelguard.alerting.dispatcher import AlertDispatcher
from kernelguard.bpf.loader import BCCBPFBackend, BPFBackend
from kernelguard.config import KernelGuardConfig
from kernelguard.models import PolicyDecision, RuntimeStats, SecurityEvent
from kernelguard.policy.engine import PolicyEngine, SecurityPolicy
from kernelguard.policy.sync import SyncReport, compile_policy_for_bpf
from kernelguard.runtime_detection import ThreatFinding
from kernelguard.runtime_pipeline import RuntimeDetectionPipeline
from kernelguard.storage.audit_db import AuditDatabase

logger = logging.getLogger("kernelguard.controller")


class RuntimeController:
    """Lifecycle orchestrator for real-time eBPF monitoring and enforcement."""

    def __init__(
        self,
        config: KernelGuardConfig,
        *,
        backend: BPFBackend | None = None,
        policy: SecurityPolicy | None = None,
        audit_db: AuditDatabase | None = None,
        alert_dispatcher: AlertDispatcher | None = None,
        runtime_pipeline: RuntimeDetectionPipeline | None = None,
    ) -> None:
        config.validate()
        self._config = config
        self._backend: BPFBackend = backend if backend is not None else BCCBPFBackend()
        self._owns_db = audit_db is None
        self._audit_db = audit_db if audit_db is not None else AuditDatabase(config.audit_db_path)
        loaded_policy = (
            policy if policy is not None else SecurityPolicy.from_file(config.policy_path)
        )
        self._policy_engine = PolicyEngine(loaded_policy)
        self._alerts = (
            alert_dispatcher
            if alert_dispatcher is not None
            else AlertDispatcher(
                audit_db=self._audit_db,
                jsonl_path=config.alert_jsonl_path,
                webhook_url=config.webhook_url,
                allow_insecure_webhook=config.allow_insecure_webhook,
                webhook_timeout_seconds=config.webhook_timeout_seconds,
                rate_limit_per_min=config.alert_rate_limit_per_min,
                dedup_window_seconds=config.alert_dedup_window_seconds,
                emit_to_stderr=config.emit_alerts_to_stderr,
            )
        )

        self._runtime_pipeline = runtime_pipeline or RuntimeDetectionPipeline(
            on_finding=self._dispatch_runtime_finding
        )
        self._runtime_detection_errors = 0

        self._event_queue: queue.Queue[SecurityEvent] = queue.Queue(maxsize=config.event_queue_size)
        self._stop_event = threading.Event()
        self._reload_requested = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._started = False

        self._counter_lock = threading.Lock()
        self._queue_drops = 0
        self._processed_events = 0
        self._stored_events = 0
        self._policy_eval_errors = 0
        self._last_sync_report: SyncReport | None = None

    @property
    def last_sync_report(self) -> SyncReport | None:
        return self._last_sync_report

    @property
    def lsm_attached(self) -> bool:
        return self._backend.lsm_attached

    def _dispatch_runtime_finding(
        self,
        event: SecurityEvent,
        finding: ThreatFinding,
    ) -> None:
        """Convert a runtime finding into a standard KernelGuard alert."""
        evidence = "; ".join(finding.evidence)
        decision = PolicyDecision(
            verdict="alert",
            matched_rule_id=f"runtime:{finding.category}",
            severity=finding.severity.lower(),
            reason=f"{finding.description} Evidence: {evidence}",
            enforced_in_kernel=False,
            should_alert=True,
        )
        self._alerts.dispatch(event, decision)

    def get_runtime_detection_metrics(self) -> dict[str, int]:
        """Return runtime detection and pipeline health counters."""
        metrics = self._runtime_pipeline.get_metrics()
        with self._counter_lock:
            metrics["runtime_detection_errors"] = self._runtime_detection_errors
        return metrics

    def _enqueue_event(self, event: SecurityEvent) -> None:
        try:
            self._event_queue.put_nowait(event)
        except queue.Full:
            with self._counter_lock:
                self._queue_drops += 1

    def reload_policy(self, policy_path: str | None = None) -> SyncReport:
        """Reload JSON policy from disk and push updated enforcement rules to BPF maps."""
        target_path = policy_path or self._config.policy_path
        new_policy = SecurityPolicy.from_file(target_path)
        report = compile_policy_for_bpf(
            new_policy,
            self._config,
            self_pid=os.getpid(),
            resolve_cgroups=True,
        )
        for warning in report.warnings:
            logger.warning("Policy sync warning: %s", warning)
        self._policy_engine.reload(new_policy)
        self._backend.sync_state(report.compiled_state)
        self._last_sync_report = report
        logger.info(
            "Reloaded policy %r (exec=%d, write=%d, ipv4=%d, ipv6=%d, ports=%d, enforce=%s)",
            new_policy.name,
            report.kernel_exec_rules,
            report.kernel_write_rules,
            report.kernel_ipv4_cidrs,
            report.kernel_ipv6_cidrs,
            report.kernel_ports,
            report.compiled_state.enforce_mode,
        )
        return report

    def request_stop(self) -> None:
        """Signal the controller loop to exit gracefully."""
        self._stop_event.set()

    def _worker_loop(self) -> None:
        batch: list[tuple[SecurityEvent, PolicyDecision]] = []
        last_flush = time.monotonic()

        while not self._stop_event.is_set() or not self._event_queue.empty():
            timeout = min(0.1, self._config.db_flush_interval_seconds)
            try:
                event = self._event_queue.get(timeout=timeout)
            except queue.Empty:
                elapsed = time.monotonic() - last_flush
                if batch and elapsed >= self._config.db_flush_interval_seconds:
                    self._flush_batch(batch)
                    last_flush = time.monotonic()
                continue

            try:
                decision = self._policy_engine.evaluate(event)
            except Exception as exc:
                with self._counter_lock:
                    self._policy_eval_errors += 1
                logger.exception("Policy evaluation error: %s", exc)
                decision = PolicyDecision(
                    verdict="alert" if self._config.fail_closed else "audit",
                    matched_rule_id="policy-error",
                    severity="high",
                    reason="Internal policy evaluation failure",
                    enforced_in_kernel=False,
                    should_alert=True,
                )

            with self._counter_lock:
                self._processed_events += 1

            batch.append((event, decision))
            self._alerts.dispatch(event, decision)
            try:
                self._runtime_pipeline.process_event(event)
            except Exception:
                with self._counter_lock:
                    self._runtime_detection_errors += 1
                logger.exception("Runtime threat detection failed")

            now = time.monotonic()
            if (
                len(batch) >= self._config.db_batch_size
                or (now - last_flush) >= self._config.db_flush_interval_seconds
            ):
                self._flush_batch(batch)
                last_flush = now

        if batch:
            self._flush_batch(batch)

    def _flush_batch(self, batch: list[tuple[SecurityEvent, PolicyDecision]]) -> None:
        if not batch:
            return
        try:
            inserted = self._audit_db.record_events_batch(batch)
            with self._counter_lock:
                self._stored_events += inserted
        except Exception as exc:
            logger.exception("Failed flushing %d audit events to SQLite: %s", len(batch), exc)
        finally:
            batch.clear()

    def get_stats(self) -> RuntimeStats:
        """Return combined kernel + userspace runtime statistics."""
        kernel_stats: dict[str, int] = {}
        if self._started:
            try:
                kernel_stats = self._backend.read_stats()
            except Exception as exc:
                logger.warning("Failed reading BPF kernel stats: %s", exc)

        with self._counter_lock:
            queue_drops = self._queue_drops
            processed = self._processed_events
            stored = self._stored_events
            eval_errors = self._policy_eval_errors

        return RuntimeStats(
            exec_events=kernel_stats.get("exec_events", 0),
            tcp_events=kernel_stats.get("tcp_events", 0),
            file_events=kernel_stats.get("file_events", 0),
            write_events=kernel_stats.get("write_events", 0),
            blocked_exec=kernel_stats.get("blocked_exec", 0),
            blocked_tcp=kernel_stats.get("blocked_tcp", 0),
            blocked_file=kernel_stats.get("blocked_file", 0),
            perf_drops=kernel_stats.get("perf_drops", 0),
            filtered_out=kernel_stats.get("filtered_out", 0),
            queue_drops=queue_drops,
            processed_events=processed,
            stored_events=stored,
            alerts_emitted=self._alerts.emitted_count,
            alerts_suppressed=self._alerts.suppressed_count,
            policy_eval_errors=eval_errors,
        )

    def run(
        self,
        *,
        duration_seconds: float | None = None,
        install_signal_handlers: bool = True,
    ) -> RuntimeStats:
        """Attach eBPF programs, process events until stopped/timeout, and clean up safely."""
        policy = self._policy_engine.policy
        report = compile_policy_for_bpf(
            policy,
            self._config,
            self_pid=os.getpid(),
            resolve_cgroups=True,
        )
        for warning in report.warnings:
            logger.warning("Policy sync warning: %s", warning)
        self._last_sync_report = report

        attach_lsm = self._config.mode == "enforce" or policy.enforcement_mode in (
            "dry_run",
            "enforce",
        )

        prev_handlers: dict[int, object] = {}
        if install_signal_handlers and threading.current_thread() is threading.main_thread():
            prev_handlers = self._register_signals()

        self._stop_event.clear()
        self._worker_thread = threading.Thread(
            target=self._worker_loop,
            name="kernelguard-event-worker",
            daemon=False,
        )
        self._worker_thread.start()

        deadline = (time.monotonic() + duration_seconds) if duration_seconds is not None else None
        final_stats = RuntimeStats()

        try:
            self._backend.start(
                state=report.compiled_state,
                perf_page_cnt=self._config.perf_page_cnt,
                on_event=self._enqueue_event,
                attach_lsm=attach_lsm,
            )
            self._started = True
            logger.info(
                "KernelGuard started (mode=%s, policy=%s, lsm_attached=%s, filter_mode=%s)",
                self._config.mode,
                policy.name,
                self._backend.lsm_attached,
                report.compiled_state.filter_mode.name.lower(),
            )

            while not self._stop_event.is_set():
                if deadline is not None and time.monotonic() >= deadline:
                    break
                if self._reload_requested.is_set():
                    self._reload_requested.clear()
                    try:
                        self.reload_policy()
                    except Exception as exc:
                        logger.error("Hot policy reload failed; keeping previous policy: %s", exc)
                self._backend.poll(self._config.poll_timeout_ms)

            final_stats = self.get_stats()
        finally:
            self._stop_event.set()
            if self._worker_thread is not None:
                self._worker_thread.join(timeout=5.0)
                self._worker_thread = None

            if self._started:
                final_stats = self.get_stats()
                try:
                    self._backend.close()
                except Exception as exc:
                    logger.warning("Error during BPF backend shutdown: %s", exc)
                self._started = False

            if self._owns_db:
                try:
                    self._audit_db.close()
                except Exception as exc:
                    logger.warning("Error closing audit DB: %s", exc)

            if prev_handlers:
                self._restore_signals(prev_handlers)

            logger.info(
                "KernelGuard stopped cleanly (processed=%d, stored=%d, alerts=%d, drops=%d/%d)",
                final_stats.processed_events,
                final_stats.stored_events,
                final_stats.alerts_emitted,
                final_stats.perf_drops,
                final_stats.queue_drops,
            )

        return final_stats

    def _register_signals(self) -> dict[int, object]:
        saved: dict[int, object] = {}

        def _handle_stop(_signum: int, _frame: FrameType | None) -> None:
            self._stop_event.set()

        def _handle_reload(_signum: int, _frame: FrameType | None) -> None:
            self._reload_requested.set()

        for sig in (signal.SIGINT, signal.SIGTERM):
            saved[sig] = signal.getsignal(sig)
            signal.signal(sig, _handle_stop)

        sighup = getattr(signal, "SIGHUP", None)
        if sighup is not None:
            saved[sighup] = signal.getsignal(sighup)
            signal.signal(sighup, _handle_reload)
        return saved

    @staticmethod
    def _restore_signals(saved: dict[int, object]) -> None:
        for sig, handler in saved.items():
            with contextlib.suppress(OSError, ValueError):
                signal.signal(sig, handler)  # type: ignore[arg-type]
