"""Real-time alert dispatcher with deduplication, rate limiting, JSONL sink, and HTTPS webhook."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from pathlib import Path

from kernelguard.constants import MAX_WEBHOOK_PAYLOAD_BYTES
from kernelguard.exceptions import AlertError
from kernelguard.models import AlertRecord, PolicyDecision, SecurityEvent
from kernelguard.storage.audit_db import AuditDatabase

logger = logging.getLogger("kernelguard.alerting")


def _validate_webhook_target(url: str, *, allow_insecure: bool) -> None:
    parsed = urllib.parse.urlparse(url)
    allowed = {"https", "http"} if allow_insecure else {"https"}
    if parsed.scheme not in allowed:
        raise AlertError(
            f"Webhook scheme {parsed.scheme!r} disallowed; allowed schemes={sorted(allowed)}"
        )
    host = parsed.hostname
    if not host:
        raise AlertError("Webhook URL missing hostname")
    if not allow_insecure:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
            raise AlertError(
                f"Webhook IP target {ip} blocked by default SSRF guard; "
                "set allow_insecure_webhook=true only for trusted local collectors."
            )


def _format_target(event: SecurityEvent) -> str:
    if event.path:
        return f"{event.path} {event.args}".strip()
    if event.dst_addr:
        if event.ip_version == 6:
            return f"[{event.dst_addr}]:{event.dst_port}"
        return f"{event.dst_addr}:{event.dst_port}"
    return event.comm


class AlertDispatcher:
    """Rate-limited, deduplicated real-time security alert sink."""

    def __init__(
        self,
        *,
        audit_db: AuditDatabase | None = None,
        jsonl_path: Path | None = None,
        webhook_url: str | None = None,
        allow_insecure_webhook: bool = False,
        webhook_timeout_seconds: float = 3.0,
        rate_limit_per_min: int = 120,
        dedup_window_seconds: float = 10.0,
        emit_to_stderr: bool = True,
    ) -> None:
        if webhook_url is not None:
            _validate_webhook_target(webhook_url, allow_insecure=allow_insecure_webhook)
        self._audit_db = audit_db
        self._jsonl_path = jsonl_path
        self._webhook_url = webhook_url
        self._webhook_timeout = webhook_timeout_seconds
        self._rate_limit = rate_limit_per_min
        self._dedup_window = dedup_window_seconds
        self._emit_to_stderr = emit_to_stderr

        self._lock = threading.Lock()
        self._recent_timestamps: deque[float] = deque()
        self._dedup_cache: dict[tuple[str, str, int, str], float] = {}
        self.emitted_count = 0
        self.suppressed_count = 0
        self.webhook_failures = 0

        if self._jsonl_path is not None:
            self._jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            if os.name == "posix" and not self._jsonl_path.exists():
                fd = os.open(str(self._jsonl_path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
                os.close(fd)

    def dispatch(self, event: SecurityEvent, decision: PolicyDecision) -> AlertRecord | None:
        """Emit an alert if `decision.should_alert` is True and not rate-limited/deduplicated."""
        if not decision.should_alert:
            return None

        target = _format_target(event)
        rule_id = decision.matched_rule_id or "default"
        now_mono = time.monotonic()
        dedup_key = (rule_id, event.event_name, event.pid, target)

        with self._lock:
            self._prune_state(now_mono)
            if self._dedup_window > 0 and dedup_key in self._dedup_cache:
                self.suppressed_count += 1
                return None
            if len(self._recent_timestamps) >= self._rate_limit:
                self.suppressed_count += 1
                return None
            self._recent_timestamps.append(now_mono)
            if self._dedup_window > 0:
                self._dedup_cache[dedup_key] = now_mono
            self.emitted_count += 1

        alert = AlertRecord(
            wall_time_utc=event.wall_time_utc,
            severity=decision.severity,
            rule_id=rule_id,
            reason=decision.reason,
            event_name=event.event_name,
            action=decision.verdict,
            pid=event.pid,
            uid=event.uid,
            cgroup_id=event.cgroup_id,
            comm=event.comm,
            target=target,
            enforced_in_kernel=decision.enforced_in_kernel,
        )

        payload_json = json.dumps({"type": "kernelguard_alert", **alert.to_dict()})

        if self._emit_to_stderr:
            sys.stderr.write(f"{payload_json}\n")
            sys.stderr.flush()

        if self._jsonl_path is not None:
            try:
                with self._jsonl_path.open("a", encoding="utf-8") as fh:
                    fh.write(f"{payload_json}\n")
            except OSError as exc:
                logger.warning("Failed writing alert JSONL file %s: %s", self._jsonl_path, exc)

        if self._audit_db is not None:
            try:
                self._audit_db.record_alert(alert)
            except Exception as exc:
                logger.warning("Failed storing alert in audit DB: %s", exc)

        if self._webhook_url is not None:
            self._send_webhook(payload_json.encode("utf-8"))

        return alert

    def _prune_state(self, now_mono: float) -> None:
        cutoff_rate = now_mono - 60.0
        while self._recent_timestamps and self._recent_timestamps[0] < cutoff_rate:
            self._recent_timestamps.popleft()
        if self._dedup_window > 0 and len(self._dedup_cache) > 4096:
            cutoff_dedup = now_mono - self._dedup_window
            self._dedup_cache = {
                k: ts for k, ts in self._dedup_cache.items() if ts >= cutoff_dedup
            }
        elif self._dedup_window > 0:
            cutoff_dedup = now_mono - self._dedup_window
            expired = [k for k, ts in self._dedup_cache.items() if ts < cutoff_dedup]
            for k in expired:
                del self._dedup_cache[k]

    def _send_webhook(self, body: bytes) -> None:
        if self._webhook_url is None:
            return
        if len(body) > MAX_WEBHOOK_PAYLOAD_BYTES:
            logger.warning(
                "Alert webhook payload truncated beyond %d bytes",
                MAX_WEBHOOK_PAYLOAD_BYTES,
            )
            body = body[:MAX_WEBHOOK_PAYLOAD_BYTES]
        req = urllib.request.Request(  # noqa: S310 - scheme and SSRF validated in _validate_webhook_target
            url=self._webhook_url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "KernelGuard/0.1"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(  # noqa: S310  # nosec B310 - scheme & SSRF validated
                req,
                timeout=self._webhook_timeout,
            ) as resp:
                resp.read(256)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            self.webhook_failures += 1
            logger.warning("Alert webhook delivery failed: %s", exc)
