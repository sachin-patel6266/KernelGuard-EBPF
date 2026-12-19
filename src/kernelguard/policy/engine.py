"""Deterministic userspace security policy engine with precedence and CIDR matching."""

from __future__ import annotations

import fnmatch
import ipaddress
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kernelguard.constants import EventType
from kernelguard.models import PolicyDecision, SecurityEvent
from kernelguard.policy.schema import load_policy_file, validate_policy_dict

_ACTION_WEIGHT: dict[str, int] = {
    "allow": 0,
    "audit": 1,
    "alert": 2,
    "block": 3,
}

_EVENT_FAMILY_MAP: dict[int, str] = {
    EventType.EXEC: "execve",
    EventType.LSM_EXEC_BLOCK: "execve",
    EventType.TCP_CONNECT: "tcp_connect",
    EventType.LSM_TCP_BLOCK: "tcp_connect",
    EventType.FILE_OPEN: "file_write",
    EventType.VFS_WRITE: "file_write",
    EventType.LSM_FILE_BLOCK: "file_write",
}

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class PolicyFilters:
    """Scope filters attached to a policy."""

    pids: frozenset[int] = field(default_factory=frozenset)
    excluded_pids: frozenset[int] = field(default_factory=frozenset)
    cgroup_paths: tuple[str, ...] = ()
    cgroup_ids: frozenset[int] = field(default_factory=frozenset)


@dataclass(frozen=True, slots=True)
class PolicyMatch:
    """Compiled match predicate for a single security rule."""

    path_exact: frozenset[str] = field(default_factory=frozenset)
    path_prefixes: tuple[str, ...] = ()
    path_globs: tuple[str, ...] = ()
    comm: frozenset[str] = field(default_factory=frozenset)
    args_contains: tuple[str, ...] = ()
    uids: frozenset[int] = field(default_factory=frozenset)
    pids: frozenset[int] = field(default_factory=frozenset)
    cgroup_ids: frozenset[int] = field(default_factory=frozenset)
    dst_cidrs: tuple[IPNetwork, ...] = ()
    dst_ports: frozenset[int] = field(default_factory=frozenset)
    ip_version: int | None = None

    def matches_event(self, event: SecurityEvent) -> bool:
        """Return True iff every configured predicate matches `event` (logical AND)."""
        if self.uids and event.uid not in self.uids:
            return False
        if self.pids and event.pid not in self.pids:
            return False
        if self.cgroup_ids and event.cgroup_id not in self.cgroup_ids:
            return False
        if self.comm and event.comm not in self.comm:
            return False

        if self.path_exact or self.path_prefixes or self.path_globs:
            if not event.path:
                return False
            path_matched = (
                event.path in self.path_exact
                or any(_prefix_matches_boundary(event.path, p) for p in self.path_prefixes)
                or any(fnmatch.fnmatchcase(event.path, g) for g in self.path_globs)
            )
            if not path_matched:
                return False

        if self.args_contains and not any(tok in event.args for tok in self.args_contains):
            return False

        if self.ip_version is not None and event.ip_version != self.ip_version:
            return False

        if self.dst_ports and event.dst_port not in self.dst_ports:
            return False

        if self.dst_cidrs:
            if not event.dst_addr:
                return False
            try:
                addr = ipaddress.ip_address(event.dst_addr)
            except ValueError:
                return False
            if not any(addr in net for net in self.dst_cidrs):
                return False

        return True


def _prefix_matches_boundary(path: str, prefix: str) -> bool:
    """Match path prefix on directory boundary so /etc/shadow != /etc/shadow.bak."""
    if not path.startswith(prefix):
        return False
    if prefix.endswith("/") or len(path) == len(prefix):
        return True
    return path[len(prefix)] == "/"


@dataclass(frozen=True, slots=True)
class PolicyRule:
    """Compiled policy rule."""

    rule_id: str
    description: str
    enabled: bool
    event: str
    action: str
    severity: str
    priority: int
    match: PolicyMatch

    def applies_to_event(self, event: SecurityEvent) -> bool:
        if not self.enabled:
            return False
        if self.event != "any":
            event_family = _EVENT_FAMILY_MAP.get(event.event_type, "")
            if self.event != event_family:
                return False
        return self.match.matches_event(event)


@dataclass(frozen=True, slots=True)
class SecurityPolicy:
    """Compiled, immutable security policy."""

    schema_version: str
    name: str
    description: str
    default_action: str
    enforcement_mode: str
    filters: PolicyFilters
    rules: tuple[PolicyRule, ...]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SecurityPolicy:
        validated = validate_policy_dict(raw)
        raw_filters = validated.get("filters", {})
        filters = PolicyFilters(
            pids=frozenset(raw_filters.get("pids", [])),
            excluded_pids=frozenset(raw_filters.get("excluded_pids", [])),
            cgroup_paths=tuple(raw_filters.get("cgroup_paths", [])),
            cgroup_ids=frozenset(raw_filters.get("cgroup_ids", [])),
        )
        compiled_rules: list[PolicyRule] = []
        for item in validated["rules"]:
            m = item["match"]
            match = PolicyMatch(
                path_exact=frozenset(m.get("path_exact", [])),
                path_prefixes=tuple(m.get("path_prefixes", [])),
                path_globs=tuple(m.get("path_globs", [])),
                comm=frozenset(m.get("comm", [])),
                args_contains=tuple(m.get("args_contains", [])),
                uids=frozenset(m.get("uids", [])),
                pids=frozenset(m.get("pids", [])),
                cgroup_ids=frozenset(m.get("cgroup_ids", [])),
                dst_cidrs=tuple(
                    ipaddress.ip_network(c, strict=False) for c in m.get("dst_cidrs", [])
                ),
                dst_ports=frozenset(m.get("dst_ports", [])),
                ip_version=m.get("ip_version"),
            )
            compiled_rules.append(
                PolicyRule(
                    rule_id=str(item["id"]),
                    description=str(item.get("description", "")),
                    enabled=bool(item.get("enabled", True)),
                    event=str(item["event"]),
                    action=str(item["action"]),
                    severity=str(item.get("severity", "medium")),
                    priority=int(item.get("priority", 100)),
                    match=match,
                )
            )
        # Sort deterministically: highest priority first, then strongest action first.
        compiled_rules.sort(
            key=lambda r: (r.priority, _ACTION_WEIGHT.get(r.action, 0)),
            reverse=True,
        )
        return cls(
            schema_version=str(validated["schema_version"]),
            name=str(validated["name"]),
            description=str(validated.get("description", "")),
            default_action=str(validated.get("default_action", "audit")),
            enforcement_mode=str(validated.get("enforcement_mode", "monitor")),
            filters=filters,
            rules=tuple(compiled_rules),
        )

    @classmethod
    def from_file(cls, path: Path | str) -> SecurityPolicy:
        return cls.from_dict(load_policy_file(path))


class PolicyEngine:
    """Thread-safe policy evaluator supporting atomic hot-reload."""

    def __init__(self, policy: SecurityPolicy) -> None:
        self._lock = threading.RLock()
        self._policy = policy

    @property
    def policy(self) -> SecurityPolicy:
        with self._lock:
            return self._policy

    def reload(self, new_policy: SecurityPolicy) -> None:
        """Atomically swap the active policy."""
        with self._lock:
            self._policy = new_policy

    def evaluate(self, event: SecurityEvent) -> PolicyDecision:
        """Evaluate an event and produce a deterministic PolicyDecision."""
        with self._lock:
            policy = self._policy

        already_blocked_in_kernel = event.source == "lsm" and event.action == "block"

        for rule in policy.rules:
            if not rule.applies_to_event(event):
                continue
            should_alert = rule.action in ("alert", "block") or rule.severity in (
                "high",
                "critical",
            )
            reason = rule.description or f"Matched policy rule {rule.rule_id}"
            if already_blocked_in_kernel:
                return PolicyDecision(
                    verdict="block",
                    matched_rule_id=rule.rule_id,
                    severity=rule.severity,
                    reason=reason,
                    enforced_in_kernel=True,
                    should_alert=True,
                )
            return PolicyDecision(
                verdict=rule.action,
                matched_rule_id=rule.rule_id,
                severity=rule.severity,
                reason=reason,
                enforced_in_kernel=False,
                should_alert=should_alert,
            )

        if already_blocked_in_kernel:
            return PolicyDecision(
                verdict="block",
                matched_rule_id="kernel-lsm",
                severity="high",
                reason="Blocked synchronously by KernelGuard BPF LSM hook",
                enforced_in_kernel=True,
                should_alert=True,
            )

        return PolicyDecision(
            verdict=policy.default_action,
            matched_rule_id=None,
            severity="info",
            reason="Default policy action",
            enforced_in_kernel=False,
            should_alert=(policy.default_action in ("alert", "block")),
        )
