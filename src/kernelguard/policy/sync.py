"""Compile validated SecurityPolicy into kernel BPF map tables with truthful reporting."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field

from kernelguard.bpf.loader import CompiledBPFState
from kernelguard.cgroup import resolve_cgroup_id
from kernelguard.config import KernelGuardConfig
from kernelguard.constants import (
    KG_MAX_BLOCK_IPS,
    KG_MAX_BLOCK_PORTS,
    KG_MAX_PATH_RULES,
    KG_PATH_RULE_LEN,
    KG_RULE_FLAG_EXACT,
    FilterMode,
)
from kernelguard.policy.engine import PolicyRule, SecurityPolicy


@dataclass(frozen=True, slots=True)
class SyncReport:
    """Explicit summary of rules pushed to kernel vs userspace-only rules."""

    compiled_state: CompiledBPFState
    kernel_exec_rules: int = 0
    kernel_write_rules: int = 0
    kernel_ipv4_cidrs: int = 0
    kernel_ipv6_cidrs: int = 0
    kernel_ports: int = 0
    warnings: tuple[str, ...] = field(default_factory=tuple)


def _kernel_unsupported_reason(rule: PolicyRule) -> str | None:
    """Explain why a rule cannot be safely represented by current BPF maps."""

    match = rule.match

    # These predicates are evaluated in userspace only.
    if (
        match.path_globs
        or match.comm
        or match.args_contains
        or match.uids
        or match.pids
        or match.cgroup_ids
    ):
        return "uses userspace-only predicates"

    path_predicates = bool(match.path_exact or match.path_prefixes)
    network_predicates = bool(
        match.dst_cidrs or match.dst_ports or match.ip_version is not None
    )

    if rule.event == "any":
        if path_predicates and network_predicates:
            return "mixes path and network predicates requiring AND semantics"

        if match.dst_cidrs and match.dst_ports:
            return "combines CIDR and port predicates requiring AND semantics"

        if match.ip_version is not None:
            return "uses ip_version, which is not represented in BPF maps"

    elif rule.event == "tcp_connect":
        if path_predicates:
            return "contains path predicates incompatible with TCP events"

        if match.dst_cidrs and match.dst_ports:
            return "combines CIDR and port predicates requiring AND semantics"

        if match.ip_version is not None:
            return "uses ip_version, which is not represented in BPF maps"

    elif rule.event in ("execve", "file_write") and network_predicates:
        return "contains network predicates incompatible with this event"

    return None


def compile_policy_for_bpf(
    policy: SecurityPolicy,
    config: KernelGuardConfig,
    *,
    self_pid: int | None = None,
    resolve_cgroups: bool = True,
) -> SyncReport:
    """Compile config + policy into BPF map entries without silent truncation."""

    warnings: list[str] = []

    exec_rules: list[tuple[bytes, int]] = []
    write_rules: list[tuple[bytes, int]] = []
    ipv4_cidrs: list[tuple[int, bytes]] = []
    ipv6_cidrs: list[tuple[int, bytes]] = []
    blocked_ports: set[int] = set()

    filter_pids = set(config.filter_pids) | set(policy.filters.pids)
    excluded_pids = set(config.excluded_pids) | set(policy.filters.excluded_pids)

    pid_self = int(self_pid if self_pid is not None else os.getpid())
    excluded_pids.add(pid_self)

    filter_cgroups = set(config.filter_cgroup_ids) | set(policy.filters.cgroup_ids)

    if resolve_cgroups:
        for cg_path in (*config.filter_cgroup_paths, *policy.filters.cgroup_paths):
            try:
                filter_cgroups.add(resolve_cgroup_id(cg_path))
            except Exception as exc:
                warnings.append(
                    f"Could not resolve cgroup path {cg_path!r}: {exc}"
                )

    filter_mode = (
        FilterMode.ALLOWLIST
        if filter_pids or filter_cgroups
        else FilterMode.ALL
    )

    for rule in policy.rules:
        if not rule.enabled or rule.action != "block":
            continue

        unsupported_reason = _kernel_unsupported_reason(rule)

        if unsupported_reason:
            warnings.append(
                f"Rule {rule.rule_id!r} {unsupported_reason}; "
                "it will not be compiled into kernel LSM maps."
            )
            continue

        match = rule.match

        if rule.event in ("execve", "any") and (match.path_exact or match.path_prefixes):
            _append_path_rules(
                target=exec_rules,
                exact_paths=match.path_exact,
                prefixes=match.path_prefixes,
                rule_id=rule.rule_id,
                label="exec",
                warnings=warnings,
            )

        if rule.event in ("file_write", "any") and (
            match.path_exact or match.path_prefixes
            ):
                _append_path_rules(
                    target=write_rules,
                    exact_paths=match.path_exact,
                    prefixes=match.path_prefixes,
                    rule_id=rule.rule_id,
                    label="write",
                    warnings=warnings,
                )

        if rule.event in ("tcp_connect", "any"):
            for network in match.dst_cidrs:
                if isinstance(network, ipaddress.IPv4Network):
                    if len(ipv4_cidrs) >= KG_MAX_BLOCK_IPS:
                        warnings.append(
                            f"IPv4 CIDR limit ({KG_MAX_BLOCK_IPS}) reached; "
                            f"skipping {network}"
                        )
                        continue

                    ipv4_cidrs.append(
                        (
                            network.prefixlen,
                            network.network_address.packed,
                        )
                    )

                else:
                    if len(ipv6_cidrs) >= KG_MAX_BLOCK_IPS:
                        warnings.append(
                            f"IPv6 CIDR limit ({KG_MAX_BLOCK_IPS}) reached; "
                            f"skipping {network}"
                        )
                        continue

                    ipv6_cidrs.append(
                        (
                            network.prefixlen,
                            network.network_address.packed,
                        )
                    )

            for port in sorted(match.dst_ports):
                if port in blocked_ports:
                    continue

                if len(blocked_ports) >= KG_MAX_BLOCK_PORTS:
                    warnings.append(
                        f"Blocked port limit ({KG_MAX_BLOCK_PORTS}) reached; "
                        f"skipping {port}"
                    )
                    continue

                blocked_ports.add(port)

    enforce_mode = (
        config.mode == "enforce"
        and policy.enforcement_mode == "enforce"
    )

    if config.mode == "enforce" and policy.enforcement_mode != "enforce":
        warnings.append(
            f"Config mode is 'enforce' but policy enforcement_mode is "
            f"{policy.enforcement_mode!r}; LSM hooks will run in dry-run/audit mode."
        )

    state = CompiledBPFState(
        filter_mode=filter_mode,
        enforce_mode=enforce_mode,
        fail_closed=config.fail_closed,
        monitor_exec=config.monitor_exec,
        monitor_tcp=config.monitor_tcp,
        monitor_write=config.monitor_write,
        sample_write_mask=config.effective_vfs_write_mask,
        self_pid=pid_self,
        filter_pids=frozenset(filter_pids),
        excluded_pids=frozenset(excluded_pids),
        filter_cgroups=frozenset(filter_cgroups),
        blocked_exec_rules=tuple(exec_rules),
        blocked_write_rules=tuple(write_rules),
        blocked_ipv4_cidrs=tuple(ipv4_cidrs),
        blocked_ipv6_cidrs=tuple(ipv6_cidrs),
        blocked_ports=frozenset(blocked_ports),
    )

    return SyncReport(
        compiled_state=state,
        kernel_exec_rules=len(exec_rules),
        kernel_write_rules=len(write_rules),
        kernel_ipv4_cidrs=len(ipv4_cidrs),
        kernel_ipv6_cidrs=len(ipv6_cidrs),
        kernel_ports=len(blocked_ports),
        warnings=tuple(warnings),
    )


def _append_path_rules(
    *,
    target: list[tuple[bytes, int]],
    exact_paths: frozenset[str],
    prefixes: tuple[str, ...],
    rule_id: str,
    label: str,
    warnings: list[str],
) -> None:
    """Append path rules while reporting unsupported kernel rule sizes."""

    max_bytes = KG_PATH_RULE_LEN - 1

    for path in sorted(exact_paths):
        encoded = path.encode("utf-8")

        if len(encoded) > max_bytes:
            warnings.append(
                f"Rule {rule_id!r} {label} exact path {path!r} "
                f"exceeds {max_bytes} bytes and cannot fit in kernel BPF rule slot."
            )
            continue

        if len(target) >= KG_MAX_PATH_RULES:
            warnings.append(
                f"Kernel {label} path rule limit ({KG_MAX_PATH_RULES}) "
                f"reached; skipping {path!r}."
            )
            continue

        target.append((encoded, KG_RULE_FLAG_EXACT))

    for prefix in prefixes:
        encoded = prefix.encode("utf-8")

        if len(encoded) > max_bytes:
            warnings.append(
                f"Rule {rule_id!r} {label} prefix {prefix!r} "
                f"exceeds {max_bytes} bytes and cannot fit in kernel BPF rule slot."
            )
            continue

        if len(target) >= KG_MAX_PATH_RULES:
            warnings.append(
                f"Kernel {label} path rule limit ({KG_MAX_PATH_RULES}) "
                f"reached; skipping {prefix!r}."
            )
            continue

        target.append((encoded, 0))
