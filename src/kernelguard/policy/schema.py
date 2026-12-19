"""Strict JSON security policy validation (zero external runtime dependency)."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from kernelguard.constants import MAX_POLICY_BYTES
from kernelguard.exceptions import PolicyError

SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0"})
VALID_EVENTS = frozenset({"execve", "tcp_connect", "file_write", "any"})
VALID_ACTIONS = frozenset({"allow", "audit", "alert", "block"})
VALID_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
VALID_ENFORCEMENT_MODES = frozenset({"monitor", "dry_run", "enforce"})

_RULE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "name",
        "description",
        "default_action",
        "enforcement_mode",
        "filters",
        "rules",
    }
)
_FILTER_KEYS = frozenset({"pids", "excluded_pids", "cgroup_paths", "cgroup_ids"})
_RULE_KEYS = frozenset(
    {"id", "description", "enabled", "event", "action", "severity", "priority", "match"}
)
_MATCH_KEYS = frozenset(
    {
        "path_exact",
        "path_prefixes",
        "path_globs",
        "comm",
        "args_contains",
        "uids",
        "pids",
        "cgroup_ids",
        "dst_cidrs",
        "dst_ports",
        "ip_version",
    }
)


def _check_str_list(val: Any, ctx: str, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(val, list):
        raise PolicyError(f"{ctx} must be a list of strings")
    if not allow_empty and not val:
        raise PolicyError(f"{ctx} must not be empty")
    out: list[str] = []
    for idx, item in enumerate(val):
        if not isinstance(item, str) or not item or "\x00" in item:
            raise PolicyError(f"{ctx}[{idx}] must be a non-empty string without null bytes")
        out.append(item)
    return out


def _check_int_list(val: Any, ctx: str, *, min_val: int, max_val: int) -> list[int]:
    if not isinstance(val, list):
        raise PolicyError(f"{ctx} must be a list of integers")
    out: list[int] = []
    for idx, item in enumerate(val):
        if isinstance(item, bool) or not isinstance(item, int):
            raise PolicyError(f"{ctx}[{idx}] must be an integer")
        if not (min_val <= item <= max_val):
            raise PolicyError(f"{ctx}[{idx}]={item} out of range [{min_val}, {max_val}]")
        out.append(item)
    return out


def _validate_filters(raw_filters: Any) -> None:
    if not isinstance(raw_filters, dict):
        raise PolicyError("filters must be a JSON object")
    unknown = set(raw_filters.keys()) - _FILTER_KEYS
    if unknown:
        raise PolicyError(f"Unknown keys in filters: {sorted(unknown)}")
    if "pids" in raw_filters:
        _check_int_list(raw_filters["pids"], "filters.pids", min_val=1, max_val=4_194_304)
    if "excluded_pids" in raw_filters:
        _check_int_list(
            raw_filters["excluded_pids"], "filters.excluded_pids", min_val=1, max_val=4_194_304
        )
    if "cgroup_ids" in raw_filters:
        _check_int_list(
            raw_filters["cgroup_ids"], "filters.cgroup_ids", min_val=1, max_val=2**63 - 1
        )
    if "cgroup_paths" in raw_filters:
        paths = _check_str_list(
            raw_filters["cgroup_paths"], "filters.cgroup_paths", allow_empty=True
        )
        for path_str in paths:
            if ".." in Path(path_str).parts:
                raise PolicyError(f"Path traversal forbidden in filters.cgroup_paths: {path_str!r}")


def _validate_match(match: Any, rule_id: str) -> None:
    if not isinstance(match, dict) or not match:
        raise PolicyError(f"rules[{rule_id}].match must be a non-empty JSON object")
    unknown = set(match.keys()) - _MATCH_KEYS
    if unknown:
        raise PolicyError(f"rules[{rule_id}].match has unknown keys: {sorted(unknown)}")

    for path_key in ("path_exact", "path_prefixes", "path_globs"):
        if path_key in match:
            entries = _check_str_list(match[path_key], f"rules[{rule_id}].match.{path_key}")
            if path_key in ("path_exact", "path_prefixes"):
                for entry in entries:
                    if not entry.startswith("/"):
                        raise PolicyError(
                            f"rules[{rule_id}].match.{path_key} entry {entry!r} "
                            "must be an absolute path starting with '/'"
                        )
    if "comm" in match:
        _check_str_list(match["comm"], f"rules[{rule_id}].match.comm")
    if "args_contains" in match:
        _check_str_list(match["args_contains"], f"rules[{rule_id}].match.args_contains")
    if "uids" in match:
        _check_int_list(match["uids"], f"rules[{rule_id}].match.uids", min_val=0, max_val=2**32 - 1)
    if "pids" in match:
        _check_int_list(
            match["pids"], f"rules[{rule_id}].match.pids", min_val=1, max_val=4_194_304
        )
    if "cgroup_ids" in match:
        _check_int_list(
            match["cgroup_ids"], f"rules[{rule_id}].match.cgroup_ids", min_val=1, max_val=2**63 - 1
        )
    if "dst_ports" in match:
        _check_int_list(
            match["dst_ports"], f"rules[{rule_id}].match.dst_ports", min_val=1, max_val=65535
        )
    if "dst_cidrs" in match:
        cidrs = _check_str_list(match["dst_cidrs"], f"rules[{rule_id}].match.dst_cidrs")
        for cidr in cidrs:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise PolicyError(
                    f"rules[{rule_id}].match.dst_cidrs invalid CIDR {cidr!r}: {exc}"
                ) from exc
    if "ip_version" in match:
        ip_ver = match["ip_version"]
        if isinstance(ip_ver, bool) or ip_ver not in (4, 6):
            raise PolicyError(f"rules[{rule_id}].match.ip_version must be 4 or 6")


def validate_policy_dict(data: Any) -> dict[str, Any]:
    """Validate a decoded JSON policy dict strictly and raise PolicyError on any violation."""
    if not isinstance(data, dict):
        raise PolicyError("Policy root must be a JSON object")

    unknown = set(data.keys()) - _TOP_LEVEL_KEYS
    if unknown:
        raise PolicyError(f"Unknown top-level policy keys: {sorted(unknown)}")

    version = data.get("schema_version")
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise PolicyError(
            f"Unsupported schema_version {version!r}; supported={sorted(SUPPORTED_SCHEMA_VERSIONS)}"
        )

    name = data.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 128:
        raise PolicyError("Policy name must be a non-empty string up to 128 characters")

    if "description" in data and not isinstance(data["description"], str):
        raise PolicyError("Policy description must be a string")

    default_action = data.get("default_action", "audit")
    if default_action not in VALID_ACTIONS:
        raise PolicyError(
            f"Invalid default_action {default_action!r}; expected one of {sorted(VALID_ACTIONS)}"
        )

    enforcement_mode = data.get("enforcement_mode", "monitor")
    if enforcement_mode not in VALID_ENFORCEMENT_MODES:
        raise PolicyError(
            f"Invalid enforcement_mode {enforcement_mode!r}; "
            f"expected one of {sorted(VALID_ENFORCEMENT_MODES)}"
        )

    if "filters" in data:
        _validate_filters(data["filters"])

    rules = data.get("rules")
    if not isinstance(rules, list):
        raise PolicyError("Policy rules must be a list")

    seen_ids: set[str] = set()
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise PolicyError(f"rules[{idx}] must be a JSON object")
        rule_unknown = set(rule.keys()) - _RULE_KEYS
        if rule_unknown:
            raise PolicyError(f"rules[{idx}] has unknown keys: {sorted(rule_unknown)}")

        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not _RULE_ID_RE.match(rule_id):
            raise PolicyError(
                f"rules[{idx}].id must match ^[a-zA-Z0-9._-]{{1,64}}$, got {rule_id!r}"
            )
        if rule_id in seen_ids:
            raise PolicyError(f"Duplicate rule id: {rule_id!r}")
        seen_ids.add(rule_id)

        if "description" in rule and not isinstance(rule["description"], str):
            raise PolicyError(f"rules[{rule_id}].description must be a string")

        if "enabled" in rule and not isinstance(rule["enabled"], bool):
            raise PolicyError(f"rules[{rule_id}].enabled must be a boolean")

        event = rule.get("event")
        if event not in VALID_EVENTS:
            raise PolicyError(
                f"rules[{rule_id}].event={event!r} invalid; expected one of {sorted(VALID_EVENTS)}"
            )

        action = rule.get("action")
        if action not in VALID_ACTIONS:
            raise PolicyError(
                f"rules[{rule_id}].action={action!r} invalid; "
                f"expected one of {sorted(VALID_ACTIONS)}"
            )

        severity = rule.get("severity", "medium")
        if severity not in VALID_SEVERITIES:
            raise PolicyError(
                f"rules[{rule_id}].severity={severity!r} invalid; "
                f"expected one of {sorted(VALID_SEVERITIES)}"
            )

        priority = rule.get("priority", 100)
        if (
            isinstance(priority, bool)
            or not isinstance(priority, int)
            or not (0 <= priority <= 1000)
        ):
            raise PolicyError(f"rules[{rule_id}].priority must be an integer between 0 and 1000")

        _validate_match(rule.get("match"), rule_id)

    return data


def load_policy_file(path: Path | str) -> dict[str, Any]:
    """Read, size-check, parse, and validate a JSON policy file."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyError(f"Policy file not found: {policy_path}")
    size = policy_path.stat().st_size
    if size > MAX_POLICY_BYTES:
        raise PolicyError(f"Policy file exceeds {MAX_POLICY_BYTES} bytes: {policy_path}")
    try:
        raw = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"Failed to read/parse policy file {policy_path}: {exc}") from exc
    return validate_policy_dict(raw)
