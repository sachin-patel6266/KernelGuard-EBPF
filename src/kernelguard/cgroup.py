"""Linux cgroup v2 path resolution and PID scoping helpers."""

from __future__ import annotations

import os
from pathlib import Path

from kernelguard.exceptions import ConfigError

DEFAULT_CGROUP_ROOT = Path("/sys/fs/cgroup")


def validate_cgroup_path(raw_path: str, root: Path = DEFAULT_CGROUP_ROOT) -> Path:
    """Validate and resolve a cgroup v2 directory path safely under root."""
    if not raw_path or "\x00" in raw_path:
        raise ConfigError(f"Invalid cgroup path: {raw_path!r}")

    candidate = Path(raw_path)
    if ".." in candidate.parts:
        raise ConfigError(f"Path traversal forbidden in cgroup path: {raw_path!r}")

    if not candidate.is_absolute():
        rel = raw_path.lstrip("/")
        resolved_candidate = root / rel
    else:
        resolved_candidate = candidate

    root_resolved = root.resolve(strict=False)
    target_resolved = resolved_candidate.resolve(strict=False)
    try:
        target_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ConfigError(
            f"cgroup path {raw_path!r} must reside under {root_resolved}"
        ) from exc

    return target_resolved


def resolve_cgroup_id(raw_path: str, root: Path = DEFAULT_CGROUP_ROOT) -> int:
    """Return the kernel cgroup v2 inode ID matching bpf_get_current_cgroup_id()."""
    target = validate_cgroup_path(raw_path, root=root)
    if not target.exists():
        raise ConfigError(f"cgroup v2 path does not exist: {target}")
    if not target.is_dir():
        raise ConfigError(f"cgroup v2 path is not a directory: {target}")
    st = os.stat(target)
    return int(st.st_ino)


def parse_proc_cgroup_v2(proc_cgroup_content: str) -> str | None:
    """Extract the unified cgroup v2 relative path from `/proc/<pid>/cgroup` content."""
    for line in proc_cgroup_content.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0" and parts[1] == "":
            return parts[2].strip() or "/"
    return None


def get_pid_cgroup_path(
    pid: int,
    *,
    proc_root: Path = Path("/proc"),
    cgroup_root: Path = DEFAULT_CGROUP_ROOT,
) -> Path | None:
    """Look up the cgroup v2 directory for a running PID."""
    if pid <= 0:
        raise ConfigError(f"PID must be positive, got {pid}")
    cgroup_file = proc_root / str(pid) / "cgroup"
    try:
        content = cgroup_file.read_text(encoding="utf-8")
    except OSError:
        return None
    rel = parse_proc_cgroup_v2(content)
    if rel is None:
        return None
    return validate_cgroup_path(rel.lstrip("/") or ".", root=cgroup_root)
