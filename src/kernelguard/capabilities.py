"""Real Linux kernel, privilege, BTF, BPF LSM, cgroup v2, and BCC capability probing."""

from __future__ import annotations

import importlib.util
import os
import platform
import re
import shutil
import sys
from pathlib import Path

from kernelguard.constants import MIN_BPF_LSM_KERNEL, MIN_D_PATH_KERNEL, MIN_MONITOR_KERNEL
from kernelguard.models import KernelCapabilities

# Linux capability bit positions (uapi/linux/capability.h)
_CAP_SYS_ADMIN = 21
_CAP_PERFMON = 38
_CAP_BPF = 39

_KERNEL_VER_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?")


def parse_kernel_version(release: str) -> tuple[int, int, int]:
    """Parse Linux uname release string (e.g. '6.8.0-45-generic') into (major, minor, patch)."""
    match = _KERNEL_VER_RE.match(release.strip())
    if not match:
        return (0, 0, 0)
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3) or "0")
    return (major, minor, patch)


def _read_effective_caps(proc_status_path: Path = Path("/proc/self/status")) -> int:
    try:
        content = proc_status_path.read_text(encoding="utf-8")
    except OSError:
        return 0
    for line in content.splitlines():
        if line.startswith("CapEff:"):
            raw = line.split(":", 1)[1].strip()
            try:
                return int(raw, 16)
            except ValueError:
                return 0
    return 0


def _read_active_lsms(lsm_path: Path = Path("/sys/kernel/security/lsm")) -> tuple[str, ...]:
    try:
        content = lsm_path.read_text(encoding="utf-8").strip()
    except OSError:
        return ()
    if not content:
        return ()
    return tuple(item.strip() for item in content.split(",") if item.strip())


def _is_cgroup_v2_mounted(mounts_path: Path = Path("/proc/mounts")) -> bool:
    try:
        content = mounts_path.read_text(encoding="utf-8")
    except OSError:
        return False
    for line in content.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] == "cgroup2":
            return True
    return False


def _has_kernel_headers(kernel_release: str) -> bool:
    candidates = [
        Path(f"/lib/modules/{kernel_release}/build"),
        Path(f"/usr/src/linux-headers-{kernel_release}"),
    ]
    return any(p.exists() for p in candidates)


def _probe_bcc() -> tuple[bool, str]:
    if importlib.util.find_spec("bcc") is None:
        return False, ""
    try:
        import bcc

        ver = str(getattr(bcc, "__version__", "unknown"))
        return True, ver
    except Exception:
        return False, ""


def probe_capabilities() -> KernelCapabilities:
    """Inspect the running host truthfully without side effects or faked flags."""
    sys_name = platform.system()
    is_linux = sys_name == "Linux"
    release = platform.release()
    version = parse_kernel_version(release) if is_linux else (0, 0, 0)
    arch = platform.machine()
    issues: list[str] = []

    if not is_linux:
        issues.append(
            f"Unsupported host OS ({sys_name}): real eBPF/BCC hooks require Linux >= "
            f"{MIN_MONITOR_KERNEL[0]}.{MIN_MONITOR_KERNEL[1]}."
        )
        return KernelCapabilities(
            platform=sys.platform,
            is_linux=False,
            kernel_release=release,
            kernel_version=version,
            architecture=arch,
            is_root=False,
            has_cap_bpf=False,
            has_cap_perfmon=False,
            has_cap_sys_admin=False,
            has_btf=False,
            bpf_lsm_enabled=False,
            active_lsms=(),
            cgroup_v2_mounted=False,
            bcc_available=False,
            bcc_version="",
            clang_available=shutil.which("clang") is not None,
            kernel_headers_available=False,
            can_monitor=False,
            can_enforce_lsm=False,
            issues=tuple(issues),
        )

    is_root = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    cap_eff = _read_effective_caps()
    has_cap_sys_admin = is_root or bool(cap_eff & (1 << _CAP_SYS_ADMIN))
    has_cap_perfmon = is_root or bool(cap_eff & (1 << _CAP_PERFMON))
    has_cap_bpf = is_root or bool(cap_eff & (1 << _CAP_BPF))

    has_btf = Path("/sys/kernel/btf/vmlinux").exists()
    active_lsms = _read_active_lsms()
    bpf_lsm_enabled = "bpf" in active_lsms
    cgroup_v2 = _is_cgroup_v2_mounted()
    bcc_ok, bcc_ver = _probe_bcc()
    clang_ok = shutil.which("clang") is not None
    headers_ok = _has_kernel_headers(release)

    if version < MIN_MONITOR_KERNEL:
        issues.append(
            f"Kernel {release} is older than minimum monitoring version "
            f"{MIN_MONITOR_KERNEL[0]}.{MIN_MONITOR_KERNEL[1]}."
        )
    if not bcc_ok:
        issues.append("Python BCC module (`python3-bpfcc`) is not importable.")
    if not headers_ok:
        issues.append(
            f"Kernel headers missing for {release}; install linux-headers-{release}."
        )
    if not (has_cap_sys_admin or (has_cap_bpf and has_cap_perfmon)):
        issues.append(
            "Insufficient privileges: require root or CAP_BPF + CAP_PERFMON "
            "(or CAP_SYS_ADMIN for kprobes/older kernels)."
        )

    can_monitor = (
        version >= MIN_MONITOR_KERNEL
        and bcc_ok
        and headers_ok
        and (has_cap_sys_admin or (has_cap_bpf and has_cap_perfmon))
    )

    lsm_issues: list[str] = []
    if version < MIN_BPF_LSM_KERNEL:
        lsm_issues.append(
            f"BPF LSM requires kernel >= {MIN_BPF_LSM_KERNEL[0]}.{MIN_BPF_LSM_KERNEL[1]}."
        )
    if version < MIN_D_PATH_KERNEL:
        lsm_issues.append(
            f"file_open path enforcement via bpf_d_path() requires kernel >= "
            f"{MIN_D_PATH_KERNEL[0]}.{MIN_D_PATH_KERNEL[1]}."
        )
    if not has_btf:
        lsm_issues.append("Kernel BTF missing (/sys/kernel/btf/vmlinux).")
    if not bpf_lsm_enabled:
        lsm_issues.append(
            "BPF LSM is not active in /sys/kernel/security/lsm "
            "(add `lsm=landlock,lockdown,yama,integrity,apparmor,bpf` to kernel cmdline)."
        )
    issues.extend(lsm_issues)

    can_enforce_lsm = can_monitor and not lsm_issues and (is_root or has_cap_bpf)

    return KernelCapabilities(
        platform=sys.platform,
        is_linux=True,
        kernel_release=release,
        kernel_version=version,
        architecture=arch,
        is_root=is_root,
        has_cap_bpf=has_cap_bpf,
        has_cap_perfmon=has_cap_perfmon,
        has_cap_sys_admin=has_cap_sys_admin,
        has_btf=has_btf,
        bpf_lsm_enabled=bpf_lsm_enabled,
        active_lsms=active_lsms,
        cgroup_v2_mounted=cgroup_v2,
        bcc_available=bcc_ok,
        bcc_version=bcc_ver,
        clang_available=clang_ok,
        kernel_headers_available=headers_ok,
        can_monitor=can_monitor,
        can_enforce_lsm=can_enforce_lsm,
        issues=tuple(issues),
    )
