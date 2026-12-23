#!/usr/bin/env bash
# KernelGuard Linux kernel & toolchain preflight check.
set -euo pipefail

status=0
kernel_release="$(uname -r)"

echo "=== KernelGuard Kernel Environment Check ==="
echo "Kernel:          ${kernel_release}"
echo "Architecture:    $(uname -m)"
echo "OS:              $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || echo unknown)"
echo "Python:          $(python3 --version 2>&1)"

for tool in gcc clang llvm-config python3 bpftool; do
  if command -v "${tool}" >/dev/null 2>&1; then
    echo "Tool OK:         ${tool} -> $(command -v "${tool}")"
  else
    echo "Tool MISS:       ${tool}"
  fi
done

if [[ -d "/lib/modules/${kernel_release}/build" ]]; then
  echo "Headers:         OK (/lib/modules/${kernel_release}/build)"
else
  echo "Headers:         MISSING (/lib/modules/${kernel_release}/build)"
  status=2
fi

if [[ -f /sys/kernel/btf/vmlinux ]]; then
  echo "BTF:             OK (/sys/kernel/btf/vmlinux)"
else
  echo "BTF:             MISSING"
  status=2
fi

if [[ -f /sys/kernel/security/lsm ]]; then
  lsms="$(cat /sys/kernel/security/lsm)"
  echo "LSMs runtime:    ${lsms}"
  if [[ ",${lsms}," == *",bpf,"* ]]; then
    echo "BPF LSM runtime: ACTIVE (BPF listed in active LSMs)"
  else
    echo "BPF LSM runtime: INACTIVE (BPF absent from active LSMs)"
  fi
else
  echo "SecurityFS/LSMs: UNAVAILABLE (/sys/kernel/security/lsm missing)"
  echo "BPF LSM runtime: UNKNOWN (SecurityFS does not expose the active LSM list)"
  status=2
fi

lsm_config=""
for config_file in "/boot/config-${kernel_release}" "/usr/src/linux-headers-${kernel_release}/.config" "/proc/config.gz"; do
  if [[ -r "${config_file}" ]]; then
    if [[ "${config_file}" == *.gz ]]; then
      lsm_config="$(gzip -cd "${config_file}" 2>/dev/null | grep '^CONFIG_BPF_LSM=' || true)"
    else
      lsm_config="$(grep '^CONFIG_BPF_LSM=' "${config_file}" 2>/dev/null || true)"
    fi
  fi
  [[ -n "${lsm_config}" ]] && break
done
if [[ -n "${lsm_config}" ]]; then
  echo "CONFIG_BPF_LSM:  ${lsm_config#*=}"
else
  echo "CONFIG_BPF_LSM:  UNKNOWN (kernel config not exposed)"
fi

if mount | grep -q " cgroup2 "; then
  echo "cgroup v2:       MOUNTED"
else
  echo "cgroup v2:       NOT MOUNTED"
  status=2
fi
if mount | grep -qE "[[:space:]]/sys/kernel/security[[:space:]].*securityfs"; then
  echo "SecurityFS:      MOUNTED"
else
  echo "SecurityFS:      NOT MOUNTED or unavailable"
fi

if python3 - <<'PY'
import bcc
PY
then
  echo "BCC:             AVAILABLE"
else
  echo "BCC:             MISSING or not importable"
  status=2
fi

if command -v bpftool >/dev/null 2>&1; then
  if bpftool version >/dev/null 2>&1; then
    echo "bpftool:         AVAILABLE"
  else
    echo "bpftool:         INSTALLED BUT NOT WORKING for this kernel"
  fi
else
  echo "bpftool:         MISSING (optional; use alternative native testing package)"
fi

echo
echo "Required capabilities:"
if [[ "${EUID}" -eq 0 ]]; then
  echo "  Effective:      root (CAP_SYS_ADMIN/CAP_BPF/CAP_PERFMON equivalent)"
else
  grep '^CapEff:' /proc/self/status || true
  echo "  Effective:      non-root; run under sudo or grant CAP_BPF + CAP_PERFMON"
  status=2
fi

echo
if python3 -m kernelguard check --json >/dev/null 2>&1; then
  python3 -m kernelguard check
else
  echo "KernelGuard:     NOT IMPORTABLE from this Python environment"
  echo "  Install editable in a venv: python3 -m venv --system-site-packages .venv"
  echo "  Then: .venv/bin/python -m pip install -e \".[dev,validation]\""
  status=2
fi

exit "${status}"
