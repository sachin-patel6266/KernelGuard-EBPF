#!/usr/bin/env bash
# KernelGuard Linux kernel & toolchain preflight check.
set -euo pipefail

echo "=== KernelGuard Kernel Environment Check ==="
echo "Kernel:    $(uname -r)"
echo "Arch:      $(uname -m)"
echo "OS:        $(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || echo unknown)"

for tool in gcc clang llvm-config python3 bpftool; do
  if command -v "${tool}" >/dev/null 2>&1; then
    echo "Tool OK:   ${tool} -> $(command -v "${tool}")"
  else
    echo "Tool MISS: ${tool}"
  fi
done

if [[ -d "/lib/modules/$(uname -r)/build" ]]; then
  echo "Headers:   OK (/lib/modules/$(uname -r)/build)"
else
  echo "Headers:   MISSING (/lib/modules/$(uname -r)/build)"
fi

if [[ -f /sys/kernel/btf/vmlinux ]]; then
  echo "BTF:       OK (/sys/kernel/btf/vmlinux)"
else
  echo "BTF:       MISSING"
fi

if [[ -f /sys/kernel/security/lsm ]]; then
  LSMS="$(cat /sys/kernel/security/lsm)"
  echo "LSMs:      ${LSMS}"
  if [[ ",${LSMS}," == *",bpf,"* ]]; then
    echo "BPF LSM:   ENABLED"
  else
    echo "BPF LSM:   DISABLED (active blocking unavailable; monitor mode works)"
  fi
else
  echo "LSMs:      UNAVAILABLE (/sys/kernel/security/lsm missing)"
fi

if mount | grep -q "type cgroup2"; then
  echo "cgroup v2: MOUNTED"
else
  echo "cgroup v2: NOT MOUNTED"
fi

echo
python3 -m kernelguard check || true
