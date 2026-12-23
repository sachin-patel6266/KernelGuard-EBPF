#!/usr/bin/env bash
# Compile/load BCC objects for diagnostics. Monitor loading is never enforcement.
# BPF LSM attachment is opt-in and only attempted with --lsm.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export REPO_ROOT

LSM_MODE=0
if [[ "${1:-}" == "--lsm" ]]; then
  LSM_MODE=1
elif [[ "${1:-}" != "" ]]; then
  echo "Usage: sudo bash scripts/compile_bpf_diagnostic.sh [--lsm]" >&2
  exit 2
fi

python3 - <<'PY'
from pathlib import Path
import platform
import os

source_dir = Path(os.environ["REPO_ROOT"]) / "src" / "kernelguard" / "bpf"

try:
    from bcc import BPF
except Exception as exc:
    print(f"FAIL: BCC import: {exc}")
    raise SystemExit(2)

print("Platform:", platform.system(), platform.release())
monitor = source_dir / "kernelguard_monitor.c"
lsm = source_dir / "kernelguard_lsm.c"
print("Monitor source:", monitor)

cflags = [f"-I{source_dir}", "-Wno-macro-redefined", "-O2"]
try:
    bpf = BPF(text=monitor.read_text(encoding="utf-8"), cflags=cflags)
    print("PASS: monitor BPF object compiled and loaded")
    bpf.cleanup()
except Exception as exc:
    print(f"FAIL: monitor compile/load: {exc}")
    raise SystemExit(3)

print("LSM source:", lsm)
raise SystemExit(0)
PY

if [[ "${LSM_MODE}" -eq 1 ]]; then
  if [[ "${EUID}" -ne 0 ]]; then
    echo "FAIL: --lsm requires root for a live attachment test" >&2
    exit 2
  fi
  if [[ ! -f /sys/kernel/security/lsm ]] || ! grep -qw "bpf" /sys/kernel/security/lsm; then
    echo "FAIL: refusing LSM attachment; BPF is not active in /sys/kernel/security/lsm" >&2
    exit 2
  fi
  python3 - <<'PY'
from pathlib import Path
import os
from bcc import BPF

source_dir = Path(os.environ["REPO_ROOT"]) / "src" / "kernelguard" / "bpf"
lsm = source_dir / "kernelguard_lsm.c"
try:
    bpf = BPF(text=lsm.read_text(encoding="utf-8"), cflags=[
        f"-I{source_dir}", "-Wno-macro-redefined", "-O2"
    ])
    print("PASS: BPF LSM object compiled and attached")
except Exception as exc:
    print(f"FAIL: BPF LSM compile/attach: {exc}")
    raise SystemExit(3)
finally:
    if "bpf" in locals():
        bpf.cleanup()
PY
fi
