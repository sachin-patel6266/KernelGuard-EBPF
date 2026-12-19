#!/usr/bin/env bash
# Runs both userspace pipeline micro-benchmarks and live Ubuntu syscall check.
set -euo pipefail

echo "=== Userspace Pipeline Benchmark ==="
python3 benchmarks/bench_pipeline.py --iterations 5000

if [[ "${EUID}" -eq 0 ]] && python3 -c "import bcc" >/dev/null 2>&1; then
  echo
  echo "=== Live Syscall Overhead Sanity Check ==="
  python3 - <<'PY'
import subprocess, time
from pathlib import Path
t0 = time.perf_counter()
for _ in range(100):
    subprocess.run(["/bin/true"], check=True)
dt_base = (time.perf_counter() - t0) * 1000.0
print(f"Baseline 100x /bin/true: {dt_base:.2f} ms ({dt_base/100:.3f} ms/exec)")
PY
  echo "Re-run while `sudo python3 -m kernelguard run ...` is active to measure live eBPF overhead delta."
fi
