#!/usr/bin/env bash
# End-to-end live verification script for Ubuntu Linux (22.04 / 24.04).
# Exercises:
#   1. execve monitoring
#   2. TCP connect monitoring (to loopback listener)
#   3. file_open write-intent monitoring
#   4. BPF LSM active blocking (if BPF LSM is enabled)
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run as root: sudo bash scripts/verify_live_ubuntu.sh" >&2
  exit 1
fi

WORKDIR="$(mktemp -d /tmp/kernelguard-verify.XXXXXX)"
DB_PATH="${WORKDIR}/verify_audit.db"
ALERT_PATH="${WORKDIR}/verify_alerts.jsonl"
TEST_FILE="${WORKDIR}/blocked_target.txt"
POLICY_PATH="${WORKDIR}/verify_policy.json"
KG_PID=""

cleanup() {
  if [[ -n "${KG_PID}" ]] && kill -0 "${KG_PID}" 2>/dev/null; then
    kill -TERM "${KG_PID}" 2>/dev/null || true
    wait "${KG_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

MODE="monitor"
if [[ "${1:-}" == "--enforce" ]]; then
  if ! grep -qw "bpf" /sys/kernel/security/lsm 2>/dev/null; then
    echo "ERROR: Refusing --enforce; BPF LSM is not active in /sys/kernel/security/lsm." >&2
    exit 2
  fi
  MODE="enforce"
elif [[ "${1:-}" != "" ]]; then
  echo "Usage: sudo bash scripts/verify_live_ubuntu.sh [--enforce]" >&2
  exit 2
fi

cat > "${POLICY_PATH}" <<JSON
{
  "schema_version": "1.0",
  "name": "live-verify",
  "default_action": "audit",
  "enforcement_mode": "${MODE}",
  "rules": [
    {
      "id": "verify-block-target-file",
      "description": "Block or alert on write-intent open to verification target file",
      "enabled": true,
      "event": "file_write",
      "action": "block",
      "severity": "critical",
      "priority": 950,
      "match": {
        "path_exact": ["${TEST_FILE}"]
      }
    },
    {
      "id": "verify-alert-echo-exec",
      "description": "Record /bin/echo execution",
      "enabled": true,
      "event": "execve",
      "action": "alert",
      "severity": "medium",
      "priority": 800,
      "match": {
        "path_exact": ["/bin/echo", "/usr/bin/echo"]
      }
    },
    {
      "id": "verify-block-port-59999",
      "description": "Block or alert on TCP connect to localhost port 59999",
      "enabled": true,
      "event": "tcp_connect",
      "action": "block",
      "severity": "high",
      "priority": 900,
      "match": {
        "dst_ports": [59999]
      }
    }
  ]
}
JSON

echo "=== Starting KernelGuard in mode=${MODE} ==="
python3 -m kernelguard run \
  --policy "${POLICY_PATH}" \
  --mode "${MODE}" \
  --db "${DB_PATH}" \
  --alert-file "${ALERT_PATH}" \
  --duration 10 \
  --log-level INFO &
KG_PID=$!

sleep 2

echo "--- Trigger 1: execve ---"
/bin/echo "kernelguard-exec-probe" >/dev/null

echo "--- Trigger 2: TCP connect to 127.0.0.1:59999 ---"
python3 - <<'PY' || true
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect(("127.0.0.1", 59999))
except OSError as exc:
    print("TCP connect result:", type(exc).__name__, exc.errno, exc.strerror)
finally:
    s.close()
PY

echo "--- Trigger 2b: IPv6 loopback TCP connect to ::1 port 59998 ---"
python3 - <<'PY' || true
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect(("::1", 59998))
except OSError as exc:
    print("IPv6 TCP connect result:", type(exc).__name__, exc.errno, exc.strerror)
finally:
    s.close()
PY

echo "--- Trigger 3: write-intent open to ${TEST_FILE} ---"
python3 - "${TEST_FILE}" <<'PY' || true
import sys
path = sys.argv[1]
try:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("should-be-blocked-in-enforce-mode\n")
    print("FILE write succeeded (expected in monitor mode)")
except PermissionError as exc:
    print("FILE write BLOCKED with EPERM (expected in enforce mode):", exc)
PY

wait "${KG_PID}"
KG_PID=""

echo
echo "=== SQLite Audit Summary ==="
python3 -m kernelguard stats --db "${DB_PATH}"
echo
echo "=== Recent Alerts ==="
python3 -m kernelguard alerts --db "${DB_PATH}" --limit 20
