#!/usr/bin/env bash
# KernelGuard Ubuntu 22.04 / 24.04 dependency installer.
# Configures GCC, Clang, LLVM, Linux headers, BCC, Python tooling, and installs KernelGuard.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run with sudo: sudo bash scripts/install_ubuntu.sh" >&2
  exit 1
fi

if [[ ! -f /etc/os-release ]]; then
  echo "ERROR: Cannot detect Linux distribution (/etc/os-release missing)." >&2
  exit 1
fi
# shellcheck source=/dev/null
source /etc/os-release
echo "Detected OS: ${PRETTY_NAME:-unknown} (kernel $(uname -r))"

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  build-essential \
  gcc \
  g++ \
  clang \
  llvm \
  libelf-dev \
  libclang-dev \
  zlib1g-dev \
  libfl-dev \
  python3 \
  python3-pip \
  python3-venv \
  python3-dev \
  python3-bpfcc \
  bpfcc-tools \
  "linux-headers-$(uname -r)" \
  ca-certificates \
  curl \
  iproute2

# Verify BCC import using system Python (which owns python3-bpfcc).
python3 - <<'PY'
import bcc
print("BCC import OK:", getattr(bcc, "__version__", "installed"))
PY

# Install KernelGuard in an isolated venv while explicitly inheriting Ubuntu's
# system BCC package. Do not use --break-system-packages.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_PATH="${REPO_ROOT}/.venv"
python3 -m venv --system-site-packages "${VENV_PATH}"
"${VENV_PATH}/bin/python" -m pip install --no-build-isolation --editable \
  "${REPO_ROOT}[dev,validation]"

"${VENV_PATH}/bin/python" - <<'PY'
import bcc
import kernelguard
print("BCC import OK:", getattr(bcc, "__version__", "installed"))
print("KernelGuard import OK:", kernelguard.__version__)
PY

echo
echo "Installation complete. Run environment check next:"
echo "  sudo python3 -m kernelguard check"
echo
echo "Note: To enable active blocking (BPF LSM), verify /sys/kernel/security/lsm contains 'bpf'."
echo "If missing, add lsm=landlock,lockdown,yama,integrity,apparmor,bpf to GRUB_CMDLINE_LINUX_DEFAULT,"
echo "run 'sudo update-grub', and reboot."
