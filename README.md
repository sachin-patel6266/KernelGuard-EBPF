# KernelGuard

**eBPF-Powered Runtime Security Sandbox for Linux**

KernelGuard is a modular, type-safe runtime security monitor and active enforcement sandbox built with **C/eBPF (BCC)** kernel programs and a **zero-dependency Python stdlib** controller. It monitors process execution (`execve`), outbound TCP connections (`IPv4`/`IPv6`), and write-intent filesystem access (`openat` + optional sampled `vfs_write`), evaluates events against a validated **JSON security policy engine**, and enforces synchronous kernel-level blocking (`-EPERM`) via **BPF LSM** when supported.

---

## Features

- **Real C/eBPF Monitor Program (`kernelguard_monitor.c`)**
  - `TRACEPOINT_PROBE(syscalls, sys_enter_execve)` with verifier-safe fixed-slot `argv` capture
  - `kprobe`/`kretprobe` on `tcp_v4_connect` and `tcp_v6_connect` (captures destination address/port and return code)
  - `TRACEPOINT_PROBE(syscalls, sys_enter_openat)` filtered to write-intent flags (`O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND`)
  - Optional sampled `kprobe__vfs_write` for write volume telemetry
  - Kernel-space PID, excluded-PID (always includes self), and **cgroup v2** inode ID filtering
- **Real C/eBPF Active Enforcement Program (`kernelguard_lsm.c`)**
  - `LSM_PROBE(bprm_check_security)` — synchronous `-EPERM` exec blocking
  - `LSM_PROBE(socket_connect)` — synchronous `-EPERM` IPv4/IPv6 CIDR (`BPF_LPM_TRIE`) and TCP port blocking
  - `LSM_PROBE(file_open)` — synchronous `-EPERM` write-intent blocking via `bpf_d_path()`
  - Supports `monitor`, `dry_run`, and `enforce` modes without killing unrelated processes
- **JSON Security Policy Engine (`kernelguard.policy`)**
  - Strict schema validation (zero external runtime dependency)
  - Priority-ordered rules, CIDR networks, ports, exact/boundary-safe prefix/glob paths, UID/PID/cgroup/comm/args matching
  - Truthful kernel BPF map compiler (`compile_policy_for_bpf`) reporting kernel-enforced vs userspace-only rules and slot limits
  - Atomic policy hot-reload on `SIGHUP`
- **Audit, Alerting & CLI**
  - SQLite WAL audit database (`0600` perms, parameterized queries, batched writes, retention pruning, safe JSON/CSV export)
  - Real-time deduplicated, rate-limited alert dispatcher (stderr JSON, `0600` JSONL file, SSRF-guarded HTTPS webhook)
  - Structured JSON/text logging with credential redaction
  - Truthful host capability probe (`kernelguard check`) — never fakes eBPF execution on unsupported systems

---

## Repository Layout

```text
kernelguard/
├── configs/
│   ├── kernelguard.example.json
│   └── policies/
│       ├── default-monitor.json
│       ├── strict-sandbox.json
│       └── container-guard.json
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SECURITY.md
│   └── LIMITATIONS.md
├── scripts/
│   ├── install_ubuntu.sh
│   ├── check_kernel_env.sh
│   ├── verify_live_ubuntu.sh
│   └── benchmark_ubuntu.sh
├── src/kernelguard/
│   ├── bpf/
│   │   ├── kernelguard_events.h
│   │   ├── kernelguard_monitor.c
│   │   ├── kernelguard_lsm.c
│   │   ├── abi.py
│   │   └── loader.py
│   ├── policy/
│   ├── storage/
│   ├── alerting/
│   ├── capabilities.py
│   ├── cgroup.py
│   ├── config.py
│   ├── controller.py
│   ├── logging_setup.py
│   └── cli.py
├── benchmarks/bench_pipeline.py
└── tests/
```

---

## Installation (Ubuntu 22.04 / 24.04)

```bash
# 1. Clone and enter repository
git clone <your-repo-url> kernelguard
cd kernelguard
git checkout development

# 2. Install GCC, Clang, LLVM, Linux headers, BCC, and KernelGuard
sudo bash scripts/install_ubuntu.sh

# 3. Verify kernel capabilities, BTF, BPF LSM, cgroup v2, and BCC
sudo bash scripts/check_kernel_env.sh
```

### Enabling BPF LSM for Active Blocking (Ubuntu)

Check whether `bpf` is active:

```bash
cat /sys/kernel/security/lsm
```

If `bpf` is missing, append it to `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub`:

```text
GRUB_CMDLINE_LINUX_DEFAULT="quiet splash lsm=landlock,lockdown,yama,integrity,apparmor,bpf"
```

Then apply and reboot:

```bash
sudo update-grub
sudo reboot
```

---

## Usage

### 1. Environment & Policy Checks (safe without root)

```bash
python3 -m kernelguard check --json
python3 -m kernelguard validate-policy configs/policies/strict-sandbox.json --show-bpf-map
python3 -m kernelguard init-config --output local/kernelguard.json
```

### 2. Run in Monitor Mode (observe + alert)

```bash
sudo python3 -m kernelguard run \
  --policy configs/policies/default-monitor.json \
  --mode monitor \
  --db var/kernelguard_audit.db \
  --alert-file var/kernelguard_alerts.jsonl
```

### 3. Run in Active Enforcement Mode (BPF LSM `-EPERM`)

```bash
sudo python3 -m kernelguard run \
  --policy configs/policies/strict-sandbox.json \
  --mode enforce \
  --cgroup /sys/fs/cgroup/kernelguard-demo.slice \
  --db var/kernelguard_audit.db \
  --alert-file var/kernelguard_alerts.jsonl
```

### 4. Query, Export, and Maintain Audit Logs

```bash
python3 -m kernelguard events --db var/kernelguard_audit.db --limit 25
python3 -m kernelguard alerts --db var/kernelguard_audit.db --severity critical
python3 -m kernelguard stats --db var/kernelguard_audit.db --json
python3 -m kernelguard export --db var/kernelguard_audit.db --format csv --output var/events.csv
python3 -m kernelguard prune --db var/kernelguard_audit.db --days 30
```

### 5. Live Ubuntu Verification & Benchmarks

```bash
sudo bash scripts/verify_live_ubuntu.sh
sudo bash scripts/benchmark_ubuntu.sh
```

---

## Testing & Quality Checks

```bash
# Unit & integration tests with coverage
pytest --cov=kernelguard

# C struct ABI parity check (GCC)
gcc -Wall -Wextra -Werror -std=c11 -DKG_USERSPACE -Isrc/kernelguard/bpf \
  tests/abi_layout_check.c -o tests/abi_layout_check && ./tests/abi_layout_check

# Lint, types, and security checks
ruff check src tests benchmarks
mypy src
bandit -r src
```

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the exact verification matrix and kernel/hardware constraints.

---

## License

MIT License — see [LICENSE](LICENSE).
