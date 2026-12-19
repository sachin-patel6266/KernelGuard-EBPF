# KernelGuard Security Model

## Least Privilege & Operator Safety

- **Self-exclusion**: KernelGuard always inserts its own PID into `kg_excluded_pids` / `kg_lsm_excluded_pids` to prevent self-deadlock or feedback loops.
- **Monitor-by-default**: Example configuration defaults to `"mode": "monitor"` and `"default_action": "audit"`. Active blocking requires **both** CLI/config `mode=enforce` **and** policy `enforcement_mode=enforce`.
- **Dry-run LSM mode**: Policies can set `"enforcement_mode": "dry_run"` to test BPF LSM hook matching and audit blocks without returning `-EPERM`.
- **Preferred synchronous enforcement**: BPF LSM hooks return `-EPERM` rather than sending `SIGKILL`, preserving clean syscall error handling and preventing abrupt state corruption.
- **Bounded kernel maps**: All BPF hash/array/LPM maps have hard compile-time ceilings to prevent unbounded kernel memory consumption.

## Privilege Requirements

- **Monitoring (`kernelguard_monitor.c`)**: Requires `root` or `CAP_BPF` + `CAP_PERFMON` (plus `CAP_SYS_ADMIN` for kprobes on kernels/configs restricting perf/kprobe access).
- **Active Enforcement (`kernelguard_lsm.c`)**: Requires `root` or `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_ADMIN` on Linux >= 5.10 with `CONFIG_BPF_LSM=y`, BTF (`/sys/kernel/btf/vmlinux`), and `bpf` enabled in `/sys/kernel/security/lsm`.

## Userspace Hardening

- **Zero shell execution**: No `subprocess(..., shell=True)` or shell string interpolation anywhere in the package.
- **Strict input validation**: Configuration keys, PIDs, cgroup paths (traversal check + root containment under `/sys/fs/cgroup`), JSON policy schema, CIDRs, ports, and webhook URLs are strictly validated.
- **SQLite audit safety**: WAL mode, parameterized SQL statements exclusively, `0600` file permissions on POSIX, retention pruning, and CSV formula-injection neutralization (`'`, prefixing `=`, `+`, `-`, `@`, `\t`, `\r`).
- **Alert webhook SSRF guard**: Requires `https://` and blocks private, loopback, link-local, and multicast IP literals unless `allow_insecure_webhook: true` is explicitly configured.
- **Log secret redaction**: Common credential patterns (`token=`, `secret=`, `password=`, `apikey=`, `Bearer ...`) are redacted automatically by JSON and text log formatters.
- **No silent fallbacks or fake success**: On unsupported OSes, missing BCC, missing kernel headers, missing privileges, or disabled BPF LSM, KernelGuard exits cleanly with an explicit actionable error rather than simulating kernel data.

## Threat Model & Limitations

KernelGuard protects against monitored process execution, outbound TCP egress, and write-intent file opens from processes within its filter scope. It does **not** defend against:
- Compromised `root` / `CAP_BPF` / kernel-module attackers who can unload eBPF programs or alter BPF maps.
- Non-TCP exfiltration (UDP, ICMP, DNS-over-UDP) unless extended with `sock_ops` / `socket_sendmsg` hooks.
- Syscalls bypassing `openat` (e.g., `io_uring` raw SQEs or direct `openat2` in monitor mode; note BPF LSM `file_open` **does** still cover `openat2` and `io_uring` opens inside the VFS layer).
- Filesystem path aliasing via pre-existing file descriptors passed across Unix sockets.
