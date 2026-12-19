# Hardware, OS, and Kernel Limitations

## Development Host Verification Scope

This repository was developed and verified in a **Windows (PowerShell 5.1)** environment **without** WSL, Docker, Clang/LLVM, Linux kernel headers, or `python3-bpfcc`.

| Verification Category | Status on Current Host | Required Environment |
|---|---|---|
| Python unit tests (`pytest`) | Verified locally | Any Python >= 3.10 |
| Integration tests (explicit test double in `tests/`) | Verified locally | Any Python >= 3.10 |
| C ABI struct layout (`gcc` + `_Static_assert` vs `ctypes`) | Verified locally (MinGW GCC) | GCC / Clang |
| Static checks (`ruff`, `mypy --strict`, `bandit`) | Verified locally | Dev tools |
| Userspace pipeline benchmarks (`benchmarks/bench_pipeline.py`) | Verified locally | Any Python >= 3.10 |
| Static eBPF C contract checks (`tests/test_ebpf_static.py`) | Verified locally | Any Python >= 3.10 |
| eBPF Clang/LLVM compilation & kernel verifier load | **Not executed here** | Ubuntu Linux 22.04 / 24.04 |
| Live `execve` / `tcp_v4_connect` / `openat` telemetry | **Not executed here** | Ubuntu Linux >= 5.4 + BCC + root |
| Live BPF LSM `-EPERM` active blocking | **Not executed here** | Ubuntu Linux >= 5.10 + BTF + `lsm=bpf` |

## Linux Kernel Compatibility Matrix

| Feature | Minimum Kernel | Ubuntu 22.04 (5.15 / 6.5) | Ubuntu 24.04 (6.8) |
|---|---|---|---|
| `sys_enter_execve` + `sys_enter_openat` monitoring | 5.4+ | Supported | Supported |
| `tcp_v4_connect` / `tcp_v6_connect` kprobe monitoring | 5.4+ | Supported | Supported |
| `vfs_write` optional sampled kprobe | 5.4+ | Supported | Supported |
| `bpf_get_current_cgroup_id()` (cgroup v2) | 4.18+ | Supported (cgroup v2 default) | Supported |
| `BPF_LPM_TRIE` CIDR maps | 4.11+ | Supported | Supported |
| BPF LSM (`bprm_check_security`, `socket_connect`) | 5.7+ + `lsm=bpf` | Requires GRUB `lsm=...,bpf` if not default | Check `/sys/kernel/security/lsm` |
| BPF LSM `file_open` with `bpf_d_path()` | 5.10+ + `lsm=bpf` | Supported when `lsm=bpf` active | Supported when `lsm=bpf` active |

## Known Technical Constraints

1. **Path rule length**: Kernel BPF LSM path rules store prefixes up to **47 bytes** (`KG_PATH_RULE_LEN - 1`) and up to **16 rules** per hook (`KG_MAX_PATH_RULES`). Deeper paths or additional rules trigger explicit warnings during policy sync (`validate-policy --show-bpf-map`).
2. **Event path truncation**: Event payload paths are truncated to 159 bytes (`KG_PATH_LEN - 1`) and `execve` captures the first 4 argv entries (23 bytes each) to stay strictly compatible with verifier bounds on Linux 5.15+.
3. **`openat2` in monitor mode**: `kernelguard_monitor.c` hooks `syscalls:sys_enter_openat`. Processes invoking `openat2` directly are still enforced by BPF LSM `file_open`, while monitor-only visibility can be extended by adding a `sys_enter_openat2` tracepoint where available.
4. **Windows / WSL1**: WSL1 does not expose a real Linux kernel BPF subsystem. WSL2 with a custom BPF/LSM-enabled kernel or a native Ubuntu 22.04/24.04 VM is required for live kernel verification.
5. **BCC vs libbpf CO-RE**: This implementation uses BCC (`python3-bpfcc`) as requested, which compiles C at runtime via Clang/LLVM and requires matching `linux-headers-$(uname -r)` on the target host.
6. **Ubuntu `lsm=bpf` boot parameter**: Stock Ubuntu kernels compile `CONFIG_BPF_LSM=y` and ship BTF, but often omit `bpf` from the default `GRUB_CMDLINE_LINUX_DEFAULT` `lsm=` list. Verify with `cat /sys/kernel/security/lsm`.
