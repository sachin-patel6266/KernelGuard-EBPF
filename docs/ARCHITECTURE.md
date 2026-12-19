# KernelGuard Architecture

## High-Level Data Flow

```text
+-------------------------------------------------------------------------+
|                           Linux Kernel Space                            |
|                                                                         |
|  [Monitor eBPF Program: kernelguard_monitor.c]                          |
|    - TRACEPOINT syscalls:sys_enter_execve  (exec path + 4 argv slots)   |
|    - kprobe/kretprobe tcp_v4_connect       (IPv4 dst/src/port + retval) |
|    - kprobe/kretprobe tcp_v6_connect       (IPv6 dst/src/port + retval) |
|    - TRACEPOINT syscalls:sys_enter_openat  (write/create/trunc/append)  |
|    - kprobe vfs_write (optional, sampled)  (write byte counts)          |
|           |                                                             |
|           +--> PID / excluded PID / cgroup v2 BPF hash filters          |
|           +--> BPF_PERCPU_ARRAY scratch (376 B struct kg_event)         |
|           +--> BPF_PERF_OUTPUT(kg_events) + per-CPU stats               |
|                                                                         |
|  [Enforcement BPF LSM Program: kernelguard_lsm.c] (kernel >= 5.10)      |
|    - LSM_PROBE(bprm_check_security)  -> -EPERM on blocked exec paths    |
|    - LSM_PROBE(socket_connect)       -> -EPERM on LPM CIDR / port hit   |
|    - LSM_PROBE(file_open)            -> -EPERM via bpf_d_path() match   |
|           |                                                             |
|           +--> BPF_LPM_TRIE (IPv4/IPv6 CIDR), path arrays, port hash    |
|           +--> BPF_PERF_OUTPUT(kg_lsm_events) + per-CPU block stats     |
+----------------------------------|--------------------------------------+
                                   | perf ring buffer (376-byte ABI)
+----------------------------------v--------------------------------------+
|                         Python Userspace Controller                     |
|                                                                         |
|  BCCBPFBackend.poll() -> decode_event_bytes() -> bounded queue.Queue    |
|                                                         |               |
|                                                 worker thread           |
|                                                         |               |
|                     +-----------------------------------+               |
|                     v                                                   |
|              PolicyEngine (JSON rules, CIDR, globs, priority)           |
|                     |                                                   |
|        +------------+-------------+                                     |
|        v                          v                                     |
|  AuditDatabase (SQLite WAL)   AlertDispatcher (dedup, rate-limit,       |
|  batch writes, 0600 perms     stderr JSON, JSONL 0600, HTTPS webhook)   |
+-------------------------------------------------------------------------+
```

## Shared Binary ABI Contract

Both C (`src/kernelguard/bpf/kernelguard_events.h`) and Python (`src/kernelguard/bpf/abi.py`) enforce exact byte-for-byte alignment:

| Struct | Size (bytes) | Purpose |
|---|---:|---|
| `struct kg_runtime_config` | 32 | Filter mode, `self_pid`, `enforce_mode`, `fail_closed`, hook toggles |
| `struct kg_path_rule` | 56 | Bounded path rule (`len`, `flags`, `prefix[48]`) |
| `struct kg_lpm_v4_key` | 8 | IPv4 CIDR key (`prefixlen` + 4 bytes) |
| `struct kg_lpm_v6_key` | 20 | IPv6 CIDR key (`prefixlen` + 16 bytes) |
| `struct kg_event` | 376 | Perf buffer event payload (zero implicit padding, per-CPU scratch) |

Layout parity is verified directly by compiling `tests/abi_layout_check.c` with GCC and asserting matching `sizeof`/`offsetof` values against `ctypes.Structure` in `tests/test_abi.py`.

## Key Design Decisions

1. **Zero stack bloat**: `struct kg_event` (376 B) is always initialized in a `BPF_PERCPU_ARRAY` scratch map rather than the 512-byte BPF stack.
2. **Verifier-safe argv capture**: `sys_enter_execve` writes up to 4 arguments into fixed 24-byte slots (`args[i * 24]`), avoiding variable-offset destination pointer arithmetic.
3. **Dual-plane TCP correlation**: `kprobe__tcp_v4_connect` / `tcp_v6_connect` capture destination info from `uaddr` (before the socket struct is fully populated) and correlate with `kretprobe` return codes via `kg_tcp_inflight`.
4. **Boundary-safe path matching**: Prefix rules match on directory boundaries (`/etc/shadow` will not accidentally match `/etc/shadow.bak`) unless raw prefix flags are explicitly requested.
5. **Truthful BPF map compilation**: `policy/sync.py` explicitly emits warnings whenever a `block` rule uses userspace-only predicates (globs, `comm`, `args_contains`, `uid`/`pid`/`cgroup` combos) or exceeds kernel slot limits (`KG_MAX_PATH_RULES=16`, `KG_PATH_RULE_LEN-1=47` bytes).
6. **Non-blocking perf buffer**: Perf callbacks enqueue decoded events into a bounded `queue.Queue`; DB batching, alerting, and webhooks execute on a dedicated worker thread.
7. **System `python3-bpfcc` compatibility**: Core runtime depends exclusively on the Python standard library (+ `bcc` on Linux) to avoid virtualenv isolation breakage on Ubuntu 22.04/24.04.
