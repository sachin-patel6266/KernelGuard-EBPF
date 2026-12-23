# Phase 2 Audit Report

## Scope and baseline

Audited the Python package, policy/ABI/loader/controller/CLI/database code, both
BPF C programs, existing tests, and Ubuntu scripts. The repository baseline is
commit `54b62f3` and its existing test suite was the starting point. Linux runtime
verification was performed in Ubuntu 24.04 WSL2 on kernel
`6.18.58.1-microsoft-standard-WSL2`.

## Verified environment findings

- Architecture is `x86_64`; Python is `3.12.3`; Clang/LLVM 18.1.3 are present.
- GCC, kernel headers for the running release, `/sys/kernel/btf/vmlinux`, cgroup
  v2, and the system BCC module (`0.29.1`) are available.
- A `bpftool` executable exists, but it is a wrapper for kernel-specific tools and
  reports that `linux-tools-6.18.58.1-microsoft-standard-WSL2` is unavailable.
- `/sys/kernel/security/lsm` is absent. This is runtime evidence that active BPF
  LSM attachment cannot be assumed. `CONFIG_BPF_LSM=y` is not sufficient; the
  active LSM list and successful hook attachment must both be verified.
- Baseline Linux tests could not start because pytest was absent from system
  Python. The existing Windows pytest result was reported as 54 passing tests, but
  the package was not importable in the WSL system Python.

## Findings

1. **System/site-package separation.** `pyproject.toml` intentionally has no runtime
   dependencies, while Ubuntu BCC is a system package. A normal isolated venv
   cannot import `bcc`; the project needs a documented `--system-site-packages`
   venv workflow rather than `--break-system-packages`.

2. **Linux environment script was insufficient.** It checked a few paths but did
   not separately report kernel configuration, runtime active LSMs, attachment
   capability, SecurityFS, LLVM, BCC, or required effective capabilities.

3. **Automatic enforcement risk in the live script.** The verification script
   selected `enforce` whenever `bpf` was observed, which could create blocking
   behavior for broad or unexpected targets. Live verification must default to
   monitor/dry-run and require explicit opt-in.

4. **Installer package risk.** `install_ubuntu.sh` attempted a kernel-specific
   `bpftool` package and fell back to `pip --break-system-packages`. The package
   must remain optional and the Python install must not mutate system Python by
   default.

5. **Monitor path semantics.** `openat` receives the filename supplied by the
   caller. A relative or truncated filename is not a canonical absolute path.
   `vfs_write` emits a dentry basename rather than a resolved full path. These
   events are telemetry only and must not be presented as canonical paths.

6. **Trace coverage is incomplete.** Monitoring currently covers `openat`, not
   `openat2` or legacy `open`, and BPF LSM only observes `file_open`; this leaves
   some file-open variants outside the stated coverage but is not unsafe.

7. **Verifier/API assumptions need live checking.** `bpf_d_path()`, BCC
   `LSM_PROBE`, kprobe names, `struct sockaddr` layouts, and WSL's BPF privileges
   cannot be certified by static tests or Clang presence alone. Compilation and
   attachment must be measured separately.

8. **BPF LSM attachment truthfulness.** The loader sets `lsm_attached` after
   constructing a BCC object, but there is no independent runtime check that the
   hook link remains attached or that the kernel accepted every LSM hook.

9. **Socket inflight lifecycle.** IPv4/IPv6 kprobes store inflight data by
   `pid_tgid`. Long-running or unusually nested connections can leave stale
   entries until overwritten or the map is cleared. It is bounded by 8192 entries,
   but stale entries may pair with later return probes.

10. **Fail-open/fail-closed semantics.** Fail-closed is not consistently an
    unconditional policy. Missing scratch/event allocation or read failures can
    return zero or `-EPERM` depending on hook and condition. The chosen behavior
    must remain explicit and documented, and no broad fail-closed policy should be
    enabled automatically.

11. **Policy synchronization semantics.** Complex rules with `any` or mixed
    predicates are intentionally excluded from kernel maps, but userspace still
    evaluates them. `_kernel_unsupported_reason` and reports must remain visible
    so an operator does not assume every userspace block is synchronized to LSM.

12. **Map type and data issues.** Current monitor and LSM maps are generally
    bounded and aligned. LPM keys require exact packed network-byte or
    sockaddr-address representation, and port/LPM synchronization must be verified
    with live map reads rather than only unit helpers.

13. **Lifecycle leak risk.** If monitor load succeeds and LSM load fails, `close`
    cleans both objects. If `start` fails before a callback is registered, state is
    cleaned. Perf callback decode errors are counted. There is no explicit close
    of a `perf_buffer` independently before `BPF.cleanup`, although BCC cleanup
    should own this resource.

14. **Unsafe live script behavior.** The live script currently can run `enforce`
    automatically and includes a file block plus network/echo policy; it needs
    explicit `--enforce` opt-in and isolated loopback/temp targets.

## Required Phase 2 changes

- Improve capability and environment diagnostics.
- Add a reproducible editable venv/install workflow that imports system BCC safely.
- Separate monitor compilation/loading from LSM attachment verification.
- Improve live scripts: monitor default, isolated loopback and temp-file tests,
  IPv4/IPv6 coverage, and explicit enforcement opt-in.
- Add BPF loader diagnostics for compile/load/attach results.
- Add focused ABI/decode/map synchronization/live-only tests.

## Phase 2 verification result in this WSL2 environment

- The editable venv workflow successfully resolved `kernelguard` and system BCC
  (`bcc 0.29.1`) in Python 3.12.
- Linux pytest completed with 55 passing and 1 live prerequisite skip.
- The kernel environment check correctly separates kernel configuration, active
  LSM runtime state, and attachment capability. On this WSL2 host,
  `/sys/kernel/security/lsm` is unavailable and `CONFIG_BPF_LSM=y` is not
  evidence of runtime attachment.
- The monitor BPF diagnostic was not successful: BCC could not find usable
  kernel headers and `modprobe kheaders` was denied, so no live BPF attachment
  or monitoring event is claimed.
- No BPF LSM attachment was attempted or claimed. BPF LSM enforcement remains
  explicitly opt-in and defaults to monitor/dry-run behavior.
