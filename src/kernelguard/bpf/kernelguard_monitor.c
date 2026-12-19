/*
 * KernelGuard Monitor eBPF Program (BCC / Clang)
 *
 * Monitors runtime security telemetry without requiring CONFIG_BPF_LSM:
 *   - Process execution: TRACEPOINT_PROBE(syscalls, sys_enter_execve)
 *   - Outbound TCP connect: kprobe/kretprobe tcp_v4_connect & tcp_v6_connect
 *   - Write-intent file opens: TRACEPOINT_PROBE(syscalls, sys_enter_openat)
 *   - Optional sampled vfs_write telemetry: kprobe__vfs_write
 *
 * Filtering is performed in kernel space via PID, excluded PID, and cgroup v2
 * ID BPF hash maps to minimize perf buffer pressure and CPU overhead.
 */

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/fcntl.h>
#include <net/sock.h>

#include "kernelguard_events.h"

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

#define KG_WRITE_OPEN_MASK (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)

struct kg_tcp_inflight {
    kg_u64 timestamp_ns;
    kg_u64 cgroup_id;
    kg_u32 pid;
    kg_u32 tid;
    kg_u32 ppid;
    kg_u32 uid;
    kg_u32 gid;
    kg_u32 family;
    kg_u32 ip_version;
    kg_u16 src_port;
    kg_u16 dst_port;
    kg_u8  src_addr[16];
    kg_u8  dst_addr[16];
    char   comm[KG_COMM_LEN];
};

BPF_PERF_OUTPUT(kg_events);
BPF_ARRAY(kg_config, struct kg_runtime_config, 1);
BPF_HASH(kg_filter_pids, kg_u32, kg_u32, KG_MAX_FILTER_IDS);
BPF_HASH(kg_excluded_pids, kg_u32, kg_u32, KG_MAX_FILTER_IDS);
BPF_HASH(kg_filter_cgroups, kg_u64, kg_u32, KG_MAX_FILTER_IDS);
BPF_PERCPU_ARRAY(kg_stats, kg_u64, KG_STAT_MAX);
BPF_PERCPU_ARRAY(kg_event_scratch, struct kg_event, 1);
BPF_HASH(kg_tcp_inflight, kg_u64, struct kg_tcp_inflight, 8192);

static __always_inline void kg_inc_stat(kg_u32 idx) {
    kg_u64 *val = kg_stats.lookup(&idx);
    if (val) {
        *val += 1;
    }
}

static __always_inline struct kg_runtime_config *kg_get_config(void) {
    kg_u32 zero = 0;
    return kg_config.lookup(&zero);
}

static __always_inline kg_u32 kg_get_ppid(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = NULL;
    kg_u32 ppid = 0;

    if (!task) {
        return 0;
    }
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent) {
        bpf_probe_read_kernel(&ppid, sizeof(ppid), &parent->tgid);
    }
    return ppid;
}

static __always_inline int kg_should_monitor(struct kg_runtime_config *cfg,
                                             kg_u32 pid,
                                             kg_u64 cgroup_id) {
    if (cfg && cfg->self_pid != 0 && pid == cfg->self_pid) {
        return 0;
    }
    if (kg_excluded_pids.lookup(&pid) != NULL) {
        return 0;
    }
    if (cfg && cfg->filter_mode == KG_FILTER_MODE_ALLOWLIST) {
        if (kg_filter_pids.lookup(&pid) == NULL &&
            kg_filter_cgroups.lookup(&cgroup_id) == NULL) {
            kg_inc_stat(KG_STAT_FILTERED_OUT);
            return 0;
        }
    }
    return 1;
}

static __always_inline struct kg_event *kg_prepare_event(kg_u32 event_type,
                                                         kg_u32 pid,
                                                         kg_u32 tid,
                                                         kg_u64 cgroup_id) {
    kg_u32 zero = 0;
    struct kg_event *evt = kg_event_scratch.lookup(&zero);
    if (!evt) {
        return NULL;
    }
    __builtin_memset(evt, 0, sizeof(*evt));
    kg_u64 uid_gid = bpf_get_current_uid_gid();
    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->cgroup_id = cgroup_id;
    evt->event_type = event_type;
    evt->action = KG_ACTION_AUDIT;
    evt->pid = pid;
    evt->tid = tid;
    evt->ppid = kg_get_ppid();
    evt->uid = (kg_u32)uid_gid;
    evt->gid = (kg_u32)(uid_gid >> 32);
    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));
    return evt;
}

static __always_inline void kg_submit_event(void *ctx, struct kg_event *evt) {
    int rc = kg_events.perf_submit(ctx, evt, sizeof(*evt));
    if (rc != 0) {
        kg_inc_stat(KG_STAT_PERF_DROPS);
    }
}

/*
 * Process execution monitoring via syscalls:sys_enter_execve.
 * Captures executable path and up to KG_MAX_ARGV fixed-width argv slots.
 */
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct kg_runtime_config *cfg = kg_get_config();
    if (cfg && cfg->monitor_exec == 0) {
        return 0;
    }

    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    kg_u32 pid = (kg_u32)(pid_tgid >> 32);
    kg_u32 tid = (kg_u32)pid_tgid;
    kg_u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!kg_should_monitor(cfg, pid, cgroup_id)) {
        return 0;
    }

    struct kg_event *evt = kg_prepare_event(KG_EVENT_EXEC, pid, tid, cgroup_id);
    if (!evt) {
        return 0;
    }

    if (args->filename) {
        bpf_probe_read_user_str(evt->path, sizeof(evt->path), args->filename);
    }

    const char *const *argv = args->argv;
    if (argv) {
        #pragma unroll
        for (int i = 0; i < KG_MAX_ARGV; i++) {
            const char *argp = NULL;
            if (bpf_probe_read_user(&argp, sizeof(argp), &argv[i]) != 0 || !argp) {
                break;
            }
            bpf_probe_read_user_str(&evt->args[i * KG_ARG_SLOT_LEN],
                                    KG_ARG_SLOT_LEN,
                                    argp);
        }
    }

    kg_inc_stat(KG_STAT_EXEC_EVENTS);
    kg_submit_event(args, evt);
    return 0;
}

/*
 * TCP IPv4 outbound connection monitoring (kprobe entry + kretprobe return).
 */
int kprobe__tcp_v4_connect(struct pt_regs *ctx,
                           struct sock *sk,
                           struct sockaddr *uaddr,
                           int addr_len) {
    struct kg_runtime_config *cfg = kg_get_config();
    if (cfg && cfg->monitor_tcp == 0) {
        return 0;
    }
    if (!uaddr || addr_len < (int)sizeof(struct sockaddr_in)) {
        return 0;
    }

    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    kg_u32 pid = (kg_u32)(pid_tgid >> 32);
    kg_u32 tid = (kg_u32)pid_tgid;
    kg_u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!kg_should_monitor(cfg, pid, cgroup_id)) {
        return 0;
    }

    struct sockaddr_in sin = {};
    if (bpf_probe_read_kernel(&sin, sizeof(sin), uaddr) != 0) {
        return 0;
    }
    if (sin.sin_family != AF_INET) {
        return 0;
    }

    struct kg_tcp_inflight info = {};
    kg_u64 uid_gid = bpf_get_current_uid_gid();
    info.timestamp_ns = bpf_ktime_get_ns();
    info.cgroup_id = cgroup_id;
    info.pid = pid;
    info.tid = tid;
    info.ppid = kg_get_ppid();
    info.uid = (kg_u32)uid_gid;
    info.gid = (kg_u32)(uid_gid >> 32);
    info.family = AF_INET;
    info.ip_version = 4;
    info.dst_port = bpf_ntohs(sin.sin_port);
    __builtin_memcpy(info.dst_addr, &sin.sin_addr.s_addr, 4);

    if (sk) {
        kg_u32 saddr = 0;
        kg_u16 lport = 0;
        bpf_probe_read_kernel(&saddr, sizeof(saddr), &sk->__sk_common.skc_rcv_saddr);
        bpf_probe_read_kernel(&lport, sizeof(lport), &sk->__sk_common.skc_num);
        __builtin_memcpy(info.src_addr, &saddr, 4);
        info.src_port = lport;
    }

    bpf_get_current_comm(&info.comm, sizeof(info.comm));
    kg_tcp_inflight.update(&pid_tgid, &info);
    return 0;
}

int kretprobe__tcp_v4_connect(struct pt_regs *ctx) {
    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    struct kg_tcp_inflight *info = kg_tcp_inflight.lookup(&pid_tgid);
    if (!info) {
        return 0;
    }

    kg_u32 zero = 0;
    struct kg_event *evt = kg_event_scratch.lookup(&zero);
    if (evt) {
        __builtin_memset(evt, 0, sizeof(*evt));
        evt->timestamp_ns = info->timestamp_ns;
        evt->cgroup_id = info->cgroup_id;
        evt->event_type = KG_EVENT_TCP_CONNECT;
        evt->action = KG_ACTION_AUDIT;
        evt->pid = info->pid;
        evt->tid = info->tid;
        evt->ppid = info->ppid;
        evt->uid = info->uid;
        evt->gid = info->gid;
        evt->retval = (kg_s32)PT_REGS_RC(ctx);
        evt->family = info->family;
        evt->ip_version = info->ip_version;
        evt->src_port = info->src_port;
        evt->dst_port = info->dst_port;
        __builtin_memcpy(evt->src_addr, info->src_addr, 4);
        __builtin_memcpy(evt->dst_addr, info->dst_addr, 4);
        __builtin_memcpy(evt->comm, info->comm, sizeof(evt->comm));

        kg_inc_stat(KG_STAT_TCP_EVENTS);
        kg_submit_event(ctx, evt);
    }

    kg_tcp_inflight.delete(&pid_tgid);
    return 0;
}

/*
 * TCP IPv6 outbound connection monitoring (kprobe entry + kretprobe return).
 */
int kprobe__tcp_v6_connect(struct pt_regs *ctx,
                           struct sock *sk,
                           struct sockaddr *uaddr,
                           int addr_len) {
    struct kg_runtime_config *cfg = kg_get_config();
    if (cfg && cfg->monitor_tcp == 0) {
        return 0;
    }
    if (!uaddr || addr_len < (int)sizeof(struct sockaddr_in6)) {
        return 0;
    }

    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    kg_u32 pid = (kg_u32)(pid_tgid >> 32);
    kg_u32 tid = (kg_u32)pid_tgid;
    kg_u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!kg_should_monitor(cfg, pid, cgroup_id)) {
        return 0;
    }

    struct sockaddr_in6 sin6 = {};
    if (bpf_probe_read_kernel(&sin6, sizeof(sin6), uaddr) != 0) {
        return 0;
    }
    if (sin6.sin6_family != AF_INET6) {
        return 0;
    }

    struct kg_tcp_inflight info = {};
    kg_u64 uid_gid = bpf_get_current_uid_gid();
    info.timestamp_ns = bpf_ktime_get_ns();
    info.cgroup_id = cgroup_id;
    info.pid = pid;
    info.tid = tid;
    info.ppid = kg_get_ppid();
    info.uid = (kg_u32)uid_gid;
    info.gid = (kg_u32)(uid_gid >> 32);
    info.family = AF_INET6;
    info.ip_version = 6;
    info.dst_port = bpf_ntohs(sin6.sin6_port);
    __builtin_memcpy(info.dst_addr, &sin6.sin6_addr.in6_u.u6_addr8, 16);

    if (sk) {
        kg_u16 lport = 0;
        bpf_probe_read_kernel(&info.src_addr,
                              sizeof(info.src_addr),
                              &sk->__sk_common.skc_v6_rcv_saddr.in6_u.u6_addr8);
        bpf_probe_read_kernel(&lport, sizeof(lport), &sk->__sk_common.skc_num);
        info.src_port = lport;
    }

    bpf_get_current_comm(&info.comm, sizeof(info.comm));
    kg_tcp_inflight.update(&pid_tgid, &info);
    return 0;
}

int kretprobe__tcp_v6_connect(struct pt_regs *ctx) {
    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    struct kg_tcp_inflight *info = kg_tcp_inflight.lookup(&pid_tgid);
    if (!info) {
        return 0;
    }

    kg_u32 zero = 0;
    struct kg_event *evt = kg_event_scratch.lookup(&zero);
    if (evt) {
        __builtin_memset(evt, 0, sizeof(*evt));
        evt->timestamp_ns = info->timestamp_ns;
        evt->cgroup_id = info->cgroup_id;
        evt->event_type = KG_EVENT_TCP_CONNECT;
        evt->action = KG_ACTION_AUDIT;
        evt->pid = info->pid;
        evt->tid = info->tid;
        evt->ppid = info->ppid;
        evt->uid = info->uid;
        evt->gid = info->gid;
        evt->retval = (kg_s32)PT_REGS_RC(ctx);
        evt->family = info->family;
        evt->ip_version = info->ip_version;
        evt->src_port = info->src_port;
        evt->dst_port = info->dst_port;
        __builtin_memcpy(evt->src_addr, info->src_addr, 16);
        __builtin_memcpy(evt->dst_addr, info->dst_addr, 16);
        __builtin_memcpy(evt->comm, info->comm, sizeof(evt->comm));

        kg_inc_stat(KG_STAT_TCP_EVENTS);
        kg_submit_event(ctx, evt);
    }

    kg_tcp_inflight.delete(&pid_tgid);
    return 0;
}

/*
 * Filesystem write-intent monitoring via syscalls:sys_enter_openat.
 * Only reports opens carrying write/create/truncate/append flags.
 */
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    struct kg_runtime_config *cfg = kg_get_config();
    if (cfg && cfg->monitor_write == 0) {
        return 0;
    }

    kg_u64 open_flags = (kg_u64)args->flags;
    if ((open_flags & KG_WRITE_OPEN_MASK) == 0) {
        return 0;
    }

    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    kg_u32 pid = (kg_u32)(pid_tgid >> 32);
    kg_u32 tid = (kg_u32)pid_tgid;
    kg_u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!kg_should_monitor(cfg, pid, cgroup_id)) {
        return 0;
    }

    struct kg_event *evt = kg_prepare_event(KG_EVENT_FILE_OPEN, pid, tid, cgroup_id);
    if (!evt) {
        return 0;
    }

    evt->flags = KG_EVT_FLAG_WRITE_INTENT;
    if (open_flags & O_TRUNC) {
        evt->flags |= KG_EVT_FLAG_TRUNC;
    }
    if (open_flags & O_CREAT) {
        evt->flags |= KG_EVT_FLAG_CREAT;
    }
    if (open_flags & O_APPEND) {
        evt->flags |= KG_EVT_FLAG_APPEND;
    }

    if (args->filename) {
        bpf_probe_read_user_str(evt->path, sizeof(evt->path), args->filename);
    }

    kg_inc_stat(KG_STAT_FILE_EVENTS);
    kg_submit_event(args, evt);
    return 0;
}

/*
 * Optional high-volume write syscall telemetry via kprobe__vfs_write.
 * Sampling mask in kg_config.sample_write_mask keeps overhead bounded
 * (0 = emit every write, e.g. 0x3f = emit 1 of every 64 writes).
 */
int kprobe__vfs_write(struct pt_regs *ctx,
                      struct file *file,
                      const char *buf,
                      size_t count,
                      loff_t *pos) {
    struct kg_runtime_config *cfg = kg_get_config();
    if (!cfg || cfg->monitor_write == 0) {
        return 0;
    }
    if (cfg->sample_write_mask == 0xFFFFFFFFU) {
        /* Sentinel value disables vfs_write sampling while keeping openat active. */
        return 0;
    }

    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    kg_u32 pid = (kg_u32)(pid_tgid >> 32);
    kg_u32 tid = (kg_u32)pid_tgid;
    kg_u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!kg_should_monitor(cfg, pid, cgroup_id)) {
        return 0;
    }

    if (cfg->sample_write_mask != 0) {
        kg_u64 ts = bpf_ktime_get_ns();
        if ((ts & (kg_u64)cfg->sample_write_mask) != 0) {
            return 0;
        }
    }

    struct kg_event *evt = kg_prepare_event(KG_EVENT_VFS_WRITE, pid, tid, cgroup_id);
    if (!evt) {
        return 0;
    }

    evt->byte_count = (kg_u64)count;
    evt->flags = KG_EVT_FLAG_WRITE_INTENT;

    if (file) {
        struct dentry *dentry = NULL;
        struct qstr d_name = {};
        bpf_probe_read_kernel(&dentry, sizeof(dentry), &file->f_path.dentry);
        if (dentry) {
            bpf_probe_read_kernel(&d_name, sizeof(d_name), &dentry->d_name);
            if (d_name.name) {
                bpf_probe_read_kernel_str(evt->path, sizeof(evt->path), d_name.name);
            }
        }
    }

    kg_inc_stat(KG_STAT_WRITE_EVENTS);
    kg_submit_event(ctx, evt);
    return 0;
}
