/*
 * KernelGuard Active Enforcement BPF LSM Program (BCC / Clang)
 *
 * Requires Linux kernel >= 5.7 built with CONFIG_BPF_LSM=y, BTF enabled
 * (/sys/kernel/btf/vmlinux), and "bpf" active in /sys/kernel/security/lsm.
 *
 * Enforcement hooks (return -EPERM to block synchronously in-kernel):
 *   - LSM_PROBE(bprm_check_security): blocks denied executable paths
 *   - LSM_PROBE(socket_connect):      blocks denied IPv4/IPv6 CIDRs or TCP ports
 *   - LSM_PROBE(file_open):           blocks write-intent opens on denied paths
 *
 * Design notes:
 *   - Always excludes self_pid and kg_excluded_pids to prevent operator lockout.
 *   - Respects enforce_mode: 0 logs dry-run blocks (returns 0), 1 returns -EPERM.
 *   - All path/IP/port rules are synced dynamically from Python policy engine.
 */

#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/binfmts.h>
#include <linux/socket.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/fcntl.h>
#include <linux/errno.h>

#include "kernelguard_events.h"

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#ifndef SOCK_STREAM
#define SOCK_STREAM 1
#endif
#ifndef EPERM
#define EPERM 1
#endif

#define KG_WRITE_OPEN_MASK (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND)

BPF_PERF_OUTPUT(kg_lsm_events);
BPF_ARRAY(kg_lsm_config, struct kg_runtime_config, 1);
BPF_HASH(kg_lsm_filter_pids, kg_u32, kg_u32, KG_MAX_FILTER_IDS);
BPF_HASH(kg_lsm_excluded_pids, kg_u32, kg_u32, KG_MAX_FILTER_IDS);
BPF_HASH(kg_lsm_filter_cgroups, kg_u64, kg_u32, KG_MAX_FILTER_IDS);

BPF_ARRAY(kg_blocked_exec_paths, struct kg_path_rule, KG_MAX_PATH_RULES);
BPF_ARRAY(kg_blocked_write_paths, struct kg_path_rule, KG_MAX_PATH_RULES);

BPF_F_TABLE("lpm_trie", struct kg_lpm_v4_key, kg_u32, kg_blocked_ipv4,
            KG_MAX_BLOCK_IPS, BPF_F_NO_PREALLOC);
BPF_F_TABLE("lpm_trie", struct kg_lpm_v6_key, kg_u32, kg_blocked_ipv6,
            KG_MAX_BLOCK_IPS, BPF_F_NO_PREALLOC);
BPF_HASH(kg_blocked_ports, kg_u16, kg_u32, KG_MAX_BLOCK_PORTS);

BPF_PERCPU_ARRAY(kg_lsm_stats, kg_u64, KG_STAT_MAX);
BPF_PERCPU_ARRAY(kg_lsm_scratch, struct kg_event, 1);

static __always_inline void kg_lsm_inc_stat(kg_u32 idx) {
    kg_u64 *val = kg_lsm_stats.lookup(&idx);
    if (val) {
        *val += 1;
    }
}

static __always_inline struct kg_runtime_config *kg_lsm_get_config(void) {
    kg_u32 zero = 0;
    return kg_lsm_config.lookup(&zero);
}

static __always_inline kg_u32 kg_lsm_get_ppid(void) {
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

static __always_inline int kg_lsm_should_enforce(struct kg_runtime_config *cfg,
                                                 kg_u32 pid,
                                                 kg_u64 cgroup_id) {
    if (!cfg) {
        return 0;
    }
    if (cfg->self_pid != 0 && pid == cfg->self_pid) {
        return 0;
    }
    if (kg_lsm_excluded_pids.lookup(&pid) != NULL) {
        return 0;
    }
    if (cfg->filter_mode == KG_FILTER_MODE_ALLOWLIST) {
        if (kg_lsm_filter_pids.lookup(&pid) == NULL &&
            kg_lsm_filter_cgroups.lookup(&cgroup_id) == NULL) {
            return 0;
        }
    }
    return 1;
}

static __always_inline int kg_rule_matches_path(const char *path,
                                                struct kg_path_rule *rule) {
    if (!rule) {
        return 0;
    }

    kg_u32 len = rule->len;
    if (len == 0 || len >= KG_PATH_RULE_LEN) {
        return 0;
    }
    /* len is already bounded above; do not mask it (KG_PATH_RULE_LEN
     * need not be a power of two, and masking would corrupt valid lengths).
     */
    for (kg_u32 j = 0; j < KG_PATH_RULE_LEN; j++) {
        if (j >= len) {
            break;
        }
        char pc = path[j];
        char rc = rule->prefix[j];
        if (pc == '\0' || pc != rc) {
            return 0;
        }
    }

    /* Check boundary condition so /etc/shadow does not match /etc/shadow.bak */
    if (rule->flags & KG_RULE_FLAG_PREFIX_RAW) {
        return 1;
    }
    char next_ch = path[len];
    if (rule->flags & KG_RULE_FLAG_EXACT) {
        return next_ch == '\0';
    }
    if (next_ch == '\0' || next_ch == '/') {
        return 1;
    }
    kg_u32 last_idx = (len - 1) & (KG_PATH_RULE_LEN - 1);
    if (rule->prefix[last_idx] == '/') {
        return 1;
    }
    return 0;
}

static __always_inline int kg_match_exec_path(const char *path) {
    for (kg_u32 i = 0; i < KG_MAX_PATH_RULES; i++) {
        kg_u32 key = i;
        struct kg_path_rule *rule = kg_blocked_exec_paths.lookup(&key);
        if (!rule || rule->len == 0) {
            continue;
        }
        if (kg_rule_matches_path(path, rule)) {
            return 1;
        }
    }
    return 0;
}

static __always_inline int kg_match_write_path(const char *path) {
    for (kg_u32 i = 0; i < KG_MAX_PATH_RULES; i++) {
        kg_u32 key = i;
        struct kg_path_rule *rule = kg_blocked_write_paths.lookup(&key);
        if (!rule || rule->len == 0) {
            continue;
        }
        if (kg_rule_matches_path(path, rule)) {
            return 1;
        }
    }
    return 0;
}

static __always_inline struct kg_event *kg_lsm_init_event(kg_u32 event_type,
                                                          kg_u32 pid,
                                                          kg_u32 tid,
                                                          kg_u64 cgroup_id) {
    kg_u32 zero = 0;
    struct kg_event *evt = kg_lsm_scratch.lookup(&zero);
    if (!evt) {
        return NULL;
    }
    __builtin_memset(evt, 0, sizeof(*evt));
    kg_u64 uid_gid = bpf_get_current_uid_gid();
    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->cgroup_id = cgroup_id;
    evt->event_type = event_type;
    evt->pid = pid;
    evt->tid = tid;
    evt->ppid = kg_lsm_get_ppid();
    evt->uid = (kg_u32)uid_gid;
    evt->gid = (kg_u32)(uid_gid >> 32);
    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));
    return evt;
}

static __always_inline void kg_lsm_submit(void *ctx, struct kg_event *evt) {
    int rc = kg_lsm_events.perf_submit(ctx, evt, sizeof(*evt));
    if (rc != 0) {
        kg_lsm_inc_stat(KG_STAT_PERF_DROPS);
    }
}

/*
 * Active execve blocking via bprm_check_security.
 */
LSM_PROBE(bprm_check_security, struct linux_binprm *bprm) {
    struct kg_runtime_config *cfg = kg_lsm_get_config();
    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    kg_u32 pid = (kg_u32)(pid_tgid >> 32);
    kg_u32 tid = (kg_u32)pid_tgid;
    kg_u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!kg_lsm_should_enforce(cfg, pid, cgroup_id)) {
        return 0;
    }

    struct kg_event *evt = kg_lsm_init_event(KG_EVENT_LSM_EXEC_BLOCK, pid, tid, cgroup_id);
    if (!evt) {
        return (cfg && cfg->fail_closed && cfg->enforce_mode) ? -EPERM : 0;
    }

    if (!bprm || !bprm->filename) {
        return (cfg && cfg->fail_closed && cfg->enforce_mode) ? -EPERM : 0;
    }

    long path_len = bpf_probe_read_kernel_str(
        evt->path, sizeof(evt->path), bprm->filename);
    if (path_len <= 0) {
        return (cfg && cfg->fail_closed && cfg->enforce_mode) ? -EPERM : 0;
    }

    if (!kg_match_exec_path(evt->path)) {
        return 0;
    }

    if (cfg->enforce_mode) {
        evt->action = KG_ACTION_BLOCK;
        evt->retval = -EPERM;
        kg_lsm_inc_stat(KG_STAT_BLOCKED_EXEC);
        kg_lsm_submit(ctx, evt);
        return -EPERM;
    }

    evt->action = KG_ACTION_AUDIT;
    evt->retval = 0;
    evt->flags = KG_EVT_FLAG_DRY_RUN;
    kg_lsm_submit(ctx, evt);
    return 0;
}

/*
 * Active TCP egress blocking via socket_connect.
 * Evaluates CIDR LPM tries (IPv4/IPv6) and destination TCP port hash map.
 */
LSM_PROBE(socket_connect, struct socket *sock, struct sockaddr *address, int addrlen) {
    struct kg_runtime_config *cfg = kg_lsm_get_config();
    if (!sock || !address || addrlen < (int)sizeof(sa_family_t)) {
        return 0;
    }

    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    kg_u32 pid = (kg_u32)(pid_tgid >> 32);
    kg_u32 tid = (kg_u32)pid_tgid;
    kg_u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!kg_lsm_should_enforce(cfg, pid, cgroup_id)) {
        return 0;
    }

    kg_u16 sock_type = 0;
    if (bpf_probe_read_kernel(&sock_type, sizeof(sock_type), &sock->type) != 0) {
        return (cfg && cfg->fail_closed && cfg->enforce_mode) ? -EPERM : 0;
    }
    if (sock_type != SOCK_STREAM) {
        return 0;
    }

    sa_family_t family = 0;
    if (bpf_probe_read_kernel(&family, sizeof(family), &address->sa_family) != 0) {
        return (cfg && cfg->fail_closed && cfg->enforce_mode) ? -EPERM : 0;
    }

    int blocked = 0;
    kg_u16 dst_port = 0;
    kg_u32 ip_ver = 0;
    struct kg_event *evt = NULL;

    if (family == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in)) {
        struct sockaddr_in sin = {};
        if (bpf_probe_read_kernel(&sin, sizeof(sin), address) != 0) {
            return (cfg && cfg->fail_closed && cfg->enforce_mode)
                ? -EPERM
                : 0;
        }
        ip_ver = 4;
        dst_port = bpf_ntohs(sin.sin_port);

        struct kg_lpm_v4_key key = {};
        key.prefixlen = 32;
        __builtin_memcpy(key.data, &sin.sin_addr.s_addr, 4);
        if (kg_blocked_ipv4.lookup(&key) != NULL) {
            blocked = 1;
        } else if (kg_blocked_ports.lookup(&dst_port) != NULL) {
            blocked = 1;
        }

        if (!blocked) {
            return 0;
        }

        evt = kg_lsm_init_event(KG_EVENT_LSM_TCP_BLOCK, pid, tid, cgroup_id);
        if (evt) {
            evt->family = AF_INET;
            evt->ip_version = ip_ver;
            evt->dst_port = dst_port;
            __builtin_memcpy(evt->dst_addr, &sin.sin_addr.s_addr, 4);
        }
    } else if (family == AF_INET6 && addrlen >= (int)sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6 = {};
        if (bpf_probe_read_kernel(&sin6, sizeof(sin6), address) != 0) {
            return (cfg && cfg->fail_closed && cfg->enforce_mode)
                ? -EPERM
                : 0;
        }
        ip_ver = 6;
        dst_port = bpf_ntohs(sin6.sin6_port);

        struct kg_lpm_v6_key key6 = {};
        key6.prefixlen = 128;
        __builtin_memcpy(key6.data, &sin6.sin6_addr.in6_u.u6_addr8, 16);
        if (kg_blocked_ipv6.lookup(&key6) != NULL) {
            blocked = 1;
        } else if (kg_blocked_ports.lookup(&dst_port) != NULL) {
            blocked = 1;
        }

        if (!blocked) {
            return 0;
        }

        evt = kg_lsm_init_event(KG_EVENT_LSM_TCP_BLOCK, pid, tid, cgroup_id);
        if (evt) {
            evt->family = AF_INET6;
            evt->ip_version = ip_ver;
            evt->dst_port = dst_port;
            __builtin_memcpy(evt->dst_addr, &sin6.sin6_addr.in6_u.u6_addr8, 16);
        }
    } else {
        return 0;
    }

    if (evt) {
        if (cfg->enforce_mode) {
            evt->action = KG_ACTION_BLOCK;
            evt->retval = -EPERM;
            kg_lsm_inc_stat(KG_STAT_BLOCKED_TCP);
            kg_lsm_submit(ctx, evt);
            return -EPERM;
        }
        evt->action = KG_ACTION_AUDIT;
        evt->retval = 0;
        evt->flags = KG_EVT_FLAG_DRY_RUN;
        kg_lsm_submit(ctx, evt);
        return 0;
    }

    return (cfg && cfg->fail_closed && cfg->enforce_mode)
        ? -EPERM
        : 0;
}

/*
 * Active filesystem write blocking via file_open.
 * Uses bpf_d_path() (kernel >= 5.10) to resolve canonical kernel path.
 */
LSM_PROBE(file_open, struct file *file) {
    if (!file) {
        return 0;
    }

    kg_u32 f_flags = 0;
    if (bpf_probe_read_kernel(&f_flags, sizeof(f_flags), &file->f_flags) != 0) {
        struct kg_runtime_config *read_cfg = kg_lsm_get_config();
        return (read_cfg && read_cfg->fail_closed && read_cfg->enforce_mode)
            ? -EPERM
            : 0;
    }
    if ((f_flags & KG_WRITE_OPEN_MASK) == 0) {
        return 0;
    }

    struct kg_runtime_config *cfg = kg_lsm_get_config();
    kg_u64 pid_tgid = bpf_get_current_pid_tgid();
    kg_u32 pid = (kg_u32)(pid_tgid >> 32);
    kg_u32 tid = (kg_u32)pid_tgid;
    kg_u64 cgroup_id = bpf_get_current_cgroup_id();

    if (!kg_lsm_should_enforce(cfg, pid, cgroup_id)) {
        return 0;
    }

    struct kg_event *evt = kg_lsm_init_event(KG_EVENT_LSM_FILE_BLOCK, pid, tid, cgroup_id);
    if (!evt) {
        return (cfg && cfg->fail_closed && cfg->enforce_mode) ? -EPERM : 0;
    }

    long dpath_len = bpf_d_path(&file->f_path, evt->path, sizeof(evt->path));
    if (dpath_len <= 0) {
        return (cfg && cfg->fail_closed && cfg->enforce_mode)
            ? -EPERM
            : 0;
    }

    if (!kg_match_write_path(evt->path)) {
        return 0;
    }

    evt->flags = KG_EVT_FLAG_WRITE_INTENT;
    if (f_flags & O_TRUNC) {
        evt->flags |= KG_EVT_FLAG_TRUNC;
    }
    if (f_flags & O_CREAT) {
        evt->flags |= KG_EVT_FLAG_CREAT;
    }
    if (f_flags & O_APPEND) {
        evt->flags |= KG_EVT_FLAG_APPEND;
    }

    if (cfg->enforce_mode) {
        evt->action = KG_ACTION_BLOCK;
        evt->retval = -EPERM;
        kg_lsm_inc_stat(KG_STAT_BLOCKED_FILE);
        kg_lsm_submit(ctx, evt);
        return -EPERM;
    }

    evt->action = KG_ACTION_AUDIT;
    evt->retval = 0;
    evt->flags |= KG_EVT_FLAG_DRY_RUN;
    kg_lsm_submit(ctx, evt);
    return 0;
}
