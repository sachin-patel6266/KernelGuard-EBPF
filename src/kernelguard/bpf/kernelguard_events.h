#ifndef KERNELGUARD_EVENTS_H
#define KERNELGUARD_EVENTS_H

/*
 * Shared C ABI header for KernelGuard eBPF programs (BCC/Clang) and userspace
 * layout verification (GCC). Keep every struct naturally aligned with explicit
 * padding so sizeof() and offsetof() match Python ctypes.Structure 1:1.
 */

#ifdef KG_USERSPACE
#include <stdint.h>
typedef uint8_t  kg_u8;
typedef uint16_t kg_u16;
typedef uint32_t kg_u32;
typedef uint64_t kg_u64;
typedef int32_t  kg_s32;
#else
#include <linux/types.h>
typedef __u8  kg_u8;
typedef __u16 kg_u16;
typedef __u32 kg_u32;
typedef __u64 kg_u64;
typedef __s32 kg_s32;
#endif

/* String and table bounds (shared with Python constants.py & abi.py) */
#define KG_COMM_LEN         16
#define KG_PATH_LEN         160
#define KG_ARG_SLOT_LEN     24
#define KG_MAX_ARGV         4
#define KG_ARGS_LEN         (KG_ARG_SLOT_LEN * KG_MAX_ARGV) /* 96 bytes */

#define KG_PATH_RULE_LEN    48
#define KG_MAX_PATH_RULES   16
#define KG_MAX_FILTER_IDS   1024
#define KG_MAX_BLOCK_IPS    256
#define KG_MAX_BLOCK_PORTS  256

/* Event types */
#define KG_EVENT_EXEC           1
#define KG_EVENT_TCP_CONNECT    2
#define KG_EVENT_FILE_OPEN      3
#define KG_EVENT_VFS_WRITE      4
#define KG_EVENT_LSM_EXEC_BLOCK 5
#define KG_EVENT_LSM_TCP_BLOCK  6
#define KG_EVENT_LSM_FILE_BLOCK 7

/* Actions recorded in event payloads */
#define KG_ACTION_AUDIT 0
#define KG_ACTION_BLOCK 1

/* Filter modes stored in kg_runtime_config.filter_mode */
#define KG_FILTER_MODE_ALL       0
#define KG_FILTER_MODE_ALLOWLIST 1

/* Path rule flags */
#define KG_RULE_FLAG_EXACT      (1U << 0)
#define KG_RULE_FLAG_PREFIX_RAW (1U << 1)

/* Event flags */
#define KG_EVT_FLAG_WRITE_INTENT (1U << 0)
#define KG_EVT_FLAG_TRUNC        (1U << 1)
#define KG_EVT_FLAG_CREAT        (1U << 2)
#define KG_EVT_FLAG_APPEND       (1U << 3)
#define KG_EVT_FLAG_DRY_RUN      (1U << 4)
#define KG_EVT_FLAG_FAIL_CLOSED  (1U << 5)

/* Per-CPU statistics array indices */
#define KG_STAT_EXEC_EVENTS   0
#define KG_STAT_TCP_EVENTS    1
#define KG_STAT_FILE_EVENTS   2
#define KG_STAT_WRITE_EVENTS  3
#define KG_STAT_BLOCKED_EXEC  4
#define KG_STAT_BLOCKED_TCP   5
#define KG_STAT_BLOCKED_FILE  6
#define KG_STAT_PERF_DROPS    7
#define KG_STAT_FILTERED_OUT  8
#define KG_STAT_MAX           9

/*
 * Runtime configuration map value (single element at index 0).
 * Size: 32 bytes.
 */
struct kg_runtime_config {
    kg_u32 filter_mode;
    kg_u32 self_pid;
    kg_u32 enforce_mode;
    kg_u32 fail_closed;
    kg_u32 monitor_exec;
    kg_u32 monitor_tcp;
    kg_u32 monitor_write;
    kg_u32 sample_write_mask;
};

/*
 * Path matching rule stored in BPF array maps.
 * Size: 56 bytes.
 */
struct kg_path_rule {
    kg_u32 len;
    kg_u32 flags;
    char   prefix[KG_PATH_RULE_LEN];
};

/*
 * LPM Trie keys for CIDR-based IPv4 / IPv6 egress blocking.
 * prefixlen MUST be the first field for BPF_MAP_TYPE_LPM_TRIE.
 */
struct kg_lpm_v4_key {
    kg_u32 prefixlen;
    kg_u8  data[4];
};

struct kg_lpm_v6_key {
    kg_u32 prefixlen;
    kg_u8  data[16];
};

/*
 * Primary event structure submitted via BPF_PERF_OUTPUT.
 * Always allocate via BPF_PERCPU_ARRAY scratch map (never on BPF stack).
 * Size: 376 bytes (8-byte aligned, zero implicit padding).
 */
struct kg_event {
    kg_u64 timestamp_ns;          /*   0 */
    kg_u64 cgroup_id;             /*   8 */
    kg_u32 event_type;            /*  16 */
    kg_u32 action;                /*  20 */
    kg_u32 pid;                   /*  24 */
    kg_u32 tid;                   /*  28 */
    kg_u32 ppid;                  /*  32 */
    kg_u32 uid;                   /*  36 */
    kg_u32 gid;                   /*  40 */
    kg_s32 retval;                /*  44 */
    kg_u32 family;                /*  48 */
    kg_u32 flags;                 /*  52 */
    kg_u16 src_port;              /*  56 */
    kg_u16 dst_port;              /*  58 */
    kg_u32 ip_version;            /*  60 */
    kg_u8  src_addr[16];          /*  64 */
    kg_u8  dst_addr[16];          /*  80 */
    kg_u64 byte_count;            /*  96 */
    char   comm[KG_COMM_LEN];     /* 104 */
    char   path[KG_PATH_LEN];     /* 120 */
    char   args[KG_ARGS_LEN];     /* 280 */
};                                /* 376 */

#endif /* KERNELGUARD_EVENTS_H */
