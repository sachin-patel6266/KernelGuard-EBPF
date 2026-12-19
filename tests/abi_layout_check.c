#include <stddef.h>
#include <stdio.h>
#include "kernelguard_events.h"

/* Compile-time ABI assertions verified with GCC/Clang. */
_Static_assert(sizeof(struct kg_runtime_config) == 32, "kg_runtime_config must be 32 bytes");
_Static_assert(sizeof(struct kg_path_rule) == 56, "kg_path_rule must be 56 bytes");
_Static_assert(sizeof(struct kg_lpm_v4_key) == 8, "kg_lpm_v4_key must be 8 bytes");
_Static_assert(sizeof(struct kg_lpm_v6_key) == 20, "kg_lpm_v6_key must be 20 bytes");
_Static_assert(sizeof(struct kg_event) == 376, "kg_event must be 376 bytes");
_Static_assert(sizeof(struct kg_event) <= 512, "kg_event must fit comfortably under 512 bytes");

_Static_assert(offsetof(struct kg_event, timestamp_ns) == 0, "timestamp_ns offset");
_Static_assert(offsetof(struct kg_event, cgroup_id) == 8, "cgroup_id offset");
_Static_assert(offsetof(struct kg_event, event_type) == 16, "event_type offset");
_Static_assert(offsetof(struct kg_event, action) == 20, "action offset");
_Static_assert(offsetof(struct kg_event, pid) == 24, "pid offset");
_Static_assert(offsetof(struct kg_event, tid) == 28, "tid offset");
_Static_assert(offsetof(struct kg_event, ppid) == 32, "ppid offset");
_Static_assert(offsetof(struct kg_event, uid) == 36, "uid offset");
_Static_assert(offsetof(struct kg_event, gid) == 40, "gid offset");
_Static_assert(offsetof(struct kg_event, retval) == 44, "retval offset");
_Static_assert(offsetof(struct kg_event, family) == 48, "family offset");
_Static_assert(offsetof(struct kg_event, flags) == 52, "flags offset");
_Static_assert(offsetof(struct kg_event, src_port) == 56, "src_port offset");
_Static_assert(offsetof(struct kg_event, dst_port) == 58, "dst_port offset");
_Static_assert(offsetof(struct kg_event, ip_version) == 60, "ip_version offset");
_Static_assert(offsetof(struct kg_event, src_addr) == 64, "src_addr offset");
_Static_assert(offsetof(struct kg_event, dst_addr) == 80, "dst_addr offset");
_Static_assert(offsetof(struct kg_event, byte_count) == 96, "byte_count offset");
_Static_assert(offsetof(struct kg_event, comm) == 104, "comm offset");
_Static_assert(offsetof(struct kg_event, path) == 120, "path offset");
_Static_assert(offsetof(struct kg_event, args) == 280, "args offset");

int main(void) {
    printf("{\"kg_runtime_config\":%zu,\"kg_path_rule\":%zu,\"kg_lpm_v4_key\":%zu,"
           "\"kg_lpm_v6_key\":%zu,\"kg_event\":%zu,"
           "\"offsets\":{\"timestamp_ns\":%zu,\"cgroup_id\":%zu,\"event_type\":%zu,"
           "\"action\":%zu,\"pid\":%zu,\"tid\":%zu,\"ppid\":%zu,\"uid\":%zu,\"gid\":%zu,"
           "\"retval\":%zu,\"family\":%zu,\"flags\":%zu,\"src_port\":%zu,\"dst_port\":%zu,"
           "\"ip_version\":%zu,\"src_addr\":%zu,\"dst_addr\":%zu,\"byte_count\":%zu,"
           "\"comm\":%zu,\"path\":%zu,\"args\":%zu}}\n",
           sizeof(struct kg_runtime_config),
           sizeof(struct kg_path_rule),
           sizeof(struct kg_lpm_v4_key),
           sizeof(struct kg_lpm_v6_key),
           sizeof(struct kg_event),
           offsetof(struct kg_event, timestamp_ns),
           offsetof(struct kg_event, cgroup_id),
           offsetof(struct kg_event, event_type),
           offsetof(struct kg_event, action),
           offsetof(struct kg_event, pid),
           offsetof(struct kg_event, tid),
           offsetof(struct kg_event, ppid),
           offsetof(struct kg_event, uid),
           offsetof(struct kg_event, gid),
           offsetof(struct kg_event, retval),
           offsetof(struct kg_event, family),
           offsetof(struct kg_event, flags),
           offsetof(struct kg_event, src_port),
           offsetof(struct kg_event, dst_port),
           offsetof(struct kg_event, ip_version),
           offsetof(struct kg_event, src_addr),
           offsetof(struct kg_event, dst_addr),
           offsetof(struct kg_event, byte_count),
           offsetof(struct kg_event, comm),
           offsetof(struct kg_event, path),
           offsetof(struct kg_event, args));
    return 0;
}
