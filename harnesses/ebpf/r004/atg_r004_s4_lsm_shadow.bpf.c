// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ingridge Kern R004 — Non-Invasive CO-RE eBPF LSM Shadow Telemetry (S4)
 * Mandatory AG3 lesson applied: #include <bpf/bpf_core_read.h>

#ifndef ENOSYS
#define ENOSYS 38
#endif included explicitly.
 * Tracks ringbuf_dropped_events and explicitly discloses unmonitored/inlined paths.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef ENOSYS
#define ENOSYS 38
#endif

#define IK_AF_MAX 46U

struct ik_r004_event {
	__u64 ts_ns;
	__u32 pid;
	__u16 hook_id; /* 1=socket_create, 2=task_prctl, 3=bprm_creds_for_exec */
	__u16 arg0;
	__u32 arg1;
	__u8  shadow_flag;
	__u8  pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} ik_r004_rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} ik_r004_stats SEC(".maps");

/* stats: 0=total_events, 1=shadow_anomalies, 2=ringbuf_dropped_events */
static __always_inline void bump_stat(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&ik_r004_stats, &idx);
	if (v)
		__sync_fetch_and_add(v, 1);
}

/*
 * Stable BPF LSM hooks (non-inline LSM hook points verified by verify_s4_non_inline_hooks.sh).
 * UNMONITORED PATHS (explicitly disclosed):
 *  - Internal static helpers in security/landlock/fs.c (e.g. check_access_path) and
 *    security/landlock/net.c (hook_socket_bind/connect) are static/non-exported and
 *    NOT directly kprobe-hooked; telemetry observes at the LSM boundary instead.
 *  - Internal static helpers in security/commoncap.c (cap_prctl_drop, get_vfs_caps_from_disk)
 *    are not directly hooked; only the top-level LSM hooks are observed.
 *  - Kernel-internal sock_create_kern() calls (kern=1) bypass user-space socket_create checks.
 */
SEC("lsm/socket_create")
int BPF_PROG(ik_s4_socket_create, int family, int type, int protocol, int kern)
{
	struct ik_r004_event *e;

	bump_stat(0);
	if (kern)
		return 0;
	e = bpf_ringbuf_reserve(&ik_r004_rb, sizeof(*e), 0);
	if (!e) {
		bump_stat(2); /* ringbuf_dropped_events */
		return 0;
	}
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	e->hook_id = 1;
	e->arg0 = (__u16)family;
	e->arg1 = (__u32)type;
	e->shadow_flag = (family < 0 || (__u32)family >= IK_AF_MAX) ? 1 : 0;
	if (e->shadow_flag)
		bump_stat(1);
	bpf_ringbuf_submit(e, 0);
	return 0; /* non-invasive shadow telemetry: never blocks */
}

SEC("lsm/task_prctl")
int BPF_PROG(ik_s4_task_prctl, int option, unsigned long arg2, unsigned long arg3,
	     unsigned long arg4, unsigned long arg5)
{
	struct ik_r004_event *e;

	bump_stat(0);
	e = bpf_ringbuf_reserve(&ik_r004_rb, sizeof(*e), 0);
	if (!e) {
		bump_stat(2); /* ringbuf_dropped_events */
		return -ENOSYS;
	}
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	e->hook_id = 2;
	e->arg0 = (__u16)option;
	e->arg1 = (__u32)arg2;
	e->shadow_flag = 0;
	bpf_ringbuf_submit(e, 0);
	return -ENOSYS; /* delegate to standard LSM chain (non-invasive) */
}

char LICENSE[] SEC("license") = "GPL";
