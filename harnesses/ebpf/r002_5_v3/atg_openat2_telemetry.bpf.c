// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ingridge Kern R002.5 v3 — Read-Only eBPF Shadow Telemetry for openat2() (CE-91-01 Closed).
 * Fixes CE-91-01 (CCF-07 / INV-CA-003): adds BPF_MAP_TYPE_PERCPU_ARRAY stats map
 * (0=total_events, 1=filtered_events, 2=ringbuf_dropped_events) with __sync_fetch_and_add
 * so bpf_ringbuf_reserve() failure is never silently discarded.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct atg_openat2_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 tid;
	__u64 flags;
	__u64 mode;
	__u64 resolve;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} atg_openat2_rb SEC(".maps");

/* stats indices: 0=total_events, 1=filtered_events, 2=ringbuf_dropped_events */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} ik_r002_5_stats SEC(".maps");

static __always_inline void bump_stat(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&ik_r002_5_stats, &idx);
	if (v)
		__sync_fetch_and_add(v, 1);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int handle_sys_enter_openat2(struct trace_event_raw_sys_enter *ctx)
{
	struct atg_openat2_event *ev;
	struct open_how *how_ptr;
	struct open_how how = {};
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	bump_stat(0); /* total_events */

	how_ptr = (struct open_how *)BPF_CORE_READ(ctx, args[2]);
	if (!how_ptr) {
		bump_stat(1); /* filtered_events */
		return 0;
	}

	if (bpf_probe_read_user(&how, sizeof(how), how_ptr) < 0) {
		bump_stat(1); /* filtered_events */
		return 0;
	}

	ev = bpf_ringbuf_reserve(&atg_openat2_rb, sizeof(*ev), 0);
	if (!ev) {
		bump_stat(2); /* ringbuf_dropped_events */
		return 0;
	}

	ev->ts_ns = bpf_ktime_get_ns();
	ev->pid = (__u32)(pid_tgid >> 32);
	ev->tid = (__u32)pid_tgid;
	ev->flags = how.flags;
	ev->mode = how.mode;
	ev->resolve = how.resolve;

	bpf_ringbuf_submit(ev, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
