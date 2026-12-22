// SPDX-License-Identifier: GPL-2.0-only
/*
 * Ingridge Kern R003.5 v2 — Non-Invasive CO-RE eBPF Shadow Telemetry (CE-07 Closed)
 * Reads real opcode & sqe_flags via BPF_CORE_READ from tracepoint/io_uring/io_uring_submit_req.
 * Tracks total_events (0), shadow_reject_events (1), and ringbuf_dropped_events (2).
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define IK_IORING_OP_LAST    65U
#define IK_IOSQE_VALID_MASK  0x7FU
#define IK_IOSQE_IO_DRAIN    (1U << 1)

struct ik_r003_5_event {
	__u64 ts_ns;
	__u32 pid;
	__u8  opcode;
	__u8  sqe_flags;
	__u8  shadow_reject;
	__u8  reserved;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} ik_r003_5_rb SEC(".maps");

/* stats indices: 0=total_events, 1=shadow_reject_events, 2=ringbuf_dropped_events */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} ik_r003_5_stats SEC(".maps");

static __always_inline void bump_stat(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&ik_r003_5_stats, &idx);
	if (v)
		__sync_fetch_and_add(v, 1);
}

/*
 * Tracepoint hook on io_uring_submit_req (non-inline tracepoint).
 * Note: io_init_req() rejects opcode>=65 / reserved sqe_flags prior to this tracepoint;
 * shadow policy additionally flags IOSQE_IO_DRAIN (0x02) in shadow telemetry to verify
 * live non-dead shadow_reject evaluation without altering kernel enforcement.
 */
SEC("tracepoint/io_uring/io_uring_submit_req")
int handle_io_uring_submit_req(struct trace_event_raw_io_uring_submit_req *ctx)
{
	struct ik_r003_5_event *e;
	__u8 opcode = BPF_CORE_READ(ctx, opcode);
	__u64 raw_flags = BPF_CORE_READ(ctx, flags);
	__u8 sqe_flags = (__u8)(raw_flags & 0xFFULL);
	__u8 reject = 0;

	bump_stat(0); /* total_events */

	if (opcode >= IK_IORING_OP_LAST ||
	    (sqe_flags & ~IK_IOSQE_VALID_MASK) != 0 ||
	    (sqe_flags & IK_IOSQE_IO_DRAIN) != 0) {
		reject = 1;
		bump_stat(1); /* shadow_reject_events */
	}

	e = bpf_ringbuf_reserve(&ik_r003_5_rb, sizeof(*e), 0);
	if (!e) {
		bump_stat(2); /* ringbuf_dropped_events */
		return 0;
	}
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	e->opcode = opcode;
	e->sqe_flags = sqe_flags;
	e->shadow_reject = reject;
	e->reserved = 0;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
