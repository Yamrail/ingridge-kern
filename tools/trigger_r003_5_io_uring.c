// SPDX-License-Identifier: MIT
/*
 * Ingridge Kern — Standalone io_uring positive/negative trigger tool (tools/).
 * Exercises valid NOP, shadow-flagged IOSQE_IO_DRAIN, and pre-tracepoint -EINVAL
 * boundaries (opcode=65, reserved sqe_flags=0x80) without modifying kernel behavior.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/io_uring.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

static int sys_io_uring_setup(unsigned entries, struct io_uring_params *p) {
	return (int)syscall(__NR_io_uring_setup, entries, p);
}
static int sys_io_uring_enter(int fd, unsigned to_submit, unsigned min_complete, unsigned flags) {
	return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}

int main(void) {
	struct io_uring_params p = {};
	int fd = sys_io_uring_setup(32, &p);
	if (fd < 0) { perror("io_uring_setup"); return 1; }
	size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
	size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
	uint8_t *sq = mmap(NULL, sq_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_SQ_RING);
	uint8_t *cq = mmap(NULL, cq_sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_CQ_RING);
	struct io_uring_sqe *sqes = mmap(NULL, p.sq_entries * sizeof(*sqes), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_POPULATE, fd, IORING_OFF_SQES);
	unsigned *tail = (unsigned *)(sq + p.sq_off.tail);
	unsigned *mask = (unsigned *)(sq + p.sq_off.ring_mask);
	unsigned *arr  = (unsigned *)(sq + p.sq_off.array);
	unsigned *ch   = (unsigned *)(cq + p.cq_off.head);
	unsigned *ct   = (unsigned *)(cq + p.cq_off.tail);
	unsigned *cm   = (unsigned *)(cq + p.cq_off.ring_mask);
	struct io_uring_cqe *cqes = (struct io_uring_cqe *)(cq + p.cq_off.cqes);
	int ok_nop = 0, ok_drain = 0, bad_op = 0, bad_flg = 0;
	for (int k = 0; k < 4; k++) {
		for (int i = 0; i < 10; i++) {
			unsigned idx = (*tail) & (*mask);
			memset(&sqes[idx], 0, sizeof(sqes[idx]));
			sqes[idx].opcode = (k == 2) ? 65 : IORING_OP_NOP;
			sqes[idx].flags  = (k == 1) ? IOSQE_IO_DRAIN : ((k == 3) ? 0x80 : 0);
			arr[idx] = idx;
			__sync_synchronize();
			(*tail)++;
			sys_io_uring_enter(fd, 1, 1, IORING_ENTER_GETEVENTS);
			while (*ch != *ct) {
				int r = cqes[(*ch) & (*cm)].res;
				if (k == 0 && r == 0) ok_nop++;
				if (k == 1 && r == 0) ok_drain++;
				if (k == 2 && r == -EINVAL) bad_op++;
				if (k == 3 && r == -EINVAL) bad_flg++;
				(*ch)++;
			}
		}
	}
	printf("IO_URING_TRIGGERS: ok_nop=%d ok_drain_shadow_flagged=%d bad_op65_einval=%d bad_flag0x80_einval=%d\n",
	       ok_nop, ok_drain, bad_op, bad_flg);
	close(fd);
	return 0;
}
