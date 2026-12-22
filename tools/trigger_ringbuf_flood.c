// SPDX-License-Identifier: MIT
/*
 * Ingridge Kern — Standalone 40,000-prctl ringbuf saturation trigger (tools/).
 * Exercises 20,000 valid PR_GET_DUMPABLE and 20,000 invalid prctl(999999) calls
 * to verify non-blocking ringbuf drop accounting and 100% errno parity.
 */
#include <errno.h>
#include <stdio.h>
#include <sys/prctl.h>

int main(void) {
	int ok = 0, einv = 0;
	for (int i = 0; i < 20000; i++) {
		if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) >= 0) ok++;
		if (prctl(999999, 0, 0, 0, 0) < 0 && errno == EINVAL) einv++;
	}
	printf("RINGBUF_FLOOD_RESULT: prctl_ok=%d prctl_einval=%d total_syscalls=%d\n", ok, einv, ok + einv);
	return (ok == 20000 && einv == 20000) ? 0 : 1;
}
