// SPDX-License-Identifier: Apache-2.0
/*
 * Ingridge Kern R009.2 — Operational Single-Instance eBPF Loader Guard (tools/).
 * Operational safeguard addressing CE-91-02 (classified as a verification-spec
 * overconstraint under S91-16/CCF-11; Linux 7.4.0 BPF LSM trampolines permit
 * multi-link attachment). Isolated under tools/ with zero dependency from MIT core.
 *
 * Dual Fail-Closed Guard:
 *  1. Exclusive OS flock(fd, LOCK_EX | LOCK_NB) on lockfile (rejects concurrent launch).
 *  2. O_EXCL-equivalent bpffs pin existence check (rejects stale pin after SIGKILL
 *     without silent overwrite or auto-unlink; requires explicit operator/HUMAN_ONLY reset).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

int main(int argc, char **argv)
{
	if (argc < 4) {
		fprintf(stderr, "Usage: %s <lockfile> <bpffs_pin_path> <bpf_obj_path> [prog_name]\n", argv[0]);
		return 2;
	}
	const char *lock_path = argv[1];
	const char *pin_path = argv[2];
	const char *obj_path = argv[3];
	const char *prog_name = (argc >= 5) ? argv[4] : NULL;

	setvbuf(stdout, NULL, _IONBF, 0);
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

	/* Guard 1: Non-blocking exclusive flock */
	int lock_fd = open(lock_path, O_CREAT | O_RDWR, 0600);
	if (lock_fd < 0) {
		fprintf(stderr, "GUARD_FAIL_OPEN_LOCK errno=%d\n", errno);
		return 15;
	}
	if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
		int e = errno;
		printf("GUARD_REJECT_LOCK_BUSY errno=%d (%s)\n", e, strerror(e));
		close(lock_fd);
		return 16; /* Fail-Closed: do not touch existing links */
	}

	/* Guard 2: Fail-Closed bpffs pin existence check (no silent overwrite/unlink) */
	if (access(pin_path, F_OK) == 0) {
		printf("GUARD_REJECT_STALE_PIN_EXISTS pin=%s errno=%d (EEXIST: manual HUMAN_ONLY reset required)\n",
		       pin_path, EEXIST);
		flock(lock_fd, LOCK_UN);
		close(lock_fd);
		return 17;
	}

	struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
	if (!obj || bpf_object__load(obj) != 0) {
		fprintf(stderr, "GUARD_FAIL_BPF_LOAD obj=%s\n", obj_path);
		flock(lock_fd, LOCK_UN);
		close(lock_fd);
		return 18;
	}

	struct bpf_program *prog = prog_name
		? bpf_object__find_program_by_name(obj, prog_name)
		: bpf_object__next_program(obj, NULL);
	if (!prog) {
		fprintf(stderr, "GUARD_FAIL_PROG_NOT_FOUND\n");
		bpf_object__close(obj);
		flock(lock_fd, LOCK_UN);
		close(lock_fd);
		return 19;
	}

	struct bpf_link *link = bpf_program__attach(prog);
	if (!link) {
		fprintf(stderr, "GUARD_FAIL_ATTACH errno=%d\n", errno);
		bpf_object__close(obj);
		flock(lock_fd, LOCK_UN);
		close(lock_fd);
		return 20;
	}

	if (bpf_link__pin(link, pin_path) != 0) {
		fprintf(stderr, "GUARD_FAIL_PIN pin=%s errno=%d\n", pin_path, errno);
		bpf_link__destroy(link);
		bpf_object__close(obj);
		flock(lock_fd, LOCK_UN);
		close(lock_fd);
		return 21;
	}

	signal(SIGTERM, on_sig);
	signal(SIGINT, on_sig);
	printf("GUARD_ATTACHED_OK pid=%d pin=%s prog=%s\n", getpid(), pin_path, bpf_program__name(prog));

	while (!g_stop)
		usleep(20000);

	/* Clean detach: unlink pin, destroy link, release lock */
	unlink(pin_path);
	bpf_link__destroy(link);
	bpf_object__close(obj);
	flock(lock_fd, LOCK_UN);
	close(lock_fd);
	printf("GUARD_CLEAN_DETACH_OK pin=%s\n", pin_path);
	return 0;
}
