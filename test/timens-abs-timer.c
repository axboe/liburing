/* SPDX-License-Identifier: MIT */
/*
 * Description: regression test for IORING_TIMEOUT_ABS and
 * IORING_ENTER_ABS_TIMER honouring the submitter's time
 * namespace. The kernel converts user supplied absolute time
 * from the caller's time namespace view to host view via
 * timens_ktime_to_host(). Without that conversion an absolute
 * deadline submitted from inside a CLONE_NEWTIME namespace fires
 * immediately instead of after the requested interval.
 *
 * For each clock, move only that clock back by 2s in a fresh time
 * namespace. A deadline 1s ahead then looks expired if the kernel
 * converts it using the other clock's offset.
 */
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "helpers.h"
#include "liburing.h"
#include "../src/syscall.h"

#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME	0x00000080
#endif

#define EXPECTED_NS	1000000000ULL	/* deadline at now + 1s */
#define MIN_OBSERVED_NS	900000000ULL	/* fire no earlier than 0.9s */
#define BUG_OBSERVED_NS	100000000ULL	/* bug fires under 0.1s */

static int write_one(const char *path, const char *buf)
{
	int fd, ret;

	fd = open(path, O_WRONLY);
	if (fd < 0)
		return -errno;
	ret = write(fd, buf, strlen(buf));
	close(fd);
	if (ret < 0)
		return -errno;
	if ((size_t) ret != strlen(buf))
		return -EIO;
	return 0;
}

static int enter_unpriv_userns(void)
{
	int ret;

	ret = unshare(CLONE_NEWUSER);
	if (ret < 0)
		return -errno;

	if (write_one("/proc/self/setgroups", "deny") < 0)
		return -errno;
	if (write_one("/proc/self/uid_map", "0 0 1\n") < 0)
		return -errno;
	if (write_one("/proc/self/gid_map", "0 0 1\n") < 0)
		return -errno;

	return 0;
}

static unsigned long long ts_to_ns(const struct timespec *ts)
{
	return ts->tv_sec * 1000000000ULL + ts->tv_nsec;
}

static long long elapsed_ns(clockid_t clk, const struct timespec *start)
{
	struct timespec now;

	if (clock_gettime(clk, &now) < 0)
		return -errno;
	return ts_to_ns(&now) - ts_to_ns(start);
}

/*
 * Path 1: IORING_OP_TIMEOUT with IORING_TIMEOUT_ABS, parsed via
 * io_parse_user_time() in io_uring/timeout.c.
 */
static int test_op_timeout_abs(void)
{
	struct io_uring_cqe *cqe;
	struct io_uring_sqe *sqe;
	struct __kernel_timespec kts;
	struct timespec start;
	struct io_uring ring;
	long long elapsed;
	int ret;

	ret = io_uring_queue_init(1, &ring, 0);
	if (ret) {
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	if (clock_gettime(CLOCK_MONOTONIC, &start) < 0) {
		perror("clock_gettime");
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	kts.tv_sec = start.tv_sec + 1;
	kts.tv_nsec = start.tv_nsec;

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_timeout(sqe, &kts, 0, IORING_TIMEOUT_ABS);

	ret = io_uring_submit(&ring);
	if (ret != 1) {
		fprintf(stderr, "submit: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret) {
		fprintf(stderr, "wait_cqe: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	io_uring_cqe_seen(&ring, cqe);

	elapsed = elapsed_ns(CLOCK_MONOTONIC, &start);
	io_uring_queue_exit(&ring);

	if (elapsed < 0) {
		fprintf(stderr, "elapsed_ns failed\n");
		return T_EXIT_FAIL;
	}
	if ((unsigned long long) elapsed < BUG_OBSERVED_NS) {
		fprintf(stderr,
			"IORING_TIMEOUT_ABS fired after %lld ns, expected ~%llu ns. "
			"Likely missing timens_ktime_to_host() in io_parse_user_time().\n",
			elapsed, EXPECTED_NS);
		return T_EXIT_FAIL;
	}
	if ((unsigned long long) elapsed < MIN_OBSERVED_NS) {
		fprintf(stderr,
			"IORING_TIMEOUT_ABS fired early at %lld ns\n", elapsed);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

/*
 * Path 2: io_uring_enter with IORING_ENTER_ABS_TIMER, parsed
 * inline in io_uring/wait.c::io_cqring_wait().
 */
static int test_enter_abs_timer(clockid_t clk)
{
	struct io_uring_getevents_arg arg;
	struct __kernel_timespec kts;
	struct timespec start;
	struct io_uring ring;
	long long elapsed;
	int ret;

	ret = io_uring_queue_init(1, &ring, 0);
	if (ret) {
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	if (clk == CLOCK_BOOTTIME) {
		struct io_uring_clock_register cr = { .clockid = clk };

		ret = io_uring_register_clock(&ring, &cr);
		if (ret) {
			io_uring_queue_exit(&ring);
			if (ret == -EINVAL)
				return T_EXIT_SKIP;
			fprintf(stderr, "register CLOCK_BOOTTIME: %d\n", ret);
			return T_EXIT_FAIL;
		}
	}

	if (clock_gettime(clk, &start) < 0) {
		perror("clock_gettime");
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	kts.tv_sec = start.tv_sec + 1;
	kts.tv_nsec = start.tv_nsec;

	memset(&arg, 0, sizeof(arg));
	arg.sigmask_sz = _NSIG / 8;
	arg.ts = (unsigned long) &kts;

	ret = io_uring_enter2(ring.ring_fd, 0, 1,
			      IORING_ENTER_GETEVENTS |
			      IORING_ENTER_EXT_ARG |
			      IORING_ENTER_ABS_TIMER,
			      &arg, sizeof(arg));
	if (ret != -ETIME) {
		fprintf(stderr,
			"io_uring_enter2 returned %d, expected -ETIME (%d)\n",
			ret, -ETIME);
		io_uring_queue_exit(&ring);
		if (ret == -EINVAL && clk == CLOCK_MONOTONIC)
			return T_EXIT_SKIP;
		return T_EXIT_FAIL;
	}

	elapsed = elapsed_ns(clk, &start);
	io_uring_queue_exit(&ring);

	if (elapsed < 0) {
		fprintf(stderr, "elapsed_ns failed\n");
		return T_EXIT_FAIL;
	}
	if ((unsigned long long) elapsed < MIN_OBSERVED_NS) {
		fprintf(stderr, "IORING_ENTER_ABS_TIMER (%s) fired early at %lld ns\n",
			clk == CLOCK_BOOTTIME ? "CLOCK_BOOTTIME" : "CLOCK_MONOTONIC",
			elapsed);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

static int test_in_timens(clockid_t clk)
{
	int ret;

	if (clk == CLOCK_BOOTTIME)
		return test_enter_abs_timer(clk);

	ret = test_op_timeout_abs();
	if (ret != T_EXIT_PASS)
		return ret;

	return test_enter_abs_timer(clk);
}

static int run_in_timens(clockid_t clk)
{
	const char *offsets = clk == CLOCK_MONOTONIC ?
		"monotonic -2 0\nboottime 0 0\n" :
		"monotonic 0 0\nboottime -2 0\n";
	pid_t pid;
	int status, ret;

	/* Only children enter the new time namespace. */
	if (unshare(CLONE_NEWTIME) < 0)
		return T_EXIT_SKIP;
	ret = write_one("/proc/self/timens_offsets", offsets);
	if (ret) {
		fprintf(stderr, "timens_offsets: %s\n", strerror(-ret));
		return T_EXIT_SKIP;
	}

	pid = fork();
	if (pid < 0) {
		perror("fork (timens)");
		return T_EXIT_FAIL;
	}
	if (pid == 0)
		_exit(test_in_timens(clk));

	if (waitpid(pid, &status, 0) < 0) {
		perror("waitpid (timens)");
		return T_EXIT_FAIL;
	}
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	return T_EXIT_FAIL;
}

int main(int argc, char *argv[])
{
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	if (enter_unpriv_userns())
		return T_EXIT_SKIP;

	ret = run_in_timens(CLOCK_MONOTONIC);
	if (ret != T_EXIT_PASS)
		return ret;

	ret = run_in_timens(CLOCK_BOOTTIME);
	if (ret == T_EXIT_SKIP) {
		fprintf(stderr, "Skipping CLOCK_BOOTTIME\n");
		return T_EXIT_PASS;
	}
	return ret;
}
