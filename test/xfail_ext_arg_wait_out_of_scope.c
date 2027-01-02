/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, check that wait helpers passing a
 *		timespec or sigmask to io_uring_enter2() via EXT_ARG (or
 *		directly via __io_uring_get_cqe()) validate the full timespec
 *		and kernel sigmask spans. A report ends the process, so each
 *		case runs in a child of its own.
 */

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define NR_CASES	8

/*
 * Return a freed heap address without triggering -Wuse-after-free when
 * intentionally passing a dangling sigmask pointer to the wait helper.
 */
static __attribute__((noinline)) void *free_and_keep(void *p)
{
	volatile uintptr_t addr = (uintptr_t) p;

	free(p);
	return (void *) addr;
}

static int run_case(int idx)
{
	struct __kernel_timespec valid_ts = { .tv_sec = 0, .tv_nsec = 1000000 };
	struct io_uring_cqe *cqe;
	struct io_uring_sqe *sqe;
	struct io_uring ring;
	int ret;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret)
		return T_EXIT_PASS;

	if (idx != 2 && !(ring.features & IORING_FEAT_EXT_ARG))
		return 2;
	if ((idx == 6 || idx == 7) && !(ring.features & IORING_FEAT_MIN_TIMEOUT))
		return 2;

	switch (idx) {
	case 0: {
		/* wait_cqe_timeout with half-allocated timespec */
		struct __kernel_timespec *ts = t_malloc(sizeof(ts->tv_sec));

		ts->tv_sec = 0;
		ret = io_uring_wait_cqe_timeout(&ring, &cqe, ts);
		break;
	}
	case 1: {
		/* wait_cqes with half-allocated timespec */
		struct __kernel_timespec *ts = t_malloc(sizeof(ts->tv_sec));

		ts->tv_sec = 0;
		ret = io_uring_wait_cqes(&ring, &cqe, 1, ts, NULL);
		break;
	}
	case 2: {
		/* __io_uring_get_cqe via submit_and_wait_timeout(ts=NULL) + freed sigmask */
		sigset_t *sig = t_malloc(sizeof(*sig));

		sigemptyset(sig);
		sig = free_and_keep(sig);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_nop(sqe);
		ret = io_uring_submit_and_wait_timeout(&ring, &cqe, 1, NULL, sig);
		break;
	}
	case 3: {
		/* wait_cqes with valid timespec and freed sigmask */
		sigset_t *sig = t_malloc(sizeof(*sig));

		sigemptyset(sig);
		sig = free_and_keep(sig);
		ret = io_uring_wait_cqes(&ring, &cqe, 1, &valid_ts, sig);
		break;
	}
	case 4: {
		/* submit_and_wait_timeout with half-allocated timespec */
		struct __kernel_timespec *ts = t_malloc(sizeof(ts->tv_sec));

		ts->tv_sec = 0;
		ret = io_uring_submit_and_wait_timeout(&ring, &cqe, 1, ts, NULL);
		break;
	}
	case 5: {
		/* submit_and_wait_timeout with valid timespec and freed sigmask */
		sigset_t *sig = t_malloc(sizeof(*sig));

		sigemptyset(sig);
		sig = free_and_keep(sig);
		ret = io_uring_submit_and_wait_timeout(&ring, &cqe, 1,
						       &valid_ts, sig);
		break;
	}
	case 6: {
		/* wait_cqes_min_timeout with half-allocated timespec */
		struct __kernel_timespec *ts = t_malloc(sizeof(ts->tv_sec));

		ts->tv_sec = 0;
		ret = io_uring_wait_cqes_min_timeout(&ring, &cqe, 1, ts, 1000,
						     NULL);
		break;
	}
	default: {
		/* submit_and_wait_min_timeout with half-allocated timespec */
		struct __kernel_timespec *ts = t_malloc(sizeof(ts->tv_sec));

		ts->tv_sec = 0;
		ret = io_uring_submit_and_wait_min_timeout(&ring, &cqe, 1, ts,
							   1000, NULL);
		break;
	}
	}

	printf("case %d: ret=%d\n", idx, ret);
	return T_EXIT_PASS; /* this test expects an inverted exit code */
}

int main(int argc, char *argv[])
{
	int i, runnable = 0, caught = 0, status;
	pid_t pid;

	if (argc > 1)
		return T_EXIT_SKIP;

	for (i = 0; i < NR_CASES; i++) {
		pid = fork();
		if (pid < 0) {
			perror("fork");
			return T_EXIT_SKIP;
		}
		if (!pid)
			_exit(run_case(i));
		waitpid(pid, &status, 0);
		if (!WIFEXITED(status))
			continue;
		if (WEXITSTATUS(status) == 2)
			continue;
		runnable++;
		if (WEXITSTATUS(status) == 1)
			caught++;
	}

	if (!runnable)
		return T_EXIT_SKIP;
	/* inverted exit code: pass only if every runnable case was reported */
	return caught == runnable ? 1 : 0;
}
