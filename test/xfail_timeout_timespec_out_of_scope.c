/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, check that a timeout, a link
 *		timeout, a timeout update or a link timeout update SQE has its whole
 *		struct __kernel_timespec checked, and not just the byte at the
 *		address. A report ends the process, so each case runs in a child of
 *		its own.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define NR_CASES	4

/* only tv_sec fits in the allocation, tv_nsec lies past it */
static int prep_case(struct io_uring *ring, unsigned long user_data)
{
	struct io_uring_sqe *sqe;
	struct __kernel_timespec *ts;
	void *mem;
	int ret;

	mem = t_malloc(sizeof(ts->tv_sec));
	ts = mem;
	ts->tv_sec = 1;
	switch (user_data) {
	case 1:
		sqe = io_uring_get_sqe(ring);
		io_uring_prep_timeout(sqe, ts, 1, 0);
		break;
	case 2:
		sqe = io_uring_get_sqe(ring);
		io_uring_prep_nop(sqe);
		sqe->flags |= IOSQE_IO_LINK;
		sqe->user_data = 100;
		sqe = io_uring_get_sqe(ring);
		io_uring_prep_link_timeout(sqe, ts, 0);
		break;
	case 3:
		sqe = io_uring_get_sqe(ring);
		io_uring_prep_timeout_update(sqe, ts, 200, 0);
		break;
	default:
		/* a link timeout update reads its timespec from addr2 as well */
		sqe = io_uring_get_sqe(ring);
		io_uring_prep_timeout_update(sqe, ts, 300, IORING_LINK_TIMEOUT_UPDATE);
		break;
	}
	sqe->user_data = user_data;
	ret = io_uring_submit(ring);
	printf("case %ld: submit returned %d\n", (long) user_data, ret);
	return T_EXIT_PASS; /* this test expects an inverted exit code */
}

int main(int argc, char *argv[])
{
	int i, caught = 0, status;
	pid_t pid;

	if (argc > 1)
		return T_EXIT_SKIP;

	for (i = 1; i <= NR_CASES; i++) {
		pid = fork();
		if (pid < 0) {
			perror("fork");
			return T_EXIT_SKIP;
		}
		if (!pid) {
			struct io_uring ring;
			int ret;

			ret = io_uring_queue_init(8, &ring, 0);
			if (ret)
				_exit(T_EXIT_PASS);
			_exit(prep_case(&ring, i));
		}
		waitpid(pid, &status, 0);
		if (WIFEXITED(status) && WEXITSTATUS(status) == 1)
			caught++;
	}

	/* inverted exit code: pass only if every case was reported */
	return caught == NR_CASES ? 1 : 0;
}
