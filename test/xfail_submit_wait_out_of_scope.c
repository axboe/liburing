/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, check that the SQEs submitted through
 *		io_uring_submit_and_wait_timeout(), io_uring_submit_and_wait_min_timeout()
 *		and io_uring_submit_and_wait_reg() have their user pointers checked
 *		like the ones submitted through io_uring_submit(). A report ends the
 *		process, so each path runs in a child of its own.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define NR_PATHS	3

static int submit_freed_iovec(int path)
{
	struct __kernel_timespec ts = { .tv_sec = 1, };
	struct io_uring_cqe *cqe;
	struct io_uring_sqe *sqe;
	struct io_uring ring;
	struct iovec *iov;
	char buf[8] = "payload";
	int fds[2], ret;

	if (pipe(fds) < 0)
		return T_EXIT_PASS; /* this test expects an inverted exit code */
	ret = io_uring_queue_init(8, &ring, 0);
	if (ret)
		return T_EXIT_PASS;

	switch (path) {
	case 1:
		if (!(ring.features & IORING_FEAT_MIN_TIMEOUT))
			return 2;
		break;
	case 2:
		if (!(ring.features & IORING_FEAT_EXT_ARG))
			return 2;
		break;
	}

	/*
	 * The request owns the iovec, and is torn down while its SQE is still
	 * queued. Submitting it reads the freed array.
	 */
	iov = t_malloc(sizeof(*iov));
	iov->iov_base = buf;
	iov->iov_len = sizeof(buf);
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_writev(sqe, fds[1], iov, 1, 0);
	sqe->user_data = 1;
	free(iov);

	switch (path) {
	case 0:
		ret = io_uring_submit_and_wait_timeout(&ring, &cqe, 1, &ts, NULL);
		break;
	case 1:
		ret = io_uring_submit_and_wait_min_timeout(&ring, &cqe, 1, &ts,
							   1000, NULL);
		break;
	case 2:
		ret = io_uring_submit_and_wait_reg(&ring, &cqe, 1, 0);
		break;
	}
	printf("path %d: submit returned %d\n", path, ret);
	return T_EXIT_PASS; /* this test expects an inverted exit code */
}

int main(int argc, char *argv[])
{
	int path, runnable = 0, reported = 0, status;
	pid_t pid;

	if (argc > 1)
		return T_EXIT_SKIP;

	for (path = 0; path < NR_PATHS; path++) {
		pid = fork();
		if (pid < 0) {
			perror("fork");
			return T_EXIT_SKIP;
		}
		if (!pid)
			_exit(submit_freed_iovec(path));
		waitpid(pid, &status, 0);
		if (!WIFEXITED(status))
			continue;
		if (WEXITSTATUS(status) == 2)
			continue;
		runnable++;
		if (WEXITSTATUS(status) == 1)
			reported++;
	}

	if (!runnable)
		return T_EXIT_SKIP;
	/* inverted exit code: pass only if every path was caught */
	return reported == runnable ? 1 : 0;
}
