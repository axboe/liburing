/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, check that the iovec array of a readv
 *		or writev SQE is checked in full, with every buffer it describes, and
 *		not just the byte at the address. A report ends the process, so each
 *		case runs in a child of its own.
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

#define NR_CASES	3

static int submit(struct io_uring *ring)
{
	int ret;

	ret = io_uring_submit(ring);
	printf("submit returned %d\n", ret);
	return T_EXIT_PASS; /* this test expects an inverted exit code */
}

/* the array holds one iovec, the SQE claims two */
static int case_short_array(int fds[2])
{
	struct io_uring_sqe *sqe;
	struct io_uring ring;
	struct iovec *iov;
	char buf[8] = "payload";
	int ret;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret)
		return T_EXIT_PASS;
	iov = t_malloc(sizeof(*iov));
	iov->iov_base = buf;
	iov->iov_len = sizeof(buf);
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_writev(sqe, fds[1], iov, 2, 0);
	sqe->user_data = 1;
	ret = submit(&ring);
	io_uring_queue_exit(&ring);
	return ret;
}

/* the array is fine, the buffer its iovec points at has been freed */
static int case_freed_buffer(int fds[2])
{
	struct io_uring_sqe *sqe;
	struct io_uring ring;
	struct iovec iov;
	void *buf;
	int ret;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret)
		return T_EXIT_PASS;
	buf = t_malloc(64);
	memset(buf, 0x5a, 64);
	iov.iov_base = buf;
	iov.iov_len = 64;
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_writev(sqe, fds[1], &iov, 1, 0);
	sqe->user_data = 2;
	free(buf);
	ret = submit(&ring);
	io_uring_queue_exit(&ring);
	return ret;
}

/* a one entry array on the stack, the SQE claims two */
static int case_short_stack_array(int fds[2])
{
	struct io_uring_sqe *sqe;
	struct io_uring ring;
	struct iovec iov[1];
	char buf[8];
	int ret;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret)
		return T_EXIT_PASS;
	iov[0].iov_base = buf;
	iov[0].iov_len = sizeof(buf);
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_readv(sqe, fds[0], iov, 2, 0);
	sqe->user_data = 3;
	ret = submit(&ring);
	io_uring_queue_exit(&ring);
	return ret;
}

int main(int argc, char *argv[])
{
	int fds[2], i, caught = 0, status;
	pid_t pid;

	if (argc > 1)
		return T_EXIT_SKIP;

	for (i = 0; i < NR_CASES; i++) {
		if (pipe(fds) < 0)
			return T_EXIT_SKIP;
		pid = fork();
		if (pid < 0) {
			perror("fork");
			return T_EXIT_SKIP;
		}
		if (!pid) {
			int ret;

			switch (i) {
			case 0:
				ret = case_short_array(fds);
				break;
			case 1:
				ret = case_freed_buffer(fds);
				break;
			default:
				ret = case_short_stack_array(fds);
				break;
			}
			_exit(ret);
		}
		waitpid(pid, &status, 0);
		close(fds[0]);
		close(fds[1]);
		if (WIFEXITED(status) && WEXITSTATUS(status) == 1)
			caught++;
	}

	/* inverted exit code: pass only if every case was reported */
	return caught == NR_CASES ? 1 : 0;
}
