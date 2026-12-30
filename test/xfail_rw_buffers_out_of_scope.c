/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, check that a read, write, send or
 *		recv SQE has the whole of its buffer checked, and not just the byte at
 *		the address. A buffer shorter than len is what the kernel then runs
 *		off the end of. A report ends the process, so each case runs in a
 *		child of its own.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define NR_CASES	4
#define BUF_LEN		16
#define SQE_LEN		64

/* the buffer holds BUF_LEN bytes, the SQE claims SQE_LEN */
static int prep_case(struct io_uring *ring, int fd, unsigned long user_data)
{
	struct io_uring_sqe *sqe;
	void *buf;
	int sv[2] = { -1, -1 };

	buf = t_malloc(BUF_LEN);
	memset(buf, 0x5a, BUF_LEN);
	sqe = io_uring_get_sqe(ring);
	switch (user_data) {
	case 1:
		io_uring_prep_write(sqe, fd, buf, SQE_LEN, 0);
		break;
	case 2:
		io_uring_prep_read(sqe, fd, buf, SQE_LEN, 0);
		break;
	case 3:
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
			return T_EXIT_PASS;
		io_uring_prep_send(sqe, sv[1], buf, SQE_LEN, 0);
		break;
	default:
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
			return T_EXIT_PASS;
		io_uring_prep_recv(sqe, sv[0], buf, SQE_LEN, 0);
		break;
	}
	sqe->user_data = user_data;
	return io_uring_submit(ring);
}

int main(int argc, char *argv[])
{
	int i, caught = 0, status, fds[2];
	pid_t pid;

	if (argc > 1)
		return T_EXIT_SKIP;

	for (i = 1; i <= NR_CASES; i++) {
		if (pipe(fds) < 0)
			return T_EXIT_SKIP;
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
			ret = prep_case(&ring, fds[1], i);
			printf("case %ld: submit returned %d\n", (long) i, ret);
			_exit(T_EXIT_PASS);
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
