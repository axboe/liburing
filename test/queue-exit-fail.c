/* SPDX-License-Identifier: MIT */
/*
 * Description: test that io_uring_queue_exit() is safe to call after a failed
 * io_uring_queue_init(), and that a second io_uring_queue_exit() does not
 * close a file descriptor that has been reused in the meantime.
 *
 * A ring struct that has not been initialized successfully must not make
 * io_uring_queue_exit() close anything: ring_fd starts out as a closed
 * sentinel, not as 0, which would close stdin.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

static int fd_is_open(int fd)
{
	return fcntl(fd, F_GETFD) != -1;
}

int main(int argc, char *argv[])
{
	struct io_uring ring;
	int ret, fd, newfd;

	if (argc > 1)
		return T_EXIT_SKIP;

	/* The test needs a valid fd 0 to detect an accidental close. */
	if (!fd_is_open(0))
		return T_EXIT_SKIP;

	/* Failed init: zero entries is rejected before the ring exists. */
	ret = io_uring_queue_init(0, &ring, 0);
	if (ret != -EINVAL) {
		fprintf(stderr, "queue_init(0) returned %d\n", ret);
		return T_EXIT_FAIL;
	}
	io_uring_queue_exit(&ring);
	if (!fd_is_open(0)) {
		fprintf(stderr, "failed init closed fd 0\n");
		return T_EXIT_FAIL;
	}
	/* A second teardown of the same failed ring must be a no-op. */
	io_uring_queue_exit(&ring);
	if (!fd_is_open(0)) {
		fprintf(stderr, "second exit closed fd 0\n");
		return T_EXIT_FAIL;
	}

	/* Successful init, exit twice: the second exit must not close the
	 * descriptor that was handed out after the ring fd went away. */
	ret = io_uring_queue_init(8, &ring, 0);
	if (ret) {
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_SKIP;
	}
	io_uring_queue_exit(&ring);
	fd = open("/dev/null", O_RDONLY);
	if (fd < 0) {
		perror("open");
		return T_EXIT_FAIL;
	}
	io_uring_queue_exit(&ring);
	if (!fd_is_open(fd)) {
		if (fd == 0)
			fprintf(stderr, "double exit closed reused fd 0\n");
		else
			fprintf(stderr, "double exit closed reused fd %d\n", fd);
		return T_EXIT_FAIL;
	}
	close(fd);

	return T_EXIT_PASS;
}
