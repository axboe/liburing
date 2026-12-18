/* SPDX-License-Identifier: MIT */
#include <errno.h>
#include <stdio.h>
#include "liburing.h"
#include "helpers.h"

int main(int argc, char *argv[])
{
	struct io_uring ring;
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret < 0) {
		if (ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "io_uring_queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	ret = io_uring_register_buffers(&ring, NULL, 1);
	if (ret != -EFAULT) {
		fprintf(stderr, "expected -EFAULT, got %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
}
