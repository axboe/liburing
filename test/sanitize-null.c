/* SPDX-License-Identifier: MIT */
/*
 * Description: verify sanitizer helpers safely handle NULL pointers and large
 *		element counts in registration calls without crashing in
 *		userspace before reaching the kernel.
 */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <sys/uio.h>

#include "liburing.h"
#include "helpers.h"

int main(int argc, char *argv[])
{
	struct io_uring ring;
	struct iovec iov = { .iov_base = NULL, .iov_len = 0 };
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret) {
		if (ret == -EINVAL || ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "ring setup failed: %d\n", ret);
		return T_EXIT_FAIL;
	}

	ret = io_uring_register_buffers(&ring, NULL, 1);
	if (ret != -EFAULT && ret != -EINVAL) {
		fprintf(stderr, "register_buffers(NULL, 1) unexpected: %d\n", ret);
		goto err;
	}

	ret = io_uring_register_buffers_tags(&ring, &iov, NULL, 1);
	if (ret == 0) {
		io_uring_unregister_buffers(&ring);
	} else if (ret != -EINVAL && ret != -EFAULT) {
		fprintf(stderr, "register_buffers_tags(NULL tags) unexpected: %d\n", ret);
		goto err;
	}

	ret = io_uring_register_files(&ring, NULL, 1);
	if (ret != -EFAULT && ret != -EINVAL) {
		fprintf(stderr, "register_files(NULL, 1) unexpected: %d\n", ret);
		goto err;
	}

	ret = io_uring_register_files_tags(&ring, NULL, NULL, 1);
	if (ret == 0) {
		io_uring_unregister_files(&ring);
	} else if (ret != -EFAULT && ret != -EINVAL) {
		fprintf(stderr, "register_files_tags(NULL, NULL, 1) unexpected: %d\n", ret);
		goto err;
	}

	ret = io_uring_register_files_update(&ring, 0, NULL, 1);
	if (ret >= 0) {
		fprintf(stderr, "register_files_update(NULL, 1) unexpectedly succeeded: %d\n", ret);
		goto err;
	}

	ret = io_uring_register_probe(&ring, NULL, UINT_MAX);
	if (ret != -EFAULT && ret != -EINVAL) {
		fprintf(stderr, "register_probe(NULL, UINT_MAX) unexpected: %d\n", ret);
		goto err;
	}

	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
err:
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}
