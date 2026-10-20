/* SPDX-License-Identifier: MIT */
/*
 * Description: test that io_uring_queue_mmap() returns a ring that works for
 * an application that called io_uring_setup(2) itself
 */
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"
#include "../src/syscall.h"

#define NR_NOPS		4

/*
 * Several NOPs in one submit must all run. If the SQ array is not set up, every
 * SQ slot points at SQE 0 and the ring runs the first NOP over and over.
 */
static int run_nops(struct io_uring *ring)
{
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	unsigned seen = 0;
	int i, ret;

	for (i = 0; i < NR_NOPS; i++) {
		sqe = io_uring_get_sqe(ring);
		if (!sqe) {
			fprintf(stderr, "get sqe failed\n");
			return T_EXIT_FAIL;
		}
		io_uring_prep_nop(sqe);
		sqe->user_data = i + 1;
	}

	ret = io_uring_submit(ring);
	if (ret != NR_NOPS) {
		fprintf(stderr, "submit: %d\n", ret);
		return T_EXIT_FAIL;
	}

	for (i = 0; i < NR_NOPS; i++) {
		ret = io_uring_wait_cqe(ring, &cqe);
		if (ret) {
			fprintf(stderr, "wait_cqe: %d\n", ret);
			return T_EXIT_FAIL;
		}
		if (!cqe->user_data || cqe->user_data > NR_NOPS ||
		    (seen & (1U << cqe->user_data))) {
			fprintf(stderr, "bad or repeated user_data %llu\n",
				(unsigned long long) cqe->user_data);
			return T_EXIT_FAIL;
		}
		seen |= 1U << cqe->user_data;
		io_uring_cqe_seen(ring, cqe);
	}
	return T_EXIT_PASS;
}

static int test_setup_mmap(unsigned flags)
{
	struct io_uring_params p = { .flags = flags };
	struct io_uring ring;
	int fd, ret;

	fd = __sys_io_uring_setup(8, &p);
	if (fd < 0) {
		if (fd == -EINVAL || fd == -ENOSYS)
			return T_EXIT_SKIP;
		fprintf(stderr, "io_uring_setup: %d\n", fd);
		return T_EXIT_FAIL;
	}

	ret = io_uring_queue_mmap(fd, &p, &ring);
	if (ret) {
		fprintf(stderr, "queue_mmap: %d\n", ret);
		close(fd);
		return T_EXIT_FAIL;
	}

	ret = run_nops(&ring);
	io_uring_queue_exit(&ring);
	return ret;
}

int main(int argc, char *argv[])
{
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = test_setup_mmap(0);
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_setup_mmap failed\n");
		return ret;
	}

	ret = test_setup_mmap(IORING_SETUP_NO_SQARRAY);
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_setup_mmap NO_SQARRAY failed\n");
		return ret;
	}

	return T_EXIT_PASS;
}
