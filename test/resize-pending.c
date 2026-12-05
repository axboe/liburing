/* SPDX-License-Identifier: MIT */
/*
 * Description: test that SQEs prepared but not submitted survive a ring
 *		resize, and that a resize which cannot hold them fails loudly
 *		instead of silently dropping them.
 *
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "liburing.h"
#include "helpers.h"

#define PENDING		6
#define MAGIC_UD	0x1234ULL

static const struct __kernel_timespec ts = { .tv_sec = 0, .tv_nsec = 100000000 };

static int queue_ring(struct io_uring *ring, unsigned entries)
{
	struct io_uring_params p = { };

	p.flags = IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_SINGLE_ISSUER;
	return io_uring_queue_init_params(entries, ring, &p);
}

static int resize_ring(struct io_uring *ring, unsigned sq_entries,
		       unsigned cq_entries)
{
	struct io_uring_params p = { };

	p.sq_entries = sq_entries;
	p.cq_entries = cq_entries;
	p.flags = IORING_SETUP_CQSIZE;
	return io_uring_resize_rings(ring, &p);
}

static int prep_timeout(struct io_uring *ring, unsigned long long ud)
{
	struct io_uring_sqe *sqe;

	sqe = io_uring_get_sqe(ring);
	if (!sqe) {
		fprintf(stderr, "get_sqe failed\n");
		return -1;
	}
	io_uring_prep_timeout(sqe, &ts, 1, 0);
	io_uring_sqe_set_data64(sqe, ud);
	return 0;
}

/*
 * Grow the ring with a prepared-but-unsubmitted SQE. The SQE must still be
 * there afterwards, and it must complete with the user_data it was given.
 */
static int test_grow(void)
{
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	int ret;

	ret = queue_ring(&ring, 8);
	if (ret) {
		if (ret == -EINVAL)
			return T_EXIT_SKIP;
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	if (prep_timeout(&ring, MAGIC_UD))
		return T_EXIT_FAIL;

	ret = resize_ring(&ring, 16, 16);
	if (ret == -EINVAL || ret == -ENOSYS) {
		io_uring_queue_exit(&ring);
		return T_EXIT_SKIP;
	}
	/*
	 * Either the resize is accepted (and the pending SQEs are carried
	 * over), or it is refused outright because SQEs are pending. Both are
	 * fine, silently losing the SQEs is not.
	 */
	if (ret && ret != -EBUSY) {
		fprintf(stderr, "grow resize failed: %d\n", ret);
		return T_EXIT_FAIL;
	}

	ret = io_uring_submit(&ring);
	if (ret != 1) {
		fprintf(stderr, "submit returned %d, expected 1\n", ret);
		return T_EXIT_FAIL;
	}

	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret) {
		fprintf(stderr, "wait_cqe: %d\n", ret);
		return T_EXIT_FAIL;
	}
	if (cqe->user_data != MAGIC_UD) {
		fprintf(stderr, "pending SQE was lost: user_data=%llx, "
				"expected %llx\n",
				(unsigned long long) cqe->user_data,
				(unsigned long long) MAGIC_UD);
		return T_EXIT_FAIL;
	}
	if (cqe->res != -ETIME) {
		fprintf(stderr, "unexpected cqe res %d\n", cqe->res);
		return T_EXIT_FAIL;
	}
	io_uring_cqe_seen(&ring, cqe);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
}

/*
 * Shrink below the number of pending SQEs. Either the kernel refuses the
 * resize (the pending SQEs stay valid), or it accepts it and then the SQEs
 * must have been carried over. Silently dropping them is a failure.
 */
static int test_shrink(void)
{
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	unsigned i;
	int ret;

	ret = queue_ring(&ring, 8);
	if (ret) {
		if (ret == -EINVAL)
			return T_EXIT_SKIP;
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	for (i = 0; i < PENDING; i++) {
		if (prep_timeout(&ring, MAGIC_UD + i))
			return T_EXIT_FAIL;
	}

	ret = resize_ring(&ring, 4, 8);
	if (ret == -EINVAL || ret == -ENOSYS) {
		io_uring_queue_exit(&ring);
		return T_EXIT_SKIP;
	}
	/* An explicit refusal is fine, silently losing the SQEs is not */
	if (ret && ret != -EOVERFLOW && ret != -EBUSY) {
		fprintf(stderr, "unexpected shrink error: %d\n", ret);
		return T_EXIT_FAIL;
	}

	ret = io_uring_submit(&ring);
	if (ret != PENDING) {
		fprintf(stderr, "submit returned %d, expected %d\n", ret, PENDING);
		return T_EXIT_FAIL;
	}

	for (i = 0; i < PENDING; i++) {
		ret = io_uring_wait_cqe(&ring, &cqe);
		if (ret) {
			fprintf(stderr, "wait_cqe %u: %d\n", i, ret);
			return T_EXIT_FAIL;
		}
		if (cqe->user_data != MAGIC_UD + i) {
			fprintf(stderr, "pending SQE %u was lost: user_data=%llx\n",
				i, (unsigned long long) cqe->user_data);
			return T_EXIT_FAIL;
		}
		io_uring_cqe_seen(&ring, cqe);
	}
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
}

int main(int argc, char *argv[])
{
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = test_grow();
	if (ret == T_EXIT_SKIP)
		return T_EXIT_SKIP;
	if (ret != T_EXIT_PASS)
		return ret;

	return test_shrink();
}
