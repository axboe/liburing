/* SPDX-License-Identifier: MIT */
#include <stdio.h>
#include "liburing.h"

static int test_requeue(unsigned int flags, int result, unsigned int remaining,
			unsigned int first)
{
	struct io_uring_sqe sqes[8] = {};
	struct io_uring ring = {
		.flags = flags,
		.sq = { .sqes = sqes },
	};
	unsigned int shift = io_uring_sqe_shift(&ring);
	unsigned int i;

	/* Model the state after the submission has reset the SQ tail. */
	for (i = 0; i < 3; i++) {
		struct io_uring_sqe *sqe = &sqes[i << shift];

		io_uring_prep_nop(sqe);
		io_uring_sqe_set_data64(sqe, i + 1);
	}

	io_uring_sq_requeue(&ring, 3, result);
	if (ring.sq.sqe_tail != remaining) {
		fprintf(stderr, "flags=%u result=%d tail=%u expected=%u\n",
			flags, result, ring.sq.sqe_tail, remaining);
		return 1;
	}
	for (i = 0; i < remaining; i++) {
		const struct io_uring_sqe *sqe = &sqes[i << shift];

		if (sqe->opcode != IORING_OP_NOP || sqe->user_data != first + i) {
			fprintf(stderr, "flags=%u result=%d wrong SQE at %u\n",
				flags, result, i);
			return 1;
		}
	}
	return 0;
}

int main(void)
{
	int failed = 0;

	failed |= test_requeue(IORING_SETUP_SQ_REWIND, 1, 2, 2);
	failed |= test_requeue(IORING_SETUP_SQ_REWIND | IORING_SETUP_SQE128,
			       1, 2, 2);
	failed |= test_requeue(IORING_SETUP_SQ_REWIND, -EAGAIN, 3, 1);
	failed |= test_requeue(IORING_SETUP_SQ_REWIND, 3, 0, 0);
	failed |= test_requeue(0, 1, 0, 0);
	return failed;
}
