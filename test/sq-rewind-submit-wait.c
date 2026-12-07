/* SPDX-License-Identifier: MIT */
#define LIBURING_INTERNAL
#include "../src/syscall.h"
#include <stdio.h>

static unsigned int head, tail, enter_calls, wait_count, completed;
static struct io_uring_cqe completions[4];

/*
 * Replace the enter operation so valid NOP requests can exercise both short
 * returns without waiting in the kernel or depending on a particular kernel.
 */
static int test_enter(unsigned int fd, unsigned int to_submit,
		       unsigned int min_complete, unsigned int flags,
		       const void *arg, size_t sz)
{
	if (++enter_calls != 1 || to_submit != 3 || min_complete != wait_count ||
	    !(flags & IORING_ENTER_GETEVENTS))
		return -EIO;

	tail = completed;
	return completed;
}

#undef _POSIX_C_SOURCE
#define __sys_io_uring_enter2 test_enter
#include "../src/queue.c"
#undef __sys_io_uring_enter2

static int test_submit_and_wait(unsigned int wait_nr, unsigned int count,
				bool queued)
{
	struct io_uring_sqe sqes[4] = {};
	unsigned int sq_head = 0, sq_flags = 0;
	struct io_uring ring = {
		.flags = IORING_SETUP_SQ_REWIND,
		.enter_ring_fd = -1,
		.sq = {
			.khead = &sq_head,
			.kflags = &sq_flags,
			.sqes = sqes,
			.ring_entries = 4,
			.ring_mask = 3,
		},
		.cq = {
			.khead = &head,
			.ktail = &tail,
			.cqes = completions,
			.ring_entries = 4,
			.ring_mask = 3,
		},
	};
	struct io_uring_cqe *cqe = NULL;
	unsigned int i;
	int ret;

	head = enter_calls = 0;
	tail = queued;
	wait_count = wait_nr;
	completed = count;

	for (i = 0; i < 3; i++) {
		struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);

		if (!sqe)
			return 1;
		io_uring_prep_nop(sqe);
		io_uring_sqe_set_data64(sqe, i + 1);
		completions[i].user_data = i + 1;
	}

	ret = io_uring_submit_and_wait_timeout(&ring, &cqe, wait_nr, NULL, NULL);
	if (ret != (int) count || enter_calls != 1 ||
	    cqe != ((count || queued) ? &completions[0] : NULL) ||
	    head || io_uring_sq_ready(&ring)) {
		fprintf(stderr, "wait=%u completed=%u ret=%d enters=%u cqe=%p\n",
			wait_nr, count, ret, enter_calls, (void *) cqe);
		return 1;
	}
	return 0;
}

int main(void)
{
	int failed = 0;

	failed |= test_submit_and_wait(1, 2, false);
	failed |= test_submit_and_wait(3, 2, false);
	failed |= test_submit_and_wait(3, 2, true);
	failed |= test_submit_and_wait(3, 0, false);
	failed |= test_submit_and_wait(3, 3, false);
	return failed;
}
