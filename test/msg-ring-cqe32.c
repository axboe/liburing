/* SPDX-License-Identifier: MIT */
/*
 * Description: a message sent with IORING_MSG_RING_FLAGS_PASS can carry
 *		IORING_CQE_F_32, and the kernel accepts that for a target ring
 *		set up with IORING_SETUP_CQE32 just like for a mixed one. Every
 *		CQE on a CQE32 ring is one 32b slot, so consuming the message CQE
 *		must not also consume the CQE queued behind it, whether through
 *		io_uring_cqe_seen() or io_uring_for_each_cqe().
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "liburing.h"
#include "helpers.h"

#define MSG_UDATA	1
#define NOP_UDATA	2

static int send_cqe32_msg(struct io_uring *src, int dst_fd)
{
	struct io_uring_cqe *cqe;
	struct io_uring_sqe *sqe;
	int ret;

	sqe = io_uring_get_sqe(src);
	io_uring_prep_msg_ring_cqe_flags(sqe, dst_fd, 0x1234, MSG_UDATA,
					 IORING_MSG_RING_FLAGS_PASS,
					 IORING_CQE_F_32);
	sqe->user_data = MSG_UDATA;
	ret = io_uring_submit(src);
	if (ret != 1) {
		fprintf(stderr, "submit msg: %d\n", ret);
		return ret;
	}
	ret = io_uring_wait_cqe(src, &cqe);
	if (ret) {
		fprintf(stderr, "wait msg: %d\n", ret);
		return ret;
	}
	ret = cqe->res;
	io_uring_cqe_seen(src, cqe);
	return ret;
}

static int post_nop(struct io_uring *ring)
{
	struct io_uring_sqe *sqe;

	sqe = io_uring_get_sqe(ring);
	io_uring_prep_nop(sqe);
	sqe->user_data = NOP_UDATA;
	return io_uring_submit(ring);
}

static int check(struct io_uring_cqe *cqe, unsigned long want_udata,
		 bool want_f32)
{
	if (cqe->user_data != want_udata) {
		fprintf(stderr, "cqe user_data %llu, wanted %lu\n",
			(unsigned long long) cqe->user_data, want_udata);
		return T_EXIT_FAIL;
	}
	if (!!(cqe->flags & IORING_CQE_F_32) != want_f32) {
		fprintf(stderr, "cqe %lu flags %#x, wanted IORING_CQE_F_32 %d\n",
			want_udata, cqe->flags, want_f32);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

static int reap_with_cqe_seen(struct io_uring *ring)
{
	struct io_uring_cqe *cqe;
	int ret, seen = 0;

	while (!(ret = io_uring_peek_cqe(ring, &cqe))) {
		ret = check(cqe, seen ? NOP_UDATA : MSG_UDATA, !seen);
		if (ret)
			return ret;
		seen++;
		io_uring_cqe_seen(ring, cqe);
	}
	if (seen != 2) {
		fprintf(stderr, "cqe_seen: reaped %d cqes, wanted 2 (peek %d)\n",
			seen, ret);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

static int reap_with_for_each(struct io_uring *ring)
{
	struct io_uring_cqe *cqe;
	unsigned head, start = *ring->cq.khead;
	int msg = 0, nop = 0;

	io_uring_for_each_cqe(ring, head, cqe) {
		if (cqe->user_data == MSG_UDATA) {
			if (check(cqe, MSG_UDATA, true))
				return T_EXIT_FAIL;
			msg++;
		} else if (cqe->user_data == NOP_UDATA) {
			if (check(cqe, NOP_UDATA, false))
				return T_EXIT_FAIL;
			nop++;
		} else {
			fprintf(stderr, "unexpected cqe %llu\n",
				(unsigned long long) cqe->user_data);
			return T_EXIT_FAIL;
		}
	}
	io_uring_cq_advance(ring, head - start);

	if (msg != 1 || nop != 1) {
		fprintf(stderr, "for_each: saw %d msg and %d nop cqes, wanted 1 and 1\n",
			msg, nop);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

int main(int argc, char *argv[])
{
	struct io_uring src, dst;
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = io_uring_queue_init(8, &src, 0);
	if (ret) {
		fprintf(stderr, "src init: %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = io_uring_queue_init(8, &dst, IORING_SETUP_CQE32);
	if (ret) {
		if (ret == -EINVAL)
			return T_EXIT_SKIP;
		fprintf(stderr, "dst init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	ret = send_cqe32_msg(&src, dst.ring_fd);
	if (ret == -EINVAL) {
		/* kernel without IORING_MSG_RING_FLAGS_PASS, or without CQE32 */
		return T_EXIT_SKIP;
	}
	if (ret) {
		fprintf(stderr, "msg_ring: %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = post_nop(&dst);
	if (ret != 1) {
		fprintf(stderr, "nop submit: %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = reap_with_cqe_seen(&dst);
	if (ret)
		return ret;

	/* same again, through the iterator */
	ret = send_cqe32_msg(&src, dst.ring_fd);
	if (ret) {
		fprintf(stderr, "msg_ring 2: %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = post_nop(&dst);
	if (ret != 1) {
		fprintf(stderr, "nop submit 2: %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = reap_with_for_each(&dst);

	io_uring_queue_exit(&dst);
	io_uring_queue_exit(&src);
	return ret;
}
