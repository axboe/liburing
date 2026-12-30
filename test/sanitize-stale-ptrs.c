/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, an SQE field the kernel does not read
 *		as a pointer must not be looked at as one. A read that picks a provided
 *		buffer ignores addr, len only being the maximum size to pick, so addr may
 *		point at a buffer far shorter than len, and a timeout update with
 *		IORING_TIMEOUT_IMMEDIATE_ARG carries the nanoseconds in addr2 rather
 *		than a pointer to a timespec. The span checks used to flag the first
 *		and crash on the second.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define BGID		1
#define BUF_SIZE	512
#define MSG_LEN		7

static const char msg[] = "payload";

static int read_selected_buffer(struct io_uring *ring, int fd,
				struct io_uring_buf_ring *br, char *buf)
{
	struct io_uring_cqe *cqe;
	struct io_uring_sqe *sqe;
	char small[16];
	int ret;

	/*
	 * A valid address whose buffer is far shorter than len, the size of
	 * the provided buffer to pick. The kernel never reads or writes it.
	 */
	sqe = io_uring_get_sqe(ring);
	io_uring_prep_read(sqe, fd, small, BUF_SIZE, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	sqe->user_data = 1;
	ret = io_uring_submit(ring);
	if (ret != 1) {
		fprintf(stderr, "read submit %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = io_uring_wait_cqe(ring, &cqe);
	if (ret) {
		fprintf(stderr, "read wait %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = T_EXIT_PASS;
	if (cqe->res != MSG_LEN || (cqe->flags >> IORING_CQE_BUFFER_SHIFT) != 0) {
		fprintf(stderr, "read cqe res %d bid %d\n", cqe->res,
			cqe->flags >> IORING_CQE_BUFFER_SHIFT);
		ret = T_EXIT_FAIL;
	}
	io_uring_cqe_seen(ring, cqe);
	io_uring_buf_ring_add(br, buf, BUF_SIZE, 0, io_uring_buf_ring_mask(1), 0);
	io_uring_buf_ring_advance(br, 1);
	return ret;
}

static int reap(struct io_uring *ring, unsigned long user_data, int *res)
{
	struct io_uring_cqe *cqe;
	int i, ret;

	for (i = 0; i < 4; i++) {
		ret = io_uring_wait_cqe(ring, &cqe);
		if (ret)
			return ret;
		*res = cqe->res;
		io_uring_cqe_seen(ring, cqe);
		if (cqe->user_data == user_data)
			return 0;
	}
	return -EINVAL;
}

static int update_with_immediate_arg(struct io_uring *ring, int *unsupported)
{
	struct __kernel_timespec ts = { .tv_sec = 10, };
	struct io_uring_sqe *sqe;
	int ret, res;

	*unsupported = 0;
	sqe = io_uring_get_sqe(ring);
	/* a count the few completions here never reach, so it stays armed */
	io_uring_prep_timeout(sqe, &ts, 100, 0);
	sqe->user_data = 10;

	/* three seconds as a value, in the field a timespec pointer would be in */
	sqe = io_uring_get_sqe(ring);
	io_uring_prep_timeout_update(sqe, NULL, 10, IORING_TIMEOUT_IMMEDIATE_ARG);
	sqe->off = 3ULL * 1000000000ULL;
	sqe->user_data = 11;
	ret = io_uring_submit(ring);
	if (ret != 2) {
		fprintf(stderr, "update submit %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = reap(ring, 11, &res);
	if (ret)
		return T_EXIT_FAIL;
	if (res == -EINVAL) {
		/*
		 * Kernels without the value form for updates fail it, the
		 * sanitizer ran before that though, which is the point here.
		 */
		printf("timeout update with IORING_TIMEOUT_IMMEDIATE_ARG not supported\n");
		*unsupported = 1;
		return T_EXIT_PASS;
	} else if (res) {
		fprintf(stderr, "update res %d\n", res);
		return T_EXIT_FAIL;
	}

	/* take the timeout back down again */
	sqe = io_uring_get_sqe(ring);
	io_uring_prep_timeout_remove(sqe, 10, 0);
	sqe->user_data = 12;
	io_uring_submit(ring);
	ret = reap(ring, 12, &res);
	if (ret || res) {
		fprintf(stderr, "remove ret %d res %d\n", ret, res);
		return T_EXIT_FAIL;
	}
	/* the removed timeout completes with ECANCELED */
	ret = reap(ring, 10, &res);
	if (ret || res != -ECANCELED) {
		fprintf(stderr, "timeout ret %d res %d\n", ret, res);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

int main(int argc, char *argv[])
{
	struct io_uring_buf_ring *br;
	struct io_uring ring;
	char *buf;
	int sv[2], ret, err, unsupported;

	if (argc > 1)
		return T_EXIT_SKIP;

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0) {
		perror("socketpair");
		return T_EXIT_FAIL;
	}
	ret = io_uring_queue_init(8, &ring, 0);
	if (ret == -EINVAL)
		return T_EXIT_SKIP;
	if (ret) {
		fprintf(stderr, "queue init %d\n", ret);
		return T_EXIT_FAIL;
	}
	buf = t_malloc(BUF_SIZE);
	br = io_uring_setup_buf_ring(&ring, 1, BGID, 0, &err);
	if (!br) {
		if (err == -EINVAL)
			return T_EXIT_SKIP;
		fprintf(stderr, "buf ring %d\n", err);
		return T_EXIT_FAIL;
	}
	io_uring_buf_ring_add(br, buf, BUF_SIZE, 0, io_uring_buf_ring_mask(1), 0);
	io_uring_buf_ring_advance(br, 1);

	/* first, as the sanitizer used to crash on the value in addr2 */
	ret = update_with_immediate_arg(&ring, &unsupported);

	if (!ret && write(sv[1], msg, MSG_LEN) == MSG_LEN)
		ret = read_selected_buffer(&ring, sv[0], br, buf);
	else if (!ret)
		ret = T_EXIT_FAIL;

	io_uring_free_buf_ring(&ring, br, 1, BGID);
	io_uring_queue_exit(&ring);
	free(buf);
	close(sv[0]);
	close(sv[1]);
	return ret;
}
