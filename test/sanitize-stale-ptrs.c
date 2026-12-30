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

int main(int argc, char *argv[])
{
	struct io_uring_buf_ring *br;
	struct io_uring ring;
	char *buf;
	int sv[2], ret, err;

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

	if (write(sv[1], msg, MSG_LEN) == MSG_LEN)
		ret = read_selected_buffer(&ring, sv[0], br, buf);
	else
		ret = T_EXIT_FAIL;

	io_uring_free_buf_ring(&ring, br, 1, BGID);
	io_uring_queue_exit(&ring);
	free(buf);
	close(sv[0]);
	close(sv[1]);
	return ret;
}
