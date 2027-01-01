/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, a readv, a recvmsg or a multishot
 *		recvmsg that picks a provided buffer must not have the pointers the
 *		kernel does not read checked. iov_base is never used with a selected
 *		buffer, the kernel only takes iov_len, and a multishot recvmsg gets the
 *		address and the control data written into the receive buffer, so it
 *		only takes their sizes from the msghdr. A valid program may leave
 *		those stale, and the sanitizer used to report them.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define BGID		1
#define BUF_SIZE	512
#define MSG_LEN		7
#define NAME_LEN		128
#define CONTROL_LEN		64

static const char msg[] = "payload";

static int check_cqe(struct io_uring_cqe *cqe, int res, int bid, bool more)
{
	int got_bid = cqe->flags >> IORING_CQE_BUFFER_SHIFT;

	if (cqe->res != res || got_bid != bid ||
	    !!(cqe->flags & IORING_CQE_F_MORE) != more) {
		fprintf(stderr, "cqe res %d bid %d more %d, wanted %d %d %d\n",
			cqe->res, got_bid, !!(cqe->flags & IORING_CQE_F_MORE),
			res, bid, more);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

static int refill(struct io_uring_buf_ring *br, char *buf, int bid)
{
	io_uring_buf_ring_add(br, buf, BUF_SIZE, bid, io_uring_buf_ring_mask(1), 0);
	io_uring_buf_ring_advance(br, 1);
	return 0;
}

static int run_readv(struct io_uring *ring, int fd, struct io_uring_buf_ring *br, char *buf)
{
	struct io_uring_cqe *cqe;
	struct io_uring_sqe *sqe;
	struct iovec iov;
	void *stale;
	int ret;

	stale = t_malloc(BUF_SIZE);
	iov.iov_base = stale;
	iov.iov_len = BUF_SIZE;
	free(stale);

	sqe = io_uring_get_sqe(ring);
	io_uring_prep_readv(sqe, fd, &iov, 1, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	sqe->user_data = 1;
	ret = io_uring_submit(ring);
	if (ret != 1) {
		fprintf(stderr, "readv submit %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = io_uring_wait_cqe(ring, &cqe);
	if (ret) {
		fprintf(stderr, "readv wait %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = check_cqe(cqe, MSG_LEN, 0, false);
	io_uring_cqe_seen(ring, cqe);
	refill(br, buf, 0);
	return ret;
}

static int run_recvmsg(struct io_uring *ring, int fd, struct io_uring_buf_ring *br,
		       char *buf, bool multishot)
{
	struct io_uring_cqe *cqe;
	struct io_uring_sqe *sqe;
	struct iovec iov;
	struct msghdr msghdr = { };
	void *stale, *stale_name = NULL, *stale_control = NULL;
	int ret;

	stale = t_malloc(BUF_SIZE);
	iov.iov_base = stale;
	iov.iov_len = BUF_SIZE;
	msghdr.msg_iov = &iov;
	msghdr.msg_iovlen = 1;
	if (multishot) {
		stale_name = t_malloc(128);
		msghdr.msg_name = stale_name;
		msghdr.msg_namelen = NAME_LEN;
		stale_control = t_malloc(64);
		msghdr.msg_control = stale_control;
		msghdr.msg_controllen = CONTROL_LEN;
	}
	free(stale);
	free(stale_name);
	free(stale_control);

	sqe = io_uring_get_sqe(ring);
	if (multishot)
		io_uring_prep_recvmsg_multishot(sqe, fd, &msghdr, 0);
	else
		io_uring_prep_recvmsg(sqe, fd, &msghdr, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	sqe->user_data = multishot ? 3 : 2;
	ret = io_uring_submit(ring);
	if (ret != 1) {
		fprintf(stderr, "recvmsg submit %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = io_uring_wait_cqe(ring, &cqe);
	if (ret) {
		fprintf(stderr, "recvmsg wait %d\n", ret);
		return T_EXIT_FAIL;
	}
	/*
	 * A multishot recvmsg reports the header with the room for the
	 * address and the control data on top of the payload.
	 */
	ret = check_cqe(cqe, multishot ? sizeof(struct io_uring_recvmsg_out) +
			 NAME_LEN + CONTROL_LEN + MSG_LEN : MSG_LEN, 0, multishot);
	io_uring_cqe_seen(ring, cqe);
	refill(br, buf, 0);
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
	refill(br, buf, 0);

	if (write(sv[1], msg, MSG_LEN) != MSG_LEN) {
		perror("write");
		return T_EXIT_FAIL;
	}
	ret = run_readv(&ring, sv[0], br, buf);

	if (!ret && write(sv[1], msg, MSG_LEN) == MSG_LEN)
		ret = run_recvmsg(&ring, sv[0], br, buf, false);

	if (!ret && write(sv[1], msg, MSG_LEN) == MSG_LEN)
		ret = run_recvmsg(&ring, sv[0], br, buf, true);

	io_uring_free_buf_ring(&ring, br, 1, BGID);
	io_uring_queue_exit(&ring);
	free(buf);
	close(sv[0]);
	close(sv[1]);
	return ret;
}
