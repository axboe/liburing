/* SPDX-License-Identifier: MIT */
/*
 * Test MSG_WAITALL recv/recvmsg on SOCK_SEQPACKET. It must return one
 * record, but AF_ALG has no records and must still wait for all the data.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/if_alg.h>

#include "liburing.h"
#include "helpers.h"

static void submit_recv(struct io_uring *ring, int fd, struct msghdr *msg,
			int use_recvmsg)
{
	struct io_uring_sqe *sqe;

	sqe = io_uring_get_sqe(ring);
	if (use_recvmsg)
		io_uring_prep_recvmsg(sqe, fd, msg, MSG_WAITALL);
	else
		io_uring_prep_recv(sqe, fd, msg->msg_iov->iov_base,
				   msg->msg_iov->iov_len, MSG_WAITALL);
	sqe->flags |= IOSQE_IO_LINK;
	sqe->user_data = 1;
	sqe = io_uring_get_sqe(ring);
	io_uring_prep_nop(sqe);
	sqe->user_data = 2;
	io_uring_submit(ring);
}

/* returns the recv result and stores the nop result in *link_res */
static int reap(struct io_uring *ring, int *link_res)
{
	struct __kernel_timespec ts = { .tv_sec = 1 };
	struct io_uring_cqe *cqe;
	int i, res = -1;

	for (i = 0; i < 2; i++) {
		if (io_uring_wait_cqe_timeout(ring, &cqe, &ts)) {
			fprintf(stderr, "timed out, recv %d\n", res);
			return -ETIME;
		}
		if (cqe->user_data == 1)
			res = cqe->res;
		else
			*link_res = cqe->res;
		io_uring_cqe_seen(ring, cqe);
	}
	return res;
}

static int test(struct io_uring *ring, int use_recvmsg)
{
	char rec1[50], rec2[70], buf[120];
	struct iovec iov = { buf, sizeof(buf) };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
	int fds[2], ret, res, link_res = -1;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, fds) < 0) {
		perror("socketpair");
		return T_EXIT_FAIL;
	}
	memset(buf, 0, sizeof(buf));
	memset(rec1, 'A', sizeof(rec1));
	memset(rec2, 'B', sizeof(rec2));
	if (send(fds[1], rec1, sizeof(rec1), 0) != sizeof(rec1) ||
	    send(fds[1], rec2, sizeof(rec2), 0) != sizeof(rec2)) {
		perror("send");
		return T_EXIT_FAIL;
	}

	submit_recv(ring, fds[0], &msg, use_recvmsg);
	res = reap(ring, &link_res);
	if (res != sizeof(rec1) || memchr(buf, 'B', sizeof(buf))) {
		fprintf(stderr, "recvmsg=%d: got %d, want one record of %zu\n",
			use_recvmsg, res, sizeof(rec1));
		return T_EXIT_FAIL;
	}
	if (link_res != -ECANCELED) {
		fprintf(stderr, "recvmsg=%d: linked nop %d, want %d\n",
			use_recvmsg, link_res, -ECANCELED);
		return T_EXIT_FAIL;
	}
	/* the second record must still be queued */
	ret = recv(fds[0], buf, sizeof(buf), MSG_DONTWAIT);
	if (ret != sizeof(rec2)) {
		fprintf(stderr, "recvmsg=%d: next record %d, want %zu\n",
			use_recvmsg, ret, sizeof(rec2));
		return T_EXIT_FAIL;
	}
	close(fds[0]);
	close(fds[1]);
	return T_EXIT_PASS;
}

static int alg_op_socket(void)
{
	struct sockaddr_alg sa = {
		.salg_family = AF_ALG,
		.salg_type = "skcipher",
		.salg_name = "ecb(aes)",
	};
	char key[16] = { 0 };
	int tfm, op;

	tfm = socket(AF_ALG, SOCK_SEQPACKET, 0);
	if (tfm < 0)
		return -1;
	if (bind(tfm, (struct sockaddr *) &sa, sizeof(sa)) < 0 ||
	    setsockopt(tfm, SOL_ALG, ALG_SET_KEY, key, sizeof(key)) < 0) {
		close(tfm);
		return -1;
	}
	op = accept(tfm, NULL, 0);
	close(tfm);
	return op;
}

static int send_alg(int fd, char *data, size_t len, int flags)
{
	char cbuf[CMSG_SPACE(sizeof(__u32))] = { 0 };
	struct iovec iov = { data, len };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
	struct cmsghdr *cmsg;

	if (flags & MSG_MORE) {
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);
		cmsg = CMSG_FIRSTHDR(&msg);
		cmsg->cmsg_level = SOL_ALG;
		cmsg->cmsg_type = ALG_SET_OP;
		cmsg->cmsg_len = CMSG_LEN(sizeof(__u32));
		*(__u32 *) CMSG_DATA(cmsg) = ALG_OP_ENCRYPT;
	}
	return sendmsg(fd, &msg, flags);
}

/* send half the data before the recv is issued and half after */
static int test_alg(struct io_uring *ring, int use_recvmsg)
{
	static char in[8192], buf[8192];
	struct iovec iov = { buf, sizeof(buf) };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
	int fd, res, link_res = -1;

	fd = alg_op_socket();
	if (fd < 0) {
		fprintf(stderr, "AF_ALG ecb(aes) not available, skipping\n");
		return T_EXIT_SKIP;
	}
	if (send_alg(fd, in, 4096, MSG_MORE) != 4096) {
		perror("send");
		return T_EXIT_FAIL;
	}
	submit_recv(ring, fd, &msg, use_recvmsg);
	if (send_alg(fd, in + 4096, 4096, 0) != 4096) {
		perror("send");
		return T_EXIT_FAIL;
	}
	res = reap(ring, &link_res);
	if (res != sizeof(buf) || link_res) {
		fprintf(stderr, "alg recvmsg=%d: got %d, link %d, want %zu, 0\n",
			use_recvmsg, res, link_res, sizeof(buf));
		return T_EXIT_FAIL;
	}
	close(fd);
	return T_EXIT_PASS;
}

int main(int argc, char *argv[])
{
	struct io_uring ring;
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret) {
		fprintf(stderr, "queue init: %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = test(&ring, 0);
	if (ret == T_EXIT_PASS)
		ret = test(&ring, 1);
	if (ret == T_EXIT_PASS)
		ret = test_alg(&ring, 0);
	if (ret == T_EXIT_PASS)
		ret = test_alg(&ring, 1);
	if (ret == T_EXIT_SKIP)
		ret = T_EXIT_PASS;
	io_uring_queue_exit(&ring);
	return ret;
}
