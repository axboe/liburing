/* SPDX-License-Identifier: MIT */
/*
 * Description: test that a connection isn't lost if one of two accept requests
 *		waiting on the same listener is cancelled as it arrives. The
 *		wakeup must be passed on to the accept that is still pending.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "liburing.h"
#include "helpers.h"

enum {
	ACCEPT_OLD	= 1,
	ACCEPT_NEW,
	CANCEL,
	CONNECT,
};

struct order {
	const char *name;
	int cancel;
	int connect_first;
};

/* Which waiter is woken first depends on the kernel, so try both of them */
static const struct order orders[] = {
	{ "cancel old, connect", ACCEPT_OLD, 0 },
	{ "cancel new, connect", ACCEPT_NEW, 0 },
	{ "connect, cancel old", ACCEPT_OLD, 1 },
	{ "connect, cancel new", ACCEPT_NEW, 1 },
};

static void queue_accept(struct io_uring *ring, int fd, int user_data)
{
	struct io_uring_sqe *sqe = io_uring_get_sqe(ring);

	io_uring_prep_accept(sqe, fd, NULL, NULL, 0);
	sqe->user_data = user_data;
}

static void queue_cancel(struct io_uring *ring, int target)
{
	struct io_uring_sqe *sqe = io_uring_get_sqe(ring);

	io_uring_prep_cancel64(sqe, target, 0);
	sqe->user_data = CANCEL;
}

static void queue_connect(struct io_uring *ring, int fd,
			  struct sockaddr_in *addr)
{
	struct io_uring_sqe *sqe = io_uring_get_sqe(ring);

	io_uring_prep_connect(sqe, fd, (struct sockaddr *) addr, sizeof(*addr));
	sqe->user_data = CONNECT;
}

static int submit(struct io_uring *ring, int nr)
{
	int ret = io_uring_submit(ring);

	if (ret != nr) {
		fprintf(stderr, "submit: %d, wanted %d\n", ret, nr);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

/* Wait until either accept got the connection */
static int wait_accept(struct io_uring *ring, const struct order *o)
{
	struct __kernel_timespec ts = { .tv_sec = 1, };
	struct io_uring_cqe *cqe;
	int ret, res, user_data;

	while (1) {
		ret = io_uring_wait_cqe_timeout(ring, &cqe, &ts);
		if (ret == -ETIME) {
			fprintf(stderr, "%s: connection lost\n", o->name);
			return T_EXIT_FAIL;
		} else if (ret) {
			fprintf(stderr, "wait: %d\n", ret);
			return T_EXIT_FAIL;
		}
		res = cqe->res;
		user_data = cqe->user_data;
		io_uring_cqe_seen(ring, cqe);

		if (user_data == CONNECT && res) {
			fprintf(stderr, "%s: connect: %d\n", o->name, res);
			return T_EXIT_FAIL;
		}
		if (user_data != ACCEPT_OLD && user_data != ACCEPT_NEW)
			continue;
		if (res >= 0) {
			close(res);
			return T_EXIT_PASS;
		}
		if (res != -ECANCELED) {
			fprintf(stderr, "%s: accept: %d\n", o->name, res);
			return T_EXIT_FAIL;
		}
	}
}

static int test(const struct order *o, unsigned int flags)
{
	struct sockaddr_in addr = { };
	struct io_uring ring;
	int lfd, cfd, ret;

	ret = t_create_ring(8, &ring, flags);
	if (ret == T_SETUP_SKIP)
		return T_EXIT_SKIP;
	else if (ret != T_SETUP_OK)
		return T_EXIT_FAIL;

	lfd = socket(AF_INET, SOCK_STREAM, 0);
	cfd = socket(AF_INET, SOCK_STREAM, 0);
	if (lfd < 0 || cfd < 0) {
		perror("socket");
		return T_EXIT_FAIL;
	}

	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (t_bind_ephemeral_port(lfd, &addr)) {
		perror("bind");
		return T_EXIT_FAIL;
	}
	if (listen(lfd, 8)) {
		perror("listen");
		return T_EXIT_FAIL;
	}

	queue_accept(&ring, lfd, ACCEPT_OLD);
	queue_accept(&ring, lfd, ACCEPT_NEW);
	ret = submit(&ring, 2);
	if (ret)
		return ret;

	if (o->connect_first)
		queue_connect(&ring, cfd, &addr);
	queue_cancel(&ring, o->cancel);
	if (!o->connect_first)
		queue_connect(&ring, cfd, &addr);
	ret = submit(&ring, 2);
	if (ret)
		return ret;

	ret = wait_accept(&ring, o);

	close(cfd);
	close(lfd);
	io_uring_queue_exit(&ring);
	return ret;
}

static int test_all(unsigned int flags)
{
	int i, ret, err = T_EXIT_PASS;

	for (i = 0; i < ARRAY_SIZE(orders); i++) {
		ret = test(&orders[i], flags);
		if (ret == T_EXIT_SKIP)
			return ret;
		if (ret)
			err = ret;
	}
	return err;
}

int main(int argc, char *argv[])
{
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = test_all(0);
	if (ret) {
		if (ret != T_EXIT_SKIP)
			fprintf(stderr, "test failed, flags 0\n");
		return ret;
	}

	ret = test_all(IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN);
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test failed, DEFER_TASKRUN\n");
		return ret;
	}
	return T_EXIT_PASS;
}
