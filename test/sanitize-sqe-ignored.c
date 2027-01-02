/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, SQE pointer fields that the kernel
 *		ignores must not cause false-positive aborts on submit.
 *		EPOLL_CTL_DEL ignores the event pointer, zero-length xattr
 *		operations ignore the value pointer, zero-length bind does not
 *		read the sockaddr, and multishot accept or CQE32 waitid reject
 *		non-NULL output pointers before touching them.
 */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

/*
 * Return a freed heap address without triggering -Wuse-after-free when passed
 * to an SQE field that the kernel ignores.
 */
static __attribute__((noinline)) void *free_and_keep(void *p)
{
	volatile uintptr_t addr = (uintptr_t) p;

	free(p);
	return (void *) addr;
}

static int wait_one(struct io_uring *ring, int *res)
{
	struct io_uring_cqe *cqe;
	int ret;

	ret = io_uring_wait_cqe(ring, &cqe);
	if (ret)
		return ret;
	*res = cqe->res;
	io_uring_cqe_seen(ring, cqe);
	return 0;
}

static int test_epoll_ctl_del(struct io_uring *ring)
{
	struct epoll_event add_ev = { .events = EPOLLIN };
	struct epoll_event *stale_ev;
	struct io_uring_sqe *sqe;
	int pfd[2], epfd, ret, res;

	if (pipe(pfd) < 0)
		return T_EXIT_SKIP;
	epfd = epoll_create1(0);
	if (epfd < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return T_EXIT_SKIP;
	}
	if (epoll_ctl(epfd, EPOLL_CTL_ADD, pfd[0], &add_ev) < 0) {
		close(epfd);
		close(pfd[0]);
		close(pfd[1]);
		return T_EXIT_SKIP;
	}

	stale_ev = free_and_keep(t_malloc(sizeof(*stale_ev)));

	sqe = io_uring_get_sqe(ring);
	io_uring_prep_epoll_ctl(sqe, epfd, pfd[0], EPOLL_CTL_DEL, stale_ev);
	ret = io_uring_submit(ring);
	if (ret != 1) {
		fprintf(stderr, "epoll_ctl del submit: %d\n", ret);
		ret = T_EXIT_FAIL;
		goto out;
	}
	ret = wait_one(ring, &res);
	if (ret || (res != 0 && res != -EINVAL)) {
		fprintf(stderr, "epoll_ctl del cqe: %d/%d\n", ret, res);
		ret = T_EXIT_FAIL;
		goto out;
	}
	ret = T_EXIT_PASS;
out:
	close(epfd);
	close(pfd[0]);
	close(pfd[1]);
	return ret;
}

static int test_xattr_zero_len(struct io_uring *ring)
{
	struct io_uring_sqe *sqe;
	char *stale_val;
	int fd, ret, res;

	fd = open("/dev/null", O_RDONLY);
	if (fd < 0)
		return T_EXIT_SKIP;

	stale_val = free_and_keep(t_malloc(16));

	sqe = io_uring_get_sqe(ring);
	io_uring_prep_fgetxattr(sqe, fd, "user.test", stale_val, 0);
	ret = io_uring_submit(ring);
	if (ret != 1) {
		fprintf(stderr, "fgetxattr submit: %d\n", ret);
		close(fd);
		return T_EXIT_FAIL;
	}
	ret = wait_one(ring, &res);
	if (ret) {
		fprintf(stderr, "fgetxattr wait: %d\n", ret);
		close(fd);
		return T_EXIT_FAIL;
	}

	sqe = io_uring_get_sqe(ring);
	io_uring_prep_fsetxattr(sqe, fd, "user.test", stale_val, 0, 0);
	ret = io_uring_submit(ring);
	if (ret != 1) {
		fprintf(stderr, "fsetxattr submit: %d\n", ret);
		close(fd);
		return T_EXIT_FAIL;
	}
	ret = wait_one(ring, &res);
	close(fd);
	if (ret) {
		fprintf(stderr, "fsetxattr wait: %d\n", ret);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

static int test_bind_zero_len(struct io_uring *ring)
{
	struct sockaddr_in *stale_sa;
	struct io_uring_sqe *sqe;
	int sock, ret, res;

	sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock < 0)
		return T_EXIT_SKIP;

	stale_sa = free_and_keep(t_malloc(sizeof(*stale_sa)));

	sqe = io_uring_get_sqe(ring);
	io_uring_prep_bind(sqe, sock, (const struct sockaddr *) stale_sa, 0);
	ret = io_uring_submit(ring);
	if (ret != 1) {
		fprintf(stderr, "bind submit: %d\n", ret);
		close(sock);
		return T_EXIT_FAIL;
	}
	ret = wait_one(ring, &res);
	close(sock);
	if (ret || res >= 0) {
		fprintf(stderr, "bind cqe: %d/%d\n", ret, res);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

static int test_accept_multishot_stale(struct io_uring *ring)
{
	struct sockaddr_in *stale_sa;
	socklen_t *stale_len;
	struct io_uring_sqe *sqe;
	int sock, ret, res;

	sock = socket(AF_INET, SOCK_STREAM, 0);
	if (sock < 0)
		return T_EXIT_SKIP;

	stale_sa = free_and_keep(t_malloc(sizeof(*stale_sa)));
	stale_len = free_and_keep(t_malloc(sizeof(*stale_len)));

	sqe = io_uring_get_sqe(ring);
	io_uring_prep_multishot_accept(sqe, sock,
				       (struct sockaddr *) stale_sa,
				       stale_len, 0);
	ret = io_uring_submit(ring);
	if (ret != 1) {
		fprintf(stderr, "accept multishot submit: %d\n", ret);
		close(sock);
		return T_EXIT_FAIL;
	}
	ret = wait_one(ring, &res);
	close(sock);
	if (ret || res >= 0) {
		fprintf(stderr, "accept multishot cqe: %d/%d\n", ret, res);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

static int test_waitid_cqe32_stale(struct io_uring *ring)
{
	struct io_uring_sqe *sqe;
	siginfo_t *stale_si;
	int ret, res;

	stale_si = free_and_keep(t_malloc(sizeof(*stale_si)));

	sqe = io_uring_get_sqe(ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, stale_si, WEXITED,
			     IORING_WAITID_CQE32);
	ret = io_uring_submit(ring);
	if (ret != 1) {
		fprintf(stderr, "waitid cqe32 submit: %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = wait_one(ring, &res);
	if (ret || res >= 0) {
		fprintf(stderr, "waitid cqe32 cqe: %d/%d\n", ret, res);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

int main(int argc, char *argv[])
{
	struct io_uring ring;
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret < 0) {
		if (ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "io_uring_queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	if (test_epoll_ctl_del(&ring) == T_EXIT_FAIL)
		goto err;
	if (test_xattr_zero_len(&ring) == T_EXIT_FAIL)
		goto err;
	if (test_bind_zero_len(&ring) == T_EXIT_FAIL)
		goto err;
	if (test_accept_multishot_stale(&ring) == T_EXIT_FAIL)
		goto err;
	if (test_waitid_cqe32_stale(&ring) == T_EXIT_FAIL)
		goto err;

	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
err:
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}
