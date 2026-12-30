/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, check that a sendmsg SQE has its
 *		msghdr followed: the iovec array it points at with every buffer, the
 *		address and the control data. A report ends the process, so each case
 *		runs in a child of its own.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define NR_CASES	4

static int send_it(int sv[2], struct msghdr *msg, unsigned long user_data)
{
	struct io_uring_sqe *sqe;
	struct io_uring ring;
	int ret;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret)
		return T_EXIT_PASS;
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_sendmsg(sqe, sv[1], msg, 0);
	sqe->user_data = user_data;
	ret = io_uring_submit(&ring);
	printf("submit returned %d\n", ret);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS; /* this test expects an inverted exit code */
}

/* the msghdr is fine, the iovec array it points at has been freed */
static int case_freed_iov_array(int sv[2])
{
	struct msghdr msg = { };
	struct iovec *iov;
	char buf[8] = "payload";

	iov = t_malloc(sizeof(*iov));
	iov->iov_base = buf;
	iov->iov_len = sizeof(buf);
	msg.msg_iov = iov;
	msg.msg_iovlen = 1;
	free(iov);
	return send_it(sv, &msg, 1);
}

/* the msghdr and the iovec array are fine, the buffer has been freed */
static int case_freed_buffer(int sv[2])
{
	struct msghdr msg = { };
	struct iovec iov;
	void *buf;

	buf = t_malloc(64);
	memset(buf, 0x5a, 64);
	iov.iov_base = buf;
	iov.iov_len = 64;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	free(buf);
	return send_it(sv, &msg, 2);
}

/* the msghdr is fine, the control data buffer has been freed */
static int case_freed_control(int sv[2])
{
	struct msghdr msg = { };
	struct iovec iov;
	char buf[8] = "payload";
	void *control;

	iov.iov_base = buf;
	iov.iov_len = sizeof(buf);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	control = t_malloc(64);
	memset(control, 0, 64);
	msg.msg_control = control;
	msg.msg_controllen = 64;
	free(control);
	return send_it(sv, &msg, 3);
}

/* the msghdr is fine, the destination address has been freed */
static int case_freed_name(int sv[2])
{
	struct msghdr msg = { };
	struct iovec iov;
	char buf[8] = "payload";
	struct sockaddr *name;

	iov.iov_base = buf;
	iov.iov_len = sizeof(buf);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	name = t_malloc(sizeof(struct sockaddr_storage));
	memset(name, 0, sizeof(struct sockaddr_storage));
	msg.msg_name = name;
	msg.msg_namelen = sizeof(struct sockaddr_storage);
	free(name);
	return send_it(sv, &msg, 4);
}

int main(int argc, char *argv[])
{
	int i, caught = 0, status, sv[2];
	pid_t pid;

	if (argc > 1)
		return T_EXIT_SKIP;

	for (i = 0; i < NR_CASES; i++) {
		if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0)
			return T_EXIT_SKIP;
		pid = fork();
		if (pid < 0) {
			perror("fork");
			return T_EXIT_SKIP;
		}
		if (!pid) {
			int ret;

			switch (i) {
			case 0:
				ret = case_freed_iov_array(sv);
				break;
			case 1:
				ret = case_freed_buffer(sv);
				break;
			case 2:
				ret = case_freed_control(sv);
				break;
			default:
				ret = case_freed_name(sv);
				break;
			}
			_exit(ret);
		}
		waitpid(pid, &status, 0);
		close(sv[0]);
		close(sv[1]);
		if (WIFEXITED(status) && WEXITSTATUS(status) == 1)
			caught++;
	}

	/* inverted exit code: pass only if every case was reported */
	return caught == NR_CASES ? 1 : 0;
}
