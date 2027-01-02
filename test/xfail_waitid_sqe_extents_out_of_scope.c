/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, check that pipe, waitid, files_update,
 *		connect, bind, accept, openat2, epoll_ctl, xattr, statx, and
 *		SQ_REWIND SQEs have the full structures or buffers they point
 *		at checked, and not just the first byte. A report ends the
 *		process, so each case runs in a child of its own.
 */

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define NR_CASES	13

static int run_case(int idx)
{
	socklen_t accept_alen = sizeof(struct sockaddr_storage);
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	int ret;

	if (idx == 12) {
		int pfd[2];
		void *buf;

		ret = io_uring_queue_init(8, &ring,
					  IORING_SETUP_SQ_REWIND |
					  IORING_SETUP_NO_SQARRAY);
		if (ret == -EINVAL)
			return 2;
		if (ret)
			return T_EXIT_PASS;
		if (pipe(pfd) < 0)
			return 2;
		buf = t_malloc(16);
		memset(buf, 0x5a, 16);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_write(sqe, pfd[1], buf, 64, 0);
		ret = io_uring_submit(&ring);
		printf("case %d: submit returned %d\n", idx, ret);
		return T_EXIT_PASS;
	}

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret)
		return T_EXIT_PASS;

	sqe = io_uring_get_sqe(&ring);
	switch (idx) {
	case 0: {
		/* pipe writes int fds[2], allocation holds one int */
		int *fds = t_malloc(sizeof(int));

		io_uring_prep_pipe(sqe, fds, 0);
		break;
	}
	case 1: {
		/* waitid writes siginfo_t, allocation holds half */
		void *si = t_malloc(sizeof(siginfo_t) / 2);

		io_uring_prep_waitid(sqe, P_ALL, 0, si, WEXITED | WNOHANG, 0);
		break;
	}
	case 2: {
		/* waitid with IORING_WAITID_RUSAGE writes struct rusage */
		void *ru = t_malloc(sizeof(struct rusage) / 2);

		io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED | WNOHANG,
				     IORING_WAITID_RUSAGE);
		sqe->addr = (unsigned long) ru;
		break;
	}
	case 3: {
		/* files_update reads 2 ints, allocation holds 1 */
		int *fds = t_malloc(sizeof(int));

		*fds = -1;
		io_uring_prep_files_update(sqe, fds, 2, 0);
		break;
	}
	case 4: {
		/* connect reads sockaddr_storage bytes from sockaddr_in */
		void *sa = t_malloc(sizeof(struct sockaddr_in));
		int sock = socket(AF_INET, SOCK_STREAM, 0);

		if (sock < 0)
			return 2;
		memset(sa, 0, sizeof(struct sockaddr_in));
		io_uring_prep_connect(sqe, sock, sa,
				      sizeof(struct sockaddr_storage));
		break;
	}
	case 5: {
		/* bind reads sockaddr_storage bytes from sockaddr_in */
		void *sa = t_malloc(sizeof(struct sockaddr_in));
		int sock = socket(AF_INET, SOCK_STREAM, 0);

		if (sock < 0)
			return 2;
		memset(sa, 0, sizeof(struct sockaddr_in));
		io_uring_prep_bind(sqe, sock, sa,
				   sizeof(struct sockaddr_storage));
		break;
	}
	case 6: {
		/* accept reads/writes socklen_t at addr2, allocation is short */
		void *alen = t_malloc(sizeof(socklen_t) / 2);
		int sock = socket(AF_INET, SOCK_STREAM, 0);

		if (sock < 0)
			return 2;
		io_uring_prep_accept(sqe, sock, NULL, alen, 0);
		break;
	}
	case 7: {
		/* accept addr holds sockaddr_in, *addrlen claims storage */
		void *sa = t_malloc(sizeof(struct sockaddr_in));
		int sock = socket(AF_INET, SOCK_STREAM, 0);

		if (sock < 0)
			return 2;
		io_uring_prep_accept(sqe, sock, sa, &accept_alen, 0);
		break;
	}
	case 8: {
		/* openat2 reads struct open_how, allocation holds half */
		void *how = t_malloc(sizeof(struct open_how) / 2);

		memset(how, 0, sizeof(struct open_how) / 2);
		io_uring_prep_openat2(sqe, AT_FDCWD, "/dev/null", how);
		break;
	}
	case 9: {
		/* epoll_ctl ADD reads struct epoll_event, allocation is short */
		void *ev = t_malloc(sizeof(struct epoll_event) / 2);
		int epfd = epoll_create1(0);
		int pfd[2];

		if (epfd < 0 || pipe(pfd) < 0)
			return 2;
		memset(ev, 0, sizeof(struct epoll_event) / 2);
		io_uring_prep_epoll_ctl(sqe, epfd, pfd[0], EPOLL_CTL_ADD, ev);
		break;
	}
	case 10: {
		/* fgetxattr writes 64 bytes to an 8-byte buffer */
		char *val = t_malloc(8);
		int fd = open("/dev/null", O_RDONLY);

		if (fd < 0)
			return 2;
		io_uring_prep_fgetxattr(sqe, fd, "user.a", val, 64);
		break;
	}
	default: {
#if defined(CONFIG_HAVE_STATX) || defined(CONFIG_HAVE_GLIBC_STATX)
		/* statx writes struct statx, allocation holds half */
		void *stx = t_malloc(sizeof(struct statx) / 2);

		io_uring_prep_statx(sqe, AT_FDCWD, "/dev/null", 0,
				    STATX_ALL, stx);
		break;
#else
		return 2;
#endif
	}
	}

	sqe->user_data = (unsigned long) idx + 1;
	ret = io_uring_submit(&ring);
	printf("case %d: submit returned %d\n", idx, ret);
	return T_EXIT_PASS; /* this test expects an inverted exit code */
}

int main(int argc, char *argv[])
{
	int i, runnable = 0, caught = 0, status;
	pid_t pid;

	if (argc > 1)
		return T_EXIT_SKIP;

	for (i = 0; i < NR_CASES; i++) {
		pid = fork();
		if (pid < 0) {
			perror("fork");
			return T_EXIT_SKIP;
		}
		if (!pid)
			_exit(run_case(i));
		waitpid(pid, &status, 0);
		if (!WIFEXITED(status))
			continue;
		if (WEXITSTATUS(status) == 2)
			continue;
		runnable++;
		if (WEXITSTATUS(status) == 1)
			caught++;
	}

	if (!runnable)
		return T_EXIT_SKIP;
	/* inverted exit code: pass only if every runnable case was reported */
	return caught == runnable ? 1 : 0;
}
