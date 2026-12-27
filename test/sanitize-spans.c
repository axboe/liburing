/* SPDX-License-Identifier: MIT */
/*
 * Description: verify that --enable-sanitizer catches out-of-bounds and
 *		poisoned tail spans for linear I/O buffers, vectored iovec
 *		descriptor arrays, vectorized sends, send destination
 *		addresses, and msghdr structs, while preserving kernel -EFAULT
 *		on inaccessible iovec pointers and respecting buffer-select
 *		and fixed-buf flags.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#ifdef CONFIG_USE_SANITIZER
enum oob_case {
	OOB_READ_TAIL = 0,
	OOB_WRITE_TAIL,
	OOB_RECV_TAIL,
	OOB_SEND_TAIL,
	OOB_SEND_ZC_TAIL,
	OOB_READV_IOV_TAIL,
	OOB_WRITEV_IOV_TAIL,
	OOB_SEND_VECTORIZED_IOV_TAIL,
	OOB_SEND_ADDR2_TAIL,
	OOB_SENDMSG_HDR_TAIL,
	OOB_RECVMSG_HDR_TAIL,
	OOB_SENDMSG_ZC_HDR_TAIL,
	OOB_READV_FIXED_IOV_TAIL,
	OOB_WRITEV_FIXED_IOV_TAIL,
	OOB_CASE_COUNT,
};

static void *volatile child_alloc;

static int run_oob_child(enum oob_case which)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	int fds[2] = { -1, -1 };
	int ret;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret < 0)
		return 2;

	switch (which) {
	case OOB_READ_TAIL: {
		char *buf = malloc(16);
		child_alloc = buf;

		if (!buf || pipe(fds) < 0)
			return 2;
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_read(sqe, fds[0], buf, 32, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_WRITE_TAIL: {
		char *buf = malloc(16);
		child_alloc = buf;

		if (!buf || pipe(fds) < 0)
			return 2;
		memset(buf, 'a', 16);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_write(sqe, fds[1], buf, 32, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_RECV_TAIL: {
		char *buf = malloc(16);
		child_alloc = buf;

		if (!buf || socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
			return 2;
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_recv(sqe, fds[0], buf, 32, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_SEND_TAIL: {
		char *buf = malloc(16);
		child_alloc = buf;

		if (!buf || socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
			return 2;
		memset(buf, 's', 16);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_send(sqe, fds[0], buf, 32, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_SEND_ZC_TAIL: {
		char *buf = malloc(16);
		child_alloc = buf;

		if (!buf || socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
			return 2;
		memset(buf, 'z', 16);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_send_zc(sqe, fds[0], buf, 32, 0, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_READV_IOV_TAIL: {
		struct iovec *iov = calloc(1, sizeof(*iov));
		child_alloc = iov;
		char buf[16];

		if (!iov || pipe(fds) < 0)
			return 2;
		iov[0].iov_base = buf;
		iov[0].iov_len = sizeof(buf);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_readv(sqe, fds[0], iov, 2, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_WRITEV_IOV_TAIL: {
		struct iovec *iov = calloc(1, sizeof(*iov));
		child_alloc = iov;
		char buf[16] = "0123456789abcdef";

		if (!iov || pipe(fds) < 0)
			return 2;
		iov[0].iov_base = buf;
		iov[0].iov_len = sizeof(buf);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_writev(sqe, fds[1], iov, 2, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_SEND_VECTORIZED_IOV_TAIL: {
		struct iovec *iov = calloc(1, sizeof(*iov));
		child_alloc = iov;
		char buf[8] = "12345678";

		if (!iov || socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
			return 2;
		iov[0].iov_base = buf;
		iov[0].iov_len = sizeof(buf);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_send(sqe, fds[0], iov, 2, 0);
		sqe->ioprio |= IORING_SEND_VECTORIZED;
		io_uring_submit(&ring);
		break;
	}
	case OOB_SEND_ADDR2_TAIL: {
		char buf[8] = "hello";
		void *sa = malloc(4);
		child_alloc = sa;

		if (!sa || socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) < 0)
			return 2;
		memset(sa, 0, 4);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_sendto(sqe, fds[0], buf, sizeof(buf), 0, sa, 16);
		io_uring_submit(&ring);
		break;
	}
	case OOB_SENDMSG_HDR_TAIL: {
		void *msg = malloc(sizeof(struct msghdr) - 8);
		child_alloc = msg;

		if (!msg || socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
			return 2;
		memset(msg, 0, sizeof(struct msghdr) - 8);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_sendmsg(sqe, fds[0], msg, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_RECVMSG_HDR_TAIL: {
		void *msg = malloc(sizeof(struct msghdr) - 8);
		child_alloc = msg;

		if (!msg || socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
			return 2;
		memset(msg, 0, sizeof(struct msghdr) - 8);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_recvmsg(sqe, fds[0], msg, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_SENDMSG_ZC_HDR_TAIL: {
		void *msg = malloc(sizeof(struct msghdr) - 8);
		child_alloc = msg;

		if (!msg || socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0)
			return 2;
		memset(msg, 0, sizeof(struct msghdr) - 8);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_sendmsg_zc(sqe, fds[0], msg, 0);
		io_uring_submit(&ring);
		break;
	}
	case OOB_READV_FIXED_IOV_TAIL: {
		struct iovec *iov = calloc(1, sizeof(*iov));
		child_alloc = iov;

		if (!iov || pipe(fds) < 0)
			return 2;
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_readv(sqe, fds[0], iov, 2, 0);
		sqe->opcode = IORING_OP_READV_FIXED;
		io_uring_submit(&ring);
		break;
	}
	case OOB_WRITEV_FIXED_IOV_TAIL: {
		struct iovec *iov = calloc(1, sizeof(*iov));
		child_alloc = iov;

		if (!iov || pipe(fds) < 0)
			return 2;
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_writev(sqe, fds[1], iov, 2, 0);
		sqe->opcode = IORING_OP_WRITEV_FIXED;
		io_uring_submit(&ring);
		break;
	}
	default:
		return 2;
	}

	/*
	 * Reaching here means the sanitizer failed to catch the poisoned span.
	 * Exit immediately without freeing potentially in-flight buffers.
	 */
	return 0;
}

static int check_oob_catches(void)
{
	int i;

	for (i = 0; i < OOB_CASE_COUNT; i++) {
		char *errbuf = NULL;
		size_t cap = 4096, used = 0;
		int errpipe[2];
		pid_t pid;
		int status;
		ssize_t n;

		if (pipe(errpipe) < 0) {
			perror("pipe");
			return T_EXIT_FAIL;
		}
		fflush(NULL);
		pid = fork();
		if (pid < 0) {
			perror("fork");
			close(errpipe[0]);
			close(errpipe[1]);
			return T_EXIT_FAIL;
		}
		if (pid == 0) {
			close(errpipe[0]);
			dup2(errpipe[1], STDERR_FILENO);
			close(errpipe[1]);
			_exit(run_oob_child((enum oob_case)i));
		}
		close(errpipe[1]);
		errbuf = malloc(cap);
		if (!errbuf) {
			close(errpipe[0]);
			while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
				;
			return T_EXIT_FAIL;
		}
		for (;;) {
			if (used + 1 >= cap) {
				size_t new_cap = cap * 2;
				char *tmp = realloc(errbuf, new_cap);

				if (!tmp) {
					free(errbuf);
					close(errpipe[0]);
					while (waitpid(pid, &status, 0) < 0 &&
					       errno == EINTR)
						;
					return T_EXIT_FAIL;
				}
				errbuf = tmp;
				cap = new_cap;
			}
			n = read(errpipe[0], errbuf + used, cap - 1 - used);
			if (n > 0) {
				used += (size_t)n;
			} else if (n == 0) {
				break;
			} else if (errno == EINTR) {
				continue;
			} else {
				perror("read");
				free(errbuf);
				close(errpipe[0]);
				while (waitpid(pid, &status, 0) < 0 &&
				       errno == EINTR)
					;
				return T_EXIT_FAIL;
			}
		}
		errbuf[used] = '\0';
		close(errpipe[0]);

		while (waitpid(pid, &status, 0) < 0) {
			if (errno == EINTR)
				continue;
			perror("waitpid");
			free(errbuf);
			return T_EXIT_FAIL;
		}
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 1) {
			fprintf(stderr, "oob case %d: expected exit(1), got status 0x%x\n%s\n",
				i, status, errbuf);
			free(errbuf);
			return T_EXIT_FAIL;
		}
		/*
		 * Distinguish explicit __asan_describe_address() span detection
		 * from an accidental ASan crash inside liburing itself.
		 */
		if (!strstr(errbuf, "is located ") ||
		    strstr(errbuf, "ERROR: AddressSanitizer:") ||
		    strstr(errbuf, "ERROR: LeakSanitizer:")) {
			fprintf(stderr, "oob case %d: unexpected sanitizer output:\n%s\n",
				i, errbuf);
			free(errbuf);
			return T_EXIT_FAIL;
		}
		free(errbuf);
	}
	return T_EXIT_PASS;
}
#endif

static int check_valid_and_exempt(void)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	char *freed_buf;
	void *prot_none_page = MAP_FAILED;
	long page_size;
	struct iovec iov[2];
	int fds[2] = { -1, -1 };
	int sv[2] = { -1, -1 };
	int ret;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret < 0) {
		if (ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	if (pipe(fds) < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
		goto err;

	/* Valid linear write + read over pipe */
	{
		char wbuf[16] = "0123456789abcdef";
		char rbuf[16] = { 0 };

		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_write(sqe, fds[1], wbuf, sizeof(wbuf), 0);
		ret = io_uring_submit(&ring);
		if (ret != 1)
			goto err;
		ret = io_uring_wait_cqe(&ring, &cqe);
		if (ret < 0 || cqe->res != (int)sizeof(wbuf))
			goto err;
		io_uring_cqe_seen(&ring, cqe);

		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_read(sqe, fds[0], rbuf, sizeof(rbuf), 0);
		ret = io_uring_submit(&ring);
		if (ret != 1)
			goto err;
		ret = io_uring_wait_cqe(&ring, &cqe);
		if (ret < 0 || cqe->res != (int)sizeof(rbuf) ||
		    memcmp(wbuf, rbuf, sizeof(wbuf)) != 0)
			goto err;
		io_uring_cqe_seen(&ring, cqe);
	}

	/* Valid multi-element writev + readv over pipe */
	{
		char w1[8] = "abcdefgh";
		char w2[8] = "ijklmnop";
		char r1[8] = { 0 };
		char r2[8] = { 0 };

		iov[0].iov_base = w1;
		iov[0].iov_len = sizeof(w1);
		iov[1].iov_base = w2;
		iov[1].iov_len = sizeof(w2);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_writev(sqe, fds[1], iov, 2, 0);
		ret = io_uring_submit(&ring);
		if (ret != 1)
			goto err;
		ret = io_uring_wait_cqe(&ring, &cqe);
		if (ret < 0 || cqe->res != 16)
			goto err;
		io_uring_cqe_seen(&ring, cqe);

		iov[0].iov_base = r1;
		iov[0].iov_len = sizeof(r1);
		iov[1].iov_base = r2;
		iov[1].iov_len = sizeof(r2);
		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_readv(sqe, fds[0], iov, 2, 0);
		ret = io_uring_submit(&ring);
		if (ret != 1)
			goto err;
		ret = io_uring_wait_cqe(&ring, &cqe);
		if (ret < 0 || cqe->res != 16 ||
		    memcmp(w1, r1, 8) != 0 || memcmp(w2, r2, 8) != 0)
			goto err;
		io_uring_cqe_seen(&ring, cqe);
	}

	/* Obtain a poisoned address for exemption and zero-length tests */
	{
		char *tmp = malloc(16);
		volatile uintptr_t raw;

		if (!tmp)
			goto err;
		raw = (uintptr_t)tmp;
		free(tmp);
		freed_buf = (char *)raw;
	}

	/* Zero-length span with poisoned address must not trip sanitizer */
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_write(sqe, fds[1], freed_buf, 0, 0);
	ret = io_uring_submit(&ring);
	if (ret != 1)
		goto err;
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret < 0 || cqe->res != 0)
		goto err;
	io_uring_cqe_seen(&ring, cqe);

	/*
	 * With IOSQE_BUFFER_SELECT, READ/SEND ignore sqe->addr and READV
	 * ignores iov[0].iov_base; these must reach the kernel (typically
	 * completing with -ENOBUFS or -ENOENT when no buffer group is registered) without
	 * tripping the sanitizer.
	 */
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_read(sqe, fds[0], freed_buf, 16, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = 0;
	ret = io_uring_submit(&ring);
	if (ret != 1)
		goto err;
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret < 0)
		goto err;
	io_uring_cqe_seen(&ring, cqe);

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_send(sqe, sv[0], freed_buf, 16, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = 0;
	ret = io_uring_submit(&ring);
	if (ret != 1)
		goto err;
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret < 0)
		goto err;
	io_uring_cqe_seen(&ring, cqe);

	iov[0].iov_base = freed_buf;
	iov[0].iov_len = 16;
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_readv(sqe, fds[0], iov, 1, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = 0;
	ret = io_uring_submit(&ring);
	if (ret != 1)
		goto err;
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret < 0)
		goto err;
	io_uring_cqe_seen(&ring, cqe);

	/*
	 * With IORING_RECVSEND_FIXED_BUF, SEND/RECV sqe->addr may be a
	 * kernel-buffer offset rather than a userspace pointer; must not trip.
	 */
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_send(sqe, sv[0], freed_buf, 16, 0);
	sqe->ioprio |= IORING_RECVSEND_FIXED_BUF;
	sqe->buf_index = 0;
	ret = io_uring_submit(&ring);
	if (ret != 1)
		goto err;
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret < 0)
		goto err;
	io_uring_cqe_seen(&ring, cqe);

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_recv(sqe, sv[0], freed_buf, 16, 0);
	sqe->ioprio |= IORING_RECVSEND_FIXED_BUF;
	sqe->buf_index = 0;
	ret = io_uring_submit(&ring);
	if (ret != 1)
		goto err;
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret < 0)
		goto err;
	io_uring_cqe_seen(&ring, cqe);

	/* NULL iovec array must reach the kernel and return -EFAULT. */
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_writev(sqe, fds[1], NULL, 1, 0);
	ret = io_uring_submit(&ring);
	if (ret != 1)
		goto err;
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret < 0 || cqe->res != -EFAULT)
		goto err;
	io_uring_cqe_seen(&ring, cqe);

	/*
	 * Non-NULL inaccessible (PROT_NONE) iovec array must not SIGSEGV in
	 * userspace; it must reach the kernel and complete with -EFAULT.
	 */
	page_size = sysconf(_SC_PAGESIZE);
	if (page_size > 0) {
		prot_none_page = mmap(NULL, (size_t)page_size, PROT_NONE,
				      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (prot_none_page == MAP_FAILED)
			goto err;

		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_writev(sqe, fds[1], prot_none_page, 1, 0);
		ret = io_uring_submit(&ring);
		if (ret != 1)
			goto err;
		ret = io_uring_wait_cqe(&ring, &cqe);
		if (ret < 0 || cqe->res != -EFAULT)
			goto err;
		io_uring_cqe_seen(&ring, cqe);

		munmap(prot_none_page, (size_t)page_size);
		prot_none_page = MAP_FAILED;
	}

	close(sv[0]);
	close(sv[1]);
	close(fds[0]);
	close(fds[1]);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;

err:
	if (prot_none_page != MAP_FAILED && page_size > 0)
		munmap(prot_none_page, (size_t)page_size);
	if (sv[0] >= 0)
		close(sv[0]);
	if (sv[1] >= 0)
		close(sv[1]);
	if (fds[0] >= 0)
		close(fds[0]);
	if (fds[1] >= 0)
		close(fds[1]);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

int main(int argc, char *argv[])
{
	int ret;

	(void)argv;
	if (argc > 1)
		return T_EXIT_SKIP;

	ret = check_valid_and_exempt();
	if (ret != T_EXIT_PASS)
		return ret;

#ifdef CONFIG_USE_SANITIZER
	ret = check_oob_catches();
	if (ret != T_EXIT_PASS)
		return ret;
#endif

	return T_EXIT_PASS;
}
