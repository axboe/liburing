/* SPDX-License-Identifier: MIT */
/*
 * Description: test sanitizer handling for IORING_OP_URING_CMD and
 *		IORING_OP_URING_CMD128 sub-commands and SQE128/SQE_MIXED rings.
 */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#ifdef CONFIG_USE_SANITIZER
#include <sanitizer/asan_interface.h>
#endif

static int test_setsockopt_neg_optlen(void)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	int fd, val = 1, ret;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret < 0) {
		if (ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "queue init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket");
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_cmd_sock(sqe, SOCKET_URING_OP_SETSOCKOPT, fd,
			       SOL_SOCKET, SO_REUSEADDR, &val, -1);
	ret = io_uring_submit(&ring);
	if (ret != 1) {
		fprintf(stderr, "submit neg optlen: %d\n", ret);
		goto err;
	}
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret) {
		fprintf(stderr, "wait cqe neg optlen: %d\n", ret);
		goto err;
	}
	if (cqe->res != -EINVAL && cqe->res != -EOPNOTSUPP &&
	    cqe->res != -ENOTSUP) {
		fprintf(stderr, "unexpected neg optlen res: %d\n", cqe->res);
		io_uring_cqe_seen(&ring, cqe);
		goto err;
	}
	io_uring_cqe_seen(&ring, cqe);
	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
err:
	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

static int test_getsockname_bad_peer(void)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct sockaddr_in sa;
	socklen_t salen = sizeof(sa);
	int fd, ret;

	memset(&sa, 0, sizeof(sa));
	ret = io_uring_queue_init(8, &ring, 0);
	if (ret < 0) {
		if (ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "queue init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket");
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_cmd_getsockname(sqe, fd, (struct sockaddr *) &sa,
				      &salen, 16);
	ret = io_uring_submit(&ring);
	if (ret != 1) {
		fprintf(stderr, "submit bad peer: %d\n", ret);
		goto err;
	}
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret) {
		fprintf(stderr, "wait cqe bad peer: %d\n", ret);
		goto err;
	}
	if (cqe->res != -EINVAL && cqe->res != -EOPNOTSUPP &&
	    cqe->res != -ENOTSUP) {
		fprintf(stderr, "unexpected bad peer res: %d\n", cqe->res);
		io_uring_cqe_seen(&ring, cqe);
		goto err;
	}
	io_uring_cqe_seen(&ring, cqe);
	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
err:
	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

static int test_sqe128_uring_cmd(void)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	int fd, small = 0, ret;

	ret = io_uring_queue_init(8, &ring, IORING_SETUP_SQE128);
	if (ret < 0) {
		if (ret == -EINVAL || ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "sqe128 queue init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket");
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_uring_cmd(sqe, SOCKET_URING_OP_SETSOCKOPT, fd);
	/* Opaque 80-byte driver command payload aliases optval and optlen. */
	sqe->optval = (unsigned long) (uintptr_t) &small;
	sqe->optlen = 64;
	ret = io_uring_submit(&ring);
	if (ret != 1) {
		fprintf(stderr, "submit sqe128 cmd: %d\n", ret);
		goto err;
	}
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret) {
		fprintf(stderr, "wait cqe sqe128 cmd: %d\n", ret);
		goto err;
	}
	io_uring_cqe_seen(&ring, cqe);
	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
err:
	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

static int test_uring_cmd128(void)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	int fd, small = 0, ret;

	ret = io_uring_queue_init(8, &ring, IORING_SETUP_SQE_MIXED);
	if (ret < 0) {
		if (ret == -EINVAL || ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "sqe_mixed queue init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		perror("socket");
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	sqe = io_uring_get_sqe128(&ring);
	if (!sqe) {
		fprintf(stderr, "get_sqe128 failed\n");
		goto err;
	}
	io_uring_prep_uring_cmd128(sqe, 0x12345678, fd);
	sqe->optval = (unsigned long) (uintptr_t) &small;
	sqe->optlen = 64;
	ret = io_uring_submit(&ring);
	if (ret <= 0) {
		fprintf(stderr, "submit cmd128: %d\n", ret);
		goto err;
	}
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret) {
		fprintf(stderr, "wait cqe cmd128: %d\n", ret);
		goto err;
	}
	io_uring_cqe_seen(&ring, cqe);
	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
err:
	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

#ifdef CONFIG_USE_SANITIZER
static void child_getsockname_poisoned_addr(void)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct sockaddr_in sa;
	socklen_t salen = sizeof(sa);
	int fd;

	memset(&sa, 0, sizeof(sa));
	if (io_uring_queue_init(8, &ring, 0) < 0)
		_exit(2);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		_exit(2);

	ASAN_POISON_MEMORY_REGION(&sa, sizeof(sa));
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_cmd_getsockname(sqe, fd, (struct sockaddr *) &sa,
				      &salen, 0);
	io_uring_submit(&ring);
	ASAN_UNPOISON_MEMORY_REGION(&sa, sizeof(sa));
	close(fd);
	io_uring_queue_exit(&ring);
	_exit(0);
}

static void child_getsockname_poisoned_len(void)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct sockaddr_in sa;
	socklen_t salen = sizeof(sa);
	int fd;

	memset(&sa, 0, sizeof(sa));
	if (io_uring_queue_init(8, &ring, 0) < 0)
		_exit(2);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		_exit(2);

	ASAN_POISON_MEMORY_REGION(&salen, sizeof(salen));
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_cmd_getsockname(sqe, fd, (struct sockaddr *) &sa,
				      &salen, 0);
	io_uring_submit(&ring);
	ASAN_UNPOISON_MEMORY_REGION(&salen, sizeof(salen));
	close(fd);
	io_uring_queue_exit(&ring);
	_exit(0);
}

static void child_setsockopt_poisoned_optval(void)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	int val = 1;
	int fd;

	if (io_uring_queue_init(8, &ring, 0) < 0)
		_exit(2);
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		_exit(2);

	ASAN_POISON_MEMORY_REGION(&val, sizeof(val));
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_cmd_sock(sqe, SOCKET_URING_OP_SETSOCKOPT, fd,
			       SOL_SOCKET, SO_REUSEADDR, &val, sizeof(val));
	io_uring_submit(&ring);
	ASAN_UNPOISON_MEMORY_REGION(&val, sizeof(val));
	close(fd);
	io_uring_queue_exit(&ring);
	_exit(0);
}

static int expect_sanitizer_abort(const char *name, void (*fn)(void))
{
	pid_t pid;
	int status = 0;

	fflush(NULL);
	pid = fork();
	if (pid < 0) {
		perror("fork");
		return T_EXIT_FAIL;
	}
	if (pid == 0) {
		int devnull = open("/dev/null", O_WRONLY);

		if (devnull >= 0) {
			dup2(devnull, STDERR_FILENO);
			close(devnull);
		}
		fn();
		_exit(0);
	}
	if (waitpid(pid, &status, 0) < 0) {
		perror("waitpid");
		return T_EXIT_FAIL;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 1) {
		fprintf(stderr, "%s: expected sanitizer exit(1), status=0x%x\n",
			name, status);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}
#endif

int main(int argc, char *argv[])
{
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = test_setsockopt_neg_optlen();
	if (ret == T_EXIT_FAIL)
		return T_EXIT_FAIL;

	ret = test_getsockname_bad_peer();
	if (ret == T_EXIT_FAIL)
		return T_EXIT_FAIL;

	ret = test_sqe128_uring_cmd();
	if (ret == T_EXIT_FAIL)
		return T_EXIT_FAIL;

	ret = test_uring_cmd128();
	if (ret == T_EXIT_FAIL)
		return T_EXIT_FAIL;

#ifdef CONFIG_USE_SANITIZER
	if (expect_sanitizer_abort("getsockname_poisoned_addr",
				   child_getsockname_poisoned_addr) != T_EXIT_PASS)
		return T_EXIT_FAIL;
	if (expect_sanitizer_abort("getsockname_poisoned_len",
				   child_getsockname_poisoned_len) != T_EXIT_PASS)
		return T_EXIT_FAIL;
	if (expect_sanitizer_abort("setsockopt_poisoned_optval",
				   child_setsockopt_poisoned_optval) != T_EXIT_PASS)
		return T_EXIT_FAIL;
#endif

	return T_EXIT_PASS;
}
