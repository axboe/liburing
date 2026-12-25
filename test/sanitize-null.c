/* SPDX-License-Identifier: MIT */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "liburing.h"
#include "helpers.h"

/*
 * A uring_cmd payload is not a user pointer, so a sanitizer build must
 * not check cmd[0..7] as optval on submit. file_index aliases optlen and
 * io_uring_prep_uring_cmd() does not clear it, so a stale non-zero value
 * from an earlier use of the SQE is enough to trigger the check. Cover
 * both opcodes; both are expected to reach the kernel and complete with
 * an error there.
 */
static int test_uring_cmd(int cmd128)
{
	struct io_uring ring;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	int fd, ret;

	fd = open("/dev/null", O_RDONLY);
	if (fd < 0)
		return T_EXIT_SKIP;
	ret = io_uring_queue_init(8, &ring, IORING_SETUP_SQE128);
	if (ret < 0) {
		close(fd);
		return T_EXIT_SKIP;
	}

	sqe = io_uring_get_sqe128(&ring);
	if (cmd128)
		io_uring_prep_uring_cmd128(sqe, 0, fd);
	else
		io_uring_prep_uring_cmd(sqe, 0, fd);
	memset(sqe->cmd, 0, 80);
	sqe->cmd[0] = 0x02;
	sqe->cmd[4] = 1;
	sqe->file_index = 1;
	ret = io_uring_submit(&ring);
	if (ret != 1) {
		fprintf(stderr, "uring_cmd%s submit: %d\n",
			cmd128 ? "128" : "", ret);
		io_uring_queue_exit(&ring);
		close(fd);
		return T_EXIT_FAIL;
	}
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret < 0) {
		fprintf(stderr, "uring_cmd%s wait_cqe: %d\n",
			cmd128 ? "128" : "", ret);
		io_uring_queue_exit(&ring);
		close(fd);
		return T_EXIT_FAIL;
	}
	io_uring_cqe_seen(&ring, cqe);
	io_uring_queue_exit(&ring);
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
	if (ret < 0) {
		if (ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "io_uring_queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	ret = io_uring_register_buffers(&ring, NULL, 1);
	if (ret != -EFAULT) {
		fprintf(stderr, "expected -EFAULT, got %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	io_uring_queue_exit(&ring);

	if (test_uring_cmd(0) == T_EXIT_FAIL)
		return T_EXIT_FAIL;
	if (test_uring_cmd(1) == T_EXIT_FAIL)
		return T_EXIT_FAIL;

	return T_EXIT_PASS;
}
