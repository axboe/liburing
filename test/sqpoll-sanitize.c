/* SPDX-License-Identifier: MIT */
/*
 * Description: with SQPOLL, the application may free the iovec array of a
 *		writev once its CQE arrives. The SQ thread posts the CQEs of a
 *		batch before it moves the SQ head, so the next submit must not
 *		check the SQEs that are already complete. With
 *		--enable-sanitizer, such a check finds the freed array and
 *		calls exit(1).
 *
 *		To hit the window, this thread and the SQ thread run on
 *		different CPUs, each round submits a large batch, and a submit
 *		follows each CQE, as an event loop does.
 */
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/uio.h>

#include "liburing.h"
#include "helpers.h"

#define BATCH	256
#define ROUNDS	100

int main(int argc, char *argv[])
{
	struct io_uring_params p = {
		.flags = IORING_SETUP_SQPOLL | IORING_SETUP_SQ_AFF,
	};
	struct io_uring ring;
	cpu_set_t set;
	int cpus[2], n = 0, cpu, fd, i, round, ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	if (sched_getaffinity(0, sizeof(set), &set))
		return T_EXIT_SKIP;
	for (cpu = 0; cpu < CPU_SETSIZE && n < 2; cpu++)
		if (CPU_ISSET(cpu, &set))
			cpus[n++] = cpu;
	if (n < 2)
		return T_EXIT_SKIP;
	CPU_ZERO(&set);
	CPU_SET(cpus[0], &set);
	if (sched_setaffinity(0, sizeof(set), &set)) {
		perror("sched_setaffinity");
		return T_EXIT_FAIL;
	}

	p.sq_thread_cpu = cpus[1];
	ret = io_uring_queue_init_params(BATCH, &ring, &p);
	if (ret) {
		if (ret == -EPERM || ret == -EINVAL)
			return T_EXIT_SKIP;
		fprintf(stderr, "queue init: %d\n", ret);
		return T_EXIT_FAIL;
	}
	if (!(p.features & IORING_FEAT_SQPOLL_NONFIXED)) {
		io_uring_queue_exit(&ring);
		return T_EXIT_SKIP;
	}
	/* Writes to /dev/null need no reader. */
	fd = open("/dev/null", O_WRONLY);
	if (fd < 0) {
		perror("open");
		return T_EXIT_FAIL;
	}

	for (round = 0; round < ROUNDS; round++) {
		for (i = 0; i < BATCH; i++) {
			struct iovec *iov = t_calloc(1, sizeof(*iov));
			struct io_uring_sqe *sqe;

			/* The SQ head may lag behind, wait for free entries. */
			while (!(sqe = io_uring_get_sqe(&ring)))
				io_uring_sqring_wait(&ring);
			io_uring_prep_writev(sqe, fd, iov, 1, 0);
			io_uring_sqe_set_data(sqe, iov);
		}
		ret = io_uring_submit(&ring);
		if (ret < 0) {
			fprintf(stderr, "submit: %d\n", ret);
			goto err;
		}

		for (i = 0; i < BATCH; i++) {
			struct io_uring_cqe *cqe;

			do {
				ret = io_uring_peek_cqe(&ring, &cqe);
			} while (ret == -EAGAIN);
			if (ret) {
				fprintf(stderr, "peek cqe: %d\n", ret);
				goto err;
			}
			if (cqe->res < 0) {
				fprintf(stderr, "writev: %d\n", cqe->res);
				goto err;
			}
			/* The kernel is done with the iovec array. */
			free(io_uring_cqe_get_data(cqe));
			io_uring_cqe_seen(&ring, cqe);
			/* Submit before the SQ thread moves the SQ head. */
			ret = io_uring_submit(&ring);
			if (ret < 0) {
				fprintf(stderr, "submit: %d\n", ret);
				goto err;
			}
		}
	}

	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
err:
	close(fd);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}
