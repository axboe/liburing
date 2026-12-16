/* SPDX-License-Identifier: GPL-2.0 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <bpf/libbpf.h>

#include "liburing.h"
#include "loop_timeout.skel.h"
#include "helpers.h"

enum {
	TEST_ABS_FUTURE		= 1,
	TEST_ABS_PAST		= 2,
	TEST_EARLY_CQE		= 3,
	TEST_RESET_WAIT_RES	= 4,
	TEST_INVALID_FLAGS	= 5,
};

static uint64_t mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void prep_timeout_sqe(struct io_uring *ring, struct __kernel_timespec *ts)
{
	struct io_uring_sqe *sqe = io_uring_get_sqe(ring);

	io_uring_prep_timeout(sqe, ts, 0, 0);
	io_uring_sq_ready(ring);
	/* Advance SQ tail without submitting; loop_step submits it */
	*ring->sq.ktail = ring->sq.sqe_tail;
}

int main(int argc, char *argv[])
{
	struct loop_timeout_bpf *skel;
	struct bpf_link *link;
	struct io_uring_params params = {};
	struct io_uring ring;
	struct __kernel_timespec ts20 = { .tv_sec = 0, .tv_nsec = 20000000 };
	uint64_t t0, dt_ms;
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	params.cq_entries = 8;
	params.flags = IORING_SETUP_SINGLE_ISSUER |
		       IORING_SETUP_DEFER_TASKRUN |
		       IORING_SETUP_CQSIZE;

	ret = t_create_ring_params(8, &ring, &params);
	if (ret == T_SETUP_SKIP)
		return T_EXIT_SKIP;
	if (ret != T_SETUP_OK)
		return T_EXIT_FAIL;

	skel = loop_timeout_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open bpf skeleton\n");
		return T_EXIT_FAIL;
	}
	skel->struct_ops.loop_timeout_ops->ring_fd = ring.ring_fd;

	ret = loop_timeout_bpf__load(skel);
	if (ret) {
		if (ret == -ESRCH || ret == -EACCES) {
			printf("io_uring BPF loop timeout not supported, skip\n");
			return T_EXIT_SKIP;
		}
		fprintf(stderr, "failed to load bpf skeleton: %d\n", ret);
		return T_EXIT_FAIL;
	}

	link = bpf_map__attach_struct_ops(skel->maps.loop_timeout_ops);
	if (!link) {
		fprintf(stderr, "failed to attach struct_ops\n");
		return T_EXIT_FAIL;
	}

	/* 1. Absolute future deadline */
	t0 = mono_ns();
	skel->bss->cfg_mode = TEST_ABS_FUTURE;
	skel->bss->cfg_cq_wait_idx = *ring.cq.ktail + 1;
	skel->bss->cfg_timeout_ns = 50000000ULL;
	skel->bss->out_steps = 0;
	skel->bss->out_wait_res_step1 = 0;
	ret = io_uring_enter(ring.ring_fd, 0, 0, IORING_ENTER_GETEVENTS, NULL);
	dt_ms = (mono_ns() - t0) / 1000000ULL;
	if (ret || skel->bss->out_wait_res_step1 != -ETIME || dt_ms < 40) {
		fprintf(stderr, "abs future failed: ret=%d wait_res=%d dt=%llums\n",
			ret, skel->bss->out_wait_res_step1,
			(unsigned long long)dt_ms);
		return T_EXIT_FAIL;
	}

	/* 2. Already-expired absolute deadline */
	t0 = mono_ns();
	skel->bss->cfg_mode = TEST_ABS_PAST;
	skel->bss->cfg_cq_wait_idx = *ring.cq.ktail + 1;
	skel->bss->out_steps = 0;
	skel->bss->out_wait_res_step1 = 0;
	ret = io_uring_enter(ring.ring_fd, 0, 0, IORING_ENTER_GETEVENTS, NULL);
	dt_ms = (mono_ns() - t0) / 1000000ULL;
	if (ret || skel->bss->out_wait_res_step1 != -ETIME || dt_ms >= 20) {
		fprintf(stderr, "abs past failed: ret=%d wait_res=%d dt=%llums\n",
			ret, skel->bss->out_wait_res_step1,
			(unsigned long long)dt_ms);
		return T_EXIT_FAIL;
	}

	/* 3. Early CQE wakeup clears wait_res */
	prep_timeout_sqe(&ring, &ts20);
	t0 = mono_ns();
	skel->bss->cfg_mode = TEST_EARLY_CQE;
	skel->bss->cfg_cq_wait_idx = *ring.cq.ktail + 1;
	skel->bss->cfg_timeout_ns = 500000000ULL;
	skel->bss->out_steps = 0;
	skel->bss->out_wait_res_step1 = -1;
	ret = io_uring_enter(ring.ring_fd, 0, 0, IORING_ENTER_GETEVENTS, NULL);
	dt_ms = (mono_ns() - t0) / 1000000ULL;
	io_uring_cq_advance(&ring, 1);
	if (ret || skel->bss->out_wait_res_step1 != 0 || dt_ms >= 250) {
		fprintf(stderr, "early cqe failed: ret=%d wait_res=%d dt=%llums\n",
			ret, skel->bss->out_wait_res_step1,
			(unsigned long long)dt_ms);
		return T_EXIT_FAIL;
	}

	/* 4. wait_res resets across iterations */
	prep_timeout_sqe(&ring, &ts20);
	skel->bss->cfg_mode = TEST_RESET_WAIT_RES;
	skel->bss->cfg_cq_wait_idx = *ring.cq.ktail + 1;
	skel->bss->cfg_timeout_ns = 30000000ULL;
	skel->bss->out_steps = 0;
	skel->bss->out_wait_res_step1 = 0;
	skel->bss->out_wait_res_step2 = -1;
	ret = io_uring_enter(ring.ring_fd, 0, 0, IORING_ENTER_GETEVENTS, NULL);
	io_uring_cq_advance(&ring, 1);
	if (ret || skel->bss->out_wait_res_step1 != -ETIME ||
	    skel->bss->out_wait_res_step2 != 0) {
		fprintf(stderr, "reset wait_res failed: ret=%d s1=%d s2=%d\n",
			ret, skel->bss->out_wait_res_step1,
			skel->bss->out_wait_res_step2);
		return T_EXIT_FAIL;
	}

	/* 5. Invalid flags rejected with -EINVAL */
	skel->bss->cfg_mode = TEST_INVALID_FLAGS;
	skel->bss->cfg_cq_wait_idx = *ring.cq.ktail + 1;
	skel->bss->out_steps = 0;
	ret = io_uring_enter(ring.ring_fd, 0, 0, IORING_ENTER_GETEVENTS, NULL);
	if (ret != -EINVAL) {
		fprintf(stderr, "invalid flags failed: ret=%d\n", ret);
		return T_EXIT_FAIL;
	}

	bpf_link__destroy(link);
	loop_timeout_bpf__destroy(skel);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
}
