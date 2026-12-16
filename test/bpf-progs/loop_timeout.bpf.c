/* SPDX-License-Identifier: GPL-2.0 */
#include "../bpf_defs.h"

enum {
	TEST_ABS_FUTURE		= 1,
	TEST_ABS_PAST		= 2,
	TEST_EARLY_CQE		= 3,
	TEST_RESET_WAIT_RES	= 4,
	TEST_INVALID_FLAGS	= 5,
};

__u32 cfg_mode;
__u32 cfg_cq_wait_idx;
/* relative to bpf_ktime_get_ns(), the ring's (host) CLOCK_MONOTONIC */
__u64 cfg_timeout_ns;

__u32 out_steps;
__s32 out_wait_res_step1;
__s32 out_wait_res_step2;

SEC("struct_ops.s/loop_timeout_step")
int BPF_PROG(loop_timeout_step, struct io_ring_ctx *ring,
	     struct iou_loop_params *lp)
{
	__u32 step = out_steps++;

	switch (cfg_mode) {
	case TEST_ABS_FUTURE:
	case TEST_ABS_PAST:
		if (step == 0) {
			lp->cq_wait_idx = cfg_cq_wait_idx;
			lp->flags = 0;
			if (cfg_mode == TEST_ABS_PAST)
				lp->timeout_ns = 1;
			else
				lp->timeout_ns = bpf_ktime_get_ns() + cfg_timeout_ns;
			return IOU_LOOP_CONTINUE;
		}
		out_wait_res_step1 = lp->wait_res;
		lp->timeout_ns = 0;
		return IOU_LOOP_STOP;

	case TEST_EARLY_CQE:
		if (step == 0) {
			lp->cq_wait_idx = cfg_cq_wait_idx;
			lp->flags = 0;
			lp->timeout_ns = bpf_ktime_get_ns() + cfg_timeout_ns;
			bpf_io_uring_submit_sqes(ring, 1);
			return IOU_LOOP_CONTINUE;
		}
		out_wait_res_step1 = lp->wait_res;
		lp->timeout_ns = 0;
		return IOU_LOOP_STOP;

	case TEST_RESET_WAIT_RES:
		if (step == 0) {
			lp->cq_wait_idx = cfg_cq_wait_idx;
			lp->flags = 0;
			lp->timeout_ns = bpf_ktime_get_ns() + cfg_timeout_ns;
			return IOU_LOOP_CONTINUE;
		}
		if (step == 1) {
			out_wait_res_step1 = lp->wait_res;
			lp->timeout_ns = bpf_ktime_get_ns() + 500000000ULL;
			bpf_io_uring_submit_sqes(ring, 1);
			return IOU_LOOP_CONTINUE;
		}
		out_wait_res_step2 = lp->wait_res;
		lp->timeout_ns = 0;
		return IOU_LOOP_STOP;

	case TEST_INVALID_FLAGS:
		lp->cq_wait_idx = cfg_cq_wait_idx;
		lp->flags = 1U;
		lp->timeout_ns = 0;
		return IOU_LOOP_CONTINUE;

	default:
		return IOU_LOOP_STOP;
	}
}

SEC(".struct_ops.link")
struct io_uring_bpf_ops loop_timeout_ops = {
	.loop_step = (void *)loop_timeout_step,
};

char _license[] SEC("license") = "GPL";
