/* SPDX-License-Identifier: MIT */
/*
 * Description: with --enable-sanitizer, check that direct register helpers
 *		validate their full argument structs and that register helpers
 *		carrying nested user pointers (BPF filter program, query data
 *		and chain, mem/wait regions, zcrx descriptors, and provided
 *		buffer ring memory) validate those spans too. A report ends the
 *		process, so each case runs in a child of its own.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define NR_CASES	9

static int run_case(int idx)
{
	struct io_uring ring;
	int ret;

	switch (idx) {
	case 0: {
		/* sync_msg copies sizeof(struct io_uring_sqe), buf holds half */
		void *sqe = t_malloc(sizeof(struct io_uring_sqe) / 2);

		memset(sqe, 0, sizeof(struct io_uring_sqe) / 2);
		ret = io_uring_register_sync_msg(sqe);
		printf("case %d: ret=%d\n", idx, ret);
		return T_EXIT_PASS;
	}
	case 1: {
		/* bpf_filter_task copies sizeof(struct io_uring_bpf), half allocated */
		void *bpf = t_malloc(sizeof(struct io_uring_bpf) / 2);

		memset(bpf, 0, sizeof(struct io_uring_bpf) / 2);
		ret = io_uring_register_bpf_filter_task(bpf);
		printf("case %d: ret=%d\n", idx, ret);
		return T_EXIT_PASS;
	}
	case 3: {
		/* query_data holds 8 bytes, hdr.size claims sizeof(opcode) */
		struct io_uring_query_hdr hdr = { };
		void *qdata = t_malloc(8);

		memset(qdata, 0, 8);
		hdr.query_op = IO_URING_QUERY_OPCODES;
		hdr.query_data = uring_ptr_to_u64(qdata);
		hdr.size = sizeof(struct io_uring_query_opcode);
		ret = io_uring_register_query(&hdr);
		printf("case %d: ret=%d\n", idx, ret);
		return T_EXIT_PASS;
	}
	case 4: {
		/* chained next_entry holds half a struct io_uring_query_hdr */
		struct io_uring_query_opcode op = { };
		struct io_uring_query_hdr hdr = { };
		void *next = t_malloc(sizeof(struct io_uring_query_hdr) / 2);

		memset(next, 0, sizeof(struct io_uring_query_hdr) / 2);
		hdr.query_op = IO_URING_QUERY_OPCODES;
		hdr.query_data = uring_ptr_to_u64(&op);
		hdr.size = sizeof(op);
		hdr.next_entry = uring_ptr_to_u64(next);
		ret = io_uring_register_query(&hdr);
		printf("case %d: ret=%d\n", idx, ret);
		return T_EXIT_PASS;
	}
	}

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret)
		return T_EXIT_PASS;

	switch (idx) {
	case 2: {
		/* BPF filter array holds 1 instruction, filter_len claims 4 */
		struct sock_filter *insns = t_malloc(sizeof(*insns));
		struct io_uring_bpf bpf = {
			.cmd_type = IO_URING_BPF_CMD_FILTER,
			.filter = {
				.opcode = IORING_OP_NOP,
				.filter_len = 4,
				.filter_ptr = uring_ptr_to_u64(insns),
			},
		};

		memset(insns, 0, sizeof(*insns));
		ret = io_uring_register_bpf_filter(&ring, &bpf);
		break;
	}
	case 5: {
		/* wait_reg buffer holds 1 page, nr claims 2 pages */
		long ps = sysconf(_SC_PAGESIZE);
		void *buf = NULL;
		int nr;

		if (ps <= 0 || posix_memalign(&buf, (size_t) ps, (size_t) ps))
			return 2;
		memset(buf, 0, (size_t) ps);
		nr = (int) ((2 * (size_t) ps) / sizeof(struct io_uring_reg_wait));
		ret = io_uring_register_wait_reg(&ring, buf, nr);
		break;
	}
	case 6: {
		/* region_uptr holds half a struct io_uring_region_desc */
		void *rd = t_malloc(sizeof(struct io_uring_region_desc) / 2);
		struct io_uring_mem_region_reg mr = {
			.region_uptr = uring_ptr_to_u64(rd),
			.flags = IORING_MEM_REGION_REG_WAIT_ARG,
		};

		memset(rd, 0, sizeof(struct io_uring_region_desc) / 2);
		ret = io_uring_register_region(&ring, &mr);
		break;
	}
	case 7: {
		/* zcrx area_ptr holds half a struct io_uring_zcrx_area_reg */
		void *area = t_malloc(sizeof(struct io_uring_zcrx_area_reg) / 2);
		struct io_uring_zcrx_ifq_reg reg = {
			.area_ptr = uring_ptr_to_u64(area),
		};

		memset(area, 0, sizeof(struct io_uring_zcrx_area_reg) / 2);
		ret = io_uring_register_ifq(&ring, &reg);
		break;
	}
	default: {
		/* buf_ring memory holds 16 entries, ring_entries claims 32 */
		void *buf = t_malloc(16 * sizeof(struct io_uring_buf));
		struct io_uring_buf_reg reg = {
			.ring_addr = uring_ptr_to_u64(buf),
			.ring_entries = 32,
			.bgid = 1,
		};

		memset(buf, 0, 16 * sizeof(struct io_uring_buf));
		ret = io_uring_register_buf_ring(&ring, &reg, 0);
		break;
	}
	}

	printf("case %d: ret=%d\n", idx, ret);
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
