/* SPDX-License-Identifier: MIT */
/*
 * Description: test io_uring_register_wait_reg(), the liburing wrapper around
 *		wait regions (IORING_REGISTER_MEM_REGION +
 *		IORING_MEM_REGION_REG_WAIT_ARG)
 *
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/mman.h>

#include "liburing.h"
#include "helpers.h"

static int page_size;
static struct io_uring_reg_wait *reg;

/* nr entries must cover a whole number of pages */
static int nr_entries(void)
{
	return page_size / sizeof(struct io_uring_reg_wait);
}

static int queue_ring(struct io_uring *ring, unsigned flags)
{
	int ret;

	ret = io_uring_queue_init(8, ring, flags);
	if (ret == -EINVAL)
		return T_EXIT_SKIP;
	if (ret) {
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}
	return 0;
}

/*
 * Check that the kernel supports wait regions at all, using the raw region
 * registration rather than the wrapper under test. Old kernels return
 * -EINVAL for IORING_REGISTER_MEM_REGION.
 */
static int kernel_has_wait_regions(void)
{
	struct io_uring_region_desc rd = { };
	struct io_uring_mem_region_reg mr = { };
	struct io_uring ring;
	int ret;

	ret = io_uring_queue_init(8, &ring, IORING_SETUP_R_DISABLED);
	if (ret)
		return 0;
	rd.user_addr = uring_ptr_to_u64(reg);
	rd.size = page_size;
	rd.flags = IORING_MEM_REGION_TYPE_USER;
	mr.region_uptr = uring_ptr_to_u64(&rd);
	mr.flags = IORING_MEM_REGION_REG_WAIT_ARG;
	ret = io_uring_register_region(&ring, &mr);
	io_uring_queue_exit(&ring);
	return ret != -EINVAL;
}

static int test_register_errors(void)
{
	struct io_uring ring;
	int ret;

	/* a ring that is not disabled cannot register a wait region */
	ret = queue_ring(&ring, 0);
	if (ret)
		return ret;
	ret = io_uring_register_wait_reg(&ring, reg, nr_entries());
	io_uring_queue_exit(&ring);
	if (ret != -EINVAL) {
		fprintf(stderr, "register on enabled ring: %d, expected -EINVAL\n",
			ret);
		return T_EXIT_FAIL;
	}

	ret = queue_ring(&ring, IORING_SETUP_R_DISABLED);
	if (ret)
		return ret;
	/* nr * 64 bytes must be page aligned */
	ret = io_uring_register_wait_reg(&ring, reg, 1);
	if (ret != -EINVAL) {
		fprintf(stderr, "unaligned nr: %d, expected -EINVAL\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	ret = io_uring_register_wait_reg(&ring, reg, 0);
	if (ret != -EINVAL) {
		fprintf(stderr, "nr=0: %d, expected -EINVAL\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
}

static int test_wait(void)
{
	struct io_uring_cqe *cqe;
	struct timeval tv;
	struct io_uring ring;
	int ret, ms;

	ret = queue_ring(&ring, IORING_SETUP_R_DISABLED);
	if (ret)
		return ret;

	ret = io_uring_register_wait_reg(&ring, reg, nr_entries());
	if (ret) {
		fprintf(stderr, "register_wait_reg: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	/* only one wait region per ring */
	ret = io_uring_register_wait_reg(&ring, reg, nr_entries());
	if (ret != -EBUSY) {
		fprintf(stderr, "second register: %d, expected -EBUSY\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	ret = io_uring_enable_rings(&ring);
	if (ret) {
		fprintf(stderr, "enable_rings: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	memset(reg, 0, page_size);
	reg[0].flags = IORING_REG_WAIT_TS;
	reg[0].ts.tv_sec = 0;
	reg[0].ts.tv_nsec = 200000000ULL;

	gettimeofday(&tv, NULL);
	ret = io_uring_submit_and_wait_reg(&ring, &cqe, 1, 0);
	if (ret != -ETIME) {
		fprintf(stderr, "submit_and_wait_reg: %d, expected -ETIME\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	ms = mtime_since_now(&tv);
	if (ms < 190 || ms > 500) {
		fprintf(stderr, "wait of 200ms took %dms\n", ms);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	printf("200ms registered wait took %dms\n", ms);

	/* index past the end of the region */
	ret = io_uring_submit_and_wait_reg(&ring, &cqe, 1, nr_entries());
	if (ret != -EFAULT) {
		fprintf(stderr, "out of range index: %d, expected -EFAULT\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
}

/*
 * IOPOLL rings reject registered waits at enter time, but the region itself
 * can still be registered.
 */
static int test_iopoll(void)
{
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	int ret;

	ret = queue_ring(&ring, IORING_SETUP_R_DISABLED | IORING_SETUP_IOPOLL);
	if (ret)
		return ret;

	ret = io_uring_register_wait_reg(&ring, reg, nr_entries());
	if (ret) {
		fprintf(stderr, "iopoll register_wait_reg: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	ret = io_uring_enable_rings(&ring);
	if (ret) {
		fprintf(stderr, "iopoll enable_rings: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	memset(reg, 0, page_size);
	reg[0].flags = IORING_REG_WAIT_TS;
	reg[0].ts.tv_nsec = 100000000ULL;

	ret = io_uring_submit_and_wait_reg(&ring, &cqe, 1, 0);
	if (ret != -EINVAL) {
		fprintf(stderr, "iopoll submit_and_wait_reg: %d, expected -EINVAL\n",
			ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
}

int main(int argc, char *argv[])
{
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	page_size = sysconf(_SC_PAGESIZE);
	if (page_size < 0) {
		perror("sysconf");
		return T_EXIT_FAIL;
	}

	reg = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (reg == MAP_FAILED) {
		perror("mmap");
		return T_EXIT_FAIL;
	}

	if (!kernel_has_wait_regions())
		return T_EXIT_SKIP;

	ret = test_register_errors();
	if (ret == T_EXIT_SKIP)
		return T_EXIT_SKIP;
	if (ret != T_EXIT_PASS)
		return ret;

	ret = test_wait();
	if (ret == T_EXIT_SKIP)
		return T_EXIT_SKIP;
	if (ret != T_EXIT_PASS)
		return ret;

	ret = test_iopoll();
	if (ret == T_EXIT_SKIP)
		return T_EXIT_SKIP;
	if (ret != T_EXIT_PASS)
		return ret;

	return T_EXIT_PASS;
}
