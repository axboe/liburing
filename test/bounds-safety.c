/* SPDX-License-Identifier: MIT */
/*
 * Description: check that liburing.h compiles and works when included from
 *		-fbounds-safety code. This test is built twice, once as is and
 *		once through bounds-safety-annotated.c, which also defines
 *		LIBURING_ENABLE_BOUNDS_SAFETY_ANNOTATIONS.
 *
 *		Skipped if the compiler doesn't support -fbounds-safety. The
 *		inline helpers run against a ring that only lives in memory.
 *		The register calls pass an invalid fd and only check the
 *		error, so no io_uring setup is required.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "helpers.h"

#if !defined(__has_feature)
#define HAVE_BOUNDS_SAFETY	0
#elif __has_feature(bounds_safety)
#define HAVE_BOUNDS_SAFETY	1
#else
#define HAVE_BOUNDS_SAFETY	0
#endif

#if !HAVE_BOUNDS_SAFETY

int main(void)
{
	return T_EXIT_SKIP;
}

#else /* #if !HAVE_BOUNDS_SAFETY */

#define NR_ENTRIES	4

/*
 * Locals that have their address passed to the helpers (io_uring_peek_cqe()
 * and friends) must be single pointers, or the compiler can't convert them.
 */
#define SINGLE	__attribute__((__single__))

static int test_sq_cq(void)
{
	struct io_uring_sqe sqes[NR_ENTRIES] = { };
	struct io_uring_cqe cqes[NR_ENTRIES] = { };
	unsigned sq_head = 0, sq_tail = 0, sq_flags = 0;
	unsigned cq_head = 0, cq_tail = 0;
	struct io_uring_cqe_iter iter;
	struct io_uring_cqe *SINGLE cqe;
	struct io_uring_sqe *sqe;
	char data;
	unsigned head, seen;
	struct io_uring ring = { };
	int ret;

	ring.sq.khead = &sq_head;
	ring.sq.ktail = &sq_tail;
	ring.sq.kflags = &sq_flags;
	ring.sq.sqes = sqes;
	ring.sq.ring_mask = NR_ENTRIES - 1;
	ring.sq.ring_entries = NR_ENTRIES;
	ring.cq.khead = &cq_head;
	ring.cq.ktail = &cq_tail;
	ring.cq.cqes = cqes;
	ring.cq.ring_mask = NR_ENTRIES - 1;
	ring.cq.ring_entries = NR_ENTRIES;
	ring.ring_fd = -1;

	/* fill the SQ, one more get must fail */
	for (int i = 0; i < NR_ENTRIES; i++) {
		sqe = io_uring_get_sqe(&ring);
		if (!sqe) {
			fprintf(stderr, "get_sqe failed at %d\n", i);
			return T_EXIT_FAIL;
		}
		io_uring_prep_nop(sqe);
		io_uring_sqe_set_data(sqe, &data);
	}
	if (io_uring_get_sqe(&ring)) {
		fprintf(stderr, "get_sqe returned entry on full SQ\n");
		return T_EXIT_FAIL;
	}
	if (sqes[NR_ENTRIES - 1].opcode != IORING_OP_NOP ||
	    sqes[NR_ENTRIES - 1].user_data != (unsigned long) &data) {
		fprintf(stderr, "sqe not prepared\n");
		return T_EXIT_FAIL;
	}

	/* empty CQ */
	ret = io_uring_peek_cqe(&ring, &cqe);
	if (ret != -EAGAIN) {
		fprintf(stderr, "peek on empty CQ: %d\n", ret);
		return T_EXIT_FAIL;
	}

	/* the non-pointer data helpers, next to cqe_get_data() */
	io_uring_sqe_set_data64(&sqes[0], 0x1111222233334444ULL);
	if (sqes[0].user_data != 0x1111222233334444ULL) {
		fprintf(stderr, "set_data64\n");
		return T_EXIT_FAIL;
	}

	/* post two CQEs, as the kernel would */
	cqes[0].user_data = (unsigned long) &data;
	cqes[1].user_data = 0x1111222233334444ULL;
	cq_tail = 2;

	if (io_uring_cqe_get_data64(&cqes[1]) != 0x1111222233334444ULL) {
		fprintf(stderr, "get_data64\n");
		return T_EXIT_FAIL;
	}

	{
		struct io_uring_cqe *cqe_batch[2];
		unsigned n;

		n = io_uring_peek_batch_cqe(&ring, cqe_batch, 2);
		if (n != 2 || cqe_batch[0] != &cqes[0] ||
		    cqe_batch[1] != &cqes[1]) {
			fprintf(stderr, "peek_batch_cqe: %u\n", n);
			return T_EXIT_FAIL;
		}
	}

	ret = io_uring_peek_cqe(&ring, &cqe);
	if (ret || cqe != &cqes[0] || io_uring_cqe_get_data(cqe) != &data) {
		fprintf(stderr, "peek cqe: %d\n", ret);
		return T_EXIT_FAIL;
	}
	io_uring_cqe_seen(&ring, cqe);

	seen = 0;
	io_uring_for_each_cqe(&ring, head, cqe)
		seen++;
	if (seen != 1) {
		fprintf(stderr, "for_each_cqe saw %u\n", seen);
		return T_EXIT_FAIL;
	}

	iter = io_uring_cqe_iter_init(&ring);
	seen = 0;
	while (io_uring_cqe_iter_next(&iter, &cqe))
		seen++;
	if (seen != 1) {
		fprintf(stderr, "cqe iter saw %u\n", seen);
		return T_EXIT_FAIL;
	}
	io_uring_cq_advance(&ring, seen);
	if (cq_head != 2) {
		fprintf(stderr, "bad CQ head %u\n", cq_head);
		return T_EXIT_FAIL;
	}

	return T_EXIT_PASS;
}

static int check_reg(const char *name, int ret)
{
	if (ret == -EBADF)
		return T_EXIT_PASS;

	fprintf(stderr, "%s: %d\n", name, ret);
	return T_EXIT_FAIL;
}

static int check_prep(const struct io_uring_sqe *sqe, const char *name, __u8 op)
{
	if (sqe->opcode == op)
		return T_EXIT_PASS;

	fprintf(stderr, "%s opcode %u\n", name, (unsigned) sqe->opcode);
	return T_EXIT_FAIL;
}

/*
 * Prep helpers that take an array or a sized buffer, and the library calls
 * that carry the bounds annotations. ring_fd is -2, which is never a valid
 * fd: since kernel 6.13, io_uring_register() with fd -1 is the blind path
 * and returns -EINVAL for these opcodes, while -2 is -EBADF on every kernel.
 * The calls must get past the bounds checks, including NULL for a sparse
 * table, which is valid for the _tags variants.
 */
static int test_arrays(void)
{
	struct io_uring_sqe sqe = { };
	struct iovec iovecs[2] = { };
	struct io_uring_restriction res[1] = { };
	struct sockaddr_in addr = { };
	char buf[16];
	int files[2] = { -1, -1 };
	__u64 tags[2] = { };
	unsigned int workers[2] = { };
	struct io_uring ring = { };
	int ret;

	ring.ring_fd = -2;

	iovecs[0].iov_base = buf;
	iovecs[0].iov_len = sizeof(buf);
	iovecs[1].iov_base = buf;
	iovecs[1].iov_len = sizeof(buf);
	addr.sin_family = AF_INET;

	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_read(&sqe, 0, buf, sizeof(buf), 0);
	if (check_prep(&sqe, "prep_read", IORING_OP_READ))
		return T_EXIT_FAIL;
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_write(&sqe, 0, buf, sizeof(buf), 0);
	if (check_prep(&sqe, "prep_write", IORING_OP_WRITE))
		return T_EXIT_FAIL;
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_send(&sqe, 0, buf, sizeof(buf), 0);
	if (check_prep(&sqe, "prep_send", IORING_OP_SEND))
		return T_EXIT_FAIL;
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_sendto(&sqe, 0, buf, sizeof(buf), 0,
			     (const struct sockaddr *) &addr, sizeof(addr));
	if (check_prep(&sqe, "prep_sendto", IORING_OP_SEND))
		return T_EXIT_FAIL;
	if (sqe.addr_len != (__u16) sizeof(addr)) {
		fprintf(stderr, "prep_sendto addr_len %u\n",
			(unsigned) sqe.addr_len);
		return T_EXIT_FAIL;
	}
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_recv(&sqe, 0, buf, sizeof(buf), 0);
	if (check_prep(&sqe, "prep_recv", IORING_OP_RECV))
		return T_EXIT_FAIL;
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_recv_multishot(&sqe, 0, buf, sizeof(buf), 0);
	if (check_prep(&sqe, "prep_recv_multishot", IORING_OP_RECV))
		return T_EXIT_FAIL;
	if (!(sqe.ioprio & IORING_RECV_MULTISHOT)) {
		fprintf(stderr, "prep_recv_multishot ioprio %u\n",
			(unsigned) sqe.ioprio);
		return T_EXIT_FAIL;
	}
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_readv(&sqe, 0, iovecs, 2, 0);
	if (check_prep(&sqe, "prep_readv", IORING_OP_READV))
		return T_EXIT_FAIL;
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_readv(&sqe, 0, NULL, 0, 0);
	if (check_prep(&sqe, "prep_readv NULL", IORING_OP_READV))
		return T_EXIT_FAIL;
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_readv2(&sqe, 0, iovecs, 2, 0, 1);
	if (check_prep(&sqe, "prep_readv2", IORING_OP_READV))
		return T_EXIT_FAIL;
	if (sqe.rw_flags != 1) {
		fprintf(stderr, "prep_readv2 flags %u\n",
			(unsigned) sqe.rw_flags);
		return T_EXIT_FAIL;
	}
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_readv_fixed(&sqe, 0, iovecs, 2, 0, 0, 3);
	if (check_prep(&sqe, "prep_readv_fixed", IORING_OP_READV_FIXED))
		return T_EXIT_FAIL;
	if (sqe.buf_index != 3) {
		fprintf(stderr, "prep_readv_fixed index %u\n",
			(unsigned) sqe.buf_index);
		return T_EXIT_FAIL;
	}
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_writev(&sqe, 0, iovecs, 2, 0);
	if (check_prep(&sqe, "prep_writev", IORING_OP_WRITEV))
		return T_EXIT_FAIL;
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_writev2(&sqe, 0, iovecs, 2, 0, 2);
	if (check_prep(&sqe, "prep_writev2", IORING_OP_WRITEV))
		return T_EXIT_FAIL;
	if (sqe.rw_flags != 2) {
		fprintf(stderr, "prep_writev2 flags %u\n",
			(unsigned) sqe.rw_flags);
		return T_EXIT_FAIL;
	}
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_writev_fixed(&sqe, 0, iovecs, 2, 0, 0, 4);
	if (check_prep(&sqe, "prep_writev_fixed", IORING_OP_WRITEV_FIXED))
		return T_EXIT_FAIL;
	if (sqe.buf_index != 4) {
		fprintf(stderr, "prep_writev_fixed index %u\n",
			(unsigned) sqe.buf_index);
		return T_EXIT_FAIL;
	}
	memset(&sqe, 0, sizeof(sqe));
	io_uring_prep_files_update(&sqe, files, 2, 5);
	if (check_prep(&sqe, "prep_files_update", IORING_OP_FILES_UPDATE))
		return T_EXIT_FAIL;
	if (sqe.off != 5ULL) {
		fprintf(stderr, "prep_files_update off %llu\n",
			(unsigned long long) sqe.off);
		return T_EXIT_FAIL;
	}

	ret = io_uring_register_files(&ring, files, 2);
	if (check_reg("register_files", ret))
		return T_EXIT_FAIL;
	ret = io_uring_register_files_tags(&ring, files, tags, 2);
	if (check_reg("register_files_tags", ret))
		return T_EXIT_FAIL;
	ret = io_uring_register_files_tags(&ring, NULL, NULL, 2);
	if (check_reg("register_files_tags NULL", ret))
		return T_EXIT_FAIL;
	ret = io_uring_register_files_update(&ring, 0, files, 2);
	if (check_reg("register_files_update", ret))
		return T_EXIT_FAIL;
	ret = io_uring_register_files_update_tag(&ring, 0, files, tags, 2);
	if (check_reg("register_files_update_tag", ret))
		return T_EXIT_FAIL;
	ret = io_uring_register_buffers(&ring, iovecs, 2);
	if (check_reg("register_buffers", ret))
		return T_EXIT_FAIL;
	ret = io_uring_register_buffers_tags(&ring, NULL, NULL, 2);
	if (check_reg("register_buffers_tags NULL", ret))
		return T_EXIT_FAIL;
	ret = io_uring_register_buffers_update_tag(&ring, 0, iovecs, tags, 2);
	if (check_reg("register_buffers_update_tag", ret))
		return T_EXIT_FAIL;

	res[0].opcode = IORING_RESTRICTION_SQE_OP;
	res[0].sqe_op = IORING_OP_NOP;
	ret = io_uring_register_restrictions(&ring, res, 1);
	if (check_reg("register_restrictions", ret))
		return T_EXIT_FAIL;
	ret = io_uring_register_iowq_max_workers(&ring, workers);
	if (check_reg("register_iowq_max_workers", ret))
		return T_EXIT_FAIL;
#ifdef _GNU_SOURCE
	{
		cpu_set_t mask;

		CPU_ZERO(&mask);
		ret = io_uring_register_iowq_aff(&ring, sizeof(mask), &mask);
		if (check_reg("register_iowq_aff", ret))
			return T_EXIT_FAIL;
	}
#endif

	return T_EXIT_PASS;
}

static int test_recvmsg_out(void)
{
	struct io_uring_recvmsg_out *o;
	struct msghdr msgh = { };
	struct io_uring_probe *probe;
	struct io_uring_probe_op *ops;
	char buf[256] = { };
	void *SINGLE p;

	msgh.msg_namelen = 16;
	msgh.msg_controllen = 32;

	o = io_uring_recvmsg_validate(buf, sizeof(buf), &msgh);
	if (!o) {
		fprintf(stderr, "recvmsg validate failed\n");
		return T_EXIT_FAIL;
	}
	p = io_uring_recvmsg_name(o);
	if (p != buf + sizeof(*o)) {
		fprintf(stderr, "bad recvmsg name\n");
		return T_EXIT_FAIL;
	}
	p = io_uring_recvmsg_payload(o, &msgh);
	if (p != buf + sizeof(*o) + 16 + 32) {
		fprintf(stderr, "bad recvmsg payload\n");
		return T_EXIT_FAIL;
	}

	/*
	 * One cmsg, so firsthdr returns it and nexthdr stops at the end of
	 * the control buffer. o->controllen is what the kernel wrote;
	 * msgh.msg_controllen is the space the caller reserved.
	 */
	o->namelen = msgh.msg_namelen;
	o->controllen = sizeof(struct cmsghdr);
	{
		struct cmsghdr *SINGLE cmsg;

		cmsg = io_uring_recvmsg_cmsg_firsthdr(o, &msgh);
		if (!cmsg) {
			fprintf(stderr, "missing cmsg\n");
			return T_EXIT_FAIL;
		}
		cmsg->cmsg_len = sizeof(*cmsg);
		cmsg->cmsg_level = SOL_SOCKET;
		cmsg->cmsg_type = SCM_RIGHTS;
		if (io_uring_recvmsg_cmsg_nexthdr(o, &msgh, cmsg)) {
			fprintf(stderr, "unexpected next cmsg\n");
			return T_EXIT_FAIL;
		}
	}

	probe = calloc(1, sizeof(*probe) + 2 * sizeof(struct io_uring_probe_op));
	if (!probe)
		return T_EXIT_FAIL;
	probe->last_op = 1;
	probe->ops_len = 2;
	/* ops[] is a flexible array, so the compiler can't index it */
	ops = __builtin_unsafe_forge_bidi_indexable(probe->ops,
						    2 * sizeof(*ops));
	ops[1].flags = IO_URING_OP_SUPPORTED;
	if (io_uring_opcode_supported(probe, 0) ||
	    !io_uring_opcode_supported(probe, 1)) {
		fprintf(stderr, "bad opcode_supported\n");
		free(probe);
		return T_EXIT_FAIL;
	}
	free(probe);

	return T_EXIT_PASS;
}

int main(void)
{
	int ret;

	ret = test_sq_cq();
	if (ret != T_EXIT_PASS) {
		fprintf(stderr, "test_sq_cq failed\n");
		return ret;
	}
	ret = test_arrays();
	if (ret != T_EXIT_PASS) {
		fprintf(stderr, "test_arrays failed\n");
		return ret;
	}
	ret = test_recvmsg_out();
	if (ret != T_EXIT_PASS) {
		fprintf(stderr, "test_recvmsg_out failed\n");
		return ret;
	}

	return T_EXIT_PASS;
}

#endif /* #if !HAVE_BOUNDS_SAFETY */
