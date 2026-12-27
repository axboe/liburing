/* SPDX-License-Identifier: MIT */

#include "liburing/sanitize.h"

#include <sanitizer/asan_interface.h>
#include <stdlib.h>
#include <sys/socket.h>
#include "liburing.h"

static inline void sanitize_region(const void *addr, size_t len)
{
	void *p;

	p = __asan_region_is_poisoned((void *)addr, len);
	if (p != NULL) {
		__asan_describe_address(p);
		exit(1);
	}
}
static inline void sanitize_iovec_array(const struct iovec *iovecs, unsigned nr)
{
	size_t bytes;

	if (!iovecs || __builtin_mul_overflow((size_t)nr, sizeof(*iovecs), &bytes))
		return;

	sanitize_region(iovecs, bytes);
}
static inline void sanitize_sqe_addr(struct io_uring_sqe *sqe)
{
	if (__asan_address_is_poisoned((void *) (unsigned long) sqe->addr) != 0) {
		__asan_describe_address((void *) (unsigned long) sqe->addr);
		exit(1);
	}
}
static inline void sanitize_sqe_buf(struct io_uring_sqe *sqe)
{
	if (sqe->flags & IOSQE_BUFFER_SELECT)
		return;
	sanitize_region((void *) (unsigned long) sqe->addr, sqe->len);
}
static inline void sanitize_sqe_recv(struct io_uring_sqe *sqe)
{
	if ((sqe->flags & IOSQE_BUFFER_SELECT) ||
	    (sqe->ioprio & IORING_RECVSEND_FIXED_BUF))
		return;
	sanitize_region((void *) (unsigned long) sqe->addr, sqe->len);
}
static inline void sanitize_sqe_send(struct io_uring_sqe *sqe)
{
	if (sqe->addr2)
		sanitize_region((void *) (unsigned long) sqe->addr2,
				sqe->addr_len);
	if (sqe->flags & IOSQE_BUFFER_SELECT)
		return;
	if (sqe->ioprio & IORING_SEND_VECTORIZED) {
		sanitize_iovec_array((const struct iovec *) (unsigned long) sqe->addr,
				     sqe->len);
	} else if (!(sqe->ioprio & IORING_RECVSEND_FIXED_BUF)) {
		sanitize_region((void *) (unsigned long) sqe->addr, sqe->len);
	}
}
static inline void sanitize_sqe_iovec_array(struct io_uring_sqe *sqe)
{
	sanitize_iovec_array((const struct iovec *) (unsigned long) sqe->addr,
			     sqe->len);
}
static inline void sanitize_sqe_msghdr(struct io_uring_sqe *sqe)
{
	sanitize_region((void *) (unsigned long) sqe->addr,
			sizeof(struct msghdr));
}
static inline void sanitize_sqe_optval(struct io_uring_sqe *sqe)
{
	sanitize_region((void *) (unsigned long) sqe->optval, sqe->optlen);
}
static inline void sanitize_sqe_uring_cmd(struct io_uring_sqe *sqe)
{
	if (sqe->cmd_op == SOCKET_URING_OP_GETSOCKOPT ||
	    sqe->cmd_op == SOCKET_URING_OP_SETSOCKOPT)
		sanitize_sqe_optval(sqe);
}
static inline void sanitize_sqe_addr2(struct io_uring_sqe *sqe)
{
	if (__asan_address_is_poisoned((void *) (unsigned long) sqe->addr2) != 0) {
		__asan_describe_address((void *) (unsigned long) sqe->addr2);
		exit(1);
	}
}
static inline void sanitize_sqe_addr3(struct io_uring_sqe *sqe)
{
	if (__asan_address_is_poisoned((void *) (unsigned long) sqe->addr3) != 0) {
		__asan_describe_address((void *) (unsigned long) sqe->addr3);
		exit(1);
	}
}
static inline void sanitize_sqe_addr_and_add2(struct io_uring_sqe *sqe)
{
	sanitize_sqe_addr(sqe);
	sanitize_sqe_addr2(sqe);
}
static inline void sanitize_sqe_all_addrs(struct io_uring_sqe *sqe)
{
	sanitize_sqe_addr(sqe);
	sanitize_sqe_addr2(sqe);
	sanitize_sqe_addr3(sqe);
}
static inline void sanitize_sqe_nop(struct io_uring_sqe *sqe)
{
}

typedef void (*sanitize_sqe_handler)(struct io_uring_sqe *sqe);
static const sanitize_sqe_handler sanitize_handlers[IORING_OP_LAST] = {
	[IORING_OP_NOP] = sanitize_sqe_nop,
	[IORING_OP_READV] = sanitize_sqe_iovec_array,
	[IORING_OP_WRITEV] = sanitize_sqe_iovec_array,
	[IORING_OP_FSYNC] = sanitize_sqe_addr,
	[IORING_OP_READ_FIXED] = sanitize_sqe_addr,
	[IORING_OP_WRITE_FIXED] = sanitize_sqe_addr,
	[IORING_OP_POLL_ADD] = sanitize_sqe_addr,
	[IORING_OP_POLL_REMOVE] = sanitize_sqe_nop,
	[IORING_OP_SYNC_FILE_RANGE] = sanitize_sqe_addr,
	[IORING_OP_SENDMSG] = sanitize_sqe_msghdr,
	[IORING_OP_RECVMSG] = sanitize_sqe_msghdr,
	[IORING_OP_TIMEOUT] = sanitize_sqe_addr,
	[IORING_OP_TIMEOUT_REMOVE] = sanitize_sqe_addr2,
	[IORING_OP_ACCEPT] = sanitize_sqe_addr_and_add2,
	[IORING_OP_ASYNC_CANCEL] = sanitize_sqe_nop,
	[IORING_OP_LINK_TIMEOUT] = sanitize_sqe_addr,
	[IORING_OP_CONNECT] = sanitize_sqe_addr,
	[IORING_OP_FALLOCATE] = sanitize_sqe_nop,
	[IORING_OP_OPENAT] = sanitize_sqe_addr,
	[IORING_OP_CLOSE] = sanitize_sqe_addr,
	[IORING_OP_FILES_UPDATE] = sanitize_sqe_addr,
	[IORING_OP_STATX] = sanitize_sqe_addr_and_add2,
	[IORING_OP_READ] = sanitize_sqe_buf,
	[IORING_OP_WRITE] = sanitize_sqe_buf,
	[IORING_OP_FADVISE] = sanitize_sqe_nop,
	[IORING_OP_MADVISE] = sanitize_sqe_addr,
	[IORING_OP_SEND] = sanitize_sqe_send,
	[IORING_OP_RECV] = sanitize_sqe_recv,
	[IORING_OP_OPENAT2] = sanitize_sqe_addr_and_add2,
	[IORING_OP_EPOLL_CTL] = sanitize_sqe_addr,
	[IORING_OP_SPLICE] = sanitize_sqe_nop,
	[IORING_OP_PROVIDE_BUFFERS] = sanitize_sqe_addr,
	[IORING_OP_REMOVE_BUFFERS] = sanitize_sqe_addr,
	[IORING_OP_TEE] = sanitize_sqe_nop,
	[IORING_OP_SHUTDOWN] = sanitize_sqe_addr,
	[IORING_OP_RENAMEAT] = sanitize_sqe_addr_and_add2,
	[IORING_OP_UNLINKAT] = sanitize_sqe_addr,
	[IORING_OP_MKDIRAT] = sanitize_sqe_addr,
	[IORING_OP_SYMLINKAT] = sanitize_sqe_addr_and_add2,
	[IORING_OP_LINKAT] = sanitize_sqe_addr_and_add2,
	[IORING_OP_MSG_RING] = sanitize_sqe_nop,
	[IORING_OP_FSETXATTR] = sanitize_sqe_addr_and_add2,
	[IORING_OP_SETXATTR] = sanitize_sqe_all_addrs,
	[IORING_OP_FGETXATTR] = sanitize_sqe_addr_and_add2,
	[IORING_OP_GETXATTR] = sanitize_sqe_all_addrs,
	[IORING_OP_SOCKET] = sanitize_sqe_addr,
	[IORING_OP_URING_CMD] = sanitize_sqe_uring_cmd,
	[IORING_OP_SEND_ZC] = sanitize_sqe_send,
	[IORING_OP_SENDMSG_ZC] = sanitize_sqe_msghdr,
	[IORING_OP_READ_MULTISHOT] = sanitize_sqe_addr,
	[IORING_OP_WAITID] = sanitize_sqe_addr_and_add2,
	[IORING_OP_FUTEX_WAIT] = sanitize_sqe_addr,
	[IORING_OP_FUTEX_WAKE] = sanitize_sqe_addr,
	[IORING_OP_FUTEX_WAITV] = sanitize_sqe_addr,
	[IORING_OP_FIXED_FD_INSTALL] = sanitize_sqe_addr,
	[IORING_OP_FTRUNCATE] = sanitize_sqe_addr,
	[IORING_OP_BIND] = sanitize_sqe_addr,
	[IORING_OP_LISTEN] = sanitize_sqe_addr,
	[IORING_OP_RECV_ZC] = sanitize_sqe_addr,
	[IORING_OP_EPOLL_WAIT] = sanitize_sqe_addr,
	[IORING_OP_READV_FIXED] = sanitize_sqe_iovec_array,
	[IORING_OP_WRITEV_FIXED] = sanitize_sqe_iovec_array,
	[IORING_OP_PIPE] = sanitize_sqe_addr,
	[IORING_OP_NOP128] = sanitize_sqe_nop,
	[IORING_OP_URING_CMD128] = sanitize_sqe_uring_cmd,
	[IORING_OP_COPY_FILE_RANGE] = sanitize_sqe_nop,
};
_Static_assert(IORING_OP_COPY_FILE_RANGE + 1 == IORING_OP_LAST,
	       "Need an implementation for all IORING_OP_* codes");

/*
 * Number of SQ entries the SQE at the current head takes up. On a ring set
 * up with IORING_SETUP_SQE_MIXED, a 128b SQE spans two entries and is
 * identified by its opcode, and the second entry holds command payload
 * rather than an SQE of its own.
 */
static inline unsigned sqe_entries(struct io_uring *ring,
				   struct io_uring_sqe *sqe)
{
	if (!(ring->flags & IORING_SETUP_SQE_MIXED))
		return 1;

	switch (sqe->opcode) {
	case IORING_OP_NOP128:
	case IORING_OP_URING_CMD128:
		return 2;
	}

	return 1;
}

void liburing_sanitize_ring(struct io_uring *ring)
{
	struct io_uring_sq *sq = &ring->sq;
	struct io_uring_sqe *sqe;
	unsigned shift = io_uring_sqe_shift(ring);
	unsigned head;

	if (ring->flags & IORING_SETUP_SQ_REWIND)
		return;

	/*
	 * With SQPOLL, SQEs past the SQ head may be complete, so check only the
	 * new SQEs from sq->sqe_head. Must run before __io_uring_flush_sq().
	 */
	if (ring->flags & IORING_SETUP_SQPOLL)
		head = sq->sqe_head;
	else
		head = io_uring_load_sq_head(ring);

	while (head != sq->sqe_tail) {
		unsigned left = sq->sqe_tail - head;
		unsigned nr;

		sqe = &sq->sqes[(head & sq->ring_mask) << shift];
		if (sqe->opcode < IORING_OP_LAST)
			sanitize_handlers[sqe->opcode](sqe);
		/*
		 * A 128b opcode queued in a single entry is rejected by the
		 * kernel, which consumes just that one entry, so clamp the
		 * step rather than walking past the tail.
		 */
		nr = sqe_entries(ring, sqe);
		head += nr < left ? nr : left;
	}
}

void liburing_sanitize_address(const void *addr)
{
	if (__asan_address_is_poisoned(addr) != 0) {
		__asan_describe_address((void *)addr);
		exit(1);
	}
}

void liburing_sanitize_region(const void *addr, unsigned int len)
{
	sanitize_region(addr, len);
}

void liburing_sanitize_iovecs(const struct iovec *iovecs, unsigned nr)
{
	size_t bytes;
	unsigned i;

	if (!iovecs || __builtin_mul_overflow((size_t)nr, sizeof(*iovecs), &bytes))
		return;

	sanitize_region(iovecs, bytes);

	for (i = 0; i < nr; i++)
		sanitize_region(iovecs[i].iov_base, iovecs[i].iov_len);
}
