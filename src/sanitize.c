/* SPDX-License-Identifier: MIT */

#include "liburing/sanitize.h"

#include <sanitizer/asan_interface.h>
#include <stdlib.h>
#include "liburing.h"
#include <sys/epoll.h>
#include <sys/resource.h>
#include <linux/futex.h>
#include <linux/limits.h>

static inline void sanitize_sqe_addr(struct io_uring_sqe *sqe)
{
	if (__asan_address_is_poisoned((void *) (unsigned long) sqe->addr) != 0) {
		__asan_describe_address((void *) (unsigned long) sqe->addr);
		exit(1);
	}
}
static inline void sanitize_sqe_optval(struct io_uring_sqe *sqe)
{
	if (__asan_region_is_poisoned((void *) (unsigned long) sqe->optval, sqe->optlen) != 0) {
		__asan_describe_address((void *) (unsigned long) sqe->optval);
		exit(1);
	}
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
static inline void sanitize_sqe_nop(struct io_uring_sqe *sqe)
{
}
static inline void sanitize_sqe_iovecs(struct io_uring_sqe *sqe)
{
	const struct iovec *iov = (const struct iovec *) (uintptr_t) sqe->addr;

	/*
	 * With a selected buffer the kernel only takes iov_len from each
	 * entry to size the buffer to pick, iov_base is never used, and a
	 * valid program may leave a stale pointer there. Check the array
	 * alone then.
	 */
	if (sqe->flags & IOSQE_BUFFER_SELECT) {
		if (iov)
			liburing_sanitize_region(iov, sqe->len * sizeof(*iov));
	} else {
		liburing_sanitize_iovecs(iov, sqe->len);
	}
}
static inline void sanitize_sqe_msghdr(struct io_uring_sqe *sqe)
{
	const struct msghdr *msg = (const struct msghdr *) (uintptr_t) sqe->addr;

	/*
	 * Reading the header is instrumented as well, so a msghdr that has
	 * been freed is reported from here. The kernel then reads the iovec
	 * array with every buffer it describes, the address and the control
	 * data, so check all of those too, with the iovec array alone under
	 * IOSQE_BUFFER_SELECT as in sanitize_sqe_iovecs().
	 */
	if (!msg)
		return;
	if (msg->msg_iovlen) {
		if (sqe->flags & IOSQE_BUFFER_SELECT)
			liburing_sanitize_region(msg->msg_iov,
					 (unsigned int) (msg->msg_iovlen *
							 sizeof(struct iovec)));
		else
			liburing_sanitize_iovecs(msg->msg_iov,
						 (unsigned int) msg->msg_iovlen);
	}
	/*
	 * A multishot recvmsg gets the address and the control data written
	 * into the receive buffer itself, the msghdr only provides their
	 * sizes, so msg_name and msg_control are not used as pointers there.
	 */
	if (sqe->opcode == IORING_OP_RECVMSG &&
	    (sqe->ioprio & IORING_RECV_MULTISHOT))
		return;
	if (msg->msg_name && msg->msg_namelen)
		liburing_sanitize_region(msg->msg_name, msg->msg_namelen);
	if (msg->msg_control && msg->msg_controllen)
		liburing_sanitize_region(msg->msg_control,
					 (unsigned int) msg->msg_controllen);
}

/*
 * read and write move len bytes between the file and addr. With a selected
 * buffer the kernel ignores addr and reads into the buffer it picks, len
 * only being the maximum size, so addr is not looked at then.
 */
static inline void sanitize_sqe_buffer(struct io_uring_sqe *sqe)
{
	if (sqe->flags & IOSQE_BUFFER_SELECT)
		return;
	liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
				 sqe->len);
}

/*
 * send and send_zc take len bytes from addr, unless the send is vectored
 * and addr holds len iovecs, or the data comes from a registered buffer or a
 * selected buffer and addr is not used at all. The set of ioprio flags the
 * kernel accepts differs between the two. addr2, when set, is the
 * destination address of addr_len bytes.
 */
static inline void sanitize_sqe_send(struct io_uring_sqe *sqe)
{
	unsigned int flags = sqe->ioprio;
	unsigned int valid = IORING_RECVSEND_POLL_FIRST |
			     IORING_RECVSEND_BUNDLE |
			     IORING_SEND_VECTORIZED |
			     IORING_RECVSEND_FIXED_BUF;

	if (sqe->opcode == IORING_OP_SEND_ZC)
		valid = IORING_RECVSEND_POLL_FIRST |
			IORING_RECVSEND_FIXED_BUF |
			IORING_SEND_ZC_REPORT_USAGE |
			IORING_SEND_VECTORIZED;
	/*
	 * Flags the kernel does not know fail the SQE before any buffer is
	 * looked at, so there is nothing to check then, and the layout the
	 * flags would describe cannot be trusted either.
	 */
	if (flags & ~valid)
		return;

	if (flags & IORING_SEND_VECTORIZED) {
		liburing_sanitize_iovecs((const struct iovec *) (uintptr_t)
					 sqe->addr, sqe->len);
	} else if (!(flags & IORING_RECVSEND_FIXED_BUF) &&
		   !(sqe->flags & IOSQE_BUFFER_SELECT)) {
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
					 sqe->len);
	}
	if (sqe->addr2)
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr2,
					 sqe->addr_len);
}

/*
 * recv fills len bytes at addr, unless a selected or registered buffer or
 * bundling supplies the buffer and addr is not used at all.
 */
static inline void sanitize_sqe_recv(struct io_uring_sqe *sqe)
{
	if (!(sqe->flags & IOSQE_BUFFER_SELECT) &&
	    !(sqe->ioprio & (IORING_RECVSEND_FIXED_BUF |
			     IORING_RECVSEND_BUNDLE)))
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
					 sqe->len);
}
/*
 * The timeout is read from a struct __kernel_timespec at addr, unless it is
 * passed as a value with IORING_TIMEOUT_IMMEDIATE_ARG.
 */
static inline void sanitize_sqe_timespec(struct io_uring_sqe *sqe)
{
	if (!(sqe->timeout_flags & IORING_TIMEOUT_IMMEDIATE_ARG))
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
					 sizeof(struct __kernel_timespec));
}

/*
 * A timeout or link timeout update reads its new timespec from addr2, unless
 * the time is passed as a value with IORING_TIMEOUT_IMMEDIATE_ARG, which
 * must not be looked at as a pointer at all. A plain removal carries no
 * timespec.
 */
static inline void sanitize_sqe_timeout_update(struct io_uring_sqe *sqe)
{
	if (sqe->timeout_flags & IORING_TIMEOUT_IMMEDIATE_ARG)
		return;
	if (sqe->timeout_flags & IORING_TIMEOUT_UPDATE_MASK)
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr2,
					 sizeof(struct __kernel_timespec));
	else
		sanitize_sqe_addr2(sqe);
}
/*
 * futex_wait and futex_wake operate on a u32 at addr.
 */
static inline void sanitize_sqe_u32(struct io_uring_sqe *sqe)
{
	liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
				 sizeof(__u32));
}

/*
 * futex_waitv reads len struct futex_waitv from addr, and epoll_wait fills
 * up to len struct epoll_event at addr.
 */
static inline void sanitize_sqe_futexv(struct io_uring_sqe *sqe)
{
	liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
				 sqe->len * sizeof(struct futex_waitv));
}

static inline void sanitize_sqe_epoll_events(struct io_uring_sqe *sqe)
{
	liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
				 sqe->len * sizeof(struct epoll_event));
}

/*
 * Single-shot accept reads the buffer length from addr2 and writes the peer
 * address to addr and the updated length back to addr2. Multishot accept
 * requires both to be NULL and rejects non-NULL pointers before touching them.
 */
static inline void sanitize_sqe_accept(struct io_uring_sqe *sqe)
{
	const socklen_t *addrlen;

	if (sqe->ioprio & IORING_ACCEPT_MULTISHOT)
		return;
	addrlen = (const socklen_t *) (uintptr_t) sqe->addr2;
	if (!addrlen)
		return;
	liburing_sanitize_region(addrlen, sizeof(*addrlen));
	if (sqe->addr) {
		int len = (int) *addrlen;

		if (len > 0) {
			if ((size_t) len > sizeof(struct sockaddr_storage))
				len = sizeof(struct sockaddr_storage);
			liburing_sanitize_region((const void *) (uintptr_t)
						 sqe->addr, (unsigned int) len);
		}
	}
}

/*
 * connect and bind copy addr2 bytes from addr via move_addr_to_kernel(),
 * which rejects zero or lengths above sizeof(struct sockaddr_storage) before
 * reading the address.
 */
static inline void sanitize_sqe_sockaddr(struct io_uring_sqe *sqe)
{
	if (sqe->addr2 && sqe->addr2 <= sizeof(struct sockaddr_storage))
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
					 (unsigned int) sqe->addr2);
}

/*
 * files_update reads len file descriptors from addr; the kernel caps the
 * fixed file table at IORING_MAX_FIXED_FILES (1U << 20).
 */
static inline void sanitize_sqe_files_update(struct io_uring_sqe *sqe)
{
	if (sqe->addr && sqe->len && sqe->len <= (1U << 20))
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
					 (unsigned int) (sqe->len * sizeof(int)));
}

/*
 * statx reads the path at addr and writes a full struct statx to addr2.
 */
static inline void sanitize_sqe_statx(struct io_uring_sqe *sqe)
{
	sanitize_sqe_addr(sqe);
#if defined(CONFIG_HAVE_STATX) || defined(CONFIG_HAVE_GLIBC_STATX)
	liburing_sanitize_region((const void *) (uintptr_t) sqe->addr2,
				 sizeof(struct statx));
#else
	sanitize_sqe_addr2(sqe);
#endif
}

/*
 * openat2 reads the path at addr and copies len bytes of struct open_how from
 * addr2 via copy_struct_from_user(), which rejects lengths below
 * sizeof(struct open_how) or above a page before reading.
 */
static inline void sanitize_sqe_openat2(struct io_uring_sqe *sqe)
{
	sanitize_sqe_addr(sqe);
	if (sqe->len >= sizeof(struct open_how) && sqe->len <= 4096)
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr2,
					 sqe->len);
}

/*
 * epoll_ctl only reads struct epoll_event at addr for operations that take an
 * event. EPOLL_CTL_DEL ignores addr completely.
 */
static inline void sanitize_sqe_epoll_ctl(struct io_uring_sqe *sqe)
{
	if (sqe->len != EPOLL_CTL_DEL)
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
					 sizeof(struct epoll_event));
}

/*
 * xattr operations take name at addr, value of len bytes at addr2, and path at
 * addr3 for the path-based variants. With len == 0 the kernel does not touch
 * value (size query for getxattr, empty value for setxattr), and lengths above
 * XATTR_SIZE_MAX are rejected with -E2BIG before value is accessed.
 */
static inline void sanitize_sqe_fxattr(struct io_uring_sqe *sqe)
{
	sanitize_sqe_addr(sqe);
	if (sqe->len && sqe->len <= XATTR_SIZE_MAX)
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr2,
					 sqe->len);
}

static inline void sanitize_sqe_xattr(struct io_uring_sqe *sqe)
{
	sanitize_sqe_fxattr(sqe);
	sanitize_sqe_addr3(sqe);
}

/*
 * Single-shot waitid writes siginfo_t to addr2 when set, and struct rusage to
 * addr when IORING_WAITID_RUSAGE is set. Multishot and CQE32 modes reject
 * non-NULL pointers before touching them.
 */
static inline void sanitize_sqe_waitid(struct io_uring_sqe *sqe)
{
	if (sqe->waitid_flags & (IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32))
		return;
	if (sqe->addr2)
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr2,
					 sizeof(siginfo_t));
	if ((sqe->waitid_flags & IORING_WAITID_RUSAGE) && sqe->addr)
		liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
					 sizeof(struct rusage));
}

/*
 * pipe writes two file descriptors (int fds[2]) to addr.
 */
static inline void sanitize_sqe_pipe(struct io_uring_sqe *sqe)
{
	liburing_sanitize_region((const void *) (uintptr_t) sqe->addr,
				 2 * sizeof(int));
}

typedef void (*sanitize_sqe_handler)(struct io_uring_sqe *sqe);
static const sanitize_sqe_handler sanitize_handlers[IORING_OP_LAST] = {
	[IORING_OP_NOP] = sanitize_sqe_nop,
	[IORING_OP_READV] = sanitize_sqe_iovecs,
	[IORING_OP_WRITEV] = sanitize_sqe_iovecs,
	[IORING_OP_FSYNC] = sanitize_sqe_addr,
	[IORING_OP_READ_FIXED] = sanitize_sqe_addr,
	[IORING_OP_WRITE_FIXED] = sanitize_sqe_addr,
	[IORING_OP_POLL_ADD] = sanitize_sqe_addr,
	[IORING_OP_POLL_REMOVE] = sanitize_sqe_nop,
	[IORING_OP_SYNC_FILE_RANGE] = sanitize_sqe_addr,
	[IORING_OP_SENDMSG] = sanitize_sqe_msghdr,
	[IORING_OP_RECVMSG] = sanitize_sqe_msghdr,
	[IORING_OP_TIMEOUT] = sanitize_sqe_timespec,
	[IORING_OP_TIMEOUT_REMOVE] = sanitize_sqe_timeout_update,
	[IORING_OP_ACCEPT] = sanitize_sqe_accept,
	[IORING_OP_ASYNC_CANCEL] = sanitize_sqe_nop,
	[IORING_OP_LINK_TIMEOUT] = sanitize_sqe_timespec,
	[IORING_OP_CONNECT] = sanitize_sqe_sockaddr,
	[IORING_OP_FALLOCATE] = sanitize_sqe_nop,
	[IORING_OP_OPENAT] = sanitize_sqe_addr,
	[IORING_OP_CLOSE] = sanitize_sqe_addr,
	[IORING_OP_FILES_UPDATE] = sanitize_sqe_files_update,
	[IORING_OP_STATX] = sanitize_sqe_statx,
	[IORING_OP_READ] = sanitize_sqe_buffer,
	[IORING_OP_WRITE] = sanitize_sqe_buffer,
	[IORING_OP_FADVISE] = sanitize_sqe_nop,
	[IORING_OP_MADVISE] = sanitize_sqe_addr,
	[IORING_OP_SEND] = sanitize_sqe_send,
	[IORING_OP_RECV] = sanitize_sqe_recv,
	[IORING_OP_OPENAT2] = sanitize_sqe_openat2,
	[IORING_OP_EPOLL_CTL] = sanitize_sqe_epoll_ctl,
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
	[IORING_OP_FSETXATTR] = sanitize_sqe_fxattr,
	[IORING_OP_SETXATTR] = sanitize_sqe_xattr,
	[IORING_OP_FGETXATTR] = sanitize_sqe_fxattr,
	[IORING_OP_GETXATTR] = sanitize_sqe_xattr,
	[IORING_OP_SOCKET] = sanitize_sqe_addr,
	[IORING_OP_URING_CMD] = sanitize_sqe_uring_cmd,
	[IORING_OP_SEND_ZC] = sanitize_sqe_send,
	[IORING_OP_SENDMSG_ZC] = sanitize_sqe_msghdr,
	[IORING_OP_READ_MULTISHOT] = sanitize_sqe_addr,
	[IORING_OP_WAITID] = sanitize_sqe_waitid,
	[IORING_OP_FUTEX_WAIT] = sanitize_sqe_u32,
	[IORING_OP_FUTEX_WAKE] = sanitize_sqe_u32,
	[IORING_OP_FUTEX_WAITV] = sanitize_sqe_futexv,
	[IORING_OP_FIXED_FD_INSTALL] = sanitize_sqe_addr,
	[IORING_OP_FTRUNCATE] = sanitize_sqe_addr,
	[IORING_OP_BIND] = sanitize_sqe_sockaddr,
	[IORING_OP_LISTEN] = sanitize_sqe_addr,
	[IORING_OP_RECV_ZC] = sanitize_sqe_addr,
	[IORING_OP_EPOLL_WAIT] = sanitize_sqe_epoll_events,
	[IORING_OP_READV_FIXED] = sanitize_sqe_iovecs,
	[IORING_OP_WRITEV_FIXED] = sanitize_sqe_iovecs,
	[IORING_OP_PIPE] = sanitize_sqe_pipe,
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

	/*
	 * With SQ_REWIND, every submission begins at slot 0 up to sqe_tail.
	 * With SQPOLL, SQEs past the SQ head may be complete, so check only the
	 * new SQEs from sq->sqe_head. Must run before __io_uring_flush_sq().
	 */
	if (ring->flags & IORING_SETUP_SQ_REWIND)
		head = 0;
	else if (ring->flags & IORING_SETUP_SQPOLL)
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
	void *bad = __asan_region_is_poisoned((void *)addr, len);

	if (bad) {
		/*
		 * The first poisoned byte, not the start of the region, is
		 * what the report should point at.
		 */
		__asan_describe_address(bad);
		exit(1);
	}
}

void liburing_sanitize_iovecs(const struct iovec *iovecs, unsigned nr)
{
	unsigned i;

	if (!iovecs)
		return;

	if (__asan_region_is_poisoned((void *)iovecs, nr * sizeof(*iovecs)) != 0) {
		__asan_describe_address((void *)iovecs);
		exit(1);
	}

	for (i = 0; i < nr; i++) {
		if (__asan_region_is_poisoned((void *)iovecs[i].iov_base, iovecs[i].iov_len) != 0) {
			__asan_describe_address((void *)iovecs[i].iov_base);
			exit(1);
		}
	}
}
