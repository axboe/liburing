/* SPDX-License-Identifier: MIT */
/*
 * Description: test io_uring_buf_reg.inc_align. With an incrementally
 *		consumed buffer ring, each receive must consume its length
 *		rounded up to the alignment, so that every datagram starts
 *		at an aligned offset in the buffer. cqe->res must still be
 *		the real length, and a buffer that is used up by the padding
 *		must be retired without IORING_CQE_F_BUF_MORE.
 *
 *		Also covers multishot recvmsg, where the header, name and
 *		control data must be aligned as well and the padding counts
 *		for min_left, and a bundle receive, which must not append
 *		data behind the padding of a previous part.
 *
 *		See https://github.com/axboe/liburing/issues/1657
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "liburing.h"
#include "helpers.h"

#define BGID		1
#define NR_BUFS		4
#define BUF_SIZE	256
#define INC_ALIGN	8

#define ROUND_UP(x)	(((x) + INC_ALIGN - 1) & ~(INC_ALIGN - 1))

/*
 * Buffer 0: 13, 100, 1, 64 use 16 + 104 + 8 + 64 = 192 bytes. 61 then
 *	     leaves 3 bytes, which the padding takes, and the buffer is done.
 * Buffer 1: 7 and 240 use 248 bytes. 8 is aligned and fits exactly.
 * Buffer 2: 255 uses all of it, with a single byte of padding.
 * Buffer 3: 3
 */
static const int sizes[] = { 13, 100, 1, 64, 61, 7, 240, 8, 255, 3 };
static const int bids[] =  {  0,   0, 0,  0,  0, 1,   1, 1,   2, 3 };

#define NR_SENDS	(sizeof(sizes) / sizeof(sizes[0]))

static int try_reg(struct io_uring *ring, int bgid, int flags, int align)
{
	struct io_uring_buf_reg reg = {
		.ring_entries = NR_BUFS,
		.bgid = bgid,
		.flags = flags,
		.inc_align = align,
	};
	struct io_uring_buf_ring *br;
	int ret;

	br = io_uring_setup_buf_ring_param(ring, &reg, &ret);
	if (!br)
		return ret;
	io_uring_free_buf_ring(ring, br, NR_BUFS, bgid);
	return 0;
}

static int test_invalid(struct io_uring *ring)
{
	int ret;

	/* alignment is only for incrementally consumed buffers */
	ret = try_reg(ring, BGID + 1, 0, INC_ALIGN);
	if (ret != -EINVAL) {
		fprintf(stderr, "inc_align without INC: %d\n", ret);
		return 1;
	}
	/* and must be a power of 2 */
	ret = try_reg(ring, BGID + 1, IOU_PBUF_RING_INC, 12);
	if (ret != -EINVAL) {
		fprintf(stderr, "inc_align 12: %d\n", ret);
		return 1;
	}
	ret = try_reg(ring, BGID + 1, IOU_PBUF_RING_INC, 1);
	if (ret) {
		fprintf(stderr, "inc_align 1: %d\n", ret);
		return 1;
	}
	ret = try_reg(ring, BGID + 1, IOU_PBUF_RING_INC, 32768);
	if (ret) {
		fprintf(stderr, "inc_align 32768: %d\n", ret);
		return 1;
	}
	return 0;
}

static int test_recv(void)
{
	static const struct io_uring_buf_reg reg = {
		.ring_entries = NR_BUFS,
		.bgid = BGID,
		.flags = IOU_PBUF_RING_INC,
		.inc_align = INC_ALIGN,
	};
	struct io_uring_buf_ring *br;
	unsigned int off[NR_BUFS] = { };
	unsigned char msg[BUF_SIZE];
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	int ret, fds[2], i, j;
	int ret_val = T_EXIT_FAIL;
	void *mem;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret) {
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	br = io_uring_setup_buf_ring_param(&ring, &reg, &ret);
	if (!br) {
		io_uring_queue_exit(&ring);
		/* no buffer rings, no IOU_PBUF_RING_INC, or no inc_align */
		if (ret == -EINVAL)
			return T_EXIT_SKIP;
		fprintf(stderr, "setup_buf_ring_param: %d\n", ret);
		return T_EXIT_FAIL;
	}

	if (posix_memalign(&mem, 4096, NR_BUFS * BUF_SIZE)) {
		io_uring_free_buf_ring(&ring, br, NR_BUFS, BGID);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	memset(mem, 0xa5, NR_BUFS * BUF_SIZE);
	for (i = 0; i < NR_BUFS; i++)
		io_uring_buf_ring_add(br, (char *) mem + i * BUF_SIZE, BUF_SIZE,
				      i, io_uring_buf_ring_mask(NR_BUFS), i);
	io_uring_buf_ring_advance(br, NR_BUFS);

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) < 0) {
		perror("socketpair");
		goto out;
	}

	if (test_invalid(&ring))
		goto out_close;

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_recv_multishot(sqe, fds[0], NULL, 0, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	sqe->user_data = 1;

	ret = io_uring_submit(&ring);
	if (ret != 1) {
		fprintf(stderr, "submit: %d\n", ret);
		goto out_close;
	}

	for (i = 0; i < NR_SENDS; i++) {
		unsigned char *data;
		int bid, more;

		memset(msg, i + 1, sizes[i]);
		if (send(fds[1], msg, sizes[i], 0) != sizes[i]) {
			perror("send");
			goto out_close;
		}

		ret = io_uring_wait_cqe(&ring, &cqe);
		if (ret) {
			fprintf(stderr, "wait_cqe: %d\n", ret);
			goto out_close;
		}
		if (cqe->res != sizes[i]) {
			fprintf(stderr, "send %d: res %d, expected %d\n", i,
				cqe->res, sizes[i]);
			goto out_close;
		}
		if (!(cqe->flags & IORING_CQE_F_BUFFER)) {
			fprintf(stderr, "send %d: no buffer\n", i);
			goto out_close;
		}
		bid = cqe->flags >> IORING_CQE_BUFFER_SHIFT;
		if (bid != bids[i]) {
			fprintf(stderr, "send %d: bid %d, expected %d\n", i,
				bid, bids[i]);
			goto out_close;
		}

		data = (unsigned char *) mem + bid * BUF_SIZE + off[bid];
		if ((uintptr_t) data & (INC_ALIGN - 1)) {
			fprintf(stderr, "send %d: unaligned test offset\n", i);
			goto out_close;
		}
		for (j = 0; j < sizes[i]; j++) {
			if (data[j] == i + 1)
				continue;
			fprintf(stderr, "send %d: wrong data at %u+%d\n", i,
				off[bid], j);
			goto out_close;
		}

		off[bid] += ROUND_UP(cqe->res);
		if (off[bid] > BUF_SIZE)
			off[bid] = BUF_SIZE;

		/* the padding itself must not be written to */
		for (j = sizes[i]; data + j < (unsigned char *) mem +
					      bid * BUF_SIZE + off[bid]; j++) {
			if (data[j] == 0xa5)
				continue;
			fprintf(stderr, "send %d: padding written\n", i);
			goto out_close;
		}

		more = !!(cqe->flags & IORING_CQE_F_BUF_MORE);
		if (more != (off[bid] < BUF_SIZE)) {
			fprintf(stderr, "send %d: BUF_MORE %d with %u used\n",
				i, more, off[bid]);
			goto out_close;
		}
		if (!(cqe->flags & IORING_CQE_F_MORE)) {
			fprintf(stderr, "send %d: multishot ended\n", i);
			goto out_close;
		}
		io_uring_cqe_seen(&ring, cqe);
	}

	ret_val = T_EXIT_PASS;
out_close:
	close(fds[0]);
	close(fds[1]);
out:
	io_uring_free_buf_ring(&ring, br, NR_BUFS, BGID);
	io_uring_queue_exit(&ring);
	free(mem);
	return ret_val;
}

/*
 * Multishot recvmsg puts a header, the name and the control data in front
 * of the payload. With a namelen and controllen that are multiples of the
 * alignment, all of those must be aligned too. 16 + 16 + 32 bytes go in
 * front of each payload here.
 *
 * min_left is checked against what is left after the padding:
 *
 * Buffer 0: 57 is 121 bytes, 128 with the padding. That leaves 128, which
 *	     is less than min_left, where the 135 without padding is not.
 * Buffer 1: 13 uses 80 and leaves 176, 1 then uses 72 and leaves 104.
 * Buffer 2: 100 uses 168 and leaves 88.
 * Buffer 3: 3 uses 72 and leaves 184.
 */
#define MSG_MIN_LEFT	130
#define MSG_CTRL_LEN	CMSG_SPACE(sizeof(struct in_pktinfo))

static const int msg_sizes[] = { 57, 13, 1, 100, 3 };
static const int msg_bids[] =  {  0,  1, 1,   2, 3 };

#define NR_MSG_SENDS	(sizeof(msg_sizes) / sizeof(msg_sizes[0]))

static int is_aligned(const void *p)
{
	return !((uintptr_t) p & (INC_ALIGN - 1));
}

static int test_recvmsg(void)
{
	static const struct io_uring_buf_reg reg = {
		.ring_entries = NR_BUFS,
		.bgid = BGID,
		.flags = IOU_PBUF_RING_INC,
		.min_left = MSG_MIN_LEFT,
		.inc_align = INC_ALIGN,
	};
	struct sockaddr_in raddr = { }, saddr = { };
	struct io_uring_buf_ring *br;
	unsigned int off[NR_BUFS] = { };
	unsigned char msg[BUF_SIZE];
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct msghdr msgh = { };
	struct io_uring ring;
	int ret, i, j, one = 1;
	int rfd = -1, sfd = -1;
	int ret_val = T_EXIT_FAIL;
	void *mem;

	if (sizeof(struct sockaddr_in) % INC_ALIGN || MSG_CTRL_LEN % INC_ALIGN)
		return T_EXIT_SKIP;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret) {
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	br = io_uring_setup_buf_ring_param(&ring, &reg, &ret);
	if (!br) {
		fprintf(stderr, "recvmsg setup_buf_ring_param: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	if (posix_memalign(&mem, 4096, NR_BUFS * BUF_SIZE)) {
		io_uring_free_buf_ring(&ring, br, NR_BUFS, BGID);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	memset(mem, 0xa5, NR_BUFS * BUF_SIZE);
	for (i = 0; i < NR_BUFS; i++)
		io_uring_buf_ring_add(br, (char *) mem + i * BUF_SIZE, BUF_SIZE,
				      i, io_uring_buf_ring_mask(NR_BUFS), i);
	io_uring_buf_ring_advance(br, NR_BUFS);

	rfd = socket(AF_INET, SOCK_DGRAM, 0);
	sfd = socket(AF_INET, SOCK_DGRAM, 0);
	if (rfd < 0 || sfd < 0) {
		perror("socket");
		goto out;
	}
	raddr.sin_family = AF_INET;
	raddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	saddr.sin_family = AF_INET;
	saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (t_bind_ephemeral_port(rfd, &raddr) ||
	    t_bind_ephemeral_port(sfd, &saddr)) {
		perror("bind");
		goto out;
	}
	if (setsockopt(rfd, IPPROTO_IP, IP_PKTINFO, &one, sizeof(one)) < 0) {
		perror("setsockopt");
		goto out;
	}

	msgh.msg_namelen = sizeof(struct sockaddr_in);
	msgh.msg_controllen = MSG_CTRL_LEN;

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_recvmsg_multishot(sqe, rfd, &msgh, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	sqe->user_data = 2;

	ret = io_uring_submit(&ring);
	if (ret != 1) {
		fprintf(stderr, "submit: %d\n", ret);
		goto out;
	}

	for (i = 0; i < NR_MSG_SENDS; i++) {
		struct io_uring_recvmsg_out *o;
		struct sockaddr_in *name;
		struct cmsghdr *cmsg;
		unsigned char *data, *payload;
		int bid, more;

		memset(msg, i + 1, msg_sizes[i]);
		if (sendto(sfd, msg, msg_sizes[i], 0,
			   (struct sockaddr *) &raddr,
			   sizeof(raddr)) != msg_sizes[i]) {
			perror("sendto");
			goto out;
		}

		ret = io_uring_wait_cqe(&ring, &cqe);
		if (ret) {
			fprintf(stderr, "wait_cqe: %d\n", ret);
			goto out;
		}
		if (cqe->res < 0 || !(cqe->flags & IORING_CQE_F_BUFFER)) {
			fprintf(stderr, "msg %d: res %d, flags %x\n", i,
				cqe->res, cqe->flags);
			goto out;
		}
		bid = cqe->flags >> IORING_CQE_BUFFER_SHIFT;
		if (bid != msg_bids[i]) {
			fprintf(stderr, "msg %d: bid %d, expected %d\n", i,
				bid, msg_bids[i]);
			goto out;
		}

		data = (unsigned char *) mem + bid * BUF_SIZE + off[bid];
		o = io_uring_recvmsg_validate(data, cqe->res, &msgh);
		if (!o) {
			fprintf(stderr, "msg %d: bad header, res %d\n", i,
				cqe->res);
			goto out;
		}
		name = io_uring_recvmsg_name(o);
		cmsg = io_uring_recvmsg_cmsg_firsthdr(o, &msgh);
		payload = io_uring_recvmsg_payload(o, &msgh);
		if (!is_aligned(o) || !is_aligned(name) ||
		    !is_aligned(payload)) {
			fprintf(stderr, "msg %d: not aligned\n", i);
			goto out;
		}
		if (o->namelen != sizeof(saddr) ||
		    name->sin_family != AF_INET ||
		    name->sin_port != saddr.sin_port ||
		    name->sin_addr.s_addr != saddr.sin_addr.s_addr) {
			fprintf(stderr, "msg %d: wrong name\n", i);
			goto out;
		}
		if (!cmsg || !is_aligned(cmsg) ||
		    cmsg->cmsg_level != IPPROTO_IP ||
		    cmsg->cmsg_type != IP_PKTINFO) {
			fprintf(stderr, "msg %d: wrong cmsg\n", i);
			goto out;
		}
		if (io_uring_recvmsg_payload_length(o, cqe->res, &msgh) !=
		    msg_sizes[i]) {
			fprintf(stderr, "msg %d: wrong payload length\n", i);
			goto out;
		}
		for (j = 0; j < msg_sizes[i]; j++) {
			if (payload[j] == i + 1)
				continue;
			fprintf(stderr, "msg %d: wrong data at %d\n", i, j);
			goto out;
		}

		off[bid] += ROUND_UP(cqe->res);
		if (off[bid] > BUF_SIZE)
			off[bid] = BUF_SIZE;

		more = !!(cqe->flags & IORING_CQE_F_BUF_MORE);
		if (more != (BUF_SIZE - off[bid] >= MSG_MIN_LEFT)) {
			fprintf(stderr, "msg %d: BUF_MORE %d with %u used\n",
				i, more, off[bid]);
			goto out;
		}
		if (!(cqe->flags & IORING_CQE_F_MORE)) {
			fprintf(stderr, "msg %d: multishot ended\n", i);
			goto out;
		}
		io_uring_cqe_seen(&ring, cqe);
	}

	ret_val = T_EXIT_PASS;
out:
	if (rfd != -1)
		close(rfd);
	if (sfd != -1)
		close(sfd);
	io_uring_free_buf_ring(&ring, br, NR_BUFS, BGID);
	io_uring_queue_exit(&ring);
	free(mem);
	return ret_val;
}

/*
 * A bundle receive that filled what it asked for retries and appends to
 * the same completion if the socket has more data. The first part is
 * padded when it's committed, so appending would put a gap in the middle
 * of the data that cqe->res can't describe. Each completion must hold data
 * without gaps, that starts where the previous one ended, rounded up.
 */
#define BUNDLE_LEN	13
#define BUNDLE_TOTAL	(4 * BUNDLE_LEN)

static int test_bundle(int sqe_flags)
{
	static const struct io_uring_buf_reg reg = {
		.ring_entries = NR_BUFS,
		.bgid = BGID,
		.flags = IOU_PBUF_RING_INC,
		.inc_align = INC_ALIGN,
	};
	struct io_uring_buf_ring *br;
	unsigned int off[NR_BUFS] = { };
	unsigned char msg[BUNDLE_TOTAL];
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	int ret, fds[2], i, j, total = 0;
	int ret_val = T_EXIT_FAIL;
	void *mem;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret) {
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	br = io_uring_setup_buf_ring_param(&ring, &reg, &ret);
	if (!br) {
		fprintf(stderr, "bundle setup_buf_ring_param: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	if (posix_memalign(&mem, 4096, NR_BUFS * BUF_SIZE)) {
		io_uring_free_buf_ring(&ring, br, NR_BUFS, BGID);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	memset(mem, 0xa5, NR_BUFS * BUF_SIZE);
	for (i = 0; i < NR_BUFS; i++)
		io_uring_buf_ring_add(br, (char *) mem + i * BUF_SIZE, BUF_SIZE,
				      i, io_uring_buf_ring_mask(NR_BUFS), i);
	io_uring_buf_ring_advance(br, NR_BUFS);

	if (t_create_socket_pair(fds, true)) {
		fprintf(stderr, "socket pair failed\n");
		goto out;
	}

	for (i = 0; i < BUNDLE_TOTAL; i++)
		msg[i] = i + 1;
	if (send(fds[1], msg, BUNDLE_TOTAL, 0) != BUNDLE_TOTAL) {
		perror("send");
		goto out_close;
	}
	/* have all of it queued before the first receive */
	for (i = 0; i < 1000; i++) {
		int avail = 0;

		if (ioctl(fds[0], FIONREAD, &avail) < 0) {
			perror("ioctl");
			goto out_close;
		}
		if (avail == BUNDLE_TOTAL)
			break;
		usleep(1000);
	}

	while (total < BUNDLE_TOTAL) {
		unsigned char *data;
		int bid;

		sqe = io_uring_get_sqe(&ring);
		io_uring_prep_recv(sqe, fds[0], NULL, BUNDLE_LEN, 0);
		sqe->flags |= IOSQE_BUFFER_SELECT | sqe_flags;
		sqe->ioprio |= IORING_RECVSEND_BUNDLE;
		sqe->buf_group = BGID;
		sqe->user_data = 3;

		ret = io_uring_submit_and_wait(&ring, 1);
		if (ret != 1) {
			fprintf(stderr, "submit: %d\n", ret);
			goto out_close;
		}
		ret = io_uring_peek_cqe(&ring, &cqe);
		if (ret) {
			fprintf(stderr, "peek_cqe: %d\n", ret);
			goto out_close;
		}
		if (cqe->res <= 0 || cqe->res > BUNDLE_TOTAL - total ||
		    !(cqe->flags & IORING_CQE_F_BUFFER)) {
			fprintf(stderr, "bundle: res %d, flags %x at %d\n",
				cqe->res, cqe->flags, total);
			goto out_close;
		}
		bid = cqe->flags >> IORING_CQE_BUFFER_SHIFT;
		if (bid >= NR_BUFS || off[bid] + cqe->res > BUF_SIZE) {
			fprintf(stderr, "bundle: bid %d, res %d\n", bid,
				cqe->res);
			goto out_close;
		}

		data = (unsigned char *) mem + bid * BUF_SIZE + off[bid];
		for (j = 0; j < cqe->res; j++) {
			if (data[j] == msg[total + j])
				continue;
			fprintf(stderr, "bundle: gap in data, res %d at "
				"%d+%d, flags %x\n", cqe->res, total, j,
				sqe_flags);
			goto out_close;
		}
		total += cqe->res;
		off[bid] += ROUND_UP(cqe->res);
		io_uring_cqe_seen(&ring, cqe);
	}

	ret_val = T_EXIT_PASS;
out_close:
	close(fds[0]);
	close(fds[1]);
out:
	io_uring_free_buf_ring(&ring, br, NR_BUFS, BGID);
	io_uring_queue_exit(&ring);
	free(mem);
	return ret_val;
}

int main(int argc, char *argv[])
{
	int ret;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = test_recv();
	if (ret != T_EXIT_PASS) {
		if (ret == T_EXIT_FAIL)
			fprintf(stderr, "test_recv failed\n");
		return ret;
	}

	ret = test_recvmsg();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_recvmsg failed\n");
		return ret;
	}

	ret = test_bundle(0);
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_bundle failed\n");
		return ret;
	}

	ret = test_bundle(IOSQE_ASYNC);
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_bundle async failed\n");
		return ret;
	}

	return T_EXIT_PASS;
}
