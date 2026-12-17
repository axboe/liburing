/* SPDX-License-Identifier: MIT */
/*
 * Description: run various shared buffer ring sanity checks
 *
 */
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>

#include "liburing.h"
#include "helpers.h"

static int no_buf_ring;
static int pagesize;

/* test trying to register classic group when ring group exists */
static int test_mixed_reg2(int bgid)
{
	struct io_uring_buf_ring *br;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	void *bufs;
	int ret;

	ret = t_create_ring(1, &ring, 0);
	if (ret == T_SETUP_SKIP)
		return 0;
	else if (ret != T_SETUP_OK)
		return 1;

	br = io_uring_setup_buf_ring(&ring, 32, bgid, 0, &ret);
	if (!br) {
		fprintf(stderr, "Buffer ring register failed %d\n", ret);
		return 1;
	}

	/* provide classic buffers, group 1 */
	bufs = malloc(8 * 1024);
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_provide_buffers(sqe, bufs, 1024, 8, bgid, 0);
	io_uring_submit(&ring);
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret) {
		fprintf(stderr, "wait_cqe %d\n", ret);
		return 1;
	}
	if (cqe->res != -EEXIST && cqe->res != -EINVAL) {
		fprintf(stderr, "cqe res %d\n", cqe->res);
		return 1;
	}
	io_uring_cqe_seen(&ring, cqe);

	io_uring_free_buf_ring(&ring, br, 32, bgid);
	io_uring_queue_exit(&ring);
	free(bufs);
	return 0;
}

/* test trying to register ring group when  classic group exists */
static int test_mixed_reg(int bgid)
{
	struct io_uring_buf_ring *br;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	void *bufs;
	int ret;

	ret = t_create_ring(1, &ring, 0);
	if (ret == T_SETUP_SKIP)
		return 0;
	else if (ret != T_SETUP_OK)
		return 1;

	/* provide classic buffers, group 1 */
	bufs = malloc(8 * 1024);
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_provide_buffers(sqe, bufs, 1024, 8, bgid, 0);
	io_uring_submit(&ring);
	ret = io_uring_wait_cqe(&ring, &cqe);
	if (ret) {
		fprintf(stderr, "wait_cqe %d\n", ret);
		return 1;
	}
	if (cqe->res) {
		fprintf(stderr, "cqe res %d\n", cqe->res);
		return 1;
	}
	io_uring_cqe_seen(&ring, cqe);

	br = io_uring_setup_buf_ring(&ring, 32, bgid, 0, &ret);
	if (br) {
		fprintf(stderr, "Buffer ring setup succeeded unexpectedly %d\n", ret);
		return 1;
	}

	io_uring_queue_exit(&ring);
	free(bufs);
	return 0;
}

static int test_double_reg_unreg(int bgid)
{
	struct io_uring_buf_reg reg = { };
	struct io_uring_buf_ring *br;
	struct io_uring ring;
	int ret;

	ret = t_create_ring(1, &ring, 0);
	if (ret == T_SETUP_SKIP)
		return 0;
	else if (ret != T_SETUP_OK)
		return 1;

	br = io_uring_setup_buf_ring(&ring, 32, bgid, 0, &ret);
	if (!br) {
		fprintf(stderr, "Buffer ring register failed %d\n", ret);
		return 1;
	}

	/* check that 2nd register with same bgid fails */
	reg.ring_addr = (unsigned long) br;
	reg.ring_entries = 32;
	reg.bgid = bgid;

	ret = io_uring_register_buf_ring(&ring, &reg, 0);
	if (ret != -EEXIST) {
		fprintf(stderr, "Buffer ring register failed %d\n", ret);
		return 1;
	}

	ret = io_uring_free_buf_ring(&ring, br, 32, bgid);
	if (ret) {
		fprintf(stderr, "Buffer ring register failed %d\n", ret);
		return 1;
	}

	ret = io_uring_unregister_buf_ring(&ring, bgid);
	if (ret != -EINVAL && ret != -ENOENT) {
		fprintf(stderr, "Buffer ring register failed %d\n", ret);
		return 1;
	}

	io_uring_queue_exit(&ring);
	return 0;
}

static int test_reg_unreg(int bgid)
{
	struct io_uring_buf_ring *br;
	struct io_uring ring;
	int ret;

	ret = t_create_ring(1, &ring, 0);
	if (ret == T_SETUP_SKIP)
		return 0;
	else if (ret != T_SETUP_OK)
		return 1;

	br = io_uring_setup_buf_ring(&ring, 32, bgid, 0, &ret);
	if (!br) {
		if (ret == -EINVAL) {
			no_buf_ring = 1;
			return 0;
		}
		fprintf(stderr, "Buffer ring register failed %d\n", ret);
		return 1;
	}

	ret = io_uring_free_buf_ring(&ring, br, 32, bgid);
	if (ret) {
		fprintf(stderr, "Buffer ring unregister failed %d\n", ret);
		return 1;
	}

	io_uring_queue_exit(&ring);
	return 0;
}

static int test_bad_args(void)
{
	struct io_uring ring;
	struct io_uring_buf_ring *br0, *br_max, *br;
	struct io_uring_buf_reg reg = { };
	int bad_bgids[] = { -1, INT_MIN, 65536, INT_MAX };
	unsigned int bad_flags[] = { 1U << 16, UINT_MAX };
	int ret, err;
	size_t i;

	ret = t_create_ring(1, &ring, 0);
	if (ret == T_SETUP_SKIP)
		return 0;
	else if (ret != T_SETUP_OK)
		return 1;

	/* Valid boundary bgids must continue to work */
	br0 = io_uring_setup_buf_ring(&ring, 32, 0, 0, &err);
	if (!br0) {
		fprintf(stderr, "setup bgid 0 failed: %d\n", err);
		goto err_exit;
	}
	br_max = io_uring_setup_buf_ring(&ring, 32, UINT16_MAX, 0, &err);
	if (!br_max) {
		fprintf(stderr, "setup bgid %u failed: %d\n", UINT16_MAX, err);
		io_uring_free_buf_ring(&ring, br0, 32, 0);
		goto err_exit;
	}

	/* Out-of-range bgids must fail with -EINVAL without aliasing active groups */
	for (i = 0; i < sizeof(bad_bgids) / sizeof(bad_bgids[0]); i++) {
		br = io_uring_setup_buf_ring(&ring, 32, bad_bgids[i], 0, &err);
		if (br || err != -EINVAL) {
			fprintf(stderr, "setup bad bgid %d: br=%p err=%d\n",
				bad_bgids[i], (void *) br, err);
			goto err_free;
		}
		ret = io_uring_unregister_buf_ring(&ring, bad_bgids[i]);
		if (ret != -EINVAL) {
			fprintf(stderr, "unregister bad bgid %d: ret=%d\n",
				bad_bgids[i], ret);
			goto err_free;
		}
		ret = io_uring_free_buf_ring(&ring, br0, 32, bad_bgids[i]);
		if (ret != -EINVAL) {
			fprintf(stderr, "free bad bgid %d: ret=%d\n",
				bad_bgids[i], ret);
			goto err_free;
		}
	}

	/* High flag bits must fail with -EINVAL without being truncated */
	reg.ring_addr = (unsigned long) (uintptr_t) br0;
	reg.ring_entries = 32;
	reg.bgid = 2;
	reg.flags = 0;
	for (i = 0; i < sizeof(bad_flags) / sizeof(bad_flags[0]); i++) {
		br = io_uring_setup_buf_ring(&ring, 32, 2, bad_flags[i], &err);
		if (br || err != -EINVAL) {
			fprintf(stderr, "setup bad flags %#x: br=%p err=%d\n",
				bad_flags[i], (void *) br, err);
			goto err_free;
		}
		ret = io_uring_register_buf_ring(&ring, &reg, bad_flags[i]);
		if (ret != -EINVAL || reg.flags != 0) {
			fprintf(stderr, "register bad flags %#x: ret=%d reg.flags=%#x\n",
				bad_flags[i], ret, reg.flags);
			goto err_free;
		}
	}

	/* Active boundary groups must still be registered and free cleanly */
	ret = io_uring_free_buf_ring(&ring, br0, 32, 0);
	if (ret) {
		fprintf(stderr, "free bgid 0 failed: %d\n", ret);
		io_uring_free_buf_ring(&ring, br_max, 32, UINT16_MAX);
		goto err_exit;
	}
	ret = io_uring_free_buf_ring(&ring, br_max, 32, UINT16_MAX);
	if (ret) {
		fprintf(stderr, "free bgid %u failed: %d\n", UINT16_MAX, ret);
		goto err_exit;
	}

	io_uring_queue_exit(&ring);
	return 0;

err_free:
	io_uring_free_buf_ring(&ring, br0, 32, 0);
	io_uring_free_buf_ring(&ring, br_max, 32, UINT16_MAX);
err_exit:
	io_uring_queue_exit(&ring);
	return 1;
}

static int test_bad_reg(int bgid)
{
	struct io_uring ring;
	int ret;
	struct io_uring_buf_reg reg = { };

	ret = t_create_ring(1, &ring, 0);
	if (ret == T_SETUP_SKIP)
		return 0;
	else if (ret != T_SETUP_OK)
		return 1;

	reg.ring_addr = 4096;
	reg.ring_entries = 32;
	reg.bgid = bgid;

	ret = io_uring_register_buf_ring(&ring, &reg, 0);
	if (!ret)
		fprintf(stderr, "Buffer ring register worked unexpectedly\n");

	io_uring_queue_exit(&ring);
	return !ret;
}

static int test_full_page_reg(int bgid)
{
#if defined(__hppa__)
	return T_EXIT_SKIP;
#else
	struct io_uring ring;
	int ret;
	void *ptr;
	struct io_uring_buf_reg reg = { };
	int entries = pagesize / sizeof(struct io_uring_buf);

	ret = io_uring_queue_init(1, &ring, 0);
	if (ret) {
		fprintf(stderr, "queue init failed %d\n", ret);
		return T_EXIT_FAIL;
	}

	ret = posix_memalign(&ptr, pagesize, pagesize * 2);
	if (ret) {
		fprintf(stderr, "posix_memalign failed %d\n", ret);
		goto err;
	}

	ret = mprotect(ptr + pagesize, pagesize, PROT_NONE);
	if (ret) {
		fprintf(stderr, "mprotect failed %d\n", errno);
		goto err1;
	}

	reg.ring_addr = (unsigned long) ptr;
	reg.ring_entries = entries;
	reg.bgid = bgid;

	ret = io_uring_register_buf_ring(&ring, &reg, 0);
	if (ret)
		fprintf(stderr, "register buf ring failed %d\n", ret);

	if (mprotect(ptr + pagesize, pagesize, PROT_READ | PROT_WRITE))
		fprintf(stderr, "reverting mprotect failed %d\n", errno);

err1:
	free(ptr);
err:
	io_uring_queue_exit(&ring);
	return ret ? T_EXIT_FAIL : T_EXIT_PASS;
#endif
}

static int test_one_read(int fd, int bgid, struct io_uring *ring)
{
	int ret;
	struct io_uring_cqe *cqe;
	struct io_uring_sqe *sqe;

	sqe = io_uring_get_sqe(ring);
	if (!sqe) {
		fprintf(stderr, "get sqe failed\n");
		return -1;
	}

	io_uring_prep_read(sqe, fd, NULL, 1, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = bgid;
	ret = io_uring_submit(ring);
	if (ret <= 0) {
		fprintf(stderr, "sqe submit failed: %d\n", ret);
		return -1;
	}

	ret = io_uring_wait_cqe(ring, &cqe);
	if (ret < 0) {
		fprintf(stderr, "wait completion %d\n", ret);
		return -1;
	}
	ret = cqe->res;
	io_uring_cqe_seen(ring, cqe);

	if (ret == -ENOBUFS)
		return ret;

	if (ret != 1) {
		fprintf(stderr, "read result %d\n", ret);
		return -1;
	}

	return cqe->flags >> 16;
}

static int test_running(int bgid, int entries, int loops, int use_mmap)
{
	int ring_mask = io_uring_buf_ring_mask(entries);
	struct io_uring_buf_ring *br;
	int ret, loop, idx, read_fd;
	struct io_uring ring;
	char buffer[8];
	bool *buffers;

	ret = t_create_ring(1, &ring, 0);
	if (ret == T_SETUP_SKIP)
		return T_EXIT_SKIP;
	else if (ret != T_SETUP_OK)
		return T_EXIT_FAIL;

	if (!use_mmap) {
		br = io_uring_setup_buf_ring(&ring, entries, bgid, 0, &ret);
		if (!br) {
			/* by now should have checked if this is supported or not */
			fprintf(stderr, "Buffer ring register failed %d\n", ret);
			return T_EXIT_FAIL;
		}
	} else {
		struct io_uring_buf_reg reg = {
			.ring_entries = entries,
			.bgid = bgid,
			.flags = IOU_PBUF_RING_MMAP,
		};
		size_t ring_size;
		off_t off;

		ret = io_uring_register_buf_ring(&ring, &reg, 0);
		if (ret) {
			if (ret == -EINVAL)
				return T_EXIT_SKIP;
			fprintf(stderr, "mmap ring register failed %d\n", ret);
			return T_EXIT_FAIL;
		}

		off = IORING_OFF_PBUF_RING |
			(unsigned long long) bgid << IORING_OFF_PBUF_SHIFT;
		ring_size = sizeof(struct io_uring_buf) * entries;
		br = mmap(NULL, ring_size, PROT_READ | PROT_WRITE,
				MAP_SHARED | MAP_POPULATE, ring.ring_fd, off);
		if (br == MAP_FAILED) {
			perror("mmap");
			return T_EXIT_FAIL;
		}
	}

	buffers = malloc(sizeof(bool) * entries);
	if (!buffers)
		return T_EXIT_SKIP;

	read_fd = open("/dev/zero", O_RDONLY);
	if (read_fd < 0)
		return T_EXIT_SKIP;

	for (loop = 0; loop < loops; loop++) {
		memset(buffers, 0, sizeof(bool) * entries);
		for (idx = 0; idx < entries; idx++)
			io_uring_buf_ring_add(br, buffer, sizeof(buffer), idx, ring_mask, idx);
		io_uring_buf_ring_advance(br, entries);

		for (idx = 0; idx < entries; idx++) {
			memset(buffer, 1, sizeof(buffer));
			ret = test_one_read(read_fd, bgid, &ring);
			if (ret < 0) {
				fprintf(stderr, "bad run %d/%d = %d\n", loop, idx, ret);
				return T_EXIT_FAIL;
			}
			if (buffers[ret]) {
				fprintf(stderr, "reused buffer %d/%d = %d!\n", loop, idx, ret);
				return T_EXIT_FAIL;
			}
			if (buffer[0] != 0) {
				fprintf(stderr, "unexpected read %d %d/%d = %d!\n",
						(int)buffer[0], loop, idx, ret);
				return T_EXIT_FAIL;
			}
			if (buffer[1] != 1) {
				fprintf(stderr, "unexpected spilled read %d %d/%d = %d!\n",
						(int)buffer[1], loop, idx, ret);
				return T_EXIT_FAIL;
			}
			buffers[ret] = true;
		}
		ret = test_one_read(read_fd, bgid, &ring);
		if (ret != -ENOBUFS) {
			fprintf(stderr, "expected enobufs run %d = %d\n", loop, ret);
			return T_EXIT_FAIL;
		}

	}

	ret = io_uring_unregister_buf_ring(&ring, bgid);
	if (ret) {
		fprintf(stderr, "Buffer ring register failed %d\n", ret);
		return T_EXIT_FAIL;
	}

	close(read_fd);
	io_uring_queue_exit(&ring);
	free(buffers);
	return T_EXIT_PASS;
}

/*
 * A ring buffer of 2G or more, selected with a length of 0 and committed
 * when it's selected (a regular file, or from io-wq), must still be
 * consumed: the next selection must not hand out the same buffer again.
 * Reads of a regular file, without and with IOSQE_ASYNC, and recvs with
 * IOSQE_ASYNC, where the buffer is also committed at selection time.
 */
enum { LARGE_READ, LARGE_READ_ASYNC, LARGE_RECV_ASYNC, LARGE_NR };

static int test_large_len(unsigned int len, int mode)
{
	struct io_uring_buf_ring *br = NULL;
	struct io_uring ring;
	char name[] = ".buf-ring-large.XXXXXX";
	int ret, fd = -1, sv[2] = { -1, -1 }, i, res[2] = { };
	void *mem;

	/* only the pages that are written to get memory */
	mem = mmap(NULL, len, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
	if (mem == MAP_FAILED)
		return T_EXIT_SKIP;

	ret = t_create_ring(8, &ring, 0);
	if (ret != T_SETUP_OK) {
		munmap(mem, len);
		return ret == T_SETUP_SKIP ? T_EXIT_SKIP : T_EXIT_FAIL;
	}

	ret = T_EXIT_FAIL;
	if (mode == LARGE_RECV_ASYNC) {
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
			perror("socketpair");
			goto out;
		}
		fd = sv[0];
	} else {
		fd = mkstemp(name);
		if (fd < 0) {
			perror("mkstemp");
			goto out;
		}
		unlink(name);
		if (write(fd, "0123456789", 10) != 10) {
			perror("write");
			goto out;
		}
	}

	br = io_uring_setup_buf_ring(&ring, 1, 1, 0, &ret);
	if (!br) {
		fprintf(stderr, "buf ring setup failed: %d\n", ret);
		ret = T_EXIT_FAIL;
		goto out;
	}
	io_uring_buf_ring_add(br, mem, len, 1, io_uring_buf_ring_mask(1), 0);
	io_uring_buf_ring_advance(br, 1);

	ret = T_EXIT_FAIL;
	for (i = 0; i < 2; i++) {
		struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
		struct io_uring_cqe *cqe;

		if (mode == LARGE_RECV_ASYNC) {
			if (write(sv[1], "0123456789", 10) != 10) {
				perror("write");
				goto out;
			}
			io_uring_prep_recv(sqe, fd, NULL, 0, 0);
		} else {
			io_uring_prep_read(sqe, fd, NULL, 0, 0);
		}
		sqe->flags |= IOSQE_BUFFER_SELECT;
		if (mode != LARGE_READ)
			sqe->flags |= IOSQE_ASYNC;
		sqe->buf_group = 1;
		io_uring_submit(&ring);
		if (io_uring_wait_cqe(&ring, &cqe)) {
			fprintf(stderr, "wait cqe failed\n");
			goto out;
		}
		res[i] = cqe->res;
		io_uring_cqe_seen(&ring, cqe);
	}

	if (res[0] != 10)
		fprintf(stderr, "len %#x mode %d: first request %d\n", len, mode, res[0]);
	else if (res[1] >= 0)
		fprintf(stderr, "len %#x mode %d: buffer handed out twice, second request %d\n",
			len, mode, res[1]);
	else if (res[1] != -ENOBUFS)
		fprintf(stderr, "len %#x mode %d: second request %d, want %d\n",
			len, mode, res[1], -ENOBUFS);
	else
		ret = T_EXIT_PASS;
out:
	if (br)
		io_uring_free_buf_ring(&ring, br, 1, 1);
	io_uring_queue_exit(&ring);
	if (mode == LARGE_RECV_ASYNC) {
		if (sv[0] >= 0)
			close(sv[0]);
		if (sv[1] >= 0)
			close(sv[1]);
	} else if (fd >= 0) {
		close(fd);
	}
	munmap(mem, len);
	return ret;
}

int main(int argc, char *argv[])
{
	int bgids[] = { 1, 127, -1 };
	int large_failed;
	int entries[] = {1, 32768, 4096, -1 };
	int ret, i;

	if (argc > 1)
		return T_EXIT_SKIP;

	pagesize = getpagesize();

	for (i = 0; bgids[i] != -1; i++) {
		ret = test_reg_unreg(bgids[i]);
		if (ret) {
			fprintf(stderr, "test_reg_unreg failed\n");
			return T_EXIT_FAIL;
		}
		if (no_buf_ring)
			break;

		ret = test_bad_reg(bgids[i]);
		if (ret) {
			fprintf(stderr, "test_bad_reg failed\n");
			return T_EXIT_FAIL;
		}

		ret = test_double_reg_unreg(bgids[i]);
		if (ret) {
			fprintf(stderr, "test_double_reg_unreg failed\n");
			return T_EXIT_FAIL;
		}

		ret = test_mixed_reg(bgids[i]);
		if (ret) {
			fprintf(stderr, "test_mixed_reg failed\n");
			return T_EXIT_FAIL;
		}

		ret = test_mixed_reg2(bgids[i]);
		if (ret) {
			fprintf(stderr, "test_mixed_reg2 failed\n");
			return T_EXIT_FAIL;
		}

		ret = test_full_page_reg(bgids[i]);
		if (ret == T_EXIT_FAIL) {
			fprintf(stderr, "test_full_page_reg failed\n");
			return T_EXIT_FAIL;
		}
	}

	if (!no_buf_ring) {
		ret = test_bad_args();
		if (ret) {
			fprintf(stderr, "test_bad_args failed\n");
			return T_EXIT_FAIL;
		}
	}

	for (i = 0; !no_buf_ring && entries[i] != -1; i++) {
		ret = test_running(2, entries[i], 3, 0);
		if (ret) {
			fprintf(stderr, "test_running(%d) failed\n", entries[i]);
			return T_EXIT_FAIL;
		}
	}

	for (i = 0; !no_buf_ring && entries[i] != -1; i++) {
		ret = test_running(2, entries[i], 3, 1);
		if (ret == T_EXIT_SKIP) {
			break;
		} else if (ret != T_EXIT_PASS) {
			fprintf(stderr, "test_running(%d) mmap failed\n", entries[i]);
			return T_EXIT_FAIL;
		}
	}

	/* run every case, so each one shows whether it catches the bug */
	large_failed = 0;
	for (i = 0; !no_buf_ring && i < 2 * LARGE_NR; i++) {
		unsigned int len = (i & 1) ? 0xffffffffU : 0x80000000U;

		ret = test_large_len(len, i >> 1);
		if (ret == T_EXIT_SKIP)
			fprintf(stderr, "len %#x mode %d skipped\n", len, i >> 1);
		else if (ret != T_EXIT_PASS)
			large_failed = 1;
	}
	if (large_failed) {
		fprintf(stderr, "test_large_len failed\n");
		return T_EXIT_FAIL;
	}

	return T_EXIT_PASS;
}
