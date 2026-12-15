/* SPDX-License-Identifier: MIT */
/*
 * Description: test multishot waitid (IORING_WAITID_MULTISHOT)
 */
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#include "liburing.h"
#include "helpers.h"

#define BGID		1

struct child_expect {
	pid_t pid;
	int status;
	int code;
	bool seen;
};

static int init_ring(struct io_uring *ring, unsigned int entries,
		     unsigned int flags)
{
	struct io_uring_params p = {
		.flags = flags,
	};

	return io_uring_queue_init_params(entries, ring, &p);
}

static int mark_child(struct child_expect *kids, int nr, pid_t pid,
		      uid_t uid, int code, int status)
{
	int i;

	if (uid != getuid()) {
		fprintf(stderr, "unexpected uid %u, expected %u\n",
			(unsigned int)uid, (unsigned int)getuid());
		return -1;
	}
	for (i = 0; i < nr; i++) {
		if (kids[i].pid != pid)
			continue;
		if (kids[i].seen) {
			fprintf(stderr, "duplicate child pid %d\n", pid);
			return -1;
		}
		if (kids[i].code != code || kids[i].status != status) {
			fprintf(stderr, "pid %d: got code=%d status=%d, "
				"expected code=%d status=%d\n",
				pid, code, status, kids[i].code, kids[i].status);
			return -1;
		}
		kids[i].seen = true;
		return 0;
	}

	fprintf(stderr, "unexpected child pid %d\n", pid);
	return -1;
}

static void reap_all_leftover(struct child_expect *kids, int nr)
{
	int i;

	for (i = 0; i < nr; i++) {
		if (!kids[i].seen && kids[i].pid > 0) {
			kill(kids[i].pid, SIGKILL);
			waitpid(kids[i].pid, NULL, 0);
		}
	}
}

/*
 * Probe whether the kernel supports IORING_WAITID_MULTISHOT + IORING_WAITID_CQE32.
 * Returns T_EXIT_SKIP on kernels without support.
 */
static int probe_mshot(void)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	struct io_uring_waitid_info wi;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	pid_t pid;
	int ret;

	ret = init_ring(&ring, 8, IORING_SETUP_CQE32);
	if (ret == -EINVAL)
		return T_EXIT_SKIP;
	if (ret) {
		fprintf(stderr, "probe ring init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	pid = fork();
	if (pid < 0) {
		perror("fork");
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	if (!pid)
		_exit(42);

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	io_uring_submit(&ring);

	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "probe wait cqe: %d\n", ret);
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	if (cqe->res == -EINVAL) {
		io_uring_cqe_seen(&ring, cqe);
		waitpid(pid, NULL, 0);
		io_uring_queue_exit(&ring);
		return T_EXIT_SKIP;
	}

	if (cqe->res != (int)sizeof(wi) || !(cqe->flags & IORING_CQE_F_MORE)) {
		fprintf(stderr, "probe unexpected cqe: res=%d flags=%x\n",
			cqe->res, cqe->flags);
		io_uring_cqe_seen(&ring, cqe);
		waitpid(pid, NULL, 0);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	memcpy(&wi, cqe->big_cqe, sizeof(wi));
	io_uring_cqe_seen(&ring, cqe);

	if (wi.pid != (uint32_t)pid || wi.uid != getuid() ||
	    wi.code != CLD_EXITED || wi.status != 42) {
		fprintf(stderr, "probe bad info: pid=%u uid=%u code=%d status=%d\n",
			wi.pid, wi.uid, wi.code, wi.status);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	/* Expect -ECHILD termination CQE without IORING_CQE_F_MORE */
	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "probe wait final cqe: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	if (cqe->res != -ECHILD || (cqe->flags & IORING_CQE_F_MORE)) {
		fprintf(stderr, "probe bad final cqe: res=%d flags=%x\n",
			cqe->res, cqe->flags);
		io_uring_cqe_seen(&ring, cqe);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	io_uring_cqe_seen(&ring, cqe);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;
}

static int submit_expect_einval(struct io_uring *ring, const char *desc)
{
	struct io_uring_cqe *cqe;
	int ret, res;

	io_uring_submit(ring);
	ret = io_uring_wait_cqe(ring, &cqe);
	if (ret) {
		fprintf(stderr, "invalid (%s): wait cqe %d\n", desc, ret);
		return T_EXIT_FAIL;
	}
	res = cqe->res;
	io_uring_cqe_seen(ring, cqe);
	if (res != -EINVAL) {
		fprintf(stderr, "invalid (%s): got %d, expected -EINVAL\n",
			desc, res);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

static int test_invalid(void)
{
	struct io_uring ring16, ring32;
	struct io_uring_sqe *sqe;
	siginfo_t si;
	int ret;

	ret = init_ring(&ring16, 8, 0);
	if (ret) {
		fprintf(stderr, "ring16 init: %d\n", ret);
		return T_EXIT_FAIL;
	}
	ret = init_ring(&ring32, 8, IORING_SETUP_CQE32);
	if (ret) {
		fprintf(stderr, "ring32 init: %d\n", ret);
		io_uring_queue_exit(&ring16);
		return T_EXIT_FAIL;
	}

	/* Multishot without CQE32 or BUFFER_SELECT */
	sqe = io_uring_get_sqe(&ring32);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT);
	if (submit_expect_einval(&ring32, "mshot no output"))
		goto fail;

	/* CQE32 flag on non-CQE32 ring */
	sqe = io_uring_get_sqe(&ring16);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	if (submit_expect_einval(&ring16, "cqe32 on 16b ring"))
		goto fail;

	/* Multishot with infop set */
	sqe = io_uring_get_sqe(&ring32);
	io_uring_prep_waitid(sqe, P_ALL, 0, &si, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	if (submit_expect_einval(&ring32, "mshot with infop"))
		goto fail;

	/* Multishot with WNOWAIT */
	sqe = io_uring_get_sqe(&ring32);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED | WNOWAIT,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	if (submit_expect_einval(&ring32, "mshot with WNOWAIT"))
		goto fail;

	/* CQE32 combined with BUFFER_SELECT */
	sqe = io_uring_get_sqe(&ring32);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	if (submit_expect_einval(&ring32, "cqe32 + buf_select"))
		goto fail;

	/* Single-shot with BUFFER_SELECT */
	sqe = io_uring_get_sqe(&ring16);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED, 0);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	if (submit_expect_einval(&ring16, "oneshot + buf_select"))
		goto fail;

	/* Unknown waitid flag */
	sqe = io_uring_get_sqe(&ring32);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32 |
			     (1U << 30));
	if (submit_expect_einval(&ring32, "unknown flag"))
		goto fail;

	io_uring_queue_exit(&ring32);
	io_uring_queue_exit(&ring16);
	return T_EXIT_PASS;

fail:
	io_uring_queue_exit(&ring32);
	io_uring_queue_exit(&ring16);
	return T_EXIT_FAIL;
}

static int test_no_children(void)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	int ret, res;
	unsigned int flags;

	ret = init_ring(&ring, 8, IORING_SETUP_CQE32);
	if (ret)
		return T_EXIT_FAIL;

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	io_uring_submit(&ring);

	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "no_children: wait cqe %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	res = cqe->res;
	flags = cqe->flags;
	io_uring_cqe_seen(&ring, cqe);
	io_uring_queue_exit(&ring);

	if (res != -ECHILD || (flags & IORING_CQE_F_MORE)) {
		fprintf(stderr, "no_children: res=%d flags=%x\n", res, flags);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;
}

static int test_cqe32(unsigned int ring_flags)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	struct child_expect kids[12];
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	const int nr = ARRAY_SIZE(kids);
	bool mixed = !!(ring_flags & IORING_SETUP_CQE_MIXED);
	int ret, i, reaped = 0;

	memset(kids, 0, sizeof(kids));
	ret = init_ring(&ring, 32, ring_flags);
	if (ret == -EINVAL && mixed)
		return T_EXIT_SKIP;
	if (ret) {
		fprintf(stderr, "cqe32 (flags=%x) ring init: %d\n",
			ring_flags, ret);
		return T_EXIT_FAIL;
	}

	/* First half exit immediately before arming; second half exit later */
	for (i = 0; i < nr; i++) {
		pid_t pid = fork();

		if (pid < 0) {
			perror("fork");
			reap_all_leftover(kids, i);
			io_uring_queue_exit(&ring);
			return T_EXIT_FAIL;
		}
		if (!pid) {
			if (i >= nr / 2)
				usleep((i - nr / 2 + 1) * 15000);
			if (i == nr - 1)
				pause();
			_exit(10 + i);
		}
		kids[i].pid = pid;
		if (i == nr - 1) {
			kids[i].code = CLD_KILLED;
			kids[i].status = SIGKILL;
		} else {
			kids[i].code = CLD_EXITED;
			kids[i].status = 10 + i;
		}
	}

	/* Ensure the early children have exited before submitting */
	for (i = 0; i < nr / 2; i++) {
		siginfo_t si;

		if (waitid(P_PID, kids[i].pid, &si, WEXITED | WNOWAIT) < 0) {
			perror("waitid WNOWAIT");
			goto fail;
		}
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	io_uring_submit(&ring);

	/* Kill the last child while multishot is armed */
	usleep(10000);
	kill(kids[nr - 1].pid, SIGKILL);

	for (;;) {
		struct io_uring_waitid_info wi;
		unsigned int cflags;
		int res;

		ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
		if (ret) {
			fprintf(stderr, "cqe32: wait cqe %d (reaped=%d)\n",
				ret, reaped);
			goto fail;
		}
		res = cqe->res;
		cflags = cqe->flags;
		if (res == (int)sizeof(wi))
			memcpy(&wi, cqe->big_cqe, sizeof(wi));
		io_uring_cqe_seen(&ring, cqe);

		if (!(cflags & IORING_CQE_F_MORE)) {
			if (res != -ECHILD) {
				fprintf(stderr, "cqe32: final res=%d\n", res);
				goto fail;
			}
			break;
		}

		if (res != (int)sizeof(wi)) {
			fprintf(stderr, "cqe32: unexpected res=%d\n", res);
			goto fail;
		}
		if (mixed && !(cflags & IORING_CQE_F_32)) {
			fprintf(stderr, "cqe32 mixed: missing CQE_F_32\n");
			goto fail;
		}
		if (mark_child(kids, nr, wi.pid, wi.uid, wi.code, wi.status))
			goto fail;
		reaped++;
	}

	if (reaped != nr) {
		fprintf(stderr, "cqe32: reaped %d, expected %d\n", reaped, nr);
		goto fail;
	}

	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;

fail:
	reap_all_leftover(kids, nr);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

static int test_oneshot_cqe32(void)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	struct io_uring_waitid_info wi;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	pid_t pid;
	int ret, res;

	ret = init_ring(&ring, 8, IORING_SETUP_CQE32);
	if (ret)
		return T_EXIT_FAIL;

	pid = fork();
	if (pid < 0) {
		perror("fork");
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	if (!pid) {
		pause();
		_exit(0);
	}

	/* WNOHANG with running child: res == 0 and wi.pid == 0 */
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_PID, pid, NULL, WEXITED | WNOHANG,
			     IORING_WAITID_CQE32);
	io_uring_submit(&ring);

	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "oneshot cqe32 WNOHANG wait: %d\n", ret);
		goto fail;
	}
	res = cqe->res;
	memcpy(&wi, cqe->big_cqe, sizeof(wi));
	io_uring_cqe_seen(&ring, cqe);
	if (res != 0 || wi.pid != 0) {
		fprintf(stderr, "oneshot cqe32 WNOHANG: res=%d pid=%u\n",
			res, wi.pid);
		goto fail;
	}

	/* Kill child and reap via single-shot CQE32 */
	kill(pid, SIGKILL);
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_PID, pid, NULL, WEXITED,
			     IORING_WAITID_CQE32);
	io_uring_submit(&ring);

	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "oneshot cqe32 wait: %d\n", ret);
		goto fail;
	}
	res = cqe->res;
	memcpy(&wi, cqe->big_cqe, sizeof(wi));
	io_uring_cqe_seen(&ring, cqe);
	if (res != 0 || wi.pid != (uint32_t)pid || wi.uid != getuid() ||
	    wi.code != CLD_KILLED || wi.status != SIGKILL) {
		fprintf(stderr, "oneshot cqe32: res=%d pid=%u code=%d status=%d\n",
			res, wi.pid, wi.code, wi.status);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;

fail:
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

static int test_pbuf(bool with_rusage)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	const int nr_kids = 16;
	const int nr_bufs = 16;
	const size_t expected_len = sizeof(siginfo_t) +
				    (with_rusage ? sizeof(struct rusage) : 0);
	struct child_expect kids[16];
	struct io_uring_buf_ring *br = NULL;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	unsigned int waitid_flags = IORING_WAITID_MULTISHOT |
				    (with_rusage ? IORING_WAITID_RUSAGE : 0);
	char *bufs = NULL;
	int ret, i, reaped = 0;

	memset(kids, 0, sizeof(kids));
	ret = init_ring(&ring, 32, 0);
	if (ret)
		return T_EXIT_FAIL;

	br = io_uring_setup_buf_ring(&ring, nr_bufs, BGID, 0, &ret);
	if (!br) {
		if (ret == -EINVAL) {
			io_uring_queue_exit(&ring);
			return T_EXIT_SKIP;
		}
		fprintf(stderr, "pbuf setup_buf_ring: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	bufs = calloc(nr_bufs, expected_len);
	if (!bufs) {
		io_uring_free_buf_ring(&ring, br, nr_bufs, BGID);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}

	for (i = 0; i < nr_bufs; i++)
		io_uring_buf_ring_add(br, bufs + i * expected_len, expected_len,
				      i, io_uring_buf_ring_mask(nr_bufs), i);
	io_uring_buf_ring_advance(br, nr_bufs);

	/* Stagger exits so buffer recycling runs while children exit */
	for (i = 0; i < nr_kids; i++) {
		pid_t pid = fork();

		if (pid < 0) {
			perror("fork");
			reap_all_leftover(kids, i);
			goto fail;
		}
		if (!pid) {
			usleep((i + 1) * 5000);
			_exit(20 + i);
		}
		kids[i].pid = pid;
		kids[i].code = CLD_EXITED;
		kids[i].status = 20 + i;
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED, waitid_flags);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	io_uring_submit(&ring);

	for (;;) {
		unsigned int cflags;
		int res, bid;
		siginfo_t si;

		ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
		if (ret) {
			fprintf(stderr, "pbuf(ru=%d): wait cqe %d (reaped=%d)\n",
				with_rusage, ret, reaped);
			goto fail;
		}
		res = cqe->res;
		cflags = cqe->flags;
		io_uring_cqe_seen(&ring, cqe);

		if (with_rusage && res == -EINVAL && reaped == 0) {
			reap_all_leftover(kids, nr_kids);
			free(bufs);
			io_uring_free_buf_ring(&ring, br, nr_bufs, BGID);
			io_uring_queue_exit(&ring);
			return T_EXIT_SKIP;
		}

		if (!(cflags & IORING_CQE_F_MORE)) {
			if (res != -ECHILD) {
				fprintf(stderr, "pbuf(ru=%d): final res=%d\n",
					with_rusage, res);
				goto fail;
			}
			break;
		}

		if (res != (int)expected_len || !(cflags & IORING_CQE_F_BUFFER)) {
			fprintf(stderr, "pbuf(ru=%d): res=%d flags=%x\n",
				with_rusage, res, cflags);
			goto fail;
		}

		bid = cflags >> IORING_CQE_BUFFER_SHIFT;
		if (bid < 0 || bid >= nr_bufs) {
			fprintf(stderr, "pbuf: bad bid %d\n", bid);
			goto fail;
		}

		memcpy(&si, bufs + bid * expected_len, sizeof(si));
		if (si.si_signo != SIGCHLD || si.si_errno != 0) {
			fprintf(stderr, "pbuf: bad siginfo signo=%d errno=%d\n",
				si.si_signo, si.si_errno);
			goto fail;
		}
		if (mark_child(kids, nr_kids, si.si_pid, si.si_uid,
			       si.si_code, si.si_status))
			goto fail;

		if (with_rusage) {
			struct rusage ru;

			memcpy(&ru, bufs + bid * expected_len + sizeof(si),
			       sizeof(ru));
			if (ru.ru_maxrss < 0) {
				fprintf(stderr, "pbuf: bad rusage maxrss=%ld\n",
					ru.ru_maxrss);
				goto fail;
			}
		}

		/* Return buffer to ring */
		io_uring_buf_ring_add(br, bufs + bid * expected_len,
				      expected_len, bid,
				      io_uring_buf_ring_mask(nr_bufs), 0);
		io_uring_buf_ring_advance(br, 1);
		reaped++;
	}

	if (reaped != nr_kids) {
		fprintf(stderr, "pbuf(ru=%d): reaped %d, expected %d\n",
			with_rusage, reaped, nr_kids);
		goto fail;
	}

	free(bufs);
	io_uring_free_buf_ring(&ring, br, nr_bufs, BGID);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;

fail:
	reap_all_leftover(kids, nr_kids);
	free(bufs);
	io_uring_free_buf_ring(&ring, br, nr_bufs, BGID);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

/*
 * Verify -ENOBUFS on buffer exhaustion and undersized buffers without losing
 * un-reaped children.
 */
static int test_pbuf_enobufs(void)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	const int nr_kids = 5;
	const int nr_bufs = 2;
	struct child_expect kids[5];
	struct io_uring_buf_ring *br;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	siginfo_t bufs[2];
	int ret, i, reaped = 0;
	bool got_enobufs = false;

	memset(kids, 0, sizeof(kids));
	ret = init_ring(&ring, 16, 0);
	if (ret)
		return T_EXIT_FAIL;

	br = io_uring_setup_buf_ring(&ring, 4, BGID, 0, &ret);
	if (!br) {
		io_uring_queue_exit(&ring);
		return ret == -EINVAL ? T_EXIT_SKIP : T_EXIT_FAIL;
	}

	for (i = 0; i < nr_kids; i++) {
		pid_t pid = fork();

		if (pid < 0) {
			perror("fork");
			reap_all_leftover(kids, i);
			goto fail;
		}
		if (!pid)
			_exit(50 + i);
		kids[i].pid = pid;
		kids[i].code = CLD_EXITED;
		kids[i].status = 50 + i;
	}

	/* Ensure all children have exited before testing */
	for (i = 0; i < nr_kids; i++) {
		siginfo_t si;

		if (waitid(P_PID, kids[i].pid, &si, WEXITED | WNOWAIT) < 0) {
			perror("waitid WNOWAIT");
			goto fail;
		}
	}

	/* First try an undersized buffer: must fail with -ENOBUFS and not reap */
	io_uring_buf_ring_add(br, &bufs[0], sizeof(siginfo_t) - 1, 0,
			      io_uring_buf_ring_mask(4), 0);
	io_uring_buf_ring_advance(br, 1);

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	io_uring_submit(&ring);

	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "enobufs small wait: %d\n", ret);
		goto fail;
	}
	if (cqe->res != -ENOBUFS || (cqe->flags & IORING_CQE_F_MORE)) {
		fprintf(stderr, "enobufs small: res=%d flags=%x\n",
			cqe->res, cqe->flags);
		io_uring_cqe_seen(&ring, cqe);
		goto fail;
	}
	io_uring_cqe_seen(&ring, cqe);

	/* Now replace with 2 properly sized buffers for 5 exited children */
	io_uring_free_buf_ring(&ring, br, 4, BGID);
	br = io_uring_setup_buf_ring(&ring, 4, BGID, 0, &ret);
	if (!br) {
		fprintf(stderr, "enobufs re-setup br: %d\n", ret);
		goto fail_nobr;
	}

	for (i = 0; i < nr_bufs; i++)
		io_uring_buf_ring_add(br, &bufs[i], sizeof(siginfo_t), i,
				      io_uring_buf_ring_mask(4), i);
	io_uring_buf_ring_advance(br, nr_bufs);

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	io_uring_submit(&ring);

	for (;;) {
		unsigned int cflags;
		int res, bid;
		siginfo_t si;

		ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
		if (ret) {
			fprintf(stderr, "enobufs wait: %d\n", ret);
			goto fail;
		}
		res = cqe->res;
		cflags = cqe->flags;
		io_uring_cqe_seen(&ring, cqe);

		if (!(cflags & IORING_CQE_F_MORE)) {
			if (res != -ENOBUFS || (cflags & IORING_CQE_F_BUFFER)) {
				fprintf(stderr, "enobufs final: res=%d flags=%x\n",
					res, cflags);
				goto fail;
			}
			got_enobufs = true;
			break;
		}
		if (res != (int)sizeof(siginfo_t) ||
		    !(cflags & IORING_CQE_F_BUFFER)) {
			fprintf(stderr, "enobufs cqe: res=%d flags=%x\n",
				res, cflags);
			goto fail;
		}
		bid = cflags >> IORING_CQE_BUFFER_SHIFT;
		memcpy(&si, &bufs[bid], sizeof(si));
		if (mark_child(kids, nr_kids, si.si_pid, si.si_uid,
			       si.si_code, si.si_status))
			goto fail;
		reaped++;
	}

	if (!got_enobufs || reaped != nr_bufs) {
		fprintf(stderr, "enobufs: got=%d reaped=%d\n",
			got_enobufs, reaped);
		goto fail;
	}

	/* Replenish buffers and verify the remaining 3 children were not lost */
	for (i = 0; i < nr_bufs; i++)
		io_uring_buf_ring_add(br, &bufs[i], sizeof(siginfo_t), i,
				      io_uring_buf_ring_mask(4), i);
	io_uring_buf_ring_advance(br, nr_bufs);

	/* Reap remaining 3 children (recycle buffers as they come back) */
	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT);
	sqe->flags |= IOSQE_BUFFER_SELECT;
	sqe->buf_group = BGID;
	io_uring_submit(&ring);

	for (;;) {
		unsigned int cflags;
		int res, bid;
		siginfo_t si;

		ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
		if (ret) {
			fprintf(stderr, "enobufs drain wait: %d\n", ret);
			goto fail;
		}
		res = cqe->res;
		cflags = cqe->flags;
		io_uring_cqe_seen(&ring, cqe);

		if (!(cflags & IORING_CQE_F_MORE)) {
			if (res == -ENOBUFS) {
				/* Re-arm if the 3rd child hit empty ring */
				sqe = io_uring_get_sqe(&ring);
				io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
						     IORING_WAITID_MULTISHOT);
				sqe->flags |= IOSQE_BUFFER_SELECT;
				sqe->buf_group = BGID;
				io_uring_submit(&ring);
				continue;
			}
			if (res != -ECHILD) {
				fprintf(stderr, "enobufs drain final: %d\n", res);
				goto fail;
			}
			break;
		}
		bid = cflags >> IORING_CQE_BUFFER_SHIFT;
		memcpy(&si, &bufs[bid], sizeof(si));
		if (mark_child(kids, nr_kids, si.si_pid, si.si_uid,
			       si.si_code, si.si_status))
			goto fail;
		io_uring_buf_ring_add(br, &bufs[bid], sizeof(siginfo_t), bid,
				      io_uring_buf_ring_mask(4), 0);
		io_uring_buf_ring_advance(br, 1);
		reaped++;
	}

	if (reaped != nr_kids) {
		fprintf(stderr, "enobufs total reaped=%d, expected %d\n",
			reaped, nr_kids);
		goto fail;
	}

	io_uring_free_buf_ring(&ring, br, 4, BGID);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;

fail:
	io_uring_free_buf_ring(&ring, br, 4, BGID);
fail_nobr:
	reap_all_leftover(kids, nr_kids);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

/*
 * Single child with P_PID: stop -> continue -> kill -> -ECHILD.
 */
static int test_stop_cont_exit(void)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	struct io_uring_waitid_info wi;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	pid_t pid;
	int ret, res;
	unsigned int cflags;

	ret = init_ring(&ring, 8, IORING_SETUP_CQE32);
	if (ret)
		return T_EXIT_FAIL;

	pid = fork();
	if (pid < 0) {
		perror("fork");
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	if (!pid) {
		for (;;)
			pause();
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_PID, pid, NULL,
			     WSTOPPED | WCONTINUED | WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	io_uring_submit(&ring);

	/* Stop child */
	kill(pid, SIGSTOP);
	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "stop wait: %d\n", ret);
		goto fail;
	}
	res = cqe->res;
	cflags = cqe->flags;
	memcpy(&wi, cqe->big_cqe, sizeof(wi));
	io_uring_cqe_seen(&ring, cqe);
	if (res != (int)sizeof(wi) || !(cflags & IORING_CQE_F_MORE) ||
	    wi.pid != (uint32_t)pid || wi.code != CLD_STOPPED ||
	    wi.status != SIGSTOP) {
		fprintf(stderr, "stop bad cqe: res=%d flags=%x code=%d status=%d\n",
			res, cflags, wi.code, wi.status);
		goto fail;
	}

	/* Continue child */
	kill(pid, SIGCONT);
	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "cont wait: %d\n", ret);
		goto fail;
	}
	res = cqe->res;
	cflags = cqe->flags;
	memcpy(&wi, cqe->big_cqe, sizeof(wi));
	io_uring_cqe_seen(&ring, cqe);
	if (res != (int)sizeof(wi) || !(cflags & IORING_CQE_F_MORE) ||
	    wi.pid != (uint32_t)pid || wi.code != CLD_CONTINUED ||
	    wi.status != SIGCONT) {
		fprintf(stderr, "cont bad cqe: res=%d flags=%x code=%d status=%d\n",
			res, cflags, wi.code, wi.status);
		goto fail;
	}

	/* Kill child */
	kill(pid, SIGKILL);
	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "kill wait: %d\n", ret);
		goto fail;
	}
	res = cqe->res;
	cflags = cqe->flags;
	memcpy(&wi, cqe->big_cqe, sizeof(wi));
	io_uring_cqe_seen(&ring, cqe);
	if (res != (int)sizeof(wi) || !(cflags & IORING_CQE_F_MORE) ||
	    wi.pid != (uint32_t)pid || wi.code != CLD_KILLED ||
	    wi.status != SIGKILL) {
		fprintf(stderr, "kill bad cqe: res=%d flags=%x code=%d status=%d\n",
			res, cflags, wi.code, wi.status);
		goto fail;
	}

	/* Final -ECHILD */
	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "stop/cont final wait: %d\n", ret);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	res = cqe->res;
	cflags = cqe->flags;
	io_uring_cqe_seen(&ring, cqe);
	io_uring_queue_exit(&ring);

	if (res != -ECHILD || (cflags & IORING_CQE_F_MORE)) {
		fprintf(stderr, "stop/cont final: res=%d flags=%x\n",
			res, cflags);
		return T_EXIT_FAIL;
	}
	return T_EXIT_PASS;

fail:
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

static int test_pgid(void)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	struct child_expect kids[3];
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	pid_t pgid = 0, other = -1;
	int ready[2], go[2];
	int ret, i, reaped = 0, w;
	char ch = 0;

	memset(kids, 0, sizeof(kids));
	if (pipe(ready) < 0 || pipe(go) < 0) {
		perror("pipe");
		return T_EXIT_FAIL;
	}

	ret = init_ring(&ring, 16, IORING_SETUP_CQE32);
	if (ret) {
		close(ready[0]);
		close(ready[1]);
		close(go[0]);
		close(go[1]);
		return T_EXIT_FAIL;
	}

	/* Fork 3 children in a dedicated process group */
	for (i = 0; i < 3; i++) {
		pid_t pid = fork();

		if (pid < 0) {
			perror("fork");
			reap_all_leftover(kids, i);
			goto fail;
		}
		if (!pid) {
			close(ready[0]);
			close(go[1]);
			if (setpgid(0, i == 0 ? 0 : pgid) < 0)
				_exit(99);
			if (write(ready[1], "x", 1) != 1)
				_exit(98);
			close(ready[1]);
			if (read(go[0], &ch, 1) < 0)
				_exit(97);
			close(go[0]);
			_exit(30 + i);
		}
		if (i == 0)
			pgid = pid;
		setpgid(pid, pgid);
		kids[i].pid = pid;
		kids[i].code = CLD_EXITED;
		kids[i].status = 30 + i;
		if (read(ready[0], &ch, 1) != 1)
			goto fail;
	}

	/* Fork an unrelated child in the parent's process group */
	other = fork();
	if (other < 0) {
		perror("fork");
		goto fail;
	}
	if (!other) {
		close(ready[0]);
		close(ready[1]);
		close(go[0]);
		close(go[1]);
		_exit(77);
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_PGID, pgid, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	io_uring_submit(&ring);

	/* Release pgid children */
	close(go[1]);
	go[1] = -1;

	for (;;) {
		struct io_uring_waitid_info wi;
		unsigned int cflags;
		int res;

		ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
		if (ret) {
			fprintf(stderr, "pgid wait: %d\n", ret);
			goto fail;
		}
		res = cqe->res;
		cflags = cqe->flags;
		if (res == (int)sizeof(wi))
			memcpy(&wi, cqe->big_cqe, sizeof(wi));
		io_uring_cqe_seen(&ring, cqe);

		if (!(cflags & IORING_CQE_F_MORE)) {
			if (res != -ECHILD) {
				fprintf(stderr, "pgid final: res=%d\n", res);
				goto fail;
			}
			break;
		}
		if (mark_child(kids, 3, wi.pid, wi.uid, wi.code, wi.status))
			goto fail;
		reaped++;
	}

	if (reaped != 3) {
		fprintf(stderr, "pgid reaped=%d, expected 3\n", reaped);
		goto fail;
	}

	/* Verify the unrelated child was NOT reaped by P_PGID */
	if (waitpid(other, &w, 0) != other || !WIFEXITED(w) ||
	    WEXITSTATUS(w) != 77) {
		fprintf(stderr, "pgid: unrelated child missing or bad status\n");
		other = -1;
		goto fail;
	}
	other = -1;

	close(ready[0]);
	close(ready[1]);
	close(go[0]);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;

fail:
	if (go[1] >= 0)
		close(go[1]);
	close(go[0]);
	close(ready[0]);
	close(ready[1]);
	reap_all_leftover(kids, 3);
	if (other > 0) {
		kill(other, SIGKILL);
		waitpid(other, NULL, 0);
	}
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

static int test_wnohang(void)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	struct io_uring_waitid_info wi;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	siginfo_t si;
	pid_t exited_pid, live_pid;
	int ret, res;
	unsigned int cflags;

	ret = init_ring(&ring, 8, IORING_SETUP_CQE32);
	if (ret)
		return T_EXIT_FAIL;

	exited_pid = fork();
	if (exited_pid < 0) {
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	if (!exited_pid)
		_exit(11);

	live_pid = fork();
	if (live_pid < 0) {
		waitpid(exited_pid, NULL, 0);
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	if (!live_pid) {
		pause();
		_exit(0);
	}

	/* Wait until exited_pid is a zombie without reaping it */
	if (waitid(P_PID, exited_pid, &si, WEXITED | WNOWAIT) < 0) {
		perror("waitid WNOWAIT");
		goto fail;
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED | WNOHANG,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	io_uring_submit(&ring);

	/* First CQE reaps exited_pid */
	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "wnohang first wait: %d\n", ret);
		goto fail;
	}
	res = cqe->res;
	cflags = cqe->flags;
	memcpy(&wi, cqe->big_cqe, sizeof(wi));
	io_uring_cqe_seen(&ring, cqe);

	if (res != (int)sizeof(wi) || !(cflags & IORING_CQE_F_MORE) ||
	    wi.pid != (uint32_t)exited_pid || wi.status != 11) {
		fprintf(stderr, "wnohang first cqe: res=%d flags=%x pid=%u\n",
			res, cflags, wi.pid);
		goto fail;
	}

	/* Second CQE terminates with 0 because live_pid is still running */
	ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
	if (ret) {
		fprintf(stderr, "wnohang second wait: %d\n", ret);
		goto fail_live;
	}
	res = cqe->res;
	cflags = cqe->flags;
	io_uring_cqe_seen(&ring, cqe);

	if (res != 0 || (cflags & IORING_CQE_F_MORE)) {
		fprintf(stderr, "wnohang final cqe: res=%d flags=%x\n",
			res, cflags);
		goto fail_live;
	}

	kill(live_pid, SIGKILL);
	waitpid(live_pid, NULL, 0);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;

fail:
	waitpid(exited_pid, NULL, 0);
fail_live:
	kill(live_pid, SIGKILL);
	waitpid(live_pid, NULL, 0);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

static int test_cancel(void)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	pid_t pid;
	int ret, i;
	bool got_waitid = false, got_cancel = false;

	ret = init_ring(&ring, 8, IORING_SETUP_CQE32);
	if (ret)
		return T_EXIT_FAIL;

	pid = fork();
	if (pid < 0) {
		io_uring_queue_exit(&ring);
		return T_EXIT_FAIL;
	}
	if (!pid) {
		pause();
		_exit(0);
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	sqe->user_data = 1;
	io_uring_submit(&ring);

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_cancel64(sqe, 1, 0);
	sqe->user_data = 2;
	io_uring_submit(&ring);

	for (i = 0; i < 2; i++) {
		ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
		if (ret) {
			fprintf(stderr, "cancel wait: %d\n", ret);
			goto fail;
		}
		if (cqe->user_data == 1) {
			if (cqe->res != -ECANCELED ||
			    (cqe->flags & IORING_CQE_F_MORE)) {
				fprintf(stderr, "cancel waitid: res=%d flags=%x\n",
					cqe->res, cqe->flags);
				io_uring_cqe_seen(&ring, cqe);
				goto fail;
			}
			got_waitid = true;
		} else if (cqe->user_data == 2) {
			if (cqe->res != 1) {
				fprintf(stderr, "cancel req res=%d\n", cqe->res);
				io_uring_cqe_seen(&ring, cqe);
				goto fail;
			}
			got_cancel = true;
		}
		io_uring_cqe_seen(&ring, cqe);
	}

	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	io_uring_queue_exit(&ring);
	return (got_waitid && got_cancel) ? T_EXIT_PASS : T_EXIT_FAIL;

fail:
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

static int test_cancel_race(int async)
{
	struct __kernel_timespec ts = { .tv_sec = 5 };
	struct child_expect kids[8];
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	const int nr = ARRAY_SIZE(kids);
	bool waitid_done = false, cancel_done = false;
	int ret, i;

	memset(kids, 0, sizeof(kids));
	ret = init_ring(&ring, 32, IORING_SETUP_CQE32);
	if (ret)
		return T_EXIT_FAIL;

	for (i = 0; i < nr; i++) {
		pid_t pid = fork();

		if (pid < 0) {
			reap_all_leftover(kids, i);
			io_uring_queue_exit(&ring);
			return T_EXIT_FAIL;
		}
		if (!pid) {
			if (i & 1)
				usleep(100);
			_exit(i);
		}
		kids[i].pid = pid;
		kids[i].code = CLD_EXITED;
		kids[i].status = i;
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	if (async)
		sqe->flags |= IOSQE_ASYNC;
	sqe->user_data = 1;
	io_uring_submit(&ring);

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_cancel64(sqe, 1, 0);
	sqe->user_data = 2;
	io_uring_submit(&ring);

	while (!waitid_done || !cancel_done) {
		struct io_uring_waitid_info wi;
		unsigned int cflags;
		uint64_t ud;
		int res;

		ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
		if (ret) {
			fprintf(stderr, "cancel_race(async=%d) wait: %d\n",
				async, ret);
			goto fail;
		}
		ud = cqe->user_data;
		res = cqe->res;
		cflags = cqe->flags;
		if (ud == 1 && res == (int)sizeof(wi))
			memcpy(&wi, cqe->big_cqe, sizeof(wi));
		io_uring_cqe_seen(&ring, cqe);

		if (ud == 1) {
			if (cflags & IORING_CQE_F_MORE) {
				if (res != (int)sizeof(wi) ||
				    mark_child(kids, nr, wi.pid, wi.uid,
					       wi.code, wi.status))
					goto fail;
			} else {
				if (res != -ECANCELED && res != -ECHILD) {
					fprintf(stderr, "cancel_race final: %d\n",
						res);
					goto fail;
				}
				waitid_done = true;
			}
		} else if (ud == 2) {
			if (res != 1 && res != 0 && res != -ENOENT &&
			    res != -EALREADY) {
				fprintf(stderr, "cancel_race cqe2: %d\n", res);
				goto fail;
			}
			cancel_done = true;
		}
	}

	reap_all_leftover(kids, nr);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;

fail:
	reap_all_leftover(kids, nr);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

/*
 * Exceed IO_WAITID_MIN_WOKEN (256) in a single burst to exercise woken-list
 * overflow, growth, and fallback scan.
 */
static int test_burst(void)
{
	struct __kernel_timespec ts = { .tv_sec = 10 };
	const int max_kids = 300;
	struct child_expect *kids;
	struct io_uring_sqe *sqe;
	struct io_uring_cqe *cqe;
	struct io_uring ring;
	int go[2], ret, i, nr = 0, reaped = 0;
	char ch;

	if (pipe(go) < 0) {
		perror("pipe");
		return T_EXIT_FAIL;
	}

	kids = calloc(max_kids, sizeof(*kids));
	if (!kids) {
		close(go[0]);
		close(go[1]);
		return T_EXIT_FAIL;
	}

	ret = init_ring(&ring, 512, IORING_SETUP_CQE32);
	if (ret) {
		fprintf(stderr, "burst ring init: %d\n", ret);
		free(kids);
		close(go[0]);
		close(go[1]);
		return T_EXIT_FAIL;
	}

	for (i = 0; i < max_kids; i++) {
		pid_t pid = fork();

		if (pid < 0) {
			if (errno == EAGAIN && nr > 0)
				break;
			perror("fork");
			goto fail;
		}
		if (!pid) {
			close(go[1]);
			if (read(go[0], &ch, 1) < 0)
				_exit(0);
			close(go[0]);
			_exit(i & 0xff);
		}
		kids[nr].pid = pid;
		kids[nr].code = CLD_EXITED;
		kids[nr].status = i & 0xff;
		nr++;
	}

	sqe = io_uring_get_sqe(&ring);
	io_uring_prep_waitid(sqe, P_ALL, 0, NULL, WEXITED,
			     IORING_WAITID_MULTISHOT | IORING_WAITID_CQE32);
	io_uring_submit(&ring);

	/* Release all children at once */
	close(go[1]);
	go[1] = -1;

	for (;;) {
		struct io_uring_waitid_info wi;
		unsigned int cflags;
		int res;

		ret = io_uring_wait_cqe_timeout(&ring, &cqe, &ts);
		if (ret) {
			fprintf(stderr, "burst wait: %d (reaped=%d/%d)\n",
				ret, reaped, nr);
			goto fail;
		}
		res = cqe->res;
		cflags = cqe->flags;
		if (res == (int)sizeof(wi))
			memcpy(&wi, cqe->big_cqe, sizeof(wi));
		io_uring_cqe_seen(&ring, cqe);

		if (!(cflags & IORING_CQE_F_MORE)) {
			if (res != -ECHILD) {
				fprintf(stderr, "burst final: res=%d\n", res);
				goto fail;
			}
			break;
		}
		if (mark_child(kids, nr, wi.pid, wi.uid, wi.code, wi.status))
			goto fail;
		reaped++;
	}

	if (reaped != nr) {
		fprintf(stderr, "burst reaped %d, expected %d\n", reaped, nr);
		goto fail;
	}

	close(go[0]);
	free(kids);
	io_uring_queue_exit(&ring);
	return T_EXIT_PASS;

fail:
	if (go[1] >= 0)
		close(go[1]);
	close(go[0]);
	reap_all_leftover(kids, nr);
	free(kids);
	io_uring_queue_exit(&ring);
	return T_EXIT_FAIL;
}

int main(int argc, char *argv[])
{
	int ret, i;

	if (argc > 1)
		return T_EXIT_SKIP;

	ret = probe_mshot();
	if (ret != T_EXIT_PASS)
		return ret;

	ret = test_invalid();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_invalid failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_no_children();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_no_children failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_cqe32(IORING_SETUP_CQE32);
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_cqe32(CQE32) failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_cqe32(IORING_SETUP_CQE_MIXED);
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_cqe32(CQE_MIXED) failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_oneshot_cqe32();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_oneshot_cqe32 failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_pbuf(false);
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_pbuf failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_pbuf(true);
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_pbuf(rusage) failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_pbuf_enobufs();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_pbuf_enobufs failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_stop_cont_exit();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_stop_cont_exit failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_pgid();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_pgid failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_wnohang();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_wnohang failed\n");
		return T_EXIT_FAIL;
	}

	ret = test_cancel();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_cancel failed\n");
		return T_EXIT_FAIL;
	}

	for (i = 0; i < 64; i++) {
		ret = test_cancel_race(i & 1);
		if (ret == T_EXIT_FAIL) {
			fprintf(stderr, "test_cancel_race(%d) failed\n", i);
			return T_EXIT_FAIL;
		}
	}

	ret = test_burst();
	if (ret == T_EXIT_FAIL) {
		fprintf(stderr, "test_burst failed\n");
		return T_EXIT_FAIL;
	}

	return T_EXIT_PASS;
}
