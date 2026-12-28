/* SPDX-License-Identifier: MIT */
/*
 * Public API argument validation: NULL ring / output / array arguments
 * must fail closed with -EINVAL instead of dereferencing NULL inside
 * liburing before any syscall is made.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "liburing.h"
#include "helpers.h"

static int failures;

static void check(const char *name, int ret)
{
	if (ret != -EINVAL) {
		fprintf(stderr, "%s: got %d, expected -EINVAL\n", name, ret);
		failures++;
	}
}

int main(int argc, char *argv[])
{
	struct io_uring ring;
	struct io_uring_params p;
	struct io_uring_cqe *cqe;
	int err, ret;

	(void)argc;
	(void)argv;

	ret = io_uring_queue_init(8, &ring, 0);
	if (ret < 0) {
		if (ret == -ENOSYS || ret == -EPERM)
			return T_EXIT_SKIP;
		fprintf(stderr, "queue_init: %d\n", ret);
		return T_EXIT_FAIL;
	}

	/* NULL ring */
	check("submit", io_uring_submit(NULL));
	check("submit_and_wait", io_uring_submit_and_wait(NULL, 0));
	check("submit_and_get_events", io_uring_submit_and_get_events(NULL));
	check("get_events", io_uring_get_events(NULL));
	check("wait_cqe", io_uring_wait_cqe(NULL, &cqe));
	check("peek_cqe", io_uring_peek_cqe(NULL, &cqe));
	if (io_uring_get_sqe(NULL))
		failures++;
	check("unregister_buffers", io_uring_unregister_buffers(NULL));
	check("register_ring_fd", io_uring_register_ring_fd(NULL));
	check("unregister_ring_fd", io_uring_unregister_ring_fd(NULL));
	check("close_ring_fd", io_uring_close_ring_fd(NULL));
	check("set_iowait", io_uring_set_iowait(NULL, true));
	check("ring_dontfork", io_uring_ring_dontfork(NULL));
	check("queue_init", io_uring_queue_init(8, NULL, 0));
	io_uring_queue_exit(NULL); /* must be a no-op, like free(NULL) */
	if (io_uring_get_probe_ring(NULL))
		failures++;

	/* NULL output / struct arguments liburing dereferences itself */
	check("wait_cqe_ptr", io_uring_wait_cqe(&ring, NULL));
	check("wait_cqes_ptr", io_uring_wait_cqes(&ring, NULL, 1, NULL, NULL));
	if (io_uring_peek_batch_cqe(&ring, NULL, 4) != 0)
		failures++;
	check("register_buf_ring", io_uring_register_buf_ring(&ring, NULL, 0));
	check("buf_ring_head", io_uring_buf_ring_head(&ring, 0, NULL));
	check("clone_buffers", io_uring_clone_buffers(&ring, NULL));
	check("clone_buffers_dst", io_uring_clone_buffers(NULL, &ring));
	check("resize_rings", io_uring_resize_rings(&ring, NULL));
	check("register_wait_reg", io_uring_register_wait_reg(&ring, NULL, 1));
	check("register_probe", io_uring_register_probe(&ring, NULL, 1));
	check("register_sync_cancel",
	      io_uring_register_sync_cancel(&ring, NULL));
	check("register_sync_msg", io_uring_register_sync_msg(NULL));
	check("register_query", io_uring_register_query(NULL));
	check("register_bpf_filter_task",
	      io_uring_register_bpf_filter_task(NULL));

	/* NULL arrays with a non-zero count */
	check("register_buffers", io_uring_register_buffers(&ring, NULL, 1));
	check("register_files", io_uring_register_files(&ring, NULL, 1));
	check("register_files_update",
	      io_uring_register_files_update(&ring, 0, NULL, 1));
	check("register_restrictions",
	      io_uring_register_restrictions(&ring, NULL, 1));
	check("register_iowq_aff",
	      io_uring_register_iowq_aff(&ring, sizeof(cpu_set_t), NULL));
	check("register_iowq_max_workers",
	      io_uring_register_iowq_max_workers(&ring, NULL));

	/* setup helpers */
	memset(&p, 0, sizeof(p));
	check("queue_init_params", io_uring_queue_init_params(8, &ring, NULL));
	check("queue_mmap", io_uring_queue_mmap(-1, &p, NULL));
	check("queue_mmap_p", io_uring_queue_mmap(-1, NULL, &ring));
	if (io_uring_memory_size_params(1U << 20, NULL) != -EINVAL)
		failures++;
	if (io_uring_mlock_size_params(8, NULL) != -EINVAL)
		failures++;
	err = 0;
	if (io_uring_setup_buf_ring(&ring, 8, -1, 0, NULL) || err)
		failures++;
	if (io_uring_setup_buf_ring_param(&ring, NULL, &err) ||
	    err != -EINVAL)
		failures++;
	check("free_buf_ring", io_uring_free_buf_ring(&ring, NULL, 8, 0));

	io_uring_queue_exit(&ring);
	return failures ? T_EXIT_FAIL : T_EXIT_PASS;
}
