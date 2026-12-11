/* SPDX-License-Identifier: MIT */
/*
 * Description: regression test for io_uring struct_ops (BPF_F_LINK) link
 * ownership.  bpf_io_unreg() must only tear down the registration made by the
 * link being detached, never whatever ops->priv currently points at.
 *
 * A BPF_F_LINK struct_ops map stores a numeric ring_fd, re-resolved with
 * fget() on every .reg.  If ring A is installed via link L1, then ring A is
 * destroyed and the same fd number is reused for ring B and installed via a
 * second link L2 on the same (still READY) map, closing the stale link L1 used
 * to eject ring B's registration -- a registration L1 never owned.
 *
 * Fixed by recording the installing link in struct io_uring_bpf_ops and only
 * ejecting when ops->link == link.
 *
 * The test needs CAP_BPF/CAP_PERFMON and a kernel built with
 * CONFIG_IO_URING_BPF_OPS=y + CONFIG_DEBUG_INFO_BTF=y; it returns
 * T_EXIT_SKIP whenever those preconditions are not met.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#include <linux/bpf.h>
#include <linux/btf.h>

#include "liburing.h"
#include "helpers.h"

#ifndef BTF_KIND_DECL_TAG
#define BTF_KIND_DECL_TAG 17
#endif
#ifndef BTF_KIND_ENUM64
#define BTF_KIND_ENUM64 19
#endif

/*
 * Local copies of the 6.4+ uapi values, so the test builds against older
 * kernel headers. BPF_STRUCT_OPS is an enum bpf_attach_type value.
 */
#define T_BPF_F_LINK		(1U << 13)
#define T_BPF_STRUCT_OPS	44

static int sys_bpf(int cmd, union bpf_attr *attr)
{
	return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

/* ---------------- minimal BTF parser ---------------- */

struct btf_blob {
	const char *base;
	size_t len;
	const char *types;
	uint32_t type_len;
	const char *strs;
};

static void *read_file(const char *path, size_t *out_len)
{
	int fd = open(path, O_RDONLY);
	struct stat st;
	void *buf;
	size_t off = 0;

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) < 0 || st.st_size <= 0) {
		close(fd);
		return NULL;
	}
	buf = malloc(st.st_size);
	if (!buf) {
		close(fd);
		return NULL;
	}
	while (off < (size_t)st.st_size) {
		ssize_t r = read(fd, (char *)buf + off, st.st_size - off);

		if (r <= 0) {
			free(buf);
			close(fd);
			return NULL;
		}
		off += r;
	}
	close(fd);
	*out_len = st.st_size;
	return buf;
}

static uint32_t tk(const struct btf_type *t) { return (t->info >> 24) & 0x1f; }
static uint32_t tv(const struct btf_type *t) { return t->info & 0xffff; }

static size_t btf_type_bytes(const struct btf_type *t)
{
	uint32_t kind = tk(t), vlen = tv(t);

	switch (kind) {
	case BTF_KIND_INT:		return sizeof(*t) + 4;
	case BTF_KIND_ARRAY:		return sizeof(*t) + sizeof(struct btf_array);
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:		return sizeof(*t) + vlen * sizeof(struct btf_member);
	case BTF_KIND_ENUM:		return sizeof(*t) + vlen * sizeof(struct btf_enum);
	case BTF_KIND_FUNC_PROTO:	return sizeof(*t) + vlen * sizeof(struct btf_param);
	case BTF_KIND_VAR:		return sizeof(*t) + sizeof(struct btf_var);
	case BTF_KIND_DATASEC:		return sizeof(*t) + vlen * sizeof(struct btf_var_secinfo);
	case BTF_KIND_DECL_TAG:		return sizeof(*t) + 4;
	case BTF_KIND_ENUM64:		return sizeof(*t) + vlen * 12;
	default:			return sizeof(*t);
	}
}

static int btf_init(struct btf_blob *b, const char *path)
{
	const struct btf_header *h;

	memset(b, 0, sizeof(*b));
	b->base = read_file(path, &b->len);
	if (!b->base)
		return -1;
	h = (const struct btf_header *)b->base;
	if (h->magic != 0xeb9f || h->hdr_len + h->type_len > b->len)
		return -1;
	b->types = b->base + h->hdr_len + h->type_off;
	b->type_len = h->type_len;
	b->strs = b->base + h->hdr_len + h->str_off;
	return 0;
}

static const struct btf_type *btf_find_struct(struct btf_blob *b,
					      const char *name, uint32_t *out_id)
{
	const char *p = b->types, *end = b->types + b->type_len;
	uint32_t id = 1;

	while (p + sizeof(struct btf_type) <= end) {
		const struct btf_type *t = (const struct btf_type *)p;

		if (tk(t) == BTF_KIND_STRUCT && !strcmp(b->strs + t->name_off, name)) {
			if (out_id)
				*out_id = id;
			return t;
		}
		p += btf_type_bytes(t);
		id++;
	}
	return NULL;
}

static int btf_member_off(struct btf_blob *b, const struct btf_type *t,
			  const char *name, uint32_t *type_id)
{
	const struct btf_member *m = (const struct btf_member *)(t + 1);
	uint32_t i;

	for (i = 0; i < tv(t); i++) {
		if (!strcmp(b->strs + m[i].name_off, name)) {
			if (type_id)
				*type_id = m[i].type;
			return m[i].offset / 8;
		}
	}
	return -1;
}

/* ---------------- bpf helpers ---------------- */

static int load_loop_prog(uint32_t attach_btf_id)
{
	struct bpf_insn insns[2];
	static char logbuf[1 << 16];
	union bpf_attr a;

	memset(insns, 0, sizeof(insns));
	insns[0].code = 0xb7;	/* BPF_ALU64 | BPF_MOV | BPF_K */
	insns[0].dst_reg = 0;
	insns[0].imm = 0;
	insns[1].code = 0x95;	/* BPF_EXIT */
	memset(logbuf, 0, sizeof(logbuf));

	memset(&a, 0, sizeof(a));
	a.prog_type = BPF_PROG_TYPE_STRUCT_OPS;
	a.insn_cnt = 2;
	a.insns = (uint64_t)(unsigned long)insns;
	a.license = (uint64_t)(unsigned long)"GPL";
	a.attach_btf_id = attach_btf_id;
	a.expected_attach_type = 0;	/* member index of loop_step */
	a.log_level = 1;
	a.log_buf = (uint64_t)(unsigned long)logbuf;
	a.log_size = sizeof(logbuf);
	return sys_bpf(BPF_PROG_LOAD, &a);
}

/*
 * The kernel requires a non-kernel BTF fd when btf_vmlinux_value_type_id is
 * used (map_create -> btf_get_by_fd(attr->btf_fd)).  Any loaded BTF works; it
 * is not used to resolve the struct_ops value type.
 */
static int load_dummy_btf(void)
{
	struct {
		struct btf_header hdr;
		struct { uint32_t name_off, info, size, int_data; } int_type;
		char strs[5];
	} __attribute__((packed)) blob;
	static char logbuf[4096];
	union bpf_attr a;

	memset(&blob, 0, sizeof(blob));
	blob.hdr.magic = 0xeb9f;
	blob.hdr.version = 1;
	blob.hdr.hdr_len = sizeof(struct btf_header);
	blob.hdr.type_off = 0;
	blob.hdr.type_len = sizeof(blob.int_type);
	blob.hdr.str_off = sizeof(blob.int_type);
	blob.hdr.str_len = sizeof(blob.strs);
	blob.int_type.name_off = 1;			/* "int" */
	blob.int_type.info = (1u << 24);		/* BTF_KIND_INT, vlen 0 */
	blob.int_type.size = 4;
	blob.int_type.int_data = (1u << 24) | 32;	/* signed, 32 bits */
	memcpy(blob.strs, "\0int", 4);

	memset(&a, 0, sizeof(a));
	a.btf = (uint64_t)(unsigned long)&blob;
	a.btf_size = sizeof(blob);
	a.btf_log_buf = (uint64_t)(unsigned long)logbuf;
	a.btf_log_size = sizeof(logbuf);
	a.btf_log_level = 1;
	return sys_bpf(BPF_BTF_LOAD, &a);
}

static int create_struct_ops_map(uint32_t value_type_id, uint32_t value_size,
				 int btf_fd)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	a.map_type = BPF_MAP_TYPE_STRUCT_OPS;
	a.key_size = 4;
	a.value_size = value_size;
	a.max_entries = 1;
	a.map_flags = T_BPF_F_LINK;
	a.btf_fd = btf_fd;
	a.btf_vmlinux_value_type_id = value_type_id;
	return sys_bpf(BPF_MAP_CREATE, &a);
}

static int update_struct_ops_map(int map_fd, int prog_fd, uint32_t ring_fd,
				 uint32_t value_size, int data_off,
				 int ring_fd_off)
{
	uint8_t *val = calloc(1, value_size);
	union bpf_attr a;
	uint32_t key = 0;
	int ret;

	if (!val)
		return -1;
	*(uint64_t *)(val + data_off) = (uint64_t)(uint32_t)prog_fd;
	*(uint32_t *)(val + data_off + ring_fd_off) = ring_fd;

	memset(&a, 0, sizeof(a));
	a.map_fd = map_fd;
	a.key = (uint64_t)(unsigned long)&key;
	a.value = (uint64_t)(unsigned long)val;
	a.flags = BPF_ANY;
	ret = sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
	free(val);
	return ret;
}

static int create_struct_ops_link(int map_fd)
{
	union bpf_attr a;

	memset(&a, 0, sizeof(a));
	/* map_fd shares a union with prog_fd, but only in 6.4+ headers */
	a.link_create.prog_fd = map_fd;
	a.link_create.attach_type = T_BPF_STRUCT_OPS;
	return sys_bpf(BPF_LINK_CREATE, &a);
}

static int retry_link(int map_fd, int ms)
{
	int i;

	for (i = 0; i < ms; i++) {
		int fd = create_struct_ops_link(map_fd);

		if (fd >= 0)
			return fd;
		if (errno != EBUSY && errno != EBADF)
			return fd;
		usleep(1000);
	}
	return create_struct_ops_link(map_fd);
}

/* create a DEFER_TASKRUN ring and move it onto fd number @want */
static int ring_at_fd(struct io_uring *ring, int want)
{
	struct io_uring_params p = { };
	int ret;

	p.flags = IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_SINGLE_ISSUER;
	ret = io_uring_queue_init_params(8, ring, &p);
	if (ret < 0)
		return ret;
	if (ring->ring_fd != want) {
		if (dup2(ring->ring_fd, want) != want)
			return -errno;
	}
	return 0;
}

int main(int argc, char *argv[])
{
	struct btf_blob btf;
	uint32_t id_ops = 0, id_value = 0, value_size, data_type = 0;
	const struct btf_type *t_ops, *t_value;
	int data_off, loop_off, ring_off;
	int btf_fd, prog1, prog2, map1, map2;
	int nfd, l1, l2, m2_busy, m2_after, busy_ok, ret;
	struct io_uring ringa, ringb;

	if (argc > 1)
		return T_EXIT_SKIP;

	/* struct_ops load + map create need privilege */
	if (geteuid() != 0)
		return T_EXIT_SKIP;

	if (btf_init(&btf, "/sys/kernel/btf/vmlinux"))
		return T_EXIT_SKIP;

	t_ops = btf_find_struct(&btf, "io_uring_bpf_ops", &id_ops);
	t_value = btf_find_struct(&btf, "bpf_struct_ops_io_uring_bpf_ops", &id_value);
	if (!t_ops || !t_value)
		return T_EXIT_SKIP;	/* CONFIG_IO_URING_BPF_OPS not built */

	value_size = t_value->size;
	data_off = btf_member_off(&btf, t_value, "data", &data_type);
	loop_off = btf_member_off(&btf, t_ops, "loop_step", NULL);
	ring_off = btf_member_off(&btf, t_ops, "ring_fd", NULL);
	if (data_off < 0 || loop_off < 0 || ring_off < 0 || data_type != id_ops) {
		fprintf(stderr, "unexpected BTF layout\n");
		return T_EXIT_SKIP;
	}

	btf_fd = load_dummy_btf();
	if (btf_fd < 0)
		return T_EXIT_SKIP;	/* no CAP_BPF */

	prog1 = load_loop_prog(id_ops);
	prog2 = load_loop_prog(id_ops);
	if (prog1 < 0 || prog2 < 0)
		return T_EXIT_SKIP;

	map1 = create_struct_ops_map(id_value, value_size, btf_fd);
	map2 = create_struct_ops_map(id_value, value_size, btf_fd);
	if (map1 < 0 || map2 < 0)
		return T_EXIT_SKIP;

	/* an fd number we can reuse across two rings */
	nfd = 200;
	while (fcntl(nfd, F_GETFD) != -1)
		nfd++;

	/* ring A at fd nfd */
	ret = ring_at_fd(&ringa, nfd);
	if (ret < 0) {
		fprintf(stderr, "ring A setup: %s\n", strerror(-ret));
		return T_EXIT_SKIP;
	}

	if (update_struct_ops_map(map1, prog1, nfd, value_size, data_off, ring_off) ||
	    update_struct_ops_map(map2, prog2, nfd, value_size, data_off, ring_off)) {
		fprintf(stderr, "map update failed\n");
		return T_EXIT_FAIL;
	}

	l1 = create_struct_ops_link(map1);
	if (l1 < 0) {
		/* feature compiled but registration unsupported on this ring */
		if (errno == EOPNOTSUPP)
			return T_EXIT_SKIP;
		fprintf(stderr, "link L1 failed: %s\n", strerror(errno));
		return T_EXIT_FAIL;
	}

	/* a second ring cannot be installed while map2's ring_fd is busy */
	errno = 0;
	m2_busy = create_struct_ops_link(map2);
	if (m2_busy >= 0)
		close(m2_busy);

	/* destroy ring A; its ctx is freed asynchronously */
	io_uring_queue_exit(&ringa);
	close(nfd);
	usleep(50000);

	/* ring B takes the same fd number */
	ret = ring_at_fd(&ringb, nfd);
	if (ret < 0) {
		fprintf(stderr, "ring B setup: %s\n", strerror(-ret));
		return T_EXIT_SKIP;
	}

	/* retry until ring A's io_unregister_bpf_ops() cleared ops->priv */
	l2 = retry_link(map1, 5000);
	if (l2 < 0) {
		fprintf(stderr, "link L2 on ring B failed: %s\n", strerror(errno));
		return T_EXIT_FAIL;
	}

	errno = 0;
	m2_busy = create_struct_ops_link(map2);
	busy_ok = (m2_busy < 0 && errno == EBUSY);
	if (m2_busy >= 0)
		close(m2_busy);

	/* the bug: L1 does not own ring B, but buggy .unreg ignores @link */
	close(l1);

	m2_after = retry_link(map2, 3000);

	ret = T_EXIT_PASS;
	if (!busy_ok) {
		/* could not establish the precondition -> inconclusive */
		fprintf(stderr, "precondition failed (ring B not busy as expected)\n");
		ret = T_EXIT_SKIP;
	} else if (m2_after >= 0) {
		fprintf(stderr,
			"FAIL: closing stale link L1 ejected ring B's registration "
			"(link_create succeeded after close)\n");
		ret = T_EXIT_FAIL;
	}

	if (m2_after >= 0)
		close(m2_after);
	close(l2);
	io_uring_queue_exit(&ringb);
	close(nfd);
	close(map1);
	close(map2);
	close(prog1);
	close(prog2);
	close(btf_fd);
	return ret;
}
