root ?= ..

prefix ?= /usr
datadir ?= $(prefix)/share

CLANG ?= clang
BPFTOOL ?= $(or $(shell command -v bpftool 2>/dev/null), \
		$(shell command -v /usr/sbin/bpftool 2>/dev/null), \
		bpfool)
BPF_PROGS_DIR = $(root)/test/bpf-progs
BPF_OUTPUT = output/bpf

INSTALL=install

ifneq ($(MAKECMDGOALS),clean)
include ../config-host.mak
endif

CPPFLAGS ?=

override CPPFLAGS += \
	-D_GNU_SOURCE \
	-D__SANE_USERSPACE_TYPES__ \
	-I../src/include/ \
	-I$(root)/src/include/ \
	-include ../config-host.h \
	-D_LARGEFILE_SOURCE -D_FILE_OFFSET_BITS=64

VPATH = $(root)/test

CFLAGS ?= -g -O3 -Wall -Wextra
XCFLAGS = -Wno-unused-parameter -Wno-sign-compare

ifdef CONFIG_HAVE_STRINGOP_OVERFLOW
	XCFLAGS += -Wstringop-overflow=0
endif

ifdef CONFIG_HAVE_ARRAY_BOUNDS
	XCFLAGS += -Warray-bounds=0
endif

ifeq ($(CONFIG_USE_SANITIZER),y)
	XCFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer -fno-optimize-sibling-calls
endif

ifeq ($(CONFIG_USE_TSAN),y)
	XCFLAGS += -fsanitize=thread -fno-omit-frame-pointer -fno-optimize-sibling-calls
endif

CXXFLAGS ?= $(CFLAGS)
override CFLAGS += $(XCFLAGS) -DLIBURING_BUILD_TEST
override CXXFLAGS += $(XCFLAGS) -std=c++11 -DLIBURING_BUILD_TEST

LDFLAGS ?=
override LDFLAGS += -L../src/ -luring -lpthread

# Please keep this list sorted alphabetically.
test_srcs := \
	232c93d07b74.c \
	35fa71a030ca.c \
	500f9fbadef8.c \
	7ad0e4b2f83c.c \
	8a9973408177.c \
	917257daa0fe.c \
	a0908ae19763.c \
	a4c0b3decb33.c \
	accept.c \
	accept-cancel-wake.c \
	accept-link.c \
	accept-mshot-stress.c \
	accept-non-empty.c \
	accept-reuse.c \
	accept-test.c \
	across-fork.c \
	b19062a56726.c \
	b5837bd5311d.c \
	bind-listen.c \
	bounds-safety.c \
	bounds-safety-annotated.c \
	bpf-ops-link.c \
	buf-ring.c \
	buf-ring-nommap.c \
	buf-ring-mshot.c \
	buf-ring-put.c \
	buf-ring-stress.c \
	buf-ring-upgrade.c \
	buf-select-iov-sanitize.c \
	cancel-fd-userdata.c \
	cancel-race.c \
	cbpf_filter.c \
	ce593a6c480a.c \
	close-opath.c \
	conn-unreach.c \
	connect.c \
	connect-backlog.c \
	connect-rep.c \
	copy-file-range.c \
	coredump.c \
	cmd-discard.c \
	cmd-zone-reset-all.c \
	cq-full.c \
	cq-overflow.c \
	cq-peek-batch.c \
	cq-peek-batch-mixed.c \
	cq-ready.c \
	cq-size.c \
	d4ae271dfaae.c \
	d77a67ed5f27.c \
	defer.c \
	defer-taskrun.c \
	defer-tw-timeout.c \
	double-poll-crash.c \
	drop-submit.c \
	eeed8b54e0df.c \
	empty-eownerdead.c \
	eploop.c \
	epwait.c \
	eventfd.c \
	eventfd-disable.c \
	eventfd-reg.c \
	eventfd-ring.c \
	evfd-short-read.c \
	evloop.c \
	exec-target.c \
	exit-no-cleanup.c \
	fadvise.c \
	fallocate.c \
	fc2a85cb02ef.c \
	fd-install.c \
	fd-pass.c \
	fdinfo.c \
	fdinfo-sqpoll.c \
	fifo-nonblock-read.c \
	fifo-futex-poll.c \
	file-exit-unreg.c \
	file-alloc-range-hint.c \
	file-register.c \
	files-exit-hang-poll.c \
	files-exit-hang-timeout.c \
	file-update.c \
	file-verify.c \
	fixed-buf-iter.c \
	fixed-buf-merge.c \
	fixed-hugepage.c \
	fixed-link.c \
	fixed-reuse.c \
	fixed-seg.c \
	fpos.c \
	fsnotify.c \
	fsync.c \
	futex.c \
	futex-kill.c \
	hardlink.c \
	ignore-single-mmap.c \
	init-mem.c \
	io-cancel.c \
	iopoll.c \
	iopoll-leak.c \
	iopoll-overflow.c \
	iopoll-sync.c \
	io_uring_enter.c \
	io_uring_passthrough.c \
	io_uring_register.c \
	io_uring_setup.c \
	io-wq-exit.c \
	io-wq-unused-exit.c \
	iowait.c \
	kallsyms.c \
	large-resize.c \
	lfs-openat.c \
	lfs-openat-write.c \
	link.c \
	link_drain.c \
	link-timeout.c \
	linked-defer-close.c \
	madvise.c \
	min-timeout.c \
	min-timeout-wait.c \
	mkdir.c \
	mock_file.c \
	msg-ring.c \
	msg-ring-fd.c \
	msg-ring-flags.c \
	msg-ring-overflow.c \
	mshot-shutdown-race.c \
	multicqes_drain.c \
	napi-test.c \
	no-mmap-inval.c \
	nop-all-sizes.c \
	nop.c \
	nop-fixed-file-leak.c \
	nop-flags.c \
	nop32.c \
	nop32-overflow.c \
	ooo-file-unreg.c \
	openat2.c \
	open-close.c \
	open-direct-link.c \
	open-direct-pick.c \
	personality.c \
	pipe.c \
	pipe-bug.c \
	pipe-direct-fixed.c \
	pipe-eof.c \
	pipe-reuse.c \
	poll.c \
	poll-cancel.c \
	poll-cancel-all.c \
	poll-cancel-ton.c \
	poll-link.c \
	poll-many.c \
	poll-mshot-overflow.c \
	poll-mshot-update.c \
	poll-mshot-wake.c \
	poll-race.c \
	poll-race-mshot.c \
	poll-ring.c \
	poll-update-trigger.c \
	poll-v-poll.c \
	pollfree.c \
	probe.c \
	queue-mmap.c \
	read-before-exit.c \
	read-inc-buf-more.c \
	read-inc-file.c \
	read-mshot.c \
	read-mshot-empty.c \
	read-mshot-fuse.c \
	read-mshot-stdin.c \
	read-write.c \
	recv-bundle-buf-len.c \
	recv-bundle-short-ooo.c \
	recv-inc-align.c \
	recv-inc-ooo.c \
	recv-msgall.c \
	recv-msgall-seqpacket.c \
	recv-msgall-stream.c \
	recv-mshot-drain.c \
	recv-mshot-fair.c \
	recv-mshot-limit.c \
	recv-multishot.c \
	recvmsg-inc-tail.c \
	reg-fd-only.c \
	reg-hint.c \
	reg-reg-ring.c \
	reg-wait-reg.c \
	reg-wait.c \
	regbuf-clone.c \
	regbuf-merge.c \
	register-restrictions.c \
	rename.c \
	resize-mmap-fail.c \
	resize-rings.c \
	ringbuf-loop.c \
	ringbuf-read.c \
	ringbuf-status.c \
	ring-dontfork-mem.c \
	ring-leak2.c \
	ring-leak.c \
	ring-query.c \
	rsrc_tags.c \
	rw_merge_test.c \
	sanitize-null.c \
	sanitize-sqe-ignored.c \
	sanitize-stale-ptrs.c \
	self.c \
	recvsend_bundle.c \
	recvsend_bundle-inc.c \
	send_recv.c \
	send_recvmsg.c \
	send-zerocopy.c \
	sendmsg_iov_clean.c \
	sendzc-bug.c \
	shared-wq.c \
	short-read.c \
	shutdown.c \
	sigfd-deadlock.c \
	single-issuer.c \
	skip-cqe.c \
	socket.c \
	socket-io-cmd.c \
	socket-getsetsock-cmd.c \
	socket-nb.c \
	socket-rw.c \
	socket-rw-eagain.c \
	socket-rw-offset.c \
	splice.c \
	sq-full.c \
	sqpoll-disable-exit.c \
	sqpoll-exec.c \
	sq-poll-dup.c \
	sqpoll-exit-hang.c \
	sq-poll-kthread.c \
	sqpoll-sanitize.c \
	sq-poll-share.c \
	sqpoll-sleep.c \
	sq-space_left.c \
	sqe-mixed-boundary.c \
	sqe-mixed-nop.c \
	sqe-mixed-bad-wrap.c \
	sqe-mixed-sanitize.c \
	sqe-mixed-uring_cmd.c \
	sqwait.c \
	stdout.c \
	submit-and-wait.c \
	submit-link-fail.c \
	submit-reuse.c \
	symlink.c \
	sync-cancel.c \
	task-restrict.c \
	task-restrict-exec.c \
	teardowns.c \
	thread-exit.c \
	timens-abs-timer.c \
	timerfd-short-read.c \
	timeout.c \
	timeout-new.c \
	timestamp.c \
	timestamp-bug.c \
	truncate.c \
	tty-write-dpoll.c \
	unlink.c \
	uring_cmd_ublk.c \
	vec-regbuf.c \
	version.c \
	waitid.c \
	waitid-mshot.c \
	wait-timeout.c \
	wakeup-hang.c \
	wq-aff.c \
	xattr.c \
	zcrx.c \
	# EOL

# Please keep this list sorted alphabetically.
asan_test_srcs := \
	xfail_futex_epoll_out_of_scope.c \
	xfail_prep_link_timeout_out_of_scope.c \
	xfail_readv_iovecs_out_of_scope.c \
	xfail_register_buffers_out_of_scope.c \
	xfail_rw_buffers_out_of_scope.c \
	xfail_sendmsg_msghdr_out_of_scope.c \
	xfail_submit_wait_out_of_scope.c \
	xfail_timeout_timespec_out_of_scope.c \
	xfail_waitid_sqe_extents_out_of_scope.c \
	# EOL

all_targets :=
include $(root)/Makefile.quiet

ifeq ($(CONFIG_NOLIBC),y)
	test_srcs += nolibc.c
endif

ifdef CONFIG_HAVE_STATX
	test_srcs += statx.c
else ifdef CONFIG_HAVE_GLIBC_STATX
	test_srcs += statx.c
endif
all_targets += statx.t

ifdef CONFIG_HAVE_CXX
	test_srcs += sq-full-cpp.cc
endif
all_targets += sq-full-cpp.t

bpf_test_srcs := bpf_nops.c bpf_cp.c bpf_loop_timeout.c
bpf_progs := $(patsubst bpf_%.c, %.bpf.c, $(bpf_test_srcs))
bpf_test_targets :=

ifeq ($(bpf_toolchain),y)
	bpf_test_targets := $(patsubst %.c,%.tt,$(bpf_test_srcs))
endif

test_targets := $(patsubst %.c,%,$(test_srcs))
test_targets := $(patsubst %.cc,%,$(test_targets))
run_test_targets := $(patsubst %,%.run_test,$(test_targets))
test_targets := $(patsubst %,%.t,$(test_targets))
test_targets += $(bpf_test_targets)
all_targets += $(test_targets)
helpers = helpers.o

ifeq ($(CONFIG_USE_SANITIZER),y)
	asan_test_targets := $(patsubst %.c,%,$(asan_test_srcs))
	asan_test_targets := $(patsubst %.cc,%,$(asan_test_targets))
	asan_run_test_targets := $(patsubst %,%.run_test,$(asan_test_targets))
	asan_test_targets := $(patsubst %,%.t,$(asan_test_targets))
	all_targets += $(asan_test_targets)
endif

all: $(test_targets) $(asan_test_targets)

helpers.o: helpers.c
	$(QUIET_CC)$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ -c $<

LIBURING := $(shell if [ -e ../src/liburing.a ]; then echo ../src/liburing.a; fi)

%.t: %.c $(helpers) helpers.h $(LIBURING)
	$(QUIET_CC)$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(helpers) $(LDFLAGS)

#
# The bounds-safety tests are built with -fbounds-safety, if the compiler has
# it. Otherwise they are built as usual, and skip themselves when run. Only
# the test itself gets the flag, not helpers.o.
#
ifdef CONFIG_HAVE_BOUNDS_SAFETY
bounds_safety_tests := bounds-safety.t bounds-safety-annotated.t
$(bounds_safety_tests): %.t: %.c $(helpers) helpers.h $(LIBURING)
	$(QUIET_CC)$(CC) $(CPPFLAGS) $(CFLAGS) -fbounds-safety -o $@ $< $(helpers) $(LDFLAGS)
endif

bpf_%.tt: bpf_%.c $(helpers) helpers.h $(LIBURING) $(BPF_OUTPUT)/%.bpf.o $(BPF_OUTPUT)/%.skel.h
	$(QUIET_CC)$(CC) $(CPPFLAGS) $(CFLAGS) -I$(BPF_OUTPUT) -o $@ $< $(helpers) $(LDFLAGS) -lbpf

#
# Clang++ is not happy with -Wmissing-prototypes:
#
#   cc1plus: warning: command-line option '-Wmissing-prototypes' \
#   is valid for C/ObjC but not for C++
#
%.t: %.cc $(helpers) helpers.h $(LIBURING)
	$(QUIET_CXX)$(CXX) \
	$(patsubst -Wmissing-prototypes,,$(CPPFLAGS)) \
	$(patsubst -Wmissing-prototypes,,$(CXXFLAGS)) \
	-o $@ $< $(helpers) $(LDFLAGS)

CLANG_BPF_SYS_INCLUDES ?= $(shell $(CLANG) -v -E - </dev/null 2>&1 \
	| sed -n '/<...> search starts here:/,/End of search list./{ s| \(/.*\)|-idirafter \1|p }')

# Build BPF code
$(BPF_OUTPUT)/%.bpf.o: $(BPF_PROGS_DIR)/%.bpf.c $(wildcard %.h)
	mkdir -p ${BPF_OUTPUT}
	$(QUIET_CC)$(CLANG) -g -O2 -target bpf \
		     -I../src/include/ \
		     -I$(BPF_OUTPUT) $(CLANG_BPF_SYS_INCLUDES) \
		     -Wno-missing-declarations \
		     -c $(filter %.c,$^) -o $(patsubst %.bpf.o,%.tmp.bpf.o,$@) -mcpu=v4
	$(BPFTOOL) gen object $@ $(patsubst %.bpf.o,%.tmp.bpf.o,$@)

$(BPF_OUTPUT)/%.skel.h: $(BPF_OUTPUT)/%.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

install: $(test_targets) $(root)/test/runtests.sh $(root)/test/runtests-loop.sh
	$(INSTALL) -D -d -m 755 $(datadir)/liburing-test/
	$(INSTALL) -D -m 755 $(test_targets) $(datadir)/liburing-test/
	$(INSTALL) -D -m 755 $(root)/test/runtests.sh  $(datadir)/liburing-test/
	$(INSTALL) -D -m 755 $(root)/test/runtests-loop.sh  $(datadir)/liburing-test/

uninstall:
	@rm -rf $(datadir)/liburing-test/

clean:
	@rm -rf $(all_targets) helpers.o output/*
	@rm -rf output/

runtests: all
	@$(root)/test/runtests.sh $(test_targets) $(asan_test_targets)

runtests-loop: all
	@$(root)/test/runtests-loop.sh $(test_targets) $(asan_test_targets)

%.run_test: %.t
	@$(root)/test/runtests-quiet.sh $<

runtests-parallel: $(run_test_targets)
	@echo "All tests passed"

.PHONY: all install clean runtests runtests-loop runtests-parallel
