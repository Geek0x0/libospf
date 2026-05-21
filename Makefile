THREADSAFE ?= 0
PREFIX ?= /usr/local
LIBDIR ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include

CC ?= cc
AR ?= ar
INSTALL ?= install
READELF ?= readelf
BUILD ?= release

BUILD_ROOT := build
BUILD_DIR := $(BUILD_ROOT)/threadsafe-$(THREADSAFE)
OBJ_DIR := $(BUILD_DIR)/obj
TEST_OBJ_DIR := $(BUILD_DIR)/test-obj
TEST_DIR := $(BUILD_DIR)/tests

LIB_NAME := libospf
STATIC_LIB := $(BUILD_DIR)/$(LIB_NAME).a
TEST_STATIC_LIB := $(BUILD_DIR)/$(LIB_NAME)-test.a
SHARED_LIB := $(BUILD_DIR)/$(LIB_NAME).so
ALIAS_STATIC_LIB := $(BUILD_ROOT)/$(LIB_NAME).a
ALIAS_SHARED_LIB := $(BUILD_ROOT)/$(LIB_NAME).so

SRC := src/errcode.c src/alloc.c src/log.c src/checksum.c src/packet.c src/packet_v2.c src/packet_v3.c src/lsa.c src/lsa_v2.c src/lsa_v3.c src/lsa_origin.c src/auth.c src/event.c src/queue.c src/lsdb.c src/spf_stub.c src/route_select.c src/spf_v2.c src/spf_v3.c src/flood.c src/opaque.c src/te.c src/area.c src/engine.c src/interface.c src/neighbor.c src/out_handler.c src/io_adapter_posix.c src/timer_adapter_posix.c
OBJ := $(SRC:src/%.c=$(OBJ_DIR)/%.o)
TEST_OBJ := $(SRC:src/%.c=$(TEST_OBJ_DIR)/%.o)
DEP := $(OBJ:.o=.d)
TEST_DEP := $(TEST_OBJ:.o=.d)

TEST_SUPPORT := tests/test_main.c tests/fixtures/alloc_tracker.c
TEST_SRC := tests/test_headers.c tests/test_alloc_log.c tests/test_checksum.c tests/test_packet_v2.c tests/test_packet_v3.c tests/test_lsa_v2.c tests/test_lsa_v3.c tests/test_lsa_origin.c tests/test_lsa_origin_v3.c tests/test_auth.c tests/test_event_queue.c tests/test_lsdb.c tests/test_spf_stub.c tests/test_spf_external.c tests/test_spf_ospfv3.c tests/test_nssa.c tests/test_flood.c tests/test_opaque.c tests/test_te.c tests/test_engine_hello.c tests/test_neighbor_fsm.c tests/test_engine_sync.c tests/test_timers.c tests/test_out_handler.c tests/test_area.c tests/test_virtual_link.c
TEST_REPLAY_SRC := tests/replay/test_replay.c
TEST_CORPUS_SRC := tests/corpus/ospfv2/p2p-full.c
TEST_HDR := tests/test_main.h tests/fixtures/alloc_tracker.h tests/fixtures/ospf_packets.h
TEST_BIN := $(TEST_SRC:tests/%.c=$(TEST_DIR)/%) $(TEST_DIR)/test_replay

BENCH_SRC := bench/bench_perf.c
BENCH_BIN := $(BUILD_DIR)/bench/bench_perf

EXAMPLE_SRCS := $(wildcard examples/*.c)
EXAMPLE_OBJS := $(EXAMPLE_SRCS:%.c=$(BUILD_DIR)/%.o)
EXAMPLE_BINS := $(EXAMPLE_SRCS:examples/%.c=$(BUILD_DIR)/examples/%)
EXAMPLE_DEP := $(EXAMPLE_OBJS:.o=.d)
INTEGRATION_SCRIPTS := $(wildcard tests/integration/*.sh)

.SECONDARY: $(EXAMPLE_OBJS)

CPPFLAGS := -Iinclude -Isrc
TEST_CPPFLAGS = $(CPPFLAGS) -DLIBOSPF_ENABLE_TEST_API
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -Werror -fPIC -fvisibility=hidden -MMD -MP
ifeq ($(BUILD),release)
CFLAGS += -O2 -DNDEBUG
else ifeq ($(BUILD),debug)
CFLAGS += -O0 -g3
else ifeq ($(BUILD),profile)
CFLAGS += -O2 -g -fno-omit-frame-pointer
else
$(error unsupported BUILD=$(BUILD); expected release, debug, or profile)
endif
CFLAGS_EXTRA ?=
LDFLAGS_SHARED := -shared
LDFLAGS_EXTRA ?=
SANITIZER_CFLAGS ?= -fsanitize=address,undefined -fno-omit-frame-pointer
SANITIZER_LDFLAGS ?= -fsanitize=address,undefined
FUZZ_CC ?= clang
FUZZ_CFLAGS ?= -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer
TEST_ONLY_SYMBOLS := libospf_engine_test_neighbor_advance \
	libospf_engine_test_install_lsa \
	libospf_engine_test_schedule_lsa_refresh \
	libospf_engine_test_static_branch_coverage \
	libospf_engine_lsdb_snapshot_filtered \
	ospf_area_test_static_branch_coverage \
	ospf_interface_test_static_branch_coverage \
	ospf_lsdb_test_static_branch_coverage \
	ospf_lsa_v3_test_static_branch_coverage \
	ospf_neighbor_test_static_branch_coverage \
	ospf_origin_test_static_branch_coverage \
	ospf_route_select_test_static_branch_coverage \
	ospf_spf_v2_test_static_branch_coverage \
	ospf_spf_v3_test_static_branch_coverage \
	libospf_timer_adapter_posix_test_sleep_chunk_ms \
	ospf_neighbor_test_advance

ifeq ($(THREADSAFE),1)
CPPFLAGS += -DOSPF_THREADSAFE
CFLAGS += -pthread
LDFLAGS_SHARED += -pthread
endif

.PHONY: all test bench headers examples integration fuzz-build symbol-check sanitizer-check verify release-check install clean FORCE

all: $(STATIC_LIB) $(SHARED_LIB) $(ALIAS_STATIC_LIB) $(ALIAS_SHARED_LIB)

$(OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -c $< -o $@

$(TEST_OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(TEST_CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -c $< -o $@

$(BUILD_DIR)/examples/%.o: examples/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -c $< -o $@

$(STATIC_LIB): $(OBJ)
	$(AR) rcs $@ $^

$(TEST_STATIC_LIB): $(TEST_OBJ)
	$(AR) rcs $@ $^

$(SHARED_LIB): $(OBJ)
	$(CC) $(LDFLAGS_SHARED) $(LDFLAGS_EXTRA) -o $@ $^

$(ALIAS_STATIC_LIB): $(STATIC_LIB) FORCE
	@mkdir -p $(BUILD_ROOT)
	cp $< $@

$(ALIAS_SHARED_LIB): $(SHARED_LIB) FORCE
	@mkdir -p $(BUILD_ROOT)
	cp $< $@

$(TEST_DIR)/%: tests/%.c $(TEST_SUPPORT) $(TEST_HDR) $(TEST_STATIC_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(TEST_CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) $< $(TEST_SUPPORT) $(TEST_STATIC_LIB) $(LDFLAGS_EXTRA) -o $@

$(TEST_DIR)/test_replay: $(TEST_REPLAY_SRC) $(TEST_CORPUS_SRC) $(TEST_SUPPORT) $(TEST_HDR) $(TEST_STATIC_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(TEST_CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) $(TEST_REPLAY_SRC) $(TEST_CORPUS_SRC) $(TEST_SUPPORT) $(TEST_STATIC_LIB) $(LDFLAGS_EXTRA) -o $@

$(BENCH_BIN): $(BENCH_SRC) $(STATIC_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) $(BENCH_SRC) $(STATIC_LIB) $(LDFLAGS_EXTRA) -o $@

$(BUILD_DIR)/examples/%: $(BUILD_DIR)/examples/%.o $(STATIC_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) $< $(STATIC_LIB) $(LDFLAGS_EXTRA) -o $@

test:
	$(MAKE) clean
	$(MAKE) $(TEST_BIN)
	@for test in $(TEST_BIN); do $$test || exit 1; done

bench: $(BENCH_BIN)
	$(BENCH_BIN)

headers:
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/types.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/alloc.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/log.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/packet.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/lsa.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/auth.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/event.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/lsdb.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/area.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/route.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/spf.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/opaque.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/te.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/engine.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/out_handler.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/io_adapter.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/timer_adapter.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only include/libospf/libospf.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(CFLAGS_EXTRA) -fsyntax-only src/internal.h

examples: $(EXAMPLE_BINS)

fuzz-build: $(STATIC_LIB)
	$(FUZZ_CC) $(CPPFLAGS) $(CFLAGS) $(FUZZ_CFLAGS) tests/fuzz/fuzz_packet.c $(STATIC_LIB) -o $(BUILD_DIR)/fuzz_packet
	$(FUZZ_CC) $(CPPFLAGS) $(CFLAGS) $(FUZZ_CFLAGS) tests/fuzz/fuzz_lsa.c $(STATIC_LIB) -o $(BUILD_DIR)/fuzz_lsa

integration:
	@for script in $(INTEGRATION_SCRIPTS); do \
		if $$script; then \
			:; \
		else \
			code=$$?; \
			if [ "$$code" -eq 77 ]; then \
				:; \
			else \
				exit "$$code"; \
			fi; \
		fi; \
	done

symbol-check: $(STATIC_LIB) $(TEST_STATIC_LIB) $(SHARED_LIB)
	@$(READELF) -Ws $(STATIC_LIB) | awk -v tests="$(TEST_ONLY_SYMBOLS)" 'BEGIN { split(tests, allowed); for (i in allowed) test_only[allowed[i]]=1 } $$4 ~ /^(FUNC|OBJECT|NOTYPE)$$/ && $$5 ~ /^(GLOBAL|WEAK)$$/ && $$7 != "UND" && $$7 != "ABS" { if ($$6 == "DEFAULT" && $$8 !~ /^libospf_/) { print "unexpected public static symbol: " $$8; bad=1 } if ($$8 in test_only) { print "test-only symbol in static library: " $$8; bad=1 } } END { exit bad }'
	@$(READELF) -Ws $(TEST_STATIC_LIB) | awk -v tests="$(TEST_ONLY_SYMBOLS)" 'BEGIN { split(tests, allowed); for (i in allowed) test_only[allowed[i]]=1 } $$4 ~ /^(FUNC|OBJECT|NOTYPE)$$/ && $$5 ~ /^(GLOBAL|WEAK)$$/ && $$7 != "UND" && $$7 != "ABS" { if ($$6 == "DEFAULT" && $$8 !~ /^libospf_/ && !($$8 in test_only)) { print "unexpected public test static symbol: " $$8; bad=1 } if ($$8 ~ /(^|_)test(_|$$)/ && !($$8 in test_only)) { print "test-only symbol missing from allowlist: " $$8; bad=1 } if ($$8 in test_only) seen[$$8]=1 } END { for (name in test_only) { if (!(name in seen)) { print "expected test-only symbol missing from test archive: " name; bad=1 } } exit bad }'
	@$(READELF) -Ws $(SHARED_LIB) | awk -v tests="$(TEST_ONLY_SYMBOLS)" 'BEGIN { split(tests, allowed); for (i in allowed) test_only[allowed[i]]=1 } $$4 ~ /^(FUNC|OBJECT|NOTYPE)$$/ && $$5 ~ /^(GLOBAL|WEAK)$$/ && $$6 == "DEFAULT" && $$7 != "UND" && $$7 != "ABS" { if ($$8 !~ /^libospf_/) { print "unexpected exported shared symbol: " $$8; bad=1 } if ($$8 in test_only) { print "test-only symbol in shared library: " $$8; bad=1 } } END { exit bad }'
	@$(READELF) -Ws $(SHARED_LIB) | awk '$$4 ~ /^(FUNC|OBJECT|NOTYPE)$$/ && $$5 ~ /^(GLOBAL|WEAK)$$/ && $$6 == "DEFAULT" && $$7 != "UND" && $$8 == "libospf_strerror" { found=1 } END { exit found ? 0 : 1 }'

sanitizer-check:
	@tmp=$$(mktemp $${TMPDIR:-/tmp}/libospf-sanitize.XXXXXX); \
	if printf 'int main(void){return 0;}\n' | $(CC) $(SANITIZER_CFLAGS) -x c - $(SANITIZER_LDFLAGS) -o "$$tmp" >/dev/null 2>&1; then \
		rm -f "$$tmp"; \
		$(MAKE) BUILD_ROOT=build/sanitize CFLAGS_EXTRA="$(SANITIZER_CFLAGS)" LDFLAGS_EXTRA="$(SANITIZER_LDFLAGS)" clean test examples symbol-check; \
	else \
		rm -f "$$tmp"; \
		echo "sanitizer-check: compiler does not support $(SANITIZER_CFLAGS); skipping"; \
	fi

verify: headers test symbol-check examples

release-check:
	$(MAKE) THREADSAFE=0 clean
	$(MAKE) THREADSAFE=0 verify
	$(MAKE) THREADSAFE=1 clean
	$(MAKE) THREADSAFE=1 verify
	$(MAKE) THREADSAFE=0 sanitizer-check

install: all
	$(INSTALL) -d $(DESTDIR)$(INCLUDEDIR)/libospf $(DESTDIR)$(LIBDIR)
	$(INSTALL) -m 0644 include/libospf/*.h $(DESTDIR)$(INCLUDEDIR)/libospf/
	$(INSTALL) -m 0644 $(STATIC_LIB) $(DESTDIR)$(LIBDIR)/
	$(INSTALL) -m 0755 $(SHARED_LIB) $(DESTDIR)$(LIBDIR)/

clean:
	rm -rf $(BUILD_ROOT)

-include $(DEP) $(TEST_DEP) $(EXAMPLE_DEP)
