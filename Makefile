THREADSAFE ?= 0
PREFIX ?= /usr/local
LIBDIR ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include

CC ?= cc
AR ?= ar
INSTALL ?= install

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

SRC := src/errcode.c src/alloc.c src/log.c src/checksum.c src/packet.c src/packet_v2.c src/packet_v3.c src/lsa.c src/lsa_v2.c src/lsa_v3.c src/auth.c src/event.c src/queue.c src/lsdb.c src/spf_stub.c src/engine.c src/interface.c src/neighbor.c src/out_handler.c src/io_adapter_posix.c src/timer_adapter_posix.c
OBJ := $(SRC:src/%.c=$(OBJ_DIR)/%.o)
TEST_OBJ := $(SRC:src/%.c=$(TEST_OBJ_DIR)/%.o)
DEP := $(OBJ:.o=.d)
TEST_DEP := $(TEST_OBJ:.o=.d)

TEST_SUPPORT := tests/test_main.c tests/fixtures/alloc_tracker.c
TEST_SRC := tests/test_headers.c tests/test_alloc_log.c tests/test_checksum.c tests/test_packet_v2.c tests/test_packet_v3.c tests/test_lsa_v2.c tests/test_lsa_v3.c tests/test_auth.c tests/test_event_queue.c tests/test_lsdb.c tests/test_spf_stub.c tests/test_engine_hello.c tests/test_neighbor_fsm.c tests/test_engine_sync.c tests/test_timers.c tests/test_out_handler.c
TEST_HDR := tests/test_main.h tests/fixtures/alloc_tracker.h tests/fixtures/ospf_packets.h
TEST_BIN := $(TEST_SRC:tests/%.c=$(TEST_DIR)/%)

EXAMPLE_SRCS := $(wildcard examples/*.c)
EXAMPLE_OBJS := $(EXAMPLE_SRCS:%.c=$(BUILD_DIR)/%.o)
EXAMPLE_BINS := $(EXAMPLE_SRCS:examples/%.c=$(BUILD_DIR)/examples/%)
EXAMPLE_DEP := $(EXAMPLE_OBJS:.o=.d)
INTEGRATION_SCRIPTS := $(wildcard tests/integration/*.sh)

.SECONDARY: $(EXAMPLE_OBJS)

CPPFLAGS := -Iinclude -Isrc
TEST_CPPFLAGS = $(CPPFLAGS) -DLIBOSPF_ENABLE_TEST_API
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -Werror -fPIC -fvisibility=hidden -MMD -MP
LDFLAGS_SHARED := -shared

ifeq ($(THREADSAFE),1)
CPPFLAGS += -DOSPF_THREADSAFE
CFLAGS += -pthread
LDFLAGS_SHARED += -pthread
endif

.PHONY: all test headers examples integration symbol-check verify release-check install clean FORCE

all: $(STATIC_LIB) $(SHARED_LIB) $(ALIAS_STATIC_LIB) $(ALIAS_SHARED_LIB)

$(OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(TEST_OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(TEST_CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/examples/%.o: examples/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(STATIC_LIB): $(OBJ)
	$(AR) rcs $@ $^

$(TEST_STATIC_LIB): $(TEST_OBJ)
	$(AR) rcs $@ $^

$(SHARED_LIB): $(OBJ)
	$(CC) $(LDFLAGS_SHARED) -o $@ $^

$(ALIAS_STATIC_LIB): $(STATIC_LIB) FORCE
	@mkdir -p $(BUILD_ROOT)
	cp $< $@

$(ALIAS_SHARED_LIB): $(SHARED_LIB) FORCE
	@mkdir -p $(BUILD_ROOT)
	cp $< $@

$(TEST_DIR)/%: tests/%.c $(TEST_SUPPORT) $(TEST_HDR) $(TEST_STATIC_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(TEST_CPPFLAGS) $(CFLAGS) $< $(TEST_SUPPORT) $(TEST_STATIC_LIB) -o $@

$(BUILD_DIR)/examples/%: $(BUILD_DIR)/examples/%.o $(STATIC_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(STATIC_LIB) $(LDFLAGS_EXTRA) -o $@

test: $(TEST_BIN)
	@for test in $(TEST_BIN); do $$test || exit 1; done

headers:
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/types.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/alloc.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/log.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/packet.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/lsa.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/auth.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/event.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/lsdb.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/spf.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/engine.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/out_handler.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/io_adapter.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/timer_adapter.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/libospf.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only src/internal.h

examples: $(EXAMPLE_BINS)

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

symbol-check: $(STATIC_LIB) $(SHARED_LIB)
	@nm -g --defined-only $(STATIC_LIB) | awk '$$3 ~ /^(libospf_engine_test_neighbor_advance|ospf_neighbor_test_advance)$$/ { print "test-only symbol in static library: " $$3; bad=1 } END { exit bad }'
	@nm -D --defined-only $(SHARED_LIB) | awk '$$2 ~ /^[TDB]$$/ && $$3 !~ /^libospf_/ { print "unexpected exported symbol: " $$3; bad=1 } END { exit bad }'
	@nm -D --defined-only $(SHARED_LIB) | awk '$$3 == "libospf_strerror" { found=1 } END { exit found ? 0 : 1 }'

verify: headers test symbol-check examples

release-check: verify

install: all
	$(INSTALL) -d $(DESTDIR)$(INCLUDEDIR)/libospf $(DESTDIR)$(LIBDIR)
	$(INSTALL) -m 0644 include/libospf/*.h $(DESTDIR)$(INCLUDEDIR)/libospf/
	$(INSTALL) -m 0644 $(STATIC_LIB) $(DESTDIR)$(LIBDIR)/
	$(INSTALL) -m 0755 $(SHARED_LIB) $(DESTDIR)$(LIBDIR)/

clean:
	rm -rf $(BUILD_ROOT)

-include $(DEP) $(TEST_DEP) $(EXAMPLE_DEP)
