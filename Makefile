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
TEST_DIR := $(BUILD_DIR)/tests

LIB_NAME := libospf
STATIC_LIB := $(BUILD_DIR)/$(LIB_NAME).a
SHARED_LIB := $(BUILD_DIR)/$(LIB_NAME).so
ALIAS_STATIC_LIB := $(BUILD_ROOT)/$(LIB_NAME).a
ALIAS_SHARED_LIB := $(BUILD_ROOT)/$(LIB_NAME).so

SRC := src/errcode.c
OBJ := $(SRC:src/%.c=$(OBJ_DIR)/%.o)
DEP := $(OBJ:.o=.d)

TEST_SRC := tests/test_main.c tests/test_headers.c
TEST_HDR := tests/test_main.h
TEST_BIN := $(TEST_DIR)/test_headers

CPPFLAGS := -Iinclude
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -Werror -fPIC -fvisibility=hidden -MMD -MP
LDFLAGS_SHARED := -shared

ifeq ($(THREADSAFE),1)
CPPFLAGS += -DOSPF_THREADSAFE
CFLAGS += -pthread
LDFLAGS_SHARED += -pthread
endif

.PHONY: all test headers examples symbol-check verify release-check install clean FORCE

all: $(STATIC_LIB) $(SHARED_LIB) $(ALIAS_STATIC_LIB) $(ALIAS_SHARED_LIB)

$(OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(STATIC_LIB): $(OBJ)
	$(AR) rcs $@ $^

$(SHARED_LIB): $(OBJ)
	$(CC) $(LDFLAGS_SHARED) -o $@ $^

$(ALIAS_STATIC_LIB): $(STATIC_LIB) FORCE
	@mkdir -p $(BUILD_ROOT)
	cp $< $@

$(ALIAS_SHARED_LIB): $(SHARED_LIB) FORCE
	@mkdir -p $(BUILD_ROOT)
	cp $< $@

$(TEST_BIN): $(TEST_SRC) $(TEST_HDR) $(STATIC_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(TEST_SRC) $(STATIC_LIB) -o $@

test: $(TEST_BIN)
	$(TEST_BIN)

headers:
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/types.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only include/libospf/libospf.h

examples:
	@:

symbol-check: $(SHARED_LIB)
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

-include $(DEP)
