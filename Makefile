CC ?= clang
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -Wsign-conversion -funsigned-char -fno-strict-aliasing
CPPFLAGS += -Iinclude -I../mesosphere/c/include
LDFLAGS += -pthread
BUILD := build

LIB_SRCS := \
	src/config.c \
	src/dnswire.c \
	src/guard.c \
	src/json.c \
	src/netprog.c \
	src/policy.c \
	src/redis.c \
	src/server.c \
	../mesosphere/c/src/mesosphere.c

ALL_SRCS := src/main.c $(LIB_SRCS)

.PHONY: all test check-aarch64 check-licenses clean

all: $(BUILD)/ionosphere

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/ionosphere: $(ALL_SRCS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ALL_SRCS) $(LDFLAGS) -o $@

$(BUILD)/test_dnswire: tests/test_dnswire.c src/dnswire.c ../mesosphere/c/src/mesosphere.c | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_dnswire.c src/dnswire.c ../mesosphere/c/src/mesosphere.c -o $@

$(BUILD)/test_ionosphere: tests/test_ionosphere.c $(LIB_SRCS) | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_ionosphere.c $(LIB_SRCS) $(LDFLAGS) -o $@

test: $(BUILD)/test_dnswire $(BUILD)/test_ionosphere
	./$(BUILD)/test_dnswire
	./$(BUILD)/test_ionosphere

check-aarch64:
	@if [ -n "$(AARCH64_SYSROOT)" ]; then \
		clang --target=aarch64-linux-gnu --sysroot="$(AARCH64_SYSROOT)" $(CPPFLAGS) $(CFLAGS) -fsyntax-only $(ALL_SRCS); \
	else \
		clang --target=aarch64-linux-gnu $(CPPFLAGS) $(CFLAGS) -fsyntax-only src/dnswire.c ../mesosphere/c/src/mesosphere.c; \
	fi

check-licenses: $(BUILD)/ionosphere
	@if ldd $(BUILD)/ionosphere 2>/dev/null | grep -iE 'libnftnl|libmnl|libiptc'; then \
		echo "FAIL: external netfilter library linked into ionosphere (use AF_NETLINK UAPI)!" >&2; \
		exit 1; \
	fi
	@echo "ionosphere: zero external netfilter libraries linked"

clean:
	rm -rf $(BUILD)
