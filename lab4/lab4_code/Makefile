CC ?= gcc
AARCH64_CC ?= aarch64-linux-gnu-gcc
QEMU_AARCH64 ?= qemu-aarch64
ARM64_SYSROOT ?= /usr/aarch64-linux-gnu
CPPFLAGS := -Iinclude -Isrc
CFLAGS ?= -O3 -std=c11 -Wall -Wextra -Wpedantic
ARM64_CFLAGS ?= $(CFLAGS) -march=armv8-a+simd

BUILD_DIR := build
ARM64_BUILD_DIR := build-arm64
SRC := src/sm3.c \
       src/sm3_dispatch.c \
       src/sm3_neon.c \
       src/sm3_avx2.c \
       src/sm3_avx512.c

.PHONY: all test bench arm64 arm64-test arm64-bench clean

all: $(BUILD_DIR)/test_sm3 $(BUILD_DIR)/bench_sm3

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(ARM64_BUILD_DIR):
	mkdir -p $(ARM64_BUILD_DIR)

$(BUILD_DIR)/test_sm3: test/test_sm3.c $(SRC) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $^

$(BUILD_DIR)/bench_sm3: benchmark/bench_sm3.c $(SRC) | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $^

test: $(BUILD_DIR)/test_sm3
	./$(BUILD_DIR)/test_sm3

bench: $(BUILD_DIR)/bench_sm3
	./$(BUILD_DIR)/bench_sm3

$(ARM64_BUILD_DIR)/test_sm3: test/test_sm3.c $(SRC) | $(ARM64_BUILD_DIR)
	$(AARCH64_CC) $(CPPFLAGS) $(ARM64_CFLAGS) -o $@ $^

$(ARM64_BUILD_DIR)/bench_sm3: benchmark/bench_sm3.c $(SRC) | $(ARM64_BUILD_DIR)
	$(AARCH64_CC) $(CPPFLAGS) $(ARM64_CFLAGS) -o $@ $^

arm64: $(ARM64_BUILD_DIR)/test_sm3 $(ARM64_BUILD_DIR)/bench_sm3

arm64-test: $(ARM64_BUILD_DIR)/test_sm3
	$(QEMU_AARCH64) -L $(ARM64_SYSROOT) ./$(ARM64_BUILD_DIR)/test_sm3

arm64-bench: $(ARM64_BUILD_DIR)/bench_sm3
	@echo "注意：QEMU 性能不能代表真实 ARM64 硬件性能"
	$(QEMU_AARCH64) -L $(ARM64_SYSROOT) ./$(ARM64_BUILD_DIR)/bench_sm3

clean:
	rm -rf $(BUILD_DIR) $(ARM64_BUILD_DIR)
