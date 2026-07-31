CC = gcc
CFLAGS = -O2 -msse4.1 -mssse3 -maes -mpclmul -Wall

INCLUDES = -I./crypto/common \
           -I./crypto/aes/include \
           -I./crypto/gift/include \
           -I./crypto/sm4/include \
           -I./crypto/twine/include \
           -I./mode

BUILD_DIR = ./build
TEST_DIR = ./test
CRYPTO_ROOT = ./crypto

COMMON_SRC = $(CRYPTO_ROOT)/common/crypto_common.c

AES_SRC = $(CRYPTO_ROOT)/aes/src/aes.c \
          $(CRYPTO_ROOT)/aes/src/aes_ni.c \
          $(CRYPTO_ROOT)/aes/src/aes_T.c

GIFT_SRC = $(CRYPTO_ROOT)/gift/src/gift.c \
           $(CRYPTO_ROOT)/gift/src/gift_shuffle.c \
           $(CRYPTO_ROOT)/gift/src/gift_T.c

SM4_SRC = $(CRYPTO_ROOT)/sm4/src/sm4.c \
          $(CRYPTO_ROOT)/sm4/src/sm4_shuffle.c \
          $(CRYPTO_ROOT)/sm4/src/sm4_T.c

TWINE_SRC = $(CRYPTO_ROOT)/twine/src/twine.c \
            $(CRYPTO_ROOT)/twine/src/twine_shuffle.c \
            $(CRYPTO_ROOT)/twine/src/twine_T.c

MODE_SRC = ./mode/crypto_mode.c

LIB_SRC = $(COMMON_SRC) $(AES_SRC) $(GIFT_SRC) $(SM4_SRC) $(TWINE_SRC) $(MODE_SRC)

TEST_SRCS := $(wildcard $(TEST_DIR)/test_*.c)
TEST_TARGETS := $(patsubst $(TEST_DIR)/%.c,$(BUILD_DIR)/%,$(TEST_SRCS))

.PHONY: all clean run all_test

all: $(TEST_TARGETS)

$(BUILD_DIR)/%: $(TEST_DIR)/%.c $(LIB_SRC)
	mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $< $(LIB_SRC)

run: all
	@echo "=============== 运行所有测试程序 ================"
	@for exe in $(TEST_TARGETS); do \
		echo -e "\n=============== 执行 $$exe ================"; \
		./$$exe; \
	done

clean:
	rm -rf $(BUILD_DIR)/*
	@echo "构建目录清理完成"

