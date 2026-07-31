#include "sm3.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef void (*HashFunc)(const void *, size_t, uint8_t[SM3_DIGEST_SIZE]);

#define NAME_COLUMN_WIDTH 24U

#if defined(__aarch64__)
#define MAX_BENCHMARK_LANES SM3_NEON_LANES
#else
#define MAX_BENCHMARK_LANES SM3_AVX512_LANES
#endif

static double now_seconds(void)
{
    struct timespec now;

    timespec_get(&now, TIME_UTC);
    return (double)now.tv_sec + (double)now.tv_nsec / 1000000000.0;
}

static void print_spaces(unsigned count)
{
    while (count-- != 0U) {
        putchar(' ');
    }
}

static void print_result(const char *name, unsigned display_width,
                         double mib_per_second, uint8_t digest_first_byte)
{
    printf("%s", name);
    if (display_width < NAME_COLUMN_WIDTH) {
        print_spaces(NAME_COLUMN_WIDTH - display_width);
    }
    printf("%10.2f MiB/s    %02x\n",
           mib_per_second, digest_first_byte);
}

static void benchmark_single(const char *name, unsigned name_width,
                             HashFunc hash, const uint8_t *data, size_t len,
                             unsigned iterations)
{
    uint8_t digest[SM3_DIGEST_SIZE];
    double start;
    double elapsed;
    double mib_per_second;
    unsigned i;

    start = now_seconds();
    for (i = 0; i < iterations; ++i) {
        hash(data, len, digest);
    }
    elapsed = now_seconds() - start;
    mib_per_second =
        (double)len * iterations / (1024.0 * 1024.0) / elapsed;
    print_result(name, name_width, mib_per_second, digest[0]);
}

#if defined(__aarch64__)
static void benchmark_neon_batch(const uint8_t *const inputs[],
                                 size_t len, unsigned iterations)
{
    uint8_t outputs[SM3_NEON_LANES][SM3_DIGEST_SIZE];
    double start;
    double elapsed;
    double mib_per_second;
    unsigned i;

    start = now_seconds();
    for (i = 0; i < iterations; ++i) {
        sm3_hash4_neon(inputs, len, &outputs[0][0]);
    }
    elapsed = now_seconds() - start;
    mib_per_second =
        (double)len * SM3_NEON_LANES * iterations /
        (1024.0 * 1024.0) / elapsed;
    print_result("ARM64 NEON 4 消息并行", 21,
                 mib_per_second, outputs[0][0]);
}
#else
static void benchmark_avx2_batch(const uint8_t *const inputs[],
                                 size_t len, unsigned iterations)
{
    uint8_t outputs[SM3_AVX2_LANES][SM3_DIGEST_SIZE];
    double start;
    double elapsed;
    double mib_per_second;
    unsigned i;

    start = now_seconds();
    for (i = 0; i < iterations; ++i) {
        sm3_hash8_avx2(inputs, len, &outputs[0][0]);
    }
    elapsed = now_seconds() - start;
    mib_per_second =
        (double)len * SM3_AVX2_LANES * iterations /
        (1024.0 * 1024.0) / elapsed;
    print_result("AVX2 8 消息并行", 15,
                 mib_per_second, outputs[0][0]);
}

static void benchmark_avx512_batch(const uint8_t *const inputs[],
                                   size_t len, unsigned iterations)
{
    uint8_t outputs[SM3_AVX512_LANES][SM3_DIGEST_SIZE];
    double start;
    double elapsed;
    double mib_per_second;
    unsigned i;

    start = now_seconds();
    for (i = 0; i < iterations; ++i) {
        sm3_hash16_avx512(inputs, len, &outputs[0][0]);
    }
    elapsed = now_seconds() - start;
    mib_per_second =
        (double)len * SM3_AVX512_LANES * iterations /
        (1024.0 * 1024.0) / elapsed;
    print_result("AVX-512 16 消息并行", 19,
                 mib_per_second, outputs[0][0]);
}
#endif

int main(void)
{
    enum {
        MESSAGE_SIZE = 1024 * 1024,
        SINGLE_ITERATIONS = 32,
        BATCH_ITERATIONS = 8
    };
    uint8_t *messages[MAX_BENCHMARK_LANES];
    const uint8_t *inputs[MAX_BENCHMARK_LANES];
    size_t lane;
    size_t i;

    for (lane = 0; lane < MAX_BENCHMARK_LANES; ++lane) {
        messages[lane] = (uint8_t *)malloc(MESSAGE_SIZE);
        if (messages[lane] == NULL) {
            fprintf(stderr, "内存分配失败\n");
            while (lane != 0U) {
                free(messages[--lane]);
            }
            return 1;
        }
        inputs[lane] = messages[lane];
        for (i = 0; i < MESSAGE_SIZE; ++i) {
            messages[lane][i] = (uint8_t)(i * 131U + lane * 17U);
        }
    }

#if defined(__aarch64__)
    printf("SM3 ARM64 软件实现性能测试\n\n");
#else
    printf("SM3 x86-64 软件实现性能测试\n\n");
#endif
    printf("实现");
    print_spaces(NAME_COLUMN_WIDTH - 4U);
    printf("吞吐率         摘要首字节\n");
    print_spaces(NAME_COLUMN_WIDTH);
    printf("(越大越快)\n");

    benchmark_single("标量基础实现", 12, sm3_hash_portable,
                     messages[0], MESSAGE_SIZE, SINGLE_ITERATIONS);
#if defined(__aarch64__)
    benchmark_single("ARM64 NEON 单消息优化", 21, sm3_hash_neon,
                     messages[0], MESSAGE_SIZE, SINGLE_ITERATIONS);
    benchmark_neon_batch(inputs, MESSAGE_SIZE, BATCH_ITERATIONS);
#else
    benchmark_single("AVX2 单消息优化", 15, sm3_hash_avx2,
                     messages[0], MESSAGE_SIZE, SINGLE_ITERATIONS);
    benchmark_single("AVX-512 单消息优化", 18, sm3_hash_avx512,
                     messages[0], MESSAGE_SIZE, SINGLE_ITERATIONS);
    if (sm3_avx2_supported()) {
        benchmark_avx2_batch(inputs, MESSAGE_SIZE, BATCH_ITERATIONS);
    }
    if (sm3_avx512_supported()) {
        benchmark_avx512_batch(inputs, MESSAGE_SIZE, BATCH_ITERATIONS);
    }
#endif

    for (lane = 0; lane < MAX_BENCHMARK_LANES; ++lane) {
        free(messages[lane]);
    }
    return 0;
}
