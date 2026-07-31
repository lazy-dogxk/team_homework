#include "sm3.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef void (*HashFunc)(const void *, size_t, uint8_t[SM3_DIGEST_SIZE]);

typedef struct {
    const char *name;
    HashFunc hash;
} HashImpl;

static const uint8_t MESSAGE[] = "abc";
static const uint8_t EXPECTED[SM3_DIGEST_SIZE] = {
    0x66, 0xC7, 0xF0, 0xF4, 0x62, 0xEE, 0xED, 0xD9,
    0xD1, 0xF2, 0xD4, 0x6B, 0xDC, 0x10, 0xE4, 0xE2,
    0x41, 0x67, 0xC4, 0x87, 0x5C, 0xF2, 0xF7, 0xA2,
    0x29, 0x7D, 0xA0, 0x2B, 0x8F, 0x4B, 0xA8, 0xE0
};

static const HashImpl IMPLEMENTATIONS[] = {
    {"标量基础实现", sm3_hash_portable},
#if defined(__aarch64__)
    {"ARM64 NEON 单消息优化实现", sm3_hash_neon}
#else
    {"AVX2 单消息优化实现", sm3_hash_avx2},
    {"AVX-512 单消息优化实现", sm3_hash_avx512}
#endif
};

static bool test_single_message(void)
{
    bool ok = true;
    size_t i;

    for (i = 0;
         i < sizeof(IMPLEMENTATIONS) / sizeof(IMPLEMENTATIONS[0]);
         ++i) {
        uint8_t digest[SM3_DIGEST_SIZE];

        IMPLEMENTATIONS[i].hash(MESSAGE, 3, digest);
        if (memcmp(digest, EXPECTED, SM3_DIGEST_SIZE) == 0) {
            printf("[通过] %s\n", IMPLEMENTATIONS[i].name);
        } else {
            printf("[失败] %s\n", IMPLEMENTATIONS[i].name);
            ok = false;
        }
    }
    return ok;
}

static bool test_multi_message(void)
{
#if defined(__aarch64__)
    const uint8_t *inputs[SM3_NEON_LANES];
    uint8_t output[SM3_NEON_LANES][SM3_DIGEST_SIZE];
    bool ok = true;
    size_t lane;

    for (lane = 0; lane < SM3_NEON_LANES; ++lane) {
        inputs[lane] = MESSAGE;
    }
    sm3_hash4_neon(inputs, 3, &output[0][0]);
    for (lane = 0; lane < SM3_NEON_LANES; ++lane) {
        if (memcmp(output[lane], EXPECTED, SM3_DIGEST_SIZE) != 0) {
            ok = false;
        }
    }
    printf(ok ? "[通过] ARM64 NEON 4 消息并行实现\n"
              : "[失败] ARM64 NEON 4 消息并行实现\n");
    return ok;
#else
    const uint8_t *inputs[SM3_AVX512_LANES];
    uint8_t avx2_output[SM3_AVX2_LANES][SM3_DIGEST_SIZE];
    uint8_t avx512_output[SM3_AVX512_LANES][SM3_DIGEST_SIZE];
    bool avx2_ok = true;
    bool avx512_ok = true;
    size_t lane;

    for (lane = 0; lane < SM3_AVX512_LANES; ++lane) {
        inputs[lane] = MESSAGE;
    }

    sm3_hash8_avx2(inputs, 3, &avx2_output[0][0]);
    for (lane = 0; lane < SM3_AVX2_LANES; ++lane) {
        if (memcmp(avx2_output[lane], EXPECTED, SM3_DIGEST_SIZE) != 0) {
            avx2_ok = false;
        }
    }
    printf(avx2_ok ? "[通过] AVX2 8 消息并行实现\n"
                   : "[失败] AVX2 8 消息并行实现\n");

    sm3_hash16_avx512(inputs, 3, &avx512_output[0][0]);
    for (lane = 0; lane < SM3_AVX512_LANES; ++lane) {
        if (memcmp(avx512_output[lane], EXPECTED, SM3_DIGEST_SIZE) != 0) {
            avx512_ok = false;
        }
    }
    printf(avx512_ok ? "[通过] AVX-512 16 消息并行实现\n"
                     : "[失败] AVX-512 16 消息并行实现\n");
    return avx2_ok && avx512_ok;
#endif
}

int main(void)
{
    bool ok;

    printf("SM3 标准向量：\"abc\"\n");
#if defined(__aarch64__)
    printf("运行架构：ARM64，NEON：%s\n\n",
           sm3_neon_supported() ? "支持" : "不支持");
#else
    printf("运行架构：x86-64，AVX2：%s，AVX-512：%s\n\n",
           sm3_avx2_supported() ? "支持" : "不支持",
           sm3_avx512_supported() ? "支持" : "不支持");
#endif

    ok = test_single_message();
    ok = test_multi_message() && ok;

    printf(ok ? "\n[全部通过]\n" : "\n[测试失败]\n");
    return ok ? 0 : 1;
}
