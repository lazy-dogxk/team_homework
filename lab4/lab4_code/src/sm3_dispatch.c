#include "sm3_internal.h"

void sm3_hash(const void *data, size_t len,
              uint8_t digest[SM3_DIGEST_SIZE])
{
    if (sm3_neon_supported()) {
        sm3_hash_neon(data, len, digest);
    } else if (sm3_avx512_supported()) {
        sm3_hash_avx512(data, len, digest);
    } else if (sm3_avx2_supported()) {
        sm3_hash_avx2(data, len, digest);
    } else {
        sm3_hash_portable(data, len, digest);
    }
}

const char *sm3_selected_backend(void)
{
    if (sm3_neon_supported()) {
        return "ARM64 NEON 单消息优化";
    }
    if (sm3_avx512_supported()) {
        return "AVX-512 单消息优化";
    }
    if (sm3_avx2_supported()) {
        return "AVX2 单消息优化";
    }
    return "标量基础实现";
}

void sm3_hash_many(const uint8_t *const inputs[], size_t count, size_t len,
                   uint8_t *outputs)
{
    size_t offset = 0;

    if (sm3_avx512_supported()) {
        while (count - offset >= SM3_AVX512_LANES) {
            sm3_hash16_avx512(inputs + offset, len,
                              outputs + offset * SM3_DIGEST_SIZE);
            offset += SM3_AVX512_LANES;
        }
    }
    if (sm3_avx2_supported()) {
        while (count - offset >= SM3_AVX2_LANES) {
            sm3_hash8_avx2(inputs + offset, len,
                           outputs + offset * SM3_DIGEST_SIZE);
            offset += SM3_AVX2_LANES;
        }
    }
    if (sm3_neon_supported()) {
        while (count - offset >= SM3_NEON_LANES) {
            sm3_hash4_neon(inputs + offset, len,
                           outputs + offset * SM3_DIGEST_SIZE);
            offset += SM3_NEON_LANES;
        }
    }
    sm3_hash_many_portable(inputs + offset, count - offset, len,
                           outputs + offset * SM3_DIGEST_SIZE);
}
