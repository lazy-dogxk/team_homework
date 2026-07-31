#include "sm3_internal.h"

#include <stdint.h>

#if defined(__x86_64__) || defined(__i386__)

#include <immintrin.h>

#define SM3_AVX2_TARGET __attribute__((target("avx2")))

static uint32_t rotl32_scalar(uint32_t value, unsigned count)
{
    count &= 31U;
    if (count == 0U) {
        return value;
    }
    return (value << count) | (value >> (32U - count));
}

SM3_AVX2_TARGET
static __m256i rotl32_avx2(__m256i value, int count)
{
    return _mm256_or_si256(_mm256_slli_epi32(value, count),
                           _mm256_srli_epi32(value, 32 - count));
}

SM3_AVX2_TARGET
static __m256i p0_avx2(__m256i x)
{
    return _mm256_xor_si256(
        x, _mm256_xor_si256(rotl32_avx2(x, 9), rotl32_avx2(x, 17)));
}

SM3_AVX2_TARGET
static __m256i p1_avx2(__m256i x)
{
    return _mm256_xor_si256(
        x, _mm256_xor_si256(rotl32_avx2(x, 15), rotl32_avx2(x, 23)));
}

SM3_AVX2_TARGET
static __m256i ff_avx2(__m256i a, __m256i b, __m256i c, unsigned round)
{
    if (round < 16U) {
        return _mm256_xor_si256(a, _mm256_xor_si256(b, c));
    }
    return _mm256_or_si256(
        _mm256_and_si256(a, b),
        _mm256_or_si256(_mm256_and_si256(a, c),
                        _mm256_and_si256(b, c)));
}

SM3_AVX2_TARGET
static __m256i gg_avx2(__m256i e, __m256i f, __m256i g, unsigned round)
{
    if (round < 16U) {
        return _mm256_xor_si256(e, _mm256_xor_si256(f, g));
    }
    return _mm256_or_si256(_mm256_and_si256(e, f),
                           _mm256_andnot_si256(e, g));
}

SM3_AVX2_TARGET
static void sm3_compress_avx2_inner(uint32_t state[8],
                                    const uint8_t *blocks,
                                    size_t block_count)
{
    const __m256i byte_swap = _mm256_setr_epi8(
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12,
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);

    while (block_count-- != 0U) {
        uint32_t w[68] __attribute__((aligned(32)));
        uint32_t wp[64] __attribute__((aligned(32)));
        __m256i words;
        unsigned j;

        words = _mm256_shuffle_epi8(
            _mm256_loadu_si256((const __m256i *)(const void *)blocks),
            byte_swap);
        _mm256_store_si256((__m256i *)(void *)w, words);
        words = _mm256_shuffle_epi8(
            _mm256_loadu_si256(
                (const __m256i *)(const void *)(blocks + 32U)),
            byte_swap);
        _mm256_store_si256((__m256i *)(void *)(w + 8), words);

        sm3_expand_words(w);
        for (j = 0; j < 64U; j += 8U) {
            const __m256i left =
                _mm256_loadu_si256((const __m256i *)(const void *)(w + j));
            const __m256i right =
                _mm256_loadu_si256(
                    (const __m256i *)(const void *)(w + j + 4U));
            _mm256_store_si256(
                (__m256i *)(void *)(wp + j),
                _mm256_xor_si256(left, right));
        }
        sm3_compress_expanded(state, w, wp);
        blocks += SM3_BLOCK_SIZE;
    }
}

SM3_AVX2_TARGET
static void sm3_hash8_avx2_inner(
    const uint8_t *const inputs[SM3_AVX2_LANES],
    size_t len, uint8_t *outputs)
{
    const uint32_t iv[8] = {
        UINT32_C(0x7380166F), UINT32_C(0x4914B2B9),
        UINT32_C(0x172442D7), UINT32_C(0xDA8A0600),
        UINT32_C(0xA96F30BC), UINT32_C(0x163138AA),
        UINT32_C(0xE38DEE4D), UINT32_C(0xB0FB0E4E)
    };
    __m256i state[8];
    const size_t block_count = (len + 9U + 63U) / 64U;
    size_t block_index;
    unsigned i;

    for (i = 0; i < 8U; ++i) {
        state[i] = _mm256_set1_epi32((int)iv[i]);
    }

    for (block_index = 0; block_index < block_count; ++block_index) {
        __m256i w[68];
        __m256i a = state[0];
        __m256i b = state[1];
        __m256i c = state[2];
        __m256i d = state[3];
        __m256i e = state[4];
        __m256i f = state[5];
        __m256i g = state[6];
        __m256i h = state[7];
        unsigned j;

        for (j = 0; j < 16U; ++j) {
            uint32_t lane_words[SM3_AVX2_LANES];
            unsigned lane;

            for (lane = 0; lane < SM3_AVX2_LANES; ++lane) {
                lane_words[lane] =
                    sm3_padded_word(inputs[lane], len, block_index, j,
                                    block_count);
            }
            w[j] = _mm256_loadu_si256(
                (const __m256i *)(const void *)lane_words);
        }
        for (j = 16U; j < 68U; ++j) {
            __m256i x = _mm256_xor_si256(
                w[j - 16U],
                _mm256_xor_si256(w[j - 9U],
                                 rotl32_avx2(w[j - 3U], 15)));
            w[j] = _mm256_xor_si256(
                p1_avx2(x),
                _mm256_xor_si256(rotl32_avx2(w[j - 13U], 7),
                                 w[j - 6U]));
        }

        for (j = 0; j < 64U; ++j) {
            const uint32_t tj_scalar =
                rotl32_scalar(j < 16U ? UINT32_C(0x79CC4519)
                                      : UINT32_C(0x7A879D8A),
                              j);
            const __m256i tj = _mm256_set1_epi32((int)tj_scalar);
            const __m256i a12 = rotl32_avx2(a, 12);
            const __m256i ss1 = rotl32_avx2(
                _mm256_add_epi32(_mm256_add_epi32(a12, e), tj), 7);
            const __m256i ss2 = _mm256_xor_si256(ss1, a12);
            const __m256i wp = _mm256_xor_si256(w[j], w[j + 4U]);
            __m256i tt1 = _mm256_add_epi32(
                _mm256_add_epi32(ff_avx2(a, b, c, j), d),
                _mm256_add_epi32(ss2, wp));
            __m256i tt2 = _mm256_add_epi32(
                _mm256_add_epi32(gg_avx2(e, f, g, j), h),
                _mm256_add_epi32(ss1, w[j]));

            d = c;
            c = rotl32_avx2(b, 9);
            b = a;
            a = tt1;
            h = g;
            g = rotl32_avx2(f, 19);
            f = e;
            e = p0_avx2(tt2);
        }

        state[0] = _mm256_xor_si256(state[0], a);
        state[1] = _mm256_xor_si256(state[1], b);
        state[2] = _mm256_xor_si256(state[2], c);
        state[3] = _mm256_xor_si256(state[3], d);
        state[4] = _mm256_xor_si256(state[4], e);
        state[5] = _mm256_xor_si256(state[5], f);
        state[6] = _mm256_xor_si256(state[6], g);
        state[7] = _mm256_xor_si256(state[7], h);
    }

    for (i = 0; i < 8U; ++i) {
        uint32_t lane_words[SM3_AVX2_LANES];
        unsigned lane;

        _mm256_storeu_si256((__m256i *)(void *)lane_words, state[i]);
        for (lane = 0; lane < SM3_AVX2_LANES; ++lane) {
            sm3_store_be32(outputs + lane * SM3_DIGEST_SIZE + 4U * i,
                           lane_words[lane]);
        }
    }
}

int sm3_avx2_supported(void)
{
    __builtin_cpu_init();
    return __builtin_cpu_supports("avx2") != 0;
}

void sm3_compress_avx2(uint32_t state[8], const uint8_t *blocks,
                       size_t block_count)
{
    if (sm3_avx2_supported()) {
        sm3_compress_avx2_inner(state, blocks, block_count);
    } else {
        sm3_compress_portable(state, blocks, block_count);
    }
}

void sm3_hash_avx2(const void *data, size_t len,
                   uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_hash_with_compress(data, len, digest, sm3_compress_avx2);
}

void sm3_hash8_avx2(const uint8_t *const inputs[SM3_AVX2_LANES],
                    size_t len, uint8_t *outputs)
{
    if (sm3_avx2_supported()) {
        sm3_hash8_avx2_inner(inputs, len, outputs);
    } else {
        sm3_hash_many_portable(inputs, SM3_AVX2_LANES, len, outputs);
    }
}

#else

int sm3_avx2_supported(void)
{
    return 0;
}

void sm3_compress_avx2(uint32_t state[8], const uint8_t *blocks,
                       size_t block_count)
{
    sm3_compress_portable(state, blocks, block_count);
}

void sm3_hash_avx2(const void *data, size_t len,
                   uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_hash_portable(data, len, digest);
}

void sm3_hash8_avx2(const uint8_t *const inputs[SM3_AVX2_LANES],
                    size_t len, uint8_t *outputs)
{
    sm3_hash_many_portable(inputs, SM3_AVX2_LANES, len, outputs);
}

#endif
