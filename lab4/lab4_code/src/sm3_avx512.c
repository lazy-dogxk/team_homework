#include "sm3_internal.h"

#include <stdint.h>

#if defined(__x86_64__) || defined(__i386__)

#include <immintrin.h>

#define SM3_AVX512_TARGET __attribute__((target("avx512f,avx512bw")))

static uint32_t rotl32_scalar(uint32_t value, unsigned count)
{
    count &= 31U;
    if (count == 0U) {
        return value;
    }
    return (value << count) | (value >> (32U - count));
}

SM3_AVX512_TARGET
static __m512i rotl32_avx512(__m512i value, int count)
{
    return _mm512_or_si512(_mm512_slli_epi32(value, count),
                           _mm512_srli_epi32(value, 32 - count));
}

SM3_AVX512_TARGET
static __m512i p0_avx512(__m512i x)
{
    return _mm512_xor_si512(
        x, _mm512_xor_si512(rotl32_avx512(x, 9),
                            rotl32_avx512(x, 17)));
}

SM3_AVX512_TARGET
static __m512i p1_avx512(__m512i x)
{
    return _mm512_xor_si512(
        x, _mm512_xor_si512(rotl32_avx512(x, 15),
                            rotl32_avx512(x, 23)));
}

SM3_AVX512_TARGET
static __m512i ff_avx512(__m512i a, __m512i b, __m512i c,
                         unsigned round)
{
    if (round < 16U) {
        return _mm512_xor_si512(a, _mm512_xor_si512(b, c));
    }
    return _mm512_or_si512(
        _mm512_and_si512(a, b),
        _mm512_or_si512(_mm512_and_si512(a, c),
                        _mm512_and_si512(b, c)));
}

SM3_AVX512_TARGET
static __m512i gg_avx512(__m512i e, __m512i f, __m512i g,
                         unsigned round)
{
    if (round < 16U) {
        return _mm512_xor_si512(e, _mm512_xor_si512(f, g));
    }
    return _mm512_or_si512(_mm512_and_si512(e, f),
                           _mm512_andnot_si512(e, g));
}

SM3_AVX512_TARGET
static void sm3_compress_avx512_inner(uint32_t state[8],
                                      const uint8_t *blocks,
                                      size_t block_count)
{
    static const uint8_t BYTE_SWAP_BYTES[64]
        __attribute__((aligned(64))) = {
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12,
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12,
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12,
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12
    };
    const __m512i byte_swap = _mm512_load_si512(BYTE_SWAP_BYTES);

    while (block_count-- != 0U) {
        uint32_t w[68] __attribute__((aligned(64)));
        uint32_t wp[64] __attribute__((aligned(64)));
        __m512i words;
        unsigned j;

        words = _mm512_shuffle_epi8(
            _mm512_loadu_si512((const void *)blocks), byte_swap);
        _mm512_store_si512((void *)w, words);
        sm3_expand_words(w);
        for (j = 0; j < 64U; j += 16U) {
            const __m512i left =
                _mm512_loadu_si512((const void *)(w + j));
            const __m512i right =
                _mm512_loadu_si512((const void *)(w + j + 4U));
            _mm512_store_si512(
                (void *)(wp + j), _mm512_xor_si512(left, right));
        }
        sm3_compress_expanded(state, w, wp);
        blocks += SM3_BLOCK_SIZE;
    }
}

SM3_AVX512_TARGET
static void sm3_hash16_avx512_inner(
    const uint8_t *const inputs[SM3_AVX512_LANES],
    size_t len, uint8_t *outputs)
{
    const uint32_t iv[8] = {
        UINT32_C(0x7380166F), UINT32_C(0x4914B2B9),
        UINT32_C(0x172442D7), UINT32_C(0xDA8A0600),
        UINT32_C(0xA96F30BC), UINT32_C(0x163138AA),
        UINT32_C(0xE38DEE4D), UINT32_C(0xB0FB0E4E)
    };
    __m512i state[8];
    const size_t block_count = (len + 9U + 63U) / 64U;
    size_t block_index;
    unsigned i;

    for (i = 0; i < 8U; ++i) {
        state[i] = _mm512_set1_epi32((int)iv[i]);
    }

    for (block_index = 0; block_index < block_count; ++block_index) {
        __m512i w[68];
        __m512i a = state[0];
        __m512i b = state[1];
        __m512i c = state[2];
        __m512i d = state[3];
        __m512i e = state[4];
        __m512i f = state[5];
        __m512i g = state[6];
        __m512i h = state[7];
        unsigned j;

        for (j = 0; j < 16U; ++j) {
            uint32_t lane_words[SM3_AVX512_LANES];
            unsigned lane;

            for (lane = 0; lane < SM3_AVX512_LANES; ++lane) {
                lane_words[lane] =
                    sm3_padded_word(inputs[lane], len, block_index, j,
                                    block_count);
            }
            w[j] = _mm512_loadu_si512((const void *)lane_words);
        }
        for (j = 16U; j < 68U; ++j) {
            __m512i x = _mm512_xor_si512(
                w[j - 16U],
                _mm512_xor_si512(w[j - 9U],
                                 rotl32_avx512(w[j - 3U], 15)));
            w[j] = _mm512_xor_si512(
                p1_avx512(x),
                _mm512_xor_si512(rotl32_avx512(w[j - 13U], 7),
                                 w[j - 6U]));
        }

        for (j = 0; j < 64U; ++j) {
            const uint32_t tj_scalar =
                rotl32_scalar(j < 16U ? UINT32_C(0x79CC4519)
                                      : UINT32_C(0x7A879D8A),
                              j);
            const __m512i tj = _mm512_set1_epi32((int)tj_scalar);
            const __m512i a12 = rotl32_avx512(a, 12);
            const __m512i ss1 = rotl32_avx512(
                _mm512_add_epi32(_mm512_add_epi32(a12, e), tj), 7);
            const __m512i ss2 = _mm512_xor_si512(ss1, a12);
            const __m512i wp = _mm512_xor_si512(w[j], w[j + 4U]);
            __m512i tt1 = _mm512_add_epi32(
                _mm512_add_epi32(ff_avx512(a, b, c, j), d),
                _mm512_add_epi32(ss2, wp));
            __m512i tt2 = _mm512_add_epi32(
                _mm512_add_epi32(gg_avx512(e, f, g, j), h),
                _mm512_add_epi32(ss1, w[j]));

            d = c;
            c = rotl32_avx512(b, 9);
            b = a;
            a = tt1;
            h = g;
            g = rotl32_avx512(f, 19);
            f = e;
            e = p0_avx512(tt2);
        }

        state[0] = _mm512_xor_si512(state[0], a);
        state[1] = _mm512_xor_si512(state[1], b);
        state[2] = _mm512_xor_si512(state[2], c);
        state[3] = _mm512_xor_si512(state[3], d);
        state[4] = _mm512_xor_si512(state[4], e);
        state[5] = _mm512_xor_si512(state[5], f);
        state[6] = _mm512_xor_si512(state[6], g);
        state[7] = _mm512_xor_si512(state[7], h);
    }

    for (i = 0; i < 8U; ++i) {
        uint32_t lane_words[SM3_AVX512_LANES];
        unsigned lane;

        _mm512_storeu_si512((void *)lane_words, state[i]);
        for (lane = 0; lane < SM3_AVX512_LANES; ++lane) {
            sm3_store_be32(outputs + lane * SM3_DIGEST_SIZE + 4U * i,
                           lane_words[lane]);
        }
    }
}

int sm3_avx512_supported(void)
{
    __builtin_cpu_init();
    return __builtin_cpu_supports("avx512f") != 0 &&
           __builtin_cpu_supports("avx512bw") != 0;
}

void sm3_compress_avx512(uint32_t state[8], const uint8_t *blocks,
                         size_t block_count)
{
    if (sm3_avx512_supported()) {
        sm3_compress_avx512_inner(state, blocks, block_count);
    } else {
        sm3_compress_portable(state, blocks, block_count);
    }
}

void sm3_hash_avx512(const void *data, size_t len,
                     uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_hash_with_compress(data, len, digest, sm3_compress_avx512);
}

void sm3_hash16_avx512(
    const uint8_t *const inputs[SM3_AVX512_LANES],
    size_t len, uint8_t *outputs)
{
    if (sm3_avx512_supported()) {
        sm3_hash16_avx512_inner(inputs, len, outputs);
    } else {
        sm3_hash_many_portable(inputs, SM3_AVX512_LANES, len, outputs);
    }
}

#else

int sm3_avx512_supported(void)
{
    return 0;
}

void sm3_compress_avx512(uint32_t state[8], const uint8_t *blocks,
                         size_t block_count)
{
    sm3_compress_portable(state, blocks, block_count);
}

void sm3_hash_avx512(const void *data, size_t len,
                     uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_hash_portable(data, len, digest);
}

void sm3_hash16_avx512(
    const uint8_t *const inputs[SM3_AVX512_LANES],
    size_t len, uint8_t *outputs)
{
    sm3_hash_many_portable(inputs, SM3_AVX512_LANES, len, outputs);
}

#endif
