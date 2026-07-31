#include "sm3_internal.h"

#include <stdint.h>

#if defined(__aarch64__)

#include <arm_neon.h>

#define ROTL32_NEON(value, count) \
    vorrq_u32(vshlq_n_u32((value), (count)), \
               vshrq_n_u32((value), 32 - (count)))

static uint32_t rotl32_scalar(uint32_t value, unsigned count)
{
    count &= 31U;
    if (count == 0U) {
        return value;
    }
    return (value << count) | (value >> (32U - count));
}

static uint32x4_t p0_neon(uint32x4_t x)
{
    return veorq_u32(
        x, veorq_u32(ROTL32_NEON(x, 9), ROTL32_NEON(x, 17)));
}

static uint32x4_t p1_neon(uint32x4_t x)
{
    return veorq_u32(
        x, veorq_u32(ROTL32_NEON(x, 15), ROTL32_NEON(x, 23)));
}

static uint32x4_t ff_neon(uint32x4_t a, uint32x4_t b, uint32x4_t c,
                          unsigned round)
{
    if (round < 16U) {
        return veorq_u32(a, veorq_u32(b, c));
    }
    return vorrq_u32(
        vandq_u32(a, b),
        vorrq_u32(vandq_u32(a, c), vandq_u32(b, c)));
}

static uint32x4_t gg_neon(uint32x4_t e, uint32x4_t f, uint32x4_t g,
                          unsigned round)
{
    if (round < 16U) {
        return veorq_u32(e, veorq_u32(f, g));
    }
    return vorrq_u32(vandq_u32(e, f), vbicq_u32(g, e));
}

static void sm3_compress_neon_inner(uint32_t state[8],
                                    const uint8_t *blocks,
                                    size_t block_count)
{
    while (block_count-- != 0U) {
        uint32_t w[68] __attribute__((aligned(16)));
        uint32_t wp[64] __attribute__((aligned(16)));
        unsigned j;

        for (j = 0; j < 16U; j += 4U) {
            const uint8x16_t bytes =
                vld1q_u8(blocks + (size_t)j * 4U);
            const uint8x16_t swapped = vrev32q_u8(bytes);

            vst1q_u32(w + j, vreinterpretq_u32_u8(swapped));
        }
        sm3_expand_words(w);
        for (j = 0; j < 64U; j += 4U) {
            const uint32x4_t left = vld1q_u32(w + j);
            const uint32x4_t right = vld1q_u32(w + j + 4U);

            vst1q_u32(wp + j, veorq_u32(left, right));
        }
        sm3_compress_expanded(state, w, wp);
        blocks += SM3_BLOCK_SIZE;
    }
}

static void sm3_hash4_neon_inner(
    const uint8_t *const inputs[SM3_NEON_LANES],
    size_t len, uint8_t *outputs)
{
    static const uint32_t IV[8] = {
        UINT32_C(0x7380166F), UINT32_C(0x4914B2B9),
        UINT32_C(0x172442D7), UINT32_C(0xDA8A0600),
        UINT32_C(0xA96F30BC), UINT32_C(0x163138AA),
        UINT32_C(0xE38DEE4D), UINT32_C(0xB0FB0E4E)
    };
    uint32x4_t state[8];
    const size_t block_count = (len + 9U + 63U) / 64U;
    size_t block_index;
    unsigned i;

    for (i = 0; i < 8U; ++i) {
        state[i] = vdupq_n_u32(IV[i]);
    }

    for (block_index = 0; block_index < block_count; ++block_index) {
        uint32x4_t w[68];
        uint32x4_t a = state[0];
        uint32x4_t b = state[1];
        uint32x4_t c = state[2];
        uint32x4_t d = state[3];
        uint32x4_t e = state[4];
        uint32x4_t f = state[5];
        uint32x4_t g = state[6];
        uint32x4_t h = state[7];
        unsigned j;

        for (j = 0; j < 16U; ++j) {
            uint32_t lane_words[SM3_NEON_LANES];
            unsigned lane;

            for (lane = 0; lane < SM3_NEON_LANES; ++lane) {
                lane_words[lane] =
                    sm3_padded_word(inputs[lane], len, block_index, j,
                                    block_count);
            }
            w[j] = vld1q_u32(lane_words);
        }

        for (j = 16U; j < 68U; ++j) {
            const uint32x4_t x = veorq_u32(
                w[j - 16U],
                veorq_u32(w[j - 9U],
                          ROTL32_NEON(w[j - 3U], 15)));
            w[j] = veorq_u32(
                p1_neon(x),
                veorq_u32(ROTL32_NEON(w[j - 13U], 7),
                          w[j - 6U]));
        }

        for (j = 0; j < 64U; ++j) {
            const uint32_t tj_value =
                rotl32_scalar(j < 16U ? UINT32_C(0x79CC4519)
                                      : UINT32_C(0x7A879D8A),
                              j);
            const uint32x4_t tj = vdupq_n_u32(tj_value);
            const uint32x4_t a12 = ROTL32_NEON(a, 12);
            const uint32x4_t ss1 = ROTL32_NEON(
                vaddq_u32(vaddq_u32(a12, e), tj), 7);
            const uint32x4_t ss2 = veorq_u32(ss1, a12);
            const uint32x4_t wp = veorq_u32(w[j], w[j + 4U]);
            const uint32x4_t tt1 = vaddq_u32(
                vaddq_u32(ff_neon(a, b, c, j), d),
                vaddq_u32(ss2, wp));
            const uint32x4_t tt2 = vaddq_u32(
                vaddq_u32(gg_neon(e, f, g, j), h),
                vaddq_u32(ss1, w[j]));

            d = c;
            c = ROTL32_NEON(b, 9);
            b = a;
            a = tt1;
            h = g;
            g = ROTL32_NEON(f, 19);
            f = e;
            e = p0_neon(tt2);
        }

        state[0] = veorq_u32(state[0], a);
        state[1] = veorq_u32(state[1], b);
        state[2] = veorq_u32(state[2], c);
        state[3] = veorq_u32(state[3], d);
        state[4] = veorq_u32(state[4], e);
        state[5] = veorq_u32(state[5], f);
        state[6] = veorq_u32(state[6], g);
        state[7] = veorq_u32(state[7], h);
    }

    for (i = 0; i < 8U; ++i) {
        uint32_t lane_words[SM3_NEON_LANES];
        unsigned lane;

        vst1q_u32(lane_words, state[i]);
        for (lane = 0; lane < SM3_NEON_LANES; ++lane) {
            sm3_store_be32(outputs + lane * SM3_DIGEST_SIZE + 4U * i,
                           lane_words[lane]);
        }
    }
}

int sm3_neon_supported(void)
{
    return 1;
}

void sm3_compress_neon(uint32_t state[8], const uint8_t *blocks,
                       size_t block_count)
{
    sm3_compress_neon_inner(state, blocks, block_count);
}

void sm3_hash_neon(const void *data, size_t len,
                   uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_hash_with_compress(data, len, digest, sm3_compress_neon);
}

void sm3_hash4_neon(const uint8_t *const inputs[SM3_NEON_LANES],
                    size_t len, uint8_t *outputs)
{
    sm3_hash4_neon_inner(inputs, len, outputs);
}

#else

int sm3_neon_supported(void)
{
    return 0;
}

void sm3_compress_neon(uint32_t state[8], const uint8_t *blocks,
                       size_t block_count)
{
    sm3_compress_portable(state, blocks, block_count);
}

void sm3_hash_neon(const void *data, size_t len,
                   uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_hash_portable(data, len, digest);
}

void sm3_hash4_neon(const uint8_t *const inputs[SM3_NEON_LANES],
                    size_t len, uint8_t *outputs)
{
    sm3_hash_many_portable(inputs, SM3_NEON_LANES, len, outputs);
}

#endif
