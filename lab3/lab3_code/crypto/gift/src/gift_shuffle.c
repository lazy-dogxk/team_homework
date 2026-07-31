#include "gift.h"
#include <immintrin.h>
#include <stdint.h>

#define GIFT64_ROUNDS 28U
#define GIFT_SSSE3_TARGET __attribute__((target("ssse3")))

static uint64_t get_round_mask(const BlockCipherCtx *ctx, unsigned round)
{
    return (uint64_t)ctx->rk[2U * round] | ((uint64_t)ctx->rk[2U * round + 1U] << 32);
}

GIFT_SSSE3_TARGET
static __m128i gift_unpack_external(const uint8_t in[8])
{
    const __m128i nibble_mask = _mm_set1_epi8(0x0F);
    const __m128i reverse_pairs = _mm_setr_epi8(
        14, 15, 12, 13, 10, 11, 8, 9,
        6, 7, 4, 5, 2, 3, 0, 1);
    const __m128i bytes =
        _mm_loadl_epi64((const __m128i *)(const void *)in);
    const __m128i low = _mm_and_si128(bytes, nibble_mask);
    const __m128i high =
        _mm_and_si128(_mm_srli_epi16(bytes, 4), nibble_mask);

    return _mm_shuffle_epi8(_mm_unpacklo_epi8(low, high), reverse_pairs);
}

GIFT_SSSE3_TARGET
static void gift_pack_external(uint8_t out[8], __m128i state)
{
    const __m128i reverse_pairs = _mm_setr_epi8(
        14, 15, 12, 13, 10, 11, 8, 9,
        6, 7, 4, 5, 2, 3, 0, 1);
    const __m128i gather_even = _mm_setr_epi8(
        0, 2, 4, 6, 8, 10, 12, 14,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80);
    const __m128i gather_odd = _mm_setr_epi8(
        1, 3, 5, 7, 9, 11, 13, 15,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80);
    __m128i low;
    __m128i high;

    state = _mm_shuffle_epi8(state, reverse_pairs);
    low = _mm_shuffle_epi8(state, gather_even);
    high = _mm_slli_epi16(_mm_shuffle_epi8(state, gather_odd), 4);
    _mm_storel_epi64((__m128i *)(void *)out, _mm_or_si128(low, high));
}

GIFT_SSSE3_TARGET
static __m128i gift_unpack_mask(uint64_t mask)
{
    const __m128i nibble_mask = _mm_set1_epi8(0x0F);
    const __m128i bytes = _mm_cvtsi64_si128((long long)mask);
    const __m128i low = _mm_and_si128(bytes, nibble_mask);
    const __m128i high =
        _mm_and_si128(_mm_srli_epi16(bytes, 4), nibble_mask);

    return _mm_unpacklo_epi8(low, high);
}

GIFT_SSSE3_TARGET
static __m128i gift_permute(__m128i state)
{
    const __m128i b0 = _mm_set1_epi8(0x01);
    const __m128i b1 = _mm_set1_epi8(0x02);
    const __m128i b2 = _mm_set1_epi8(0x04);
    const __m128i b3 = _mm_set1_epi8(0x08);
    const __m128i m0 = _mm_setr_epi8(
        0, 4, 8, 12, 3, 7, 11, 15, 2, 6, 10, 14, 1, 5, 9, 13);
    const __m128i m1 = _mm_setr_epi8(
        1, 5, 9, 13, 0, 4, 8, 12, 3, 7, 11, 15, 2, 6, 10, 14);
    const __m128i m2 = _mm_setr_epi8(
        2, 6, 10, 14, 1, 5, 9, 13, 0, 4, 8, 12, 3, 7, 11, 15);
    const __m128i m3 = _mm_setr_epi8(
        3, 7, 11, 15, 2, 6, 10, 14, 1, 5, 9, 13, 0, 4, 8, 12);

    return _mm_or_si128(
        _mm_or_si128(_mm_and_si128(_mm_shuffle_epi8(state, m0), b0),
                     _mm_and_si128(_mm_shuffle_epi8(state, m1), b1)),
        _mm_or_si128(_mm_and_si128(_mm_shuffle_epi8(state, m2), b2),
                     _mm_and_si128(_mm_shuffle_epi8(state, m3), b3)));
}

GIFT_SSSE3_TARGET
static __m128i gift_inverse_permute(__m128i state)
{
    const __m128i b0 = _mm_set1_epi8(0x01);
    const __m128i b1 = _mm_set1_epi8(0x02);
    const __m128i b2 = _mm_set1_epi8(0x04);
    const __m128i b3 = _mm_set1_epi8(0x08);
    const __m128i m0 = _mm_setr_epi8(
        0, 12, 8, 4, 1, 13, 9, 5, 2, 14, 10, 6, 3, 15, 11, 7);
    const __m128i m1 = _mm_setr_epi8(
        4, 0, 12, 8, 5, 1, 13, 9, 6, 2, 14, 10, 7, 3, 15, 11);
    const __m128i m2 = _mm_setr_epi8(
        8, 4, 0, 12, 9, 5, 1, 13, 10, 6, 2, 14, 11, 7, 3, 15);
    const __m128i m3 = _mm_setr_epi8(
        12, 8, 4, 0, 13, 9, 5, 1, 14, 10, 6, 2, 15, 11, 7, 3);

    return _mm_or_si128(
        _mm_or_si128(_mm_and_si128(_mm_shuffle_epi8(state, m0), b0),
                     _mm_and_si128(_mm_shuffle_epi8(state, m1), b1)),
        _mm_or_si128(_mm_and_si128(_mm_shuffle_epi8(state, m2), b2),
                     _mm_and_si128(_mm_shuffle_epi8(state, m3), b3)));
}

GIFT_SSSE3_TARGET
static void gift64_shuffle_encrypt_ssse3(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    const __m128i sbox = _mm_setr_epi8(
        0x1, 0xA, 0x4, 0xC, 0x6, 0xF, 0x3, 0x9,
        0x2, 0xD, 0xB, 0x7, 0x5, 0x0, 0x8, 0xE);
    __m128i state = gift_unpack_external(in);
    unsigned round;

    for (round = 0; round < GIFT64_ROUNDS; ++round) {
        state = _mm_shuffle_epi8(sbox, state);
        state = gift_permute(state);
        state = _mm_xor_si128(state, gift_unpack_mask(get_round_mask(ctx, round)));
    }
    gift_pack_external(out, state);
}

GIFT_SSSE3_TARGET
static void gift64_shuffle_decrypt_ssse3(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    const __m128i inv_sbox = _mm_setr_epi8(
        0xD, 0x0, 0x8, 0x6, 0x2, 0xC, 0x4, 0xB,
        0xE, 0x7, 0x1, 0xA, 0x3, 0x9, 0xF, 0x5);
    __m128i state = gift_unpack_external(in);
    int round;

    for (round = (int)GIFT64_ROUNDS - 1; round >= 0; --round) {
        state = _mm_xor_si128(state, gift_unpack_mask(get_round_mask(ctx, (unsigned)round)));
        state = gift_inverse_permute(state);
        state = _mm_shuffle_epi8(inv_sbox, state);
    }
    gift_pack_external(out, state);
}

void gift64_sse_shuffle_key_expand(BlockCipherCtx *ctx, const uint8_t *key)
{
    gift64_T_key_expand(ctx, key);
}

void gift64_sse_shuffle_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    if (__builtin_cpu_supports("ssse3")) {
        gift64_shuffle_encrypt_ssse3(ctx, in, out);
    } else {
        gift64_T_encrypt_block(ctx, in, out);
    }
}

void gift64_sse_shuffle_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    if (__builtin_cpu_supports("ssse3")) {
        gift64_shuffle_decrypt_ssse3(ctx, in, out);
    } else {
        gift64_T_decrypt_block(ctx, in, out);
    }
}

