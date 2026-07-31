#include "twine.h"
#include <immintrin.h>
#include <stdint.h>

#define TWINE80_ROUNDS 36U
#define TWINE_SSSE3_TARGET __attribute__((target("ssse3")))

TWINE_SSSE3_TARGET
static __m128i twine_unpack(const uint8_t in[8])
{
    const __m128i nibble_mask = _mm_set1_epi8(0x0F);
    const __m128i bytes =
        _mm_loadl_epi64((const __m128i *)(const void *)in);
    const __m128i high =
        _mm_and_si128(_mm_srli_epi16(bytes, 4), nibble_mask);
    const __m128i low = _mm_and_si128(bytes, nibble_mask);

    return _mm_unpacklo_epi8(high, low);
}

TWINE_SSSE3_TARGET
static void twine_pack(uint8_t out[8], __m128i state)
{
    const __m128i gather_even = _mm_setr_epi8(
        0, 2, 4, 6, 8, 10, 12, 14,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80);
    const __m128i gather_odd = _mm_setr_epi8(
        1, 3, 5, 7, 9, 11, 13, 15,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80,
        (char)0x80, (char)0x80, (char)0x80, (char)0x80);
    const __m128i high =
        _mm_slli_epi16(_mm_shuffle_epi8(state, gather_even), 4);
    const __m128i low = _mm_shuffle_epi8(state, gather_odd);

    _mm_storel_epi64((__m128i *)(void *)out, _mm_or_si128(high, low));
}

TWINE_SSSE3_TARGET
static __m128i twine_key_vector(uint32_t round_key)
{
    return _mm_setr_epi8(
        (char)((round_key >> 28) & 0x0F), 0,
        (char)((round_key >> 24) & 0x0F), 0,
        (char)((round_key >> 20) & 0x0F), 0,
        (char)((round_key >> 16) & 0x0F), 0,
        (char)((round_key >> 12) & 0x0F), 0,
        (char)((round_key >> 8) & 0x0F), 0,
        (char)((round_key >> 4) & 0x0F), 0,
        (char)(round_key & 0x0F), 0);
}

TWINE_SSSE3_TARGET
static __m128i twine_f(__m128i state, uint32_t round_key)
{
    const __m128i sbox = _mm_setr_epi8(
        0xC, 0x0, 0xF, 0xA, 0x2, 0xB, 0x9, 0x5,
        0x8, 0x3, 0xD, 0x7, 0x1, 0xE, 0x6, 0x4);
    const __m128i odd_lanes = _mm_setr_epi8(
        0, (char)0xFF, 0, (char)0xFF,
        0, (char)0xFF, 0, (char)0xFF,
        0, (char)0xFF, 0, (char)0xFF,
        0, (char)0xFF, 0, (char)0xFF);
    const __m128i keyed = _mm_xor_si128(state, twine_key_vector(round_key));
    __m128i substituted = _mm_shuffle_epi8(sbox, keyed);

    substituted = _mm_and_si128(_mm_slli_si128(substituted, 1), odd_lanes);
    return _mm_xor_si128(state, substituted);
}

TWINE_SSSE3_TARGET
static void twine80_shuffle_encrypt_ssse3(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    const __m128i permute = _mm_setr_epi8(
        1, 2, 11, 6, 3, 0, 9, 4,
        7, 10, 13, 14, 5, 8, 15, 12);
    __m128i state = twine_unpack(in);
    unsigned round;

    for (round = 0; round < TWINE80_ROUNDS - 1U; ++round) {
        state = twine_f(state, ctx->rk[round]);
        state = _mm_shuffle_epi8(state, permute);
    }
    state = twine_f(state, ctx->rk[TWINE80_ROUNDS - 1U]);
    twine_pack(out, state);
}

TWINE_SSSE3_TARGET
static void twine80_shuffle_decrypt_ssse3(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    const __m128i inverse_permute = _mm_setr_epi8(
        5, 0, 1, 4, 7, 12, 3, 8,
        13, 6, 9, 2, 15, 10, 11, 14);
    __m128i state = twine_unpack(in);
    int round;

    for (round = (int)TWINE80_ROUNDS - 1; round >= 1; --round) {
        state = twine_f(state, ctx->rk[(unsigned)round]);
        state = _mm_shuffle_epi8(state, inverse_permute);
    }
    state = twine_f(state, ctx->rk[0]);
    twine_pack(out, state);
}

void twine80_sse_shuffle_key_expand(BlockCipherCtx *ctx, const uint8_t *key)
{
    twine80_key_expand(ctx, key);
}

void twine80_sse_shuffle_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    if (__builtin_cpu_supports("ssse3")) {
        twine80_shuffle_encrypt_ssse3(ctx, in, out);
    } else {
        twine80_T_encrypt_block(ctx, in, out);
    }
}

void twine80_sse_shuffle_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    if (__builtin_cpu_supports("ssse3")) {
        twine80_shuffle_decrypt_ssse3(ctx, in, out);
    } else {
        twine80_T_decrypt_block(ctx, in, out);
    }
}

