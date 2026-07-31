#include "aes.h"
#include <immintrin.h>
#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
#define AESNI_TARGET __attribute__((target("aes,sse2")))
#else
#define AESNI_TARGET
#endif

AESNI_TARGET
static inline void aes128_ni_store_rk(BlockCipherCtx *ctx, unsigned round, __m128i key)
{
    uint8_t *base = (uint8_t *)(void *)ctx->rk;
    _mm_storeu_si128((__m128i *)(void *)(base + 16U * round), key);
}

AESNI_TARGET
static inline __m128i aes128_ni_load_rk(const BlockCipherCtx *ctx, unsigned round)
{
    const uint8_t *base = (const uint8_t *)(const void *)ctx->rk;
    return _mm_loadu_si128((const __m128i *)(const void *)(base + 16U * round));
}

#define AES128_NI_EXPAND_STEP(key_value, rcon_value)                  \
    do {                                                              \
        __m128i _assist =                                             \
            _mm_aeskeygenassist_si128((key_value), (rcon_value));     \
        _assist = _mm_shuffle_epi32(_assist, _MM_SHUFFLE(3, 3, 3, 3));\
                                                                     \
        __m128i _next = (key_value);                                  \
        _next = _mm_xor_si128(_next, _mm_slli_si128(_next, 4));      \
        _next = _mm_xor_si128(_next, _mm_slli_si128(_next, 4));      \
        _next = _mm_xor_si128(_next, _mm_slli_si128(_next, 4));      \
        (key_value) = _mm_xor_si128(_next, _assist);                  \
    } while (0)

AESNI_TARGET
void aes128_ni_key_expand(BlockCipherCtx *ctx, const uint8_t *key)
{
    __m128i round_key;

    ctx->block_bits = 128;
    ctx->key_bits = 128;

    round_key = _mm_loadu_si128((const __m128i *)(const void *)key);
    aes128_ni_store_rk(ctx, 0, round_key);

    AES128_NI_EXPAND_STEP(round_key, 0x01);
    aes128_ni_store_rk(ctx, 1, round_key);
    AES128_NI_EXPAND_STEP(round_key, 0x02);
    aes128_ni_store_rk(ctx, 2, round_key);
    AES128_NI_EXPAND_STEP(round_key, 0x04);
    aes128_ni_store_rk(ctx, 3, round_key);
    AES128_NI_EXPAND_STEP(round_key, 0x08);
    aes128_ni_store_rk(ctx, 4, round_key);
    AES128_NI_EXPAND_STEP(round_key, 0x10);
    aes128_ni_store_rk(ctx, 5, round_key);
    AES128_NI_EXPAND_STEP(round_key, 0x20);
    aes128_ni_store_rk(ctx, 6, round_key);
    AES128_NI_EXPAND_STEP(round_key, 0x40);
    aes128_ni_store_rk(ctx, 7, round_key);
    AES128_NI_EXPAND_STEP(round_key, 0x80);
    aes128_ni_store_rk(ctx, 8, round_key);
    AES128_NI_EXPAND_STEP(round_key, 0x1B);
    aes128_ni_store_rk(ctx, 9, round_key);
    AES128_NI_EXPAND_STEP(round_key, 0x36);
    aes128_ni_store_rk(ctx, 10, round_key);
}

AESNI_TARGET
void aes128_ni_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    __m128i state = _mm_loadu_si128((const __m128i *)(const void *)in);

    state = _mm_xor_si128(state, aes128_ni_load_rk(ctx, 0));

    for (unsigned round = 1; round < 10; ++round) {
        state = _mm_aesenc_si128(state, aes128_ni_load_rk(ctx, round));
    }

    state = _mm_aesenclast_si128(state, aes128_ni_load_rk(ctx, 10));
    _mm_storeu_si128((__m128i *)(void *)out, state);
}

AESNI_TARGET
void aes128_ni_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    __m128i state = _mm_loadu_si128((const __m128i *)(const void *)in);

    state = _mm_xor_si128(state, aes128_ni_load_rk(ctx, 10));

    for (int round = 9; round >= 1; --round) {
        __m128i dec_key = _mm_aesimc_si128(aes128_ni_load_rk(ctx,
                                                             (unsigned)round));
        state = _mm_aesdec_si128(state, dec_key);
    }

    state = _mm_aesdeclast_si128(state, aes128_ni_load_rk(ctx, 0));
    _mm_storeu_si128((__m128i *)(void *)out, state);
}

#undef AES128_NI_EXPAND_STEP
#undef AESNI_TARGET

