#include "gift.h"
#include <stdint.h>

#define GIFT64_ROUNDS 28

static const uint8_t GIFT_S[16] = {
    0x1, 0xA, 0x4, 0xC, 0x6, 0xF, 0x3, 0x9,
    0x2, 0xD, 0xB, 0x7, 0x5, 0x0, 0x8, 0xE
};

static const uint8_t GIFT_S_INV[16] = {
    0xD, 0x0, 0x8, 0x6, 0x2, 0xC, 0x4, 0xB,
    0xE, 0x7, 0x1, 0xA, 0x3, 0x9, 0xF, 0x5
};

static const uint8_t GIFT_P[64] = {
     0, 17, 34, 51, 48,  1, 18, 35, 32, 49,  2, 19, 16, 33, 50,  3,
     4, 21, 38, 55, 52,  5, 22, 39, 36, 53,  6, 23, 20, 37, 54,  7,
     8, 25, 42, 59, 56,  9, 26, 43, 40, 57, 10, 27, 24, 41, 58, 11,
    12, 29, 46, 63, 60, 13, 30, 47, 44, 61, 14, 31, 28, 45, 62, 15
};

static const uint8_t GIFT_P_INV[64] = {
     0,  5, 10, 15, 16, 21, 26, 31, 32, 37, 42, 47, 48, 53, 58, 63,
    12,  1,  6, 11, 28, 17, 22, 27, 44, 33, 38, 43, 60, 49, 54, 59,
     8, 13,  2,  7, 24, 29, 18, 23, 40, 45, 34, 39, 56, 61, 50, 55,
     4,  9, 14,  3, 20, 25, 30, 19, 36, 41, 46, 35, 52, 57, 62, 51
};

static const uint8_t GIFT_RC[GIFT64_ROUNDS] = {
    0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3E, 0x3D, 0x3B,
    0x37, 0x2F, 0x1E, 0x3C, 0x39, 0x33, 0x27, 0x0E,
    0x1D, 0x3A, 0x35, 0x2B, 0x16, 0x2C, 0x18, 0x30,
    0x21, 0x02, 0x05, 0x0B
};

static uint64_t load_be64(const uint8_t in[8])
{
    uint64_t x = 0;

    for (unsigned i = 0; i < 8; ++i) {
        x = (x << 8) | in[i];
    }
    return x;
}

static void store_be64(uint8_t out[8], uint64_t x)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)x;
        x >>= 8;
    }
}

static uint16_t load_be16(const uint8_t in[2])
{
    return (uint16_t)(((uint16_t)in[0] << 8) | in[1]);
}

static uint16_t rotr16(uint16_t x, unsigned n)
{
    return (uint16_t)((x >> n) | (uint16_t)(x << (16U - n)));
}

static uint64_t gift64_subcells(uint64_t state)
{
    uint64_t result = 0;

    for (unsigned i = 0; i < 16; ++i) {
        uint8_t nibble = (uint8_t)((state >> (4U * i)) & 0x0FU);
        result |= (uint64_t)GIFT_S[nibble] << (4U * i);
    }
    return result;
}

static uint64_t gift64_inv_subcells(uint64_t state)
{
    uint64_t result = 0;

    for (unsigned i = 0; i < 16; ++i) {
        uint8_t nibble = (uint8_t)((state >> (4U * i)) & 0x0FU);
        result |= (uint64_t)GIFT_S_INV[nibble] << (4U * i);
    }
    return result;
}

static uint64_t gift64_permbits(uint64_t state)
{
    uint64_t result = 0;

    for (unsigned i = 0; i < 64; ++i) {
        result |= ((state >> i) & UINT64_C(1)) << GIFT_P[i];
    }
    return result;
}

static uint64_t gift64_inv_permbits(uint64_t state)
{
    uint64_t result = 0;

    for (unsigned i = 0; i < 64; ++i) {
        result |= ((state >> i) & UINT64_C(1)) << GIFT_P_INV[i];
    }
    return result;
}

static uint64_t gift64_add_round_key(uint64_t state, uint32_t rk, uint8_t rc)
{
    uint16_t v = (uint16_t)rk;
    uint16_t u = (uint16_t)(rk >> 16);

    for (unsigned i = 0; i < 16; ++i) {
        state ^= (uint64_t)((v >> i) & 1U) << (4U * i);
        state ^= (uint64_t)((u >> i) & 1U) << (4U * i + 1U);
    }

    for (unsigned i = 0; i < 6; ++i) {
        state ^= (uint64_t)((rc >> i) & 1U) << (4U * i + 3U);
    }

    state ^= UINT64_C(1) << 63;
    return state;
}

void gift64_key_expand(BlockCipherCtx *ctx, const uint8_t *key)
{
    uint16_t k[8];

    ctx->block_bits = 64;
    ctx->key_bits = 128;

    for (unsigned i = 0; i < 8; ++i) {
        k[7U - i] = load_be16(key + 2U * i);
    }

    for (unsigned round = 0; round < GIFT64_ROUNDS; ++round) {
        uint16_t old_k0 = k[0];
        uint16_t old_k1 = k[1];

        ctx->rk[round] = ((uint32_t)k[1] << 16) | k[0];

        k[0] = k[2];
        k[1] = k[3];
        k[2] = k[4];
        k[3] = k[5];
        k[4] = k[6];
        k[5] = k[7];
        k[6] = rotr16(old_k0, 12);
        k[7] = rotr16(old_k1, 2);
    }
}

void gift64_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint64_t state = load_be64(in);

    for (unsigned round = 0; round < GIFT64_ROUNDS; ++round) {
        state = gift64_subcells(state);
        state = gift64_permbits(state);
        state = gift64_add_round_key(state, ctx->rk[round], GIFT_RC[round]);
    }

    store_be64(out, state);
}

void gift64_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint64_t state = load_be64(in);

    for (int round = GIFT64_ROUNDS - 1; round >= 0; --round) {
        state = gift64_add_round_key(state, ctx->rk[round], GIFT_RC[round]);
        state = gift64_inv_permbits(state);
        state = gift64_inv_subcells(state);
    }

    store_be64(out, state);
}

