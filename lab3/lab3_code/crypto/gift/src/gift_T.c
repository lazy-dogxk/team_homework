#include "gift.h"
#include <stdint.h>
#include <string.h>

#define GIFT64_ROUNDS 28U

static const uint8_t GIFT_S_INV[16] = {
    0xD, 0x0, 0x8, 0x6, 0x2, 0xC, 0x4, 0xB,
    0xE, 0x7, 0x1, 0xA, 0x3, 0x9, 0xF, 0x5
};

static const uint8_t GIFT_RC[GIFT64_ROUNDS] = {
    0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3E, 0x3D, 0x3B,
    0x37, 0x2F, 0x1E, 0x3C, 0x39, 0x33, 0x27, 0x0E,
    0x1D, 0x3A, 0x35, 0x2B, 0x16, 0x2C, 0x18, 0x30,
    0x21, 0x02, 0x05, 0x0B
};

#define GIFT_P_DST(n, b) \
    (4U * ((unsigned)(n) / 4U + \
           4U * (((unsigned)(b) + 4U - (unsigned)(n) % 4U) & 3U)) + \
     (unsigned)(b))
     
#define GIFT_T_BIT(n, s, b) \
    ((((uint64_t)(s) >> (b)) & UINT64_C(1)) << GIFT_P_DST((n), (b)))
    
#define GIFT_T_ENTRY(n, s) \
    (GIFT_T_BIT((n), (s), 0) | GIFT_T_BIT((n), (s), 1) | \
     GIFT_T_BIT((n), (s), 2) | GIFT_T_BIT((n), (s), 3))
     
#define GIFT_T_ROW(n) { \
    GIFT_T_ENTRY((n), 0x1), GIFT_T_ENTRY((n), 0xA), \
    GIFT_T_ENTRY((n), 0x4), GIFT_T_ENTRY((n), 0xC), \
    GIFT_T_ENTRY((n), 0x6), GIFT_T_ENTRY((n), 0xF), \
    GIFT_T_ENTRY((n), 0x3), GIFT_T_ENTRY((n), 0x9), \
    GIFT_T_ENTRY((n), 0x2), GIFT_T_ENTRY((n), 0xD), \
    GIFT_T_ENTRY((n), 0xB), GIFT_T_ENTRY((n), 0x7), \
    GIFT_T_ENTRY((n), 0x5), GIFT_T_ENTRY((n), 0x0), \
    GIFT_T_ENTRY((n), 0x8), GIFT_T_ENTRY((n), 0xE) \
}

static const uint64_t GIFT_T[16][16] = {
    GIFT_T_ROW(0),  GIFT_T_ROW(1),  GIFT_T_ROW(2),  GIFT_T_ROW(3),
    GIFT_T_ROW(4),  GIFT_T_ROW(5),  GIFT_T_ROW(6),  GIFT_T_ROW(7),
    GIFT_T_ROW(8),  GIFT_T_ROW(9),  GIFT_T_ROW(10), GIFT_T_ROW(11),
    GIFT_T_ROW(12), GIFT_T_ROW(13), GIFT_T_ROW(14), GIFT_T_ROW(15)
};


#define GIFT_IP_DST(n, b) \
    (4U * (4U * ((unsigned)(n) % 4U) + \
           (((unsigned)(b) + 4U - (unsigned)(n) / 4U) & 3U)) + \
     (unsigned)(b))
     
#define GIFT_IP_BIT(n, x, b) \
    ((((uint64_t)(x) >> (b)) & UINT64_C(1)) << GIFT_IP_DST((n), (b)))
    
#define GIFT_IP_ENTRY(n, x) \
    (GIFT_IP_BIT((n), (x), 0) | GIFT_IP_BIT((n), (x), 1) | \
     GIFT_IP_BIT((n), (x), 2) | GIFT_IP_BIT((n), (x), 3))
     
#define GIFT_IP_ROW(n) { \
    GIFT_IP_ENTRY((n), 0x0), GIFT_IP_ENTRY((n), 0x1), \
    GIFT_IP_ENTRY((n), 0x2), GIFT_IP_ENTRY((n), 0x3), \
    GIFT_IP_ENTRY((n), 0x4), GIFT_IP_ENTRY((n), 0x5), \
    GIFT_IP_ENTRY((n), 0x6), GIFT_IP_ENTRY((n), 0x7), \
    GIFT_IP_ENTRY((n), 0x8), GIFT_IP_ENTRY((n), 0x9), \
    GIFT_IP_ENTRY((n), 0xA), GIFT_IP_ENTRY((n), 0xB), \
    GIFT_IP_ENTRY((n), 0xC), GIFT_IP_ENTRY((n), 0xD), \
    GIFT_IP_ENTRY((n), 0xE), GIFT_IP_ENTRY((n), 0xF) \
}

static const uint64_t GIFT_IP[16][16] = {
    GIFT_IP_ROW(0),  GIFT_IP_ROW(1),  GIFT_IP_ROW(2),  GIFT_IP_ROW(3),
    GIFT_IP_ROW(4),  GIFT_IP_ROW(5),  GIFT_IP_ROW(6),  GIFT_IP_ROW(7),
    GIFT_IP_ROW(8),  GIFT_IP_ROW(9),  GIFT_IP_ROW(10), GIFT_IP_ROW(11),
    GIFT_IP_ROW(12), GIFT_IP_ROW(13), GIFT_IP_ROW(14), GIFT_IP_ROW(15)
};

static uint64_t load_be64(const uint8_t in[8])
{
    uint64_t x = 0;
    unsigned i;

    for (i = 0; i < 8U; ++i) {
        x = (x << 8) | in[i];
    }
    return x;
}

static void store_be64(uint8_t out[8], uint64_t x)
{
    int i;

    for (i = 7; i >= 0; --i) {
        out[i] = (uint8_t)x;
        x >>= 8;
    }
}

static uint64_t gift64_round_mask(uint32_t rk, uint8_t rc)
{
    const uint16_t v = (uint16_t)rk;
    const uint16_t u = (uint16_t)(rk >> 16);
    uint64_t mask = UINT64_C(1) << 63;
    unsigned i;

    for (i = 0; i < 16U; ++i) {
        mask |= (uint64_t)((v >> i) & 1U) << (4U * i);
        mask |= (uint64_t)((u >> i) & 1U) << (4U * i + 1U);
    }
    for (i = 0; i < 6U; ++i) {
        mask |= (uint64_t)((rc >> i) & 1U) << (4U * i + 3U);
    }
    return mask;
}

static uint64_t get_round_mask(const BlockCipherCtx *ctx, unsigned round)
{
    return (uint64_t)ctx->rk[2U * round] | ((uint64_t)ctx->rk[2U * round + 1U] << 32);
}

void gift64_T_key_expand(BlockCipherCtx *ctx, const uint8_t *key)
{
    BlockCipherCtx base;
    unsigned round;

    gift64_key_expand(&base, key);
    memset(ctx, 0, sizeof(*ctx));
    ctx->block_bits = 64;
    ctx->key_bits = 128;

    for (round = 0; round < GIFT64_ROUNDS; ++round) {
        const uint64_t mask = gift64_round_mask(base.rk[round], GIFT_RC[round]);
        ctx->rk[2U * round] = (uint32_t)mask;
        ctx->rk[2U * round + 1U] = (uint32_t)(mask >> 32);
    }
}

void gift64_T_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint64_t state = load_be64(in);
    unsigned round;

    for (round = 0; round < GIFT64_ROUNDS; ++round) {
        uint64_t next = 0;
        unsigned nibble;
        // 使用T表查找
        for (nibble = 0; nibble < 16U; ++nibble) {
            next ^= GIFT_T[nibble][(state >> (4U * nibble)) & 0x0FU];
        }
        state = next ^ get_round_mask(ctx, round);
    }
    store_be64(out, state);
}

void gift64_T_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint64_t state = load_be64(in);
    int round;

    for (round = (int)GIFT64_ROUNDS - 1; round >= 0; --round) {
        uint64_t permuted = 0;
        uint64_t next = 0;
        unsigned nibble;

        state ^= get_round_mask(ctx, (unsigned)round);
        // 使用T表查找
        for (nibble = 0; nibble < 16U; ++nibble) {
            permuted ^= GIFT_IP[nibble][(state >> (4U * nibble)) & 0x0FU];
        }
        for (nibble = 0; nibble < 16U; ++nibble) {
            const uint8_t value = GIFT_S_INV[(permuted >> (4U * nibble)) & 0x0FU];
            next |= (uint64_t)value << (4U * nibble);
        }
        state = next;
    }
    store_be64(out, state);
}

