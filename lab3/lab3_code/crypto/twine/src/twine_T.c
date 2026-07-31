#include "twine.h"
#include <stdint.h>

#define TWINE80_ROUNDS 36U

#define TWINE_F_ENTRY(z, odd, s) \
    ((uint8_t)((z) | (((odd) ^ (s)) << 4)))
    
#define TWINE_F_ROW(odd) \
    TWINE_F_ENTRY(0x0, (odd), 0xC), TWINE_F_ENTRY(0x1, (odd), 0x0), \
    TWINE_F_ENTRY(0x2, (odd), 0xF), TWINE_F_ENTRY(0x3, (odd), 0xA), \
    TWINE_F_ENTRY(0x4, (odd), 0x2), TWINE_F_ENTRY(0x5, (odd), 0xB), \
    TWINE_F_ENTRY(0x6, (odd), 0x9), TWINE_F_ENTRY(0x7, (odd), 0x5), \
    TWINE_F_ENTRY(0x8, (odd), 0x8), TWINE_F_ENTRY(0x9, (odd), 0x3), \
    TWINE_F_ENTRY(0xA, (odd), 0xD), TWINE_F_ENTRY(0xB, (odd), 0x7), \
    TWINE_F_ENTRY(0xC, (odd), 0x1), TWINE_F_ENTRY(0xD, (odd), 0xE), \
    TWINE_F_ENTRY(0xE, (odd), 0x6), TWINE_F_ENTRY(0xF, (odd), 0x4)

static const uint8_t TWINE_F_TABLE[256] = {
    TWINE_F_ROW(0x0), TWINE_F_ROW(0x1), TWINE_F_ROW(0x2), TWINE_F_ROW(0x3),
    TWINE_F_ROW(0x4), TWINE_F_ROW(0x5), TWINE_F_ROW(0x6), TWINE_F_ROW(0x7),
    TWINE_F_ROW(0x8), TWINE_F_ROW(0x9), TWINE_F_ROW(0xA), TWINE_F_ROW(0xB),
    TWINE_F_ROW(0xC), TWINE_F_ROW(0xD), TWINE_F_ROW(0xE), TWINE_F_ROW(0xF)
};

static uint64_t twine_load_packed(const uint8_t in[8])
{
    uint64_t state = 0;
    unsigned i;

    for (i = 0; i < 8U; ++i) {
        const uint8_t swapped =
            (uint8_t)((in[i] >> 4) | (uint8_t)(in[i] << 4));
        state |= (uint64_t)swapped << (8U * i);
    }
    return state;
}

static void twine_store_packed(uint8_t out[8], uint64_t state)
{
    unsigned i;

    for (i = 0; i < 8U; ++i) {
        const uint8_t value = (uint8_t)(state >> (8U * i));
        out[i] = (uint8_t)((value >> 4) | (uint8_t)(value << 4));
    }
}

static uint64_t twine_round_key_mask(uint32_t round_key)
{
    uint64_t mask = 0;
    unsigned j;

    for (j = 0; j < 8U; ++j) {
        const uint8_t value = (uint8_t)((round_key >> (28U - 4U * j)) & 0x0FU);
        mask |= (uint64_t)value << (8U * j);
    }
    return mask;
}

static uint64_t twine_f_table(uint64_t state, uint64_t key_mask)
{
    const uint64_t keyed = state ^ key_mask;
    uint64_t result = 0;
    unsigned j;

    for (j = 0; j < 8U; ++j) {
        // 使用T表查找
        const uint8_t index = (uint8_t)(keyed >> (8U * j));
        result |= (uint64_t)TWINE_F_TABLE[index] << (8U * j);
    }
    return result ^ key_mask;
}

#define TWINE_NIBBLE(x, i) (((x) >> (4U * (i))) & UINT64_C(0xF))
#define TWINE_MOVE(x, src, dst) (TWINE_NIBBLE((x), (src)) << (4U * (dst)))

static uint64_t twine_permute(uint64_t x)
{
    return TWINE_MOVE(x, 0, 5)  | TWINE_MOVE(x, 1, 0)  |
           TWINE_MOVE(x, 2, 1)  | TWINE_MOVE(x, 3, 4)  |
           TWINE_MOVE(x, 4, 7)  | TWINE_MOVE(x, 5, 12) |
           TWINE_MOVE(x, 6, 3)  | TWINE_MOVE(x, 7, 8)  |
           TWINE_MOVE(x, 8, 13) | TWINE_MOVE(x, 9, 6)  |
           TWINE_MOVE(x, 10, 9) | TWINE_MOVE(x, 11, 2) |
           TWINE_MOVE(x, 12, 15)| TWINE_MOVE(x, 13, 10)|
           TWINE_MOVE(x, 14, 11)| TWINE_MOVE(x, 15, 14);
}

static uint64_t twine_inverse_permute(uint64_t x)
{
    return TWINE_MOVE(x, 0, 1)  | TWINE_MOVE(x, 1, 2)  |
           TWINE_MOVE(x, 2, 11) | TWINE_MOVE(x, 3, 6)  |
           TWINE_MOVE(x, 4, 3)  | TWINE_MOVE(x, 5, 0)  |
           TWINE_MOVE(x, 6, 9)  | TWINE_MOVE(x, 7, 4)  |
           TWINE_MOVE(x, 8, 7)  | TWINE_MOVE(x, 9, 10) |
           TWINE_MOVE(x, 10, 13)| TWINE_MOVE(x, 11, 14)|
           TWINE_MOVE(x, 12, 5) | TWINE_MOVE(x, 13, 8) |
           TWINE_MOVE(x, 14, 15)| TWINE_MOVE(x, 15, 12);
}

void twine80_T_key_expand(BlockCipherCtx *ctx, const uint8_t *key)
{
    twine80_key_expand(ctx, key);
}

void twine80_T_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint64_t state = twine_load_packed(in);
    unsigned round;

    for (round = 0; round < TWINE80_ROUNDS - 1U; ++round) {
        state = twine_f_table(state, twine_round_key_mask(ctx->rk[round]));
        state = twine_permute(state);
    }
    state = twine_f_table(state, twine_round_key_mask(ctx->rk[TWINE80_ROUNDS - 1U]));
    twine_store_packed(out, state);
}

void twine80_T_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint64_t state = twine_load_packed(in);
    int round;

    for (round = (int)TWINE80_ROUNDS - 1; round >= 1; --round) {
        state = twine_f_table(state, twine_round_key_mask(ctx->rk[(unsigned)round]));
        state = twine_inverse_permute(state);
    }
    state = twine_f_table(state, twine_round_key_mask(ctx->rk[0]));
    twine_store_packed(out, state);
}

