#include "twine.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define TWINE80_BLOCK_BYTES 8U
#define TWINE80_KEY_BYTES   10U
#define TWINE80_ROUNDS      36U

static const uint8_t TWINE_S[16] = {
    0xC, 0x0, 0xF, 0xA, 0x2, 0xB, 0x9, 0x5,
    0x8, 0x3, 0xD, 0x7, 0x1, 0xE, 0x6, 0x4
};


static const uint8_t TWINE_PI[16] = {
     5,  0,  1,  4,  7, 12,  3,  8,
    13,  6,  9,  2, 15, 10, 11, 14
};

static const uint8_t TWINE_PI_INV[16] = {
     1,  2, 11,  6,  3,  0,  9,  4,
     7, 10, 13, 14,  5,  8, 15, 12
};

static const uint8_t TWINE_CON[35] = {
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x03, 0x06,
    0x0C, 0x18, 0x30, 0x23, 0x05, 0x0A, 0x14, 0x28,
    0x13, 0x26, 0x0F, 0x1E, 0x3C, 0x3B, 0x35, 0x29,
    0x11, 0x22, 0x07, 0x0E, 0x1C, 0x38, 0x33, 0x25,
    0x09, 0x12, 0x24
};

_Static_assert(sizeof(((BlockCipherCtx *)0)->rk) >=
                   TWINE80_ROUNDS * sizeof(uint32_t),
               "BlockCipherCtx.rk must hold at least 36 uint32_t words");

static void bytes_to_nibbles(const uint8_t *in, size_t byte_count, uint8_t *out)
{
    size_t i;

    for (i = 0; i < byte_count; ++i) {
        out[2U * i] = (uint8_t)(in[i] >> 4);
        out[2U * i + 1U] = (uint8_t)(in[i] & 0x0FU);
    }
}

static void nibbles_to_bytes(const uint8_t *in, size_t byte_count, uint8_t *out)
{
    size_t i;

    for (i = 0; i < byte_count; ++i) {
        out[i] = (uint8_t)((in[2U * i] << 4) | in[2U * i + 1U]);
    }
}

static uint32_t pack_round_key(const uint8_t rk[8])
{
    uint32_t packed = 0;
    unsigned i;

    for (i = 0; i < 8U; ++i) {
        packed = (packed << 4) | (uint32_t)(rk[i] & 0x0FU);
    }
    return packed;
}

static uint8_t get_round_key_nibble(uint32_t packed, unsigned index)
{
    return (uint8_t)((packed >> (28U - 4U * index)) & 0x0FU);
}

static uint32_t extract_round_key(const uint8_t wk[20])
{
    const uint8_t rk[8] = {
        wk[1], wk[3], wk[4], wk[6],
        wk[13], wk[14], wk[15], wk[16]
    };

    return pack_round_key(rk);
}

void twine80_key_expand(BlockCipherCtx *ctx, const uint8_t *key)
{
    uint8_t wk[20];
    unsigned round;

    ctx->block_bits = 64;
    ctx->key_bits = 80;

    bytes_to_nibbles(key, TWINE80_KEY_BYTES, wk);

    for (round = 0; round < TWINE80_ROUNDS; ++round) {
        uint8_t old0, old1, old2, old3;
        unsigned j;

        ctx->rk[round] = extract_round_key(wk);

        if (round == TWINE80_ROUNDS - 1U) {
            break;
        }

        wk[1] ^= TWINE_S[wk[0]];
        wk[4] ^= TWINE_S[wk[16]];
        wk[7] ^= (uint8_t)(TWINE_CON[round] >> 3);
        wk[19] ^= (uint8_t)(TWINE_CON[round] & 0x07U);

        old0 = wk[0];
        old1 = wk[1];
        old2 = wk[2];
        old3 = wk[3];

        for (j = 0; j < 4U; ++j) {
            const unsigned dst = 4U * j;
            wk[dst] = wk[dst + 4U];
            wk[dst + 1U] = wk[dst + 5U];
            wk[dst + 2U] = wk[dst + 6U];
            wk[dst + 3U] = wk[dst + 7U];
        }

        wk[16] = old1;
        wk[17] = old2;
        wk[18] = old3;
        wk[19] = old0;
    }
}

static void twine80_f_layer(uint8_t state[16], uint32_t round_key)
{
    unsigned j;

    for (j = 0; j < 8U; ++j) {
        const uint8_t rk = get_round_key_nibble(round_key, j);
        const uint8_t sbox_in = (uint8_t)(state[2U * j] ^ rk);

        state[2U * j + 1U] ^= TWINE_S[sbox_in];
    }
}

static void twine80_permute(uint8_t state[16])
{
    uint8_t next[16];
    unsigned i;

    for (i = 0; i < 16U; ++i) {
        next[TWINE_PI[i]] = state[i];
    }
    memcpy(state, next, sizeof(next));
}

static void twine80_inverse_permute(uint8_t state[16])
{
    uint8_t previous[16];
    unsigned i;

    for (i = 0; i < 16U; ++i) {
        previous[TWINE_PI_INV[i]] = state[i];
    }
    memcpy(state, previous, sizeof(previous));
}

void twine80_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint8_t state[16];
    unsigned round;

    bytes_to_nibbles(in, TWINE80_BLOCK_BYTES, state);

    for (round = 0; round < TWINE80_ROUNDS - 1U; ++round) {
        twine80_f_layer(state, ctx->rk[round]);
        twine80_permute(state);
    }

    twine80_f_layer(state, ctx->rk[TWINE80_ROUNDS - 1U]);

    nibbles_to_bytes(state, TWINE80_BLOCK_BYTES, out);
}

void twine80_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint8_t state[16];
    int round;

    bytes_to_nibbles(in, TWINE80_BLOCK_BYTES, state);

    for (round = (int)TWINE80_ROUNDS - 1; round >= 1; --round) {
        twine80_f_layer(state, ctx->rk[round]);
        twine80_inverse_permute(state);
    }

    twine80_f_layer(state, ctx->rk[0]);

    nibbles_to_bytes(state, TWINE80_BLOCK_BYTES, out);
}

