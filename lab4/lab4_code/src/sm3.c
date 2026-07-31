#include "sm3_internal.h"

#include <string.h>

static const uint32_t SM3_IV[8] = {
    UINT32_C(0x7380166F), UINT32_C(0x4914B2B9),
    UINT32_C(0x172442D7), UINT32_C(0xDA8A0600),
    UINT32_C(0xA96F30BC), UINT32_C(0x163138AA),
    UINT32_C(0xE38DEE4D), UINT32_C(0xB0FB0E4E)
};

static uint32_t rotl32(uint32_t value, unsigned count)
{
    count &= 31U;
    if (count == 0U) {
        return value;
    }
    return (value << count) | (value >> (32U - count));
}

static uint32_t sm3_p0(uint32_t x)
{
    return x ^ rotl32(x, 9) ^ rotl32(x, 17);
}

static uint32_t sm3_p1(uint32_t x)
{
    return x ^ rotl32(x, 15) ^ rotl32(x, 23);
}

uint32_t sm3_load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

void sm3_store_be32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

void sm3_expand_words(uint32_t w[68])
{
    unsigned j;

    for (j = 16U; j < 68U; ++j) {
        const uint32_t x =
            w[j - 16U] ^ w[j - 9U] ^ rotl32(w[j - 3U], 15);
        w[j] = sm3_p1(x) ^ rotl32(w[j - 13U], 7) ^ w[j - 6U];
    }
}

void sm3_compress_expanded(uint32_t state[8],
                           const uint32_t w[68],
                           const uint32_t wp[64])
{
    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];
    unsigned j;

    for (j = 0; j < 64U; ++j) {
        const uint32_t tj =
            rotl32(j < 16U ? UINT32_C(0x79CC4519)
                           : UINT32_C(0x7A879D8A),
                   j);
        const uint32_t a12 = rotl32(a, 12);
        const uint32_t ss1 = rotl32(a12 + e + tj, 7);
        const uint32_t ss2 = ss1 ^ a12;
        uint32_t ff;
        uint32_t gg;
        uint32_t tt1;
        uint32_t tt2;

        if (j < 16U) {
            ff = a ^ b ^ c;
            gg = e ^ f ^ g;
        } else {
            ff = (a & b) | (a & c) | (b & c);
            gg = (e & f) | ((~e) & g);
        }

        tt1 = ff + d + ss2 + wp[j];
        tt2 = gg + h + ss1 + w[j];
        d = c;
        c = rotl32(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = rotl32(f, 19);
        f = e;
        e = sm3_p0(tt2);
    }

    state[0] ^= a;
    state[1] ^= b;
    state[2] ^= c;
    state[3] ^= d;
    state[4] ^= e;
    state[5] ^= f;
    state[6] ^= g;
    state[7] ^= h;
}

void sm3_compress_portable(uint32_t state[8],
                           const uint8_t *blocks,
                           size_t block_count)
{
    while (block_count-- != 0U) {
        uint32_t w[68];
        uint32_t wp[64];
        unsigned j;

        for (j = 0; j < 16U; ++j) {
            w[j] = sm3_load_be32(blocks + 4U * j);
        }
        sm3_expand_words(w);
        for (j = 0; j < 64U; ++j) {
            wp[j] = w[j] ^ w[j + 4U];
        }
        sm3_compress_expanded(state, w, wp);
        blocks += SM3_BLOCK_SIZE;
    }
}

void sm3_init(sm3_ctx *ctx)
{
    memcpy(ctx->state, SM3_IV, sizeof(SM3_IV));
    ctx->total_len = 0;
    ctx->buffer_len = 0;
}

void sm3_update(sm3_ctx *ctx, const void *data_ptr, size_t len)
{
    const uint8_t *data = (const uint8_t *)data_ptr;

    ctx->total_len += (uint64_t)len;
    if (ctx->buffer_len != 0U) {
        const size_t needed = SM3_BLOCK_SIZE - ctx->buffer_len;
        const size_t take = len < needed ? len : needed;

        memcpy(ctx->buffer + ctx->buffer_len, data, take);
        ctx->buffer_len += take;
        data += take;
        len -= take;
        if (ctx->buffer_len == SM3_BLOCK_SIZE) {
            sm3_compress_portable(ctx->state, ctx->buffer, 1);
            ctx->buffer_len = 0;
        }
    }

    if (len >= SM3_BLOCK_SIZE) {
        const size_t block_count = len / SM3_BLOCK_SIZE;
        sm3_compress_portable(ctx->state, data, block_count);
        data += block_count * SM3_BLOCK_SIZE;
        len -= block_count * SM3_BLOCK_SIZE;
    }

    if (len != 0U) {
        memcpy(ctx->buffer, data, len);
        ctx->buffer_len = len;
    }
}

void sm3_final(sm3_ctx *ctx, uint8_t digest[SM3_DIGEST_SIZE])
{
    const uint64_t bit_len = ctx->total_len << 3;
    size_t used = ctx->buffer_len;
    unsigned i;

    ctx->buffer[used++] = 0x80;
    if (used > 56U) {
        memset(ctx->buffer + used, 0, SM3_BLOCK_SIZE - used);
        sm3_compress_portable(ctx->state, ctx->buffer, 1);
        used = 0;
    }
    memset(ctx->buffer + used, 0, 56U - used);
    for (i = 0; i < 8U; ++i) {
        ctx->buffer[56U + i] =
            (uint8_t)(bit_len >> (56U - 8U * i));
    }
    sm3_compress_portable(ctx->state, ctx->buffer, 1);

    for (i = 0; i < 8U; ++i) {
        sm3_store_be32(digest + 4U * i, ctx->state[i]);
    }
}

void sm3_hash_with_compress(const void *data_ptr, size_t len, uint8_t *digest,
                            sm3_compress_fn compress)
{
    const uint8_t *data = (const uint8_t *)data_ptr;
    uint32_t state[8];
    uint8_t tail[2U * SM3_BLOCK_SIZE];
    const size_t full_blocks = len / SM3_BLOCK_SIZE;
    const size_t remaining = len % SM3_BLOCK_SIZE;
    const size_t tail_blocks = remaining < 56U ? 1U : 2U;
    const uint64_t bit_len = (uint64_t)len << 3;
    unsigned i;

    memcpy(state, SM3_IV, sizeof(state));
    if (full_blocks != 0U) {
        compress(state, data, full_blocks);
        data += full_blocks * SM3_BLOCK_SIZE;
    }

    memset(tail, 0, tail_blocks * SM3_BLOCK_SIZE);
    memcpy(tail, data, remaining);
    tail[remaining] = 0x80;
    for (i = 0; i < 8U; ++i) {
        tail[tail_blocks * SM3_BLOCK_SIZE - 8U + i] =
            (uint8_t)(bit_len >> (56U - 8U * i));
    }
    compress(state, tail, tail_blocks);

    for (i = 0; i < 8U; ++i) {
        sm3_store_be32(digest + 4U * i, state[i]);
    }
}

void sm3_hash_portable(const void *data, size_t len,
                       uint8_t digest[SM3_DIGEST_SIZE])
{
    sm3_hash_with_compress(data, len, digest, sm3_compress_portable);
}

uint32_t sm3_padded_word(const uint8_t *input, size_t len,
                         size_t block_index, unsigned word_index,
                         size_t block_count)
{
    const size_t total_size = block_count * SM3_BLOCK_SIZE;
    const size_t start =
        block_index * SM3_BLOCK_SIZE + (size_t)word_index * 4U;
    const uint64_t bit_len = (uint64_t)len << 3;
    uint32_t value = 0;
    unsigned byte_index;

    for (byte_index = 0; byte_index < 4U; ++byte_index) {
        const size_t position = start + byte_index;
        uint8_t byte = 0;

        if (position < len) {
            byte = input[position];
        } else if (position == len) {
            byte = 0x80;
        } else if (position >= total_size - 8U) {
            const unsigned shift =
                (unsigned)((total_size - 1U - position) * 8U);
            byte = (uint8_t)(bit_len >> shift);
        }
        value = (value << 8) | byte;
    }
    return value;
}

void sm3_hash_many_portable(const uint8_t *const inputs[], size_t count,
                            size_t len, uint8_t *outputs)
{
    size_t i;

    for (i = 0; i < count; ++i) {
        sm3_hash_portable(inputs[i], len, outputs + i * SM3_DIGEST_SIZE);
    }
}
