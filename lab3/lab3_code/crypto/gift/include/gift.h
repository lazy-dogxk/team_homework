#ifndef GIFT_H
#define GIFT_H

#include "crypto_common.h"

// GIFT-64 基础实现
void gift64_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void gift64_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void gift64_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// GIFT-64 T表优化
void gift64_T_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void gift64_T_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void gift64_T_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// GIFT-64 shuffle优化
void gift64_sse_shuffle_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void gift64_sse_shuffle_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void gift64_sse_shuffle_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

#endif /* GIFT_H */

