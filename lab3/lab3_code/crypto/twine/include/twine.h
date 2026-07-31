#ifndef TWINE_H
#define TWINE_H

#include "crypto_common.h"

// TWINE-80 基础实现
void twine80_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void twine80_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void twine80_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// TWINE-80 T表优化
void twine80_T_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void twine80_T_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void twine80_T_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// TWINE-80 shuffle优化
void twine80_sse_shuffle_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void twine80_sse_shuffle_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void twine80_sse_shuffle_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

#endif /* TWINE_H */

