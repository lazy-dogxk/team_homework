#ifndef SM4_H
#define SM4_H

#include "crypto_common.h"

// SM4基础实现
void sm4_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void sm4_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void sm4_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// SM4 T表优化
void sm4_T_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void sm4_T_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void sm4_T_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// SM4 shuffle优化
void sm4_sse_shuffle_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void sm4_sse_shuffle_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void sm4_sse_shuffle_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void sm4_sse_shuffle_encrypt4_blocks(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void sm4_sse_shuffle_decrypt4_blocks(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

#endif /* SM4_H */

