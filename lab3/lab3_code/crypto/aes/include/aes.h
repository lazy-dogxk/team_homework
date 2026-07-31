#ifndef AES_H
#define AES_H

#include "crypto_common.h"

// AES-128基础实现
void aes128_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void aes128_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void aes128_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// AES-128 T表优化
void aes128_T_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void aes128_T_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void aes128_T_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// AES-128 AES-NI硬件加速优化
void aes128_ni_key_expand(BlockCipherCtx *ctx, const uint8_t *key);
void aes128_ni_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
void aes128_ni_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

#endif /* AES_H */

