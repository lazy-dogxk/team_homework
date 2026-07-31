#ifndef CRYPTO_MODE_H
#define CRYPTO_MODE_H

#include "crypto_common.h"
#include <stdint.h>

/* 多块加密函数类型 */
typedef void (*BlockEncFunc)(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);
typedef void (*BlockDecFunc)(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

/******************************
 * CTR 模式接口
 ******************************/
void crypto_ctr_encrypt(BlockCipherCtx *ctx, BlockEncFunc enc,
                          const uint8_t iv[16], const uint8_t plain[],
                          uint8_t cipher[], uint64_t data_len);

void crypto_ctr_decrypt(BlockCipherCtx *ctx, BlockEncFunc enc,
                          const uint8_t iv[16], const uint8_t cipher[],
                          uint8_t plain[], uint64_t data_len);

/******************************
 * GCM 模式接口
 ******************************/
void crypto_gcm_encrypt(BlockCipherCtx *ctx, BlockEncFunc enc,
                          const uint8_t key[16], const uint8_t *iv, uint64_t iv_len,
                          const uint8_t plain[], uint8_t cipher[], uint8_t tag[16],
                          uint64_t data_len, const uint8_t ad[], uint64_t ad_len);

int crypto_gcm_decrypt(BlockCipherCtx *ctx, BlockEncFunc enc,
                          const uint8_t key[16], const uint8_t *iv, uint64_t iv_len,
                          const uint8_t cipher[], uint8_t plain[], const uint8_t tag[16],
                          uint64_t data_len, const uint8_t ad[], uint64_t ad_len);

/******************************
 * XTS 模式接口
 ******************************/
void crypto_xts_encrypt(BlockCipherCtx *ctx, BlockEncFunc enc, BlockDecFunc dec,
                          const uint8_t tweak0[16], const uint8_t plain[],
                          uint8_t cipher[], uint64_t data_len);

void crypto_xts_decrypt(BlockCipherCtx *ctx, BlockEncFunc enc, BlockDecFunc dec,
                          const uint8_t tweak0[16], const uint8_t cipher[],
                          uint8_t plain[], uint64_t data_len);

#endif

