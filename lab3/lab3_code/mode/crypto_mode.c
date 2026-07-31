#include "crypto_mode.h"
#include "crypto_common.h"
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

// GF(128)乘法 - 用于GCM
static void gf128_mul(const uint8_t *a, const uint8_t *b, uint8_t *result)
{
    uint8_t v[16];
    uint8_t z[16] = {0};
    memcpy(v, b, 16);
    
    for (int i = 0; i < 16; i++) {
        uint8_t byte = a[i];
        for (int bit = 7; bit >= 0; bit--) {
            if (byte & (1 << bit)) {
                for (int j = 0; j < 16; j++) {
                    z[j] ^= v[j];
                }
            }
            /* 左移v */
            uint8_t carry = (v[15] & 0x01) ? 0xE1 : 0x00;
            for (int j = 15; j > 0; j--) {
                v[j] = (v[j] >> 1) | ((v[j-1] & 0x01) << 7);
            }
            v[0] = (v[0] >> 1) ^ carry;
        }
    }
    memcpy(result, z, 16);
}

/* XTS的GF(128)乘法（用于tweak更新） */
static void xts_gf128_mul_by_alpha(uint8_t *tweak)
{
    uint8_t carry = (tweak[15] & 0x01) ? 0x87 : 0x00; /* 0x87 = 0x80 ^ 0x07 */
    int i;
    
    for (i = 15; i > 0; i--) {
        tweak[i] = (tweak[i] >> 1) | ((tweak[i-1] & 0x01) << 7);
    }
    tweak[0] = (tweak[0] >> 1) ^ carry;
}

/* 递增计数器（CTR模式） */
static void inc_counter(uint8_t *counter)
{
    int i;
    for (i = 15; i >= 0; i--) {
        if (++counter[i] != 0) break;
    }
}

/* 安全清零 */
static void secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

// ==================== CTR模式 ====================

void crypto_ctr_encrypt(BlockCipherCtx *ctx, BlockEncFunc enc,
                          const uint8_t iv[16], const uint8_t plain[],
                          uint8_t cipher[], uint64_t data_len)
{
    uint8_t counter[16];
    uint64_t i;
    
    memcpy(counter, iv, 16);
    
    for (i = 0; i < data_len; i += 16) {
        uint8_t keystream[16];
        uint64_t remaining = data_len - i;
        uint64_t block_len = (remaining < 16) ? remaining : 16;
        uint64_t j;
        
        enc(ctx, counter, keystream);
        
        for (j = 0; j < block_len; j++) {
            cipher[i + j] = plain[i + j] ^ keystream[j];
        }
        
        inc_counter(counter);
    }
}

void crypto_ctr_decrypt(BlockCipherCtx *ctx, BlockEncFunc enc,
                          const uint8_t iv[16], const uint8_t cipher[],
                          uint8_t plain[], uint64_t data_len)
{
    crypto_ctr_encrypt(ctx, enc, iv, cipher, plain, data_len);
}

// ==================== GCM模式 ====================

/* 预计算H表（用于加速GHASH） */
static void precompute_gcm_h_table(const uint8_t H[16], uint8_t table[16][16])
{
    int i;
    memcpy(table[0], H, 16);
    for (i = 1; i < 16; i++) {
        gf128_mul(table[i-1], H, table[i]);
    }
}

/* GHASH计算 */
static void gcm_ghash(const uint8_t *data, uint64_t data_len,
                       const uint8_t h_table[16][16], uint8_t result[16])
{
    uint64_t block_count = data_len / 16;
    uint64_t i;
    
    memset(result, 0, 16);
    
    for (i = 0; i < block_count; i++) {
        int j;
        for (j = 0; j < 16; j++) {
            result[j] ^= data[i * 16 + j];
        }
        
        /* 乘以H */
        {
            uint8_t mul_result[16];
            gf128_mul(result, h_table[0], mul_result);
            memcpy(result, mul_result, 16);
        }
    }
    
    /* 处理剩余数据 */
    {
        uint64_t rem = data_len % 16;
        if (rem > 0) {
            uint8_t padded[16] = {0};
            int j;
            memcpy(padded, data + block_count * 16, rem);
            for (j = 0; j < 16; j++) {
                result[j] ^= padded[j];
            }
            {
                uint8_t mul_result[16];
                gf128_mul(result, h_table[0], mul_result);
                memcpy(result, mul_result, 16);
            }
        }
    }
}

void crypto_gcm_encrypt(BlockCipherCtx *ctx, BlockEncFunc enc,
                          const uint8_t key[16], const uint8_t *iv, uint64_t iv_len,
                          const uint8_t plain[], uint8_t cipher[], uint8_t tag[16],
                          uint64_t data_len, const uint8_t ad[], uint64_t ad_len)
{
    uint8_t H[16] = {0};
    uint8_t h_table[16][16];
    uint8_t j0[16] = {0};
    uint8_t counter[16];
    uint8_t j0_enc[16];
    uint8_t *ghash_data;
    uint64_t ad_padded_len, data_padded_len, total_len;
    uint64_t i;
    (void)key;
    
    /* 1. 计算H = AES_K(0^128) */
    enc(ctx, H, H);
    
    /* 2. 预计算H表 */
    precompute_gcm_h_table(H, h_table);
    
    /* 3. 构造J0 (初始计数器) - 仅支持12字节IV */
    if (iv_len != 12) {
        /* 简化处理：仅支持12字节IV */
        return;
    }
    memcpy(j0, iv, 12);
    j0[15] = 0x01;
    
    /* 4. 加密明文（CTR模式） */
    memcpy(counter, j0, 16);
    inc_counter(counter); /* 从1开始 */
    
    for (i = 0; i < data_len; i += 16) {
        uint8_t keystream[16];
        uint64_t remaining = data_len - i;
        uint64_t block_len = (remaining < 16) ? remaining : 16;
        uint64_t j;
        
        enc(ctx, counter, keystream);
        
        for (j = 0; j < block_len; j++) {
            cipher[i + j] = plain[i + j] ^ keystream[j];
        }
        
        inc_counter(counter);
    }
    
    /* 5. 计算GHASH */
    {
        uint64_t ad_bits = ad_len * 8;
        uint64_t data_bits = data_len * 8;
        uint64_t *len_ptr;
        
        ad_padded_len = ((ad_len + 15) / 16) * 16;
        data_padded_len = ((data_len + 15) / 16) * 16;
        total_len = ad_padded_len + data_padded_len + 16;
        
        ghash_data = (uint8_t*)malloc(total_len);
        if (!ghash_data) return;
        
        memset(ghash_data, 0, total_len);
        
        /* 复制AD和密文 */
        if (ad_len > 0) {
            memcpy(ghash_data, ad, ad_len);
        }
        memcpy(ghash_data + ad_padded_len, cipher, data_len);
        
        /* 添加长度字段 */
        len_ptr = (uint64_t*)(ghash_data + ad_padded_len + data_padded_len);
        len_ptr[0] = (uint64_t)__builtin_bswap64(ad_bits);
        len_ptr[1] = (uint64_t)__builtin_bswap64(data_bits);
        
        /* 计算GHASH */
        gcm_ghash(ghash_data, total_len, h_table, tag);
        
        free(ghash_data);
    }
    
    /* 6. 计算TAG = GHASH ^ AES_K(J0) */
    enc(ctx, j0, j0_enc);
    for (i = 0; i < 16; i++) {
        tag[i] ^= j0_enc[i];
    }
}

int crypto_gcm_decrypt(BlockCipherCtx *ctx, BlockEncFunc enc,
                          const uint8_t key[16], const uint8_t *iv, uint64_t iv_len,
                          const uint8_t cipher[], uint8_t plain[], const uint8_t tag[16],
                          uint64_t data_len, const uint8_t ad[], uint64_t ad_len)
{
    uint8_t H[16] = {0};
    uint8_t h_table[16][16];
    uint8_t j0[16] = {0};
    uint8_t counter[16];
    uint8_t j0_enc[16];
    uint8_t *ghash_data;
    uint8_t calc_tag[16];
    uint64_t ad_padded_len, data_padded_len, total_len;
    uint64_t i;
    int cmp;
    (void)key;
    
    /* 1. 计算H = AES_K(0^128) */
    enc(ctx, H, H);
    
    /* 2. 预计算H表 */
    precompute_gcm_h_table(H, h_table);
    
    /* 3. 构造J0 - 仅支持12字节IV */
    if (iv_len != 12) {
        return -1;
    }
    memcpy(j0, iv, 12);
    j0[15] = 0x01;
    
    /* 4. 先解密（CTR模式） */
    memcpy(counter, j0, 16);
    inc_counter(counter);
    
    for (i = 0; i < data_len; i += 16) {
        uint8_t keystream[16];
        uint64_t remaining = data_len - i;
        uint64_t block_len = (remaining < 16) ? remaining : 16;
        uint64_t j;
        
        enc(ctx, counter, keystream);
        
        for (j = 0; j < block_len; j++) {
            plain[i + j] = cipher[i + j] ^ keystream[j];
        }
        
        inc_counter(counter);
    }
    
    /* 5. 计算GHASH验证TAG */
    {
        uint64_t ad_bits = ad_len * 8;
        uint64_t data_bits = data_len * 8;
        uint64_t *len_ptr;
        
        ad_padded_len = ((ad_len + 15) / 16) * 16;
        data_padded_len = ((data_len + 15) / 16) * 16;
        total_len = ad_padded_len + data_padded_len + 16;
        
        ghash_data = (uint8_t*)malloc(total_len);
        if (!ghash_data) return -1;
        
        memset(ghash_data, 0, total_len);
        
        if (ad_len > 0) {
            memcpy(ghash_data, ad, ad_len);
        }
        memcpy(ghash_data + ad_padded_len, cipher, data_len);
        
        len_ptr = (uint64_t*)(ghash_data + ad_padded_len + data_padded_len);
        len_ptr[0] = (uint64_t)__builtin_bswap64(ad_bits);
        len_ptr[1] = (uint64_t)__builtin_bswap64(data_bits);
        
        gcm_ghash(ghash_data, total_len, h_table, calc_tag);
        
        free(ghash_data);
    }
    
    /* 6. 计算最终TAG */
    enc(ctx, j0, j0_enc);
    for (i = 0; i < 16; i++) {
        calc_tag[i] ^= j0_enc[i];
    }
    
    /* 7. 比较TAG（常量时间比较） */
    cmp = 0;
    for (i = 0; i < 16; i++) {
        cmp |= calc_tag[i] ^ tag[i];
    }
    
    if (cmp != 0) {
        secure_zero(plain, data_len);
        return -1;
    }
    
    return 0;
}

// ==================== XTS模式 ====================

void crypto_xts_encrypt(BlockCipherCtx *ctx, BlockEncFunc enc, BlockDecFunc dec,
                          const uint8_t tweak0[16], const uint8_t plain[],
                          uint8_t cipher[], uint64_t data_len)
{
    uint8_t tweak[16];
    uint8_t t_enc[16];
    uint64_t i;
    (void)dec;
    
    memcpy(tweak, tweak0, 16);
    
    /* 加密tweak */
    enc(ctx, tweak, t_enc);
    
    for (i = 0; i < data_len; i += 16) {
        uint8_t block[16] = {0};
        uint8_t encrypted[16];
        uint64_t remaining = data_len - i;
        uint64_t block_len = (remaining < 16) ? remaining : 16;
        int j;
        
        memcpy(block, plain + i, block_len);
        
        /* 异或tweak */
        for (j = 0; j < 16; j++) {
            block[j] ^= t_enc[j];
        }
        
        /* 加密块 */
        enc(ctx, block, encrypted);
        
        /* 异或tweak */
        for (j = 0; j < 16; j++) {
            encrypted[j] ^= t_enc[j];
        }
        
        memcpy(cipher + i, encrypted, block_len);
        
        /* 更新tweak */
        xts_gf128_mul_by_alpha(tweak);
        enc(ctx, tweak, t_enc);
    }
}

void crypto_xts_decrypt(BlockCipherCtx *ctx, BlockEncFunc enc, BlockDecFunc dec,
                          const uint8_t tweak0[16], const uint8_t cipher[],
                          uint8_t plain[], uint64_t data_len)
{
    uint8_t tweak[16];
    uint8_t t_enc[16];
    uint64_t i;
    (void)enc;
    
    memcpy(tweak, tweak0, 16);
    
    /* 加密tweak */
    enc(ctx, tweak, t_enc);
    
    for (i = 0; i < data_len; i += 16) {
        uint8_t block[16] = {0};
        uint8_t decrypted[16];
        uint64_t remaining = data_len - i;
        uint64_t block_len = (remaining < 16) ? remaining : 16;
        int j;
        
        memcpy(block, cipher + i, block_len);
        
        /* 异或tweak */
        for (j = 0; j < 16; j++) {
            block[j] ^= t_enc[j];
        }
        
        /* 解密块 */
        dec(ctx, block, decrypted);
        
        /* 异或tweak */
        for (j = 0; j < 16; j++) {
            decrypted[j] ^= t_enc[j];
        }
        
        memcpy(plain + i, decrypted, block_len);
        
        /* 更新tweak */
        xts_gf128_mul_by_alpha(tweak);
        enc(ctx, tweak, t_enc);
    }
}

