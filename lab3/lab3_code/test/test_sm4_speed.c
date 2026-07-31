#include "crypto_common.h"
#include "crypto_mode.h"
#include "sm4.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TEST_LOOP_SINGLE 1000000
#define TEST_LOOP_MODE   100
#define SM4_BLOCK_BYTE   16
#define MODE_BUF_SIZE    (1024 * 1024)

static uint8_t plain_buf[MODE_BUF_SIZE];
static uint8_t cipher_buf[MODE_BUF_SIZE];
static uint8_t iv16[16] = {0};
static uint8_t ad_data[64] = {0};
static uint8_t gcm_tag[16];
static uint8_t tweak16[16] = {0};

static double mode_speed(BlockCipherCtx *ctx, BlockEncFunc enc, BlockDecFunc dec,
                         uint64_t data_size, ModeType mode, int is_encrypt)
{
     return calc_mode_speed(ctx, enc, dec, data_size, TEST_LOOP_MODE, mode,
                           is_encrypt, iv16, plain_buf, cipher_buf, tweak16,
                           gcm_tag, ad_data, sizeof(ad_data));
}

static void sm4_shuffle_enc_adapt(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint8_t tmp_in[64] = {0};
    uint8_t tmp_out[64] = {0};
    memcpy(tmp_in, in, 16);
    sm4_sse_shuffle_encrypt4_blocks(ctx, tmp_in, tmp_out);
    memcpy(out, tmp_out, 16);
}

static void sm4_shuffle_dec_adapt(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    uint8_t tmp_in[64] = {0};
    uint8_t tmp_out[64] = {0};
    memcpy(tmp_in, in, 16);
    sm4_sse_shuffle_decrypt4_blocks(ctx, tmp_in, tmp_out);
    memcpy(out, tmp_out, 16);
}

int main(void)
{
    uint8_t zero_key[16] = {0};
    uint64_t data_size = MODE_BUF_SIZE;

    BlockCipherCtx ctx_base_enc, ctx_base_dec;
    BlockCipherCtx ctx_t_enc, ctx_t_dec;
    BlockCipherCtx ctx_shuffle_enc, ctx_shuffle_dec;

    memset(plain_buf, 0x22, MODE_BUF_SIZE);

    printf("==================== SM4 性能测试 ====================\n");
    printf("单分组循环次数：%d 次 | 分组长度：%d 字节\n\n", TEST_LOOP_SINGLE, SM4_BLOCK_BYTE);

    // 1.基础实现
    sm4_key_expand(&ctx_base_enc, zero_key);
    printf("  [基础实现]  | 加密 | %.2f cycles/byte\n", calc_c_per_byte(sm4_encrypt_block, &ctx_base_enc, TEST_LOOP_SINGLE, SM4_BLOCK_BYTE));
    sm4_key_expand(&ctx_base_dec, zero_key);
    printf("              | 解密 | %.2f cycles/byte\n", calc_c_per_byte(sm4_decrypt_block, &ctx_base_dec, TEST_LOOP_SINGLE, SM4_BLOCK_BYTE));
    printf("------------------------------------------------------\n");
    
    // 2.T表优化实现
    sm4_T_key_expand(&ctx_t_enc, zero_key);
    printf("  [T表优化]   | 加密 | %.2f cycles/byte\n", calc_c_per_byte(sm4_T_encrypt_block, &ctx_t_enc, TEST_LOOP_SINGLE, SM4_BLOCK_BYTE));
    sm4_T_key_expand(&ctx_t_dec, zero_key);
    printf("              | 解密 | %.2f cycles/byte\n", calc_c_per_byte(sm4_T_decrypt_block, &ctx_t_dec, TEST_LOOP_SINGLE, SM4_BLOCK_BYTE));
    printf("------------------------------------------------------\n");
    
    // 3.SSE-Shuffle优化实现
    sm4_sse_shuffle_key_expand(&ctx_shuffle_enc, zero_key);
    printf("[Shuffle优化] | 加密 | %.2f cycles/byte\n", calc_c_per_byte(sm4_sse_shuffle_encrypt4_blocks, &ctx_shuffle_enc, TEST_LOOP_SINGLE, SM4_BLOCK_BYTE * 4));
    sm4_sse_shuffle_key_expand(&ctx_shuffle_dec, zero_key);
    printf("              | 解密 | %.2f cycles/byte\n", calc_c_per_byte(sm4_sse_shuffle_decrypt4_blocks, &ctx_shuffle_dec, TEST_LOOP_SINGLE, SM4_BLOCK_BYTE * 4));
    
    printf("\n=============== SM4 工作模式性能测试 =================\n");
    
    // CTR模式测速
    printf("[CTR/SM4_Shuffle] 加密 | %.2f cycles/byte\n", mode_speed(&ctx_shuffle_enc, sm4_shuffle_enc_adapt, NULL, data_size, MODE_CTR, 1));
    printf("[CTR/SM4_Shuffle] 解密 | %.2f cycles/byte\n\n", mode_speed(&ctx_shuffle_enc, sm4_shuffle_enc_adapt, NULL, data_size, MODE_CTR, 0));

    // XTS模式测速
    printf("[XTS/SM4_Shuffle] 加密 | %.2f cycles/byte\n", mode_speed(&ctx_shuffle_enc, sm4_shuffle_enc_adapt, sm4_shuffle_dec_adapt, data_size, MODE_XTS, 1));
    printf("[XTS/SM4_Shuffle] 解密 | %.2f cycles/byte\n\n", mode_speed(&ctx_shuffle_enc, sm4_shuffle_enc_adapt, sm4_shuffle_dec_adapt, data_size, MODE_XTS, 0));

    // GCM模式测速
    printf("[GCM/SM4_Shuffle] 加密 | %.2f cycles/byte\n", mode_speed(&ctx_shuffle_enc, sm4_shuffle_enc_adapt, NULL, data_size, MODE_GCM, 1));
    printf("[GCM/SM4_Shuffle] 解密 | %.2f cycles/byte\n\n", mode_speed(&ctx_shuffle_enc, sm4_shuffle_enc_adapt, NULL, data_size, MODE_GCM, 0));

    printf("======================================================\n");
    return 0;
}

