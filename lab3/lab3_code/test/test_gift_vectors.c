#include "crypto_common.h"
#include "gift.h"
#include <stdbool.h>
#include <string.h>

// GIFT64 测试向量  来源于 https://github.com/giftcipher/gift
static const uint8_t key[16] = {0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
static const uint8_t pt[8] = { 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
static const uint8_t ct_ref[8] = {0xc1, 0xb7, 0x1f, 0x66, 0x16, 0x0f, 0xf5, 0x87};

// 基础算法测试
static bool gift64_basic_test(void)
{
    BlockCipherCtx ctx;
    uint8_t ct_out[8], pt_out[8];
    bool ret = 1;

    printf("===================== 基础GIFT64测试 ======================\n");
    gift64_key_expand(&ctx, key);
    gift64_encrypt_block(&ctx, pt, ct_out);

    print_hex("加密输出", ct_out, 8);
    if(memcmp(ct_out, ct_ref, 8) == 0)
    {
        printf("[PASS] 基础加密通过\n");
    }
    else
    {
        printf("[FAIL] 基础加密不通过\n");
        ret = 0;
    }

    gift64_decrypt_block(&ctx, ct_ref, pt_out);
    if(memcmp(pt_out, pt, 8) == 0)
    {
        printf("[PASS] 基础解密通过\n");
    }
    else
    {
        printf("[FAIL] 基础解密不通过\n");
        ret = 0;
    }
    printf("===========================================================\n");
    return ret;
}

// T表优化算法测试
static bool gift64_T_table_test(void)
{
    BlockCipherCtx ctx_t;
    uint8_t ct_t[8], pt_t[8];
    bool ret = 1;

    printf("==================== T表优化GIFT64测试 ====================\n");
    gift64_T_key_expand(&ctx_t, key);
    gift64_T_encrypt_block(&ctx_t, pt, ct_t);

    print_hex("加密输出", ct_t, 8);
    if(memcmp(ct_t, ct_ref, 8) == 0)
    {
        printf("[PASS] T表优化加密通过\n");
    }
    else
    {
        printf("[FAIL] T表优化加密不通过\n");
        ret = 0;
    }

    gift64_T_decrypt_block(&ctx_t, ct_ref, pt_t);
    if(memcmp(pt_t, pt, 8) == 0)
    {
        printf("[PASS] T表优化解密通过\n");
    }
    else
    {
        printf("[FAIL] T表优化解密不通过\n");
        ret = 0;
    }
    printf("===========================================================\n");
    return ret;
}

// shuffle优化算法测试
static bool gift64_sse_shuffle_test(void)
{
    BlockCipherCtx ctx_shuf;
    uint8_t ct_shuf[8], pt_shuf[8];
    bool ret = 1;

    printf("================== Shuffle优化GIFT64测试 ==================\n");
    gift64_sse_shuffle_key_expand(&ctx_shuf, key);
    gift64_sse_shuffle_encrypt_block(&ctx_shuf, pt, ct_shuf);

    print_hex("加密输出", ct_shuf, 8);
    if(memcmp(ct_shuf, ct_ref, 8) == 0)
    {
        printf("[PASS] Shuffle优化加密通过\n");
    }
    else
    {
        printf("[FAIL] Shuffle优化加密不通过\n");
        ret = 0;
    }

    gift64_sse_shuffle_decrypt_block(&ctx_shuf, ct_shuf, pt_shuf);
    if(memcmp(pt_shuf, pt, 8) == 0)
    {
        printf("[PASS] Shuffle优化解密通过\n");
    }
    else
    {
        printf("[FAIL] Shuffle优化解密不通过\n");
        ret = 0;
    }
    printf("===========================================================\n");
    return ret;
}

int main(void)
{
    bool base_result, t_result, shuffle_result;
    printf("================== GIFT64算法实现正确性测试 ===============\n");
    print_hex("明文", pt, sizeof(pt));
    print_hex("密钥", key, sizeof(key));
    print_hex("参考密文", ct_ref, sizeof(ct_ref));
    printf("\n");

    base_result = gift64_basic_test();
    t_result = gift64_T_table_test();
    shuffle_result = gift64_sse_shuffle_test();

    printf("\n======================= 测试汇总 ==========================\n");
    if(base_result && t_result && shuffle_result)
    {
        printf("[ALL PASS]\n");
    }
    else
    {
        if(!base_result) printf(" - 基础GIFT64实现异常\n");
        if(!t_result) printf(" - T表优化GIFT64实现异常\n");
        if(!shuffle_result) printf(" - Shuffle优化GIFT64实现异常\n");
    }
    return 0;
}

