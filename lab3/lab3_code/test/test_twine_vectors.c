#include "crypto_common.h"
#include "twine.h"
#include <stdbool.h>
#include <string.h>

// TWINE80 测试向量  来源于 https://github.com/amoallim15/xtwine
static const uint8_t key[10] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99};
static const uint8_t pt[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef};
static const uint8_t ct_ref[8] = {0x7c, 0x1f, 0x0f, 0x80, 0xb1, 0xdf, 0x9c, 0x28};

// 基础算法测试
static bool twine80_basic_test(void)
{
    BlockCipherCtx ctx;
    uint8_t ct_out[8], pt_out[8];
    bool ret = 1;

    printf("==================== 基础TWINE80测试 ======================\n");
    twine80_key_expand(&ctx, key);
    twine80_encrypt_block(&ctx, pt, ct_out);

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

    twine80_decrypt_block(&ctx, ct_ref, pt_out);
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
static bool twine80_T_table_test(void)
{
    BlockCipherCtx ctx_t;
    uint8_t ct_t[8], pt_t[8];
    bool ret = 1;

    printf("==================== T表优化TWINE80测试 ===================\n");
    twine80_T_key_expand(&ctx_t, key);
    twine80_T_encrypt_block(&ctx_t, pt, ct_t);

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

    twine80_T_decrypt_block(&ctx_t, ct_ref, pt_t);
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
static bool twine80_sse_shuffle_test(void)
{
    BlockCipherCtx ctx_shuf;
    uint8_t ct_shuf[8], pt_shuf[8];
    bool ret = 1;

    printf("================== Shuffle优化TWINE80测试 =================\n");
    twine80_sse_shuffle_key_expand(&ctx_shuf, key);
    twine80_sse_shuffle_encrypt_block(&ctx_shuf, pt, ct_shuf);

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

    twine80_sse_shuffle_decrypt_block(&ctx_shuf, ct_shuf, pt_shuf);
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
    printf("================ TWINE80算法实现正确性测试 ================\n");
    print_hex("明文", pt, sizeof(pt));
    print_hex("密钥", key, sizeof(key));
    print_hex("参考密文", ct_ref, sizeof(ct_ref));
    printf("\n");

    base_result = twine80_basic_test();
    t_result = twine80_T_table_test();
    shuffle_result = twine80_sse_shuffle_test();

    printf("\n======================= 测试汇总 ==========================\n");
    if(base_result && t_result && shuffle_result)
    {
        printf("[ALL PASS]\n");
    }
    else
    {
        if(!base_result) printf(" - 基础TWINE80实现异常\n");
        if(!t_result) printf(" - T表优化TWINE80实现异常\n");
        if(!shuffle_result) printf(" - Shuffle优化TWINE80实现异常\n");
    }
    return 0;
}

