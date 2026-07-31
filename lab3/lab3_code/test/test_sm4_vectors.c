#include "crypto_common.h"
#include "sm4.h"
#include <stdbool.h>
#include <string.h>

// SM4 测试向量 来源于 http://c.gb688.cn/bzgk/gb/showGb?type=online&hcno=7803DE42D3BC5E80B0C3E5D8E873D56A
static const uint8_t key[16] = {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10};
static const uint8_t pt[16]  = {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10};
static const uint8_t ct_ref[16] = {0x68,0x1e,0xdf,0x34,0xd2,0x06,0x96,0x5e,0x86,0xb3,0xe9,0x4f,0x53,0x6e,0x42,0x46};

// 基础算法测试
static bool sm4_basic_test(void)
{
    BlockCipherCtx ctx;
    uint8_t ct_out[16], pt_out[16];
    bool ret = 1;

    printf("======================= 基础SM4测试 =======================\n");
    sm4_key_expand(&ctx, key);
    sm4_encrypt_block(&ctx, pt, ct_out);

    print_hex("加密输出", ct_out, 16);
    if(memcmp(ct_out, ct_ref, 16) == 0)
    {
        printf("[PASS] 基础加密通过\n");
    }
    else
    {
        printf("[FAIL] 基础加密不通过\n");
        ret = 0;
    }

    sm4_decrypt_block(&ctx, ct_ref, pt_out);
    if(memcmp(pt_out, pt, 16) == 0)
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
static bool sm4_T_table_test(void)
{
    BlockCipherCtx ctx_t;
    uint8_t ct_t[16], pt_t[16];
    bool ret = 1;

    printf("===================== T表优化SM4测试 ======================\n");
    sm4_T_key_expand(&ctx_t, key);
    sm4_T_encrypt_block(&ctx_t, pt, ct_t);

    print_hex("加密输出", ct_t, 16);
    if(memcmp(ct_t, ct_ref, 16) == 0)
    {
        printf("[PASS] T表优化加密通过\n");
    }
    else
    {
        printf("[FAIL] T表优化加密不通过\n");
        ret = 0;
    }

    sm4_T_decrypt_block(&ctx_t, ct_ref, pt_t);
    if(memcmp(pt_t, pt, 16) == 0)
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
static bool sm4_sse_shuffle_test(void)
{
    BlockCipherCtx ctx_shuf;
    uint8_t ct_shuf[16], pt_shuf[16];
    bool ret = true;

    printf("================== Shuffle优化SM4测试 =====================\n");
    sm4_sse_shuffle_key_expand(&ctx_shuf, key);
    sm4_sse_shuffle_encrypt_block(&ctx_shuf, pt, ct_shuf);

    print_hex("加密输出", ct_shuf, 16);
    if(memcmp(ct_shuf, ct_ref, 16) == 0)
    {
        printf("[PASS] Shuffle优化加密通过\n");
    }
    else
    {
        printf("[FAIL] Shuffle优化加密不通过\n");
        ret = false;
    }

    sm4_sse_shuffle_decrypt_block(&ctx_shuf, ct_shuf, pt_shuf);
    if(memcmp(pt_shuf, pt, 16) == 0)
    {
        printf("[PASS] Shuffle优化解密通过\n");
    }
    else
    {
        printf("[FAIL] Shuffle优化解密不通过\n");
        ret = false;
    }
    printf("===========================================================\n");
    return ret;
}

int main(void)
{
    bool base_result, t_result, shuffle_result;
    printf("=================== SM4算法实现正确性测试 =================\n");
    print_hex("明文", pt, sizeof(pt));
    print_hex("密钥", key, sizeof(key));
    print_hex("参考密文", ct_ref, sizeof(ct_ref));
    printf("\n");

    base_result = sm4_basic_test();
    t_result = sm4_T_table_test();
    shuffle_result = sm4_sse_shuffle_test();

    printf("\n====================== 测试汇总 ===========================\n");
    if(base_result && t_result && shuffle_result)
    {
        printf("[ALL PASS]\n");
    }
    else
    {
        if(!base_result) printf(" - 基础SM4实现异常\n");
        if(!t_result) printf(" - T表优化SM4实现异常\n");
        if(!shuffle_result) printf(" - Shuffle优化SM4实现异常\n");
    }
    return 0;
}

