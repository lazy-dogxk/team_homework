#include "crypto_common.h"
#include "aes.h"
#include <stdbool.h>
#include <string.h>
#include <stdio.h>

// AES-128 测试向量 来源于 https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf
static const uint8_t key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
static const uint8_t pt[16] = {0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34};
static const uint8_t ct_ref[16] = {0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32};

// 基础算法测试
static bool aes_basic_test(void)
{
    BlockCipherCtx ctx_base;
    uint8_t ct_out[16], pt_out[16];
    bool ret = true;

    printf("====================== 基础AES128测试 =====================\n");
    
    aes128_key_expand(&ctx_base, key);
    aes128_encrypt_block(&ctx_base, pt, ct_out);

    print_hex("加密输出", ct_out, 16);
    if(memcmp(ct_out, ct_ref, 16) == 0)
    {
        printf("[PASS] 基础AES加密通过\n");
    }
    else
    {
        printf("[FAIL] 基础AES加密不通过\n");
        ret = false;
    }

    aes128_decrypt_block(&ctx_base, ct_ref, pt_out);
    if(memcmp(pt_out, pt, 16) == 0)
    {
        printf("[PASS] 基础AES解密通过\n");
    }
    else
    {
        printf("[FAIL] 基础AES解密不通过\n");
        ret = false;
    }
    printf("===========================================================\n");
    return ret;
}

// T表优化算法测试
static bool aes_T_table_test(void)
{
    BlockCipherCtx ctx_t;
    uint8_t ct_t[16], pt_t[16];
    bool ret = true;

    printf("====================== T表优化AES128测试 ==================\n");
    
    aes128_T_key_expand(&ctx_t, key);
    aes128_T_encrypt_block(&ctx_t, pt, ct_t);

    print_hex("加密输出", ct_t, 16);
    if(memcmp(ct_t, ct_ref, 16) == 0)
    {
        printf("[PASS] T表优化加密通过\n");
    }
    else
    {
        printf("[FAIL] T表优化加密不通过\n");
        ret = false;
    }

    aes128_T_decrypt_block(&ctx_t, ct_ref, pt_t);
    if(memcmp(pt_t, pt, 16) == 0)
    {
        printf("[PASS] T表优化解密通过\n");
    }
    else
    {
        printf("[FAIL] T表优化解密不通过\n");
        ret = false;
    }
    printf("===========================================================\n");
    return ret;
}

// AES-NI优化算法测试
static bool aes_ni_test(void)
{
    BlockCipherCtx ctx_sh;
    uint8_t ct_sh[16], pt_sh[16];
    bool ret = true;

    printf("================== AES-NI优化AES128测试 ===================\n");

    aes128_ni_key_expand(&ctx_sh, key);
    aes128_ni_encrypt_block(&ctx_sh, pt, ct_sh);
    
    print_hex("加密输出", ct_sh, 16);
    if(memcmp(ct_sh, ct_ref, 16) == 0)
    {
        printf("[PASS] AES-NI优化加密通过\n");
    }
    else
    {
        printf("[FAIL] AES-NI优化加密不通过\n");
        ret = false;
    }

    aes128_ni_decrypt_block(&ctx_sh, ct_ref, pt_sh);
    if(memcmp(pt_sh, pt, 16) == 0)
    {
        printf("[PASS] AES-NI优化解密通过\n");
    }
    else
    {
        printf("[FAIL] AES-NI优化解密不通过\n");
        ret = false;
    }

    printf("===========================================================\n");
    return ret;
}

int main(void)
{
    bool base_result, t_result, ni_result;
    printf("================ AES-128算法实现正确性测试 ================\n");
    print_hex("明文", pt, sizeof(pt));
    print_hex("密钥", key, sizeof(key));
    print_hex("参考密文", ct_ref, sizeof(ct_ref));
    printf("\n");
    
    base_result = aes_basic_test();
    t_result = aes_T_table_test();
    ni_result = aes_ni_test();

    printf("\n======================= 测试汇总 ==========================\n");
    if(base_result && t_result && ni_result)
    {
        printf("[ALL PASS]\n");
    }
    else
    {
        if(!base_result) printf(" - 原始基础AES128实现错误\n");
        if(!t_result) printf(" - T表查表优化AES128实现错误\n");
        if(!ni_result) printf(" - AES-NI优化AES128实现异常\n");
    }
    return 0;
}

