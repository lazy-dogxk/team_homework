#include "aes.h"
#include "crypto_common.h"
#include "crypto_mode.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

void print_hex_line16(const char *name, const uint8_t *data, int len)
{
    int idx = 0;
    size_t name_len = strlen(name);
    if (name_len > 0)
    {
        printf("%s", name);
    }
    for (; idx < len; idx++)
    {
        if (idx != 0 && idx % 16 == 0)
        {
            printf("\n");
            printf("         ");
        }
        printf("%02x ", data[idx]);
    }
    printf("\n");
}

static bool test_aes_gcm(void)
{
    static const uint8_t key[16] = {0};
    static const uint8_t iv[12] = {0};
    static const uint8_t plaintext[16] = {0};
    static const uint8_t ciphertext_ref[16] = {
        0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92,
        0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe, 0x78
    };

    BlockCipherCtx ctx;
    uint8_t ciphertext[16];
    uint8_t decrypted[16];
    uint8_t tag[16];
    bool enc_ok = true, dec_ok = true;

    printf("======================== GCM模式 ==========================\n");
    printf("    明文:");
    print_hex_line16("", plaintext, sizeof(plaintext));
    printf("    密钥:");
    print_hex_line16("", key, sizeof(key));

    aes128_ni_key_expand(&ctx, key);
    crypto_gcm_encrypt(&ctx, aes128_ni_encrypt_block, key, iv, sizeof(iv), plaintext, ciphertext, tag, sizeof(plaintext), NULL, 0);

    printf("加密密文:");
    print_hex_line16("", ciphertext, sizeof(ciphertext));

    if (memcmp(ciphertext, ciphertext_ref, sizeof(ciphertext)) != 0)
    {
        enc_ok = false;
    }

    int gcm_ret = crypto_gcm_decrypt(&ctx, aes128_ni_encrypt_block, key, iv, sizeof(iv), ciphertext, decrypted, tag, sizeof(ciphertext), NULL, 0);

    printf("解密明文:");
    print_hex_line16("", decrypted, sizeof(decrypted));
    if (gcm_ret != 0 || memcmp(decrypted, plaintext, sizeof(decrypted)) != 0)
    {
        dec_ok = false;
    }

    printf("                                  加密 [%s]   解密 [%s]\n", enc_ok ? "PASS" : "FAIL", dec_ok ? "PASS" : "FAIL");
    printf("===========================================================\n");
    return enc_ok && dec_ok;
}

static bool test_aes_ctr(void)
{
    static const uint8_t key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    static const uint8_t iv[16] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
    };
    uint8_t plaintext[37];
    uint8_t ciphertext[37];
    uint8_t decrypted[37];
    BlockCipherCtx ctx;
    bool enc_ok = true, dec_ok = true;

    for (size_t i = 0; i < sizeof(plaintext); ++i)
    {
        plaintext[i] = (uint8_t)(0x40U + i);
    }

    aes128_ni_key_expand(&ctx, key);
    crypto_ctr_encrypt(&ctx, aes128_ni_encrypt_block, iv, plaintext, ciphertext, sizeof(plaintext));
    crypto_ctr_decrypt(&ctx, aes128_ni_encrypt_block, iv, ciphertext, decrypted, sizeof(decrypted));

    printf("======================== CTR模式 ==========================\n");
    printf("    明文:");
    print_hex_line16("", plaintext, sizeof(plaintext));
    printf("    密钥:");
    print_hex_line16("", key, sizeof(key));
    printf("加密密文:");
    print_hex_line16("", ciphertext, sizeof(ciphertext));
    printf("解密明文:");
    print_hex_line16("", decrypted, sizeof(decrypted));

    if (memcmp(decrypted, plaintext, sizeof(plaintext)) != 0)
    {
        enc_ok = dec_ok = false;
    }

    printf("                                  加密 [%s]   解密 [%s]\n", enc_ok ? "PASS" : "FAIL", dec_ok ? "PASS" : "FAIL");
    printf("===========================================================\n");
    return enc_ok && dec_ok;
}

static bool test_aes_xts(void)
{
    static const uint8_t key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const uint8_t tweak[16] = {
        0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00
    };
    uint8_t plaintext[64];
    uint8_t ciphertext[64];
    uint8_t decrypted[64];
    BlockCipherCtx ctx;
    bool enc_ok = true, dec_ok = true;

    for (size_t i = 0; i < sizeof(plaintext); ++i)
    {
        plaintext[i] = (uint8_t)i;
    }

    aes128_ni_key_expand(&ctx, key);
    crypto_xts_encrypt(&ctx, aes128_ni_encrypt_block, aes128_ni_decrypt_block, tweak, plaintext, ciphertext, sizeof(plaintext));
    crypto_xts_decrypt(&ctx, aes128_ni_encrypt_block, aes128_ni_decrypt_block, tweak, ciphertext, decrypted, sizeof(decrypted));

    printf("======================== XTS模式 ==========================\n");
    printf("    明文:");
    print_hex_line16("", plaintext, sizeof(plaintext));
    printf("    密钥:");
    print_hex_line16("", key, sizeof(key));
    printf("加密密文:");
    print_hex_line16("", ciphertext, sizeof(ciphertext));
    printf("解密明文:\n");
    print_hex_line16("", decrypted, sizeof(decrypted));

    if (memcmp(decrypted, plaintext, sizeof(plaintext)) != 0)
    {
        enc_ok = dec_ok = false;
    }

    printf("                                  加密 [%s]   解密 [%s]\n", enc_ok ? "PASS" : "FAIL", dec_ok ? "PASS" : "FAIL");
    printf("===========================================================\n");
    return enc_ok && dec_ok;
}

int main(void)
{
    bool all_ok = true;
    printf("=========== 分组密码工作模式正确性测试 (底层AES) ==========\n\n");

    all_ok &= test_aes_gcm();
    all_ok &= test_aes_ctr();
    all_ok &= test_aes_xts();

    printf("======================= 测试汇总 ==========================\n");
    if (all_ok)
    {
        printf("[ALL PASS]\n");
    }
    else
    {
        printf("[存在模式校验失败]\n");
    }
    return all_ok ? 0 : 1;
}

