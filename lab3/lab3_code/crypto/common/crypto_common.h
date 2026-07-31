#ifndef CRYPTO_COMMON_H
#define CRYPTO_COMMON_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

// 分组密码上下文结构体
typedef struct {
    uint8_t key[32];      // 原始密钥缓冲区
    uint32_t rk[64];      // 轮密钥
    int block_bits;       // 分组比特长度
    int key_bits;         // 原始密钥比特长度
} BlockCipherCtx;

// 分组密码工作模式枚举
typedef enum {
    MODE_CTR,
    MODE_XTS,
    MODE_GCM
} ModeType;

// 分组加密函数指针类型
typedef void (*BlockEncFunc)(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// 分组解密函数指针类型
typedef void (*BlockDecFunc)(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out);

// 十六进制打印工具函数
void print_hex(const char *name, const uint8_t *data, int len);

// 计算加密/解密性能（字节/周期）
double calc_c_per_byte(
    void (*func)(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out),
    BlockCipherCtx *ctx,
    uint64_t loop_cnt,
    int block_byte
);

// 分组密码工作模式性能测速函数
double calc_mode_speed(BlockCipherCtx *ctx, BlockEncFunc enc, BlockDecFunc dec,
                       uint64_t data_len, int loop, ModeType mode_type,
                       int is_encrypt, uint8_t iv[16], uint8_t plain[],
                       uint8_t cipher[], uint8_t tweak[16], uint8_t tag[16],
                       const uint8_t ad[], uint64_t ad_len);

// 读取CPU时间戳计数器RDTSC
static inline uint64_t rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

#endif /* CRYPTO_COMMON_H */

