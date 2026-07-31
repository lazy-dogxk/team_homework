#ifndef SM3_H
#define SM3_H

#include <stddef.h>
#include <stdint.h>

#define SM3_BLOCK_SIZE 64U
#define SM3_DIGEST_SIZE 32U
#define SM3_NEON_LANES 4U
#define SM3_AVX2_LANES 8U
#define SM3_AVX512_LANES 16U

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t buffer[SM3_BLOCK_SIZE];
    size_t buffer_len;
} sm3_ctx;

void sm3_init(sm3_ctx *ctx);
void sm3_update(sm3_ctx *ctx, const void *data, size_t len);
void sm3_final(sm3_ctx *ctx, uint8_t digest[SM3_DIGEST_SIZE]);

void sm3_hash_portable(const void *data, size_t len,
                       uint8_t digest[SM3_DIGEST_SIZE]);
void sm3_hash_neon(const void *data, size_t len,
                   uint8_t digest[SM3_DIGEST_SIZE]);
void sm3_hash_avx2(const void *data, size_t len,
                   uint8_t digest[SM3_DIGEST_SIZE]);
void sm3_hash_avx512(const void *data, size_t len,
                     uint8_t digest[SM3_DIGEST_SIZE]);
void sm3_hash(const void *data, size_t len,
              uint8_t digest[SM3_DIGEST_SIZE]);

int sm3_neon_supported(void);
int sm3_avx2_supported(void);
int sm3_avx512_supported(void);
const char *sm3_selected_backend(void);

/*
 * Multi-buffer APIs hash independent, equal-length messages in parallel.
 * outputs is a contiguous lanes * SM3_DIGEST_SIZE byte array.
 */
void sm3_hash4_neon(const uint8_t *const inputs[SM3_NEON_LANES],
                    size_t len, uint8_t *outputs);
void sm3_hash8_avx2(const uint8_t *const inputs[SM3_AVX2_LANES],
                    size_t len, uint8_t *outputs);
void sm3_hash16_avx512(const uint8_t *const inputs[SM3_AVX512_LANES],
                       size_t len, uint8_t *outputs);
void sm3_hash_many(const uint8_t *const inputs[], size_t count, size_t len,
                   uint8_t *outputs);

#endif
