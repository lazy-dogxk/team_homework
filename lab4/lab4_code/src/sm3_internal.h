#ifndef SM3_INTERNAL_H
#define SM3_INTERNAL_H

#include "sm3.h"

typedef void (*sm3_compress_fn)(uint32_t state[8],
                                const uint8_t *blocks,
                                size_t block_count);

uint32_t sm3_load_be32(const uint8_t *p);
void sm3_store_be32(uint8_t *p, uint32_t value);
void sm3_expand_words(uint32_t w[68]);
void sm3_compress_expanded(uint32_t state[8],
                           const uint32_t w[68],
                           const uint32_t wp[64]);
void sm3_compress_portable(uint32_t state[8],
                           const uint8_t *blocks,
                           size_t block_count);
void sm3_compress_neon(uint32_t state[8], const uint8_t *blocks,
                       size_t block_count);
void sm3_hash_with_compress(const void *data, size_t len, uint8_t *digest,
                            sm3_compress_fn compress);
uint32_t sm3_padded_word(const uint8_t *input, size_t len,
                         size_t block_index, unsigned word_index,
                         size_t block_count);
void sm3_hash_many_portable(const uint8_t *const inputs[], size_t count,
                            size_t len, uint8_t *outputs);

void sm3_compress_avx2(uint32_t state[8], const uint8_t *blocks,
                       size_t block_count);
void sm3_compress_avx512(uint32_t state[8], const uint8_t *blocks,
                         size_t block_count);

#endif
