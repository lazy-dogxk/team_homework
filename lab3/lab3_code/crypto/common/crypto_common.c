#include "crypto_common.h"
#include "crypto_mode.h"
#include <stdlib.h> 

void print_hex(const char *name, const uint8_t *data, int len)
{
    printf("%s: ", name);
    for (int i = 0; i < len; i++) {
        printf("%02x ", data[i]);
    }
    printf("\n");
}

double calc_c_per_byte(
    void (*func)(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out),
    BlockCipherCtx *ctx,
    uint64_t loop_cnt,
    int block_byte
) {

    uint8_t *in  = malloc(block_byte);
    uint8_t *out = malloc(block_byte);
    memset(in,  0, block_byte);
    memset(out, 0, block_byte);

    uint64_t start_cycle = rdtsc();

    for (uint64_t i = 0; i < loop_cnt; i++) {
        func(ctx, in, out);
    }

    uint64_t end_cycle = rdtsc();
    uint64_t total_cycles = end_cycle - start_cycle;
    uint64_t total_bytes = loop_cnt * (uint64_t)block_byte;
    
    free(in);
    free(out);
    
    return (double)total_cycles / (double)total_bytes;
}

double calc_mode_speed(BlockCipherCtx *ctx, BlockEncFunc enc, BlockDecFunc dec,
                       uint64_t data_len, int loop, ModeType mode_type,
                       int is_encrypt, uint8_t iv[16], uint8_t plain[],
                       uint8_t cipher[], uint8_t tweak[16], uint8_t tag[16],
                       const uint8_t ad[], uint64_t ad_len)
{
    uint8_t *tmp_plain = malloc(data_len);
    uint8_t *tmp_cipher = malloc(data_len);
    if (!tmp_plain || !tmp_cipher) {
        free(tmp_plain);
        free(tmp_cipher);
        return -1.0;
    }
    memset(tmp_plain, 0, data_len);
    memset(tmp_cipher, 0, data_len);
    
    uint8_t zero_key[16] = {0};
    uint64_t start_cycle = rdtsc();

    for (int i = 0; i < loop; i++) {
        switch (mode_type) {
        case MODE_CTR:
            if (is_encrypt) {
                crypto_ctr_encrypt(ctx, enc, iv, plain, cipher, data_len);
            } else {
                crypto_ctr_decrypt(ctx, enc, iv, cipher, plain, data_len);
            }
            break;
        case MODE_XTS:
            if (is_encrypt) {
                crypto_xts_encrypt(ctx, enc, dec, tweak, plain, cipher, data_len);
            } else {
                crypto_xts_decrypt(ctx, enc, dec, tweak, cipher, plain, data_len);
            }
            break;
        case MODE_GCM:
            if (is_encrypt) {
                crypto_gcm_encrypt(ctx, enc, zero_key, iv, 12, plain, cipher, tag,
                                   data_len, ad, ad_len);
            } else {
                crypto_gcm_decrypt(ctx, enc, zero_key, iv, 12, cipher, plain, tag,
                                   data_len, ad, ad_len);
            }
            break;
        }
    }

    uint64_t end_cycle = rdtsc();
    double total_cycle = (double)(end_cycle - start_cycle);
    double total_byte = (double)loop * (double)data_len;
    
    free(tmp_plain);
    free(tmp_cipher);
    
    return total_cycle / total_byte;
}

