#include "sm4.h"
#include <stdint.h>
#include <string.h>
#include <immintrin.h>

static const uint32_t FK[4] = {0xA3B1BAC6,0x56AA3350,0x677D9197,0xB27022DC};

static const uint32_t CK[32] = {
    0x00070E15,0x1C232A31,0x383F464D,0x545B6269,
    0x70777E85,0x8C939AA1,0xA8AFB6BD,0xC4CBD2D9,
    0xE0E7EEF5,0xFC030A11,0x181F262D,0x343B4249,
    0x50575E65,0x6C737A81,0x888F969D,0xA4ABB2B9,
    0xC0C7CED5,0xDCE3EAF1,0xF8FF060D,0x141B2229,
    0x30373E45,0x4C535A61,0x686F767D,0x848B9299,
    0xA0A7AEB5,0xBCC3CAD1,0xD8DFE6ED,0xF4FB0209,
    0x10171E25,0x2C333A41,0x484F565D,0x646B7279
};

static const uint8_t S[256] = {
    0xD6,0x90,0xE9,0xFE,0xCC,0xE1,0x3D,0xB7,0x16,0xB6,0x14,0xC2,0x28,0xFB,0x2C,0x05,
    0x2B,0x67,0x9A,0x76,0x2A,0xBE,0x04,0xC3,0xAA,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
    0x9C,0x42,0x50,0xF4,0x91,0xEF,0x98,0x7A,0x33,0x54,0x0B,0x43,0xED,0xCF,0xAC,0x62,
    0xE4,0xB3,0x1C,0xA9,0xC9,0x08,0xE8,0x95,0x80,0xDF,0x94,0xFA,0x75,0x8F,0x3F,0xA6,
    0x47,0x07,0xA7,0xFC,0xF3,0x73,0x17,0xBA,0x83,0x59,0x3C,0x19,0xE6,0x85,0x4F,0xA8,
    0x68,0x6B,0x81,0xB2,0x71,0x64,0xDA,0x8B,0xF8,0xEB,0x0F,0x4B,0x70,0x56,0x9D,0x35,
    0x1E,0x24,0x0E,0x5E,0x63,0x58,0xD1,0xA2,0x25,0x22,0x7C,0x3B,0x01,0x21,0x78,0x87,
    0xD4,0x00,0x46,0x57,0x9F,0xD3,0x27,0x52,0x4C,0x36,0x02,0xE7,0xA0,0xC4,0xC8,0x9E,
    0xEA,0xBF,0x8A,0xD2,0x40,0xC7,0x38,0xB5,0xA3,0xF7,0xF2,0xCE,0xF9,0x61,0x15,0xA1,
    0xE0,0xAE,0x5D,0xA4,0x9B,0x34,0x1A,0x55,0xAD,0x93,0x32,0x30,0xF5,0x8C,0xB1,0xE3,
    0x1D,0xF6,0xE2,0x2E,0x82,0x66,0xCA,0x60,0xC0,0x29,0x23,0xAB,0x0D,0x53,0x4E,0x6F,
    0xD5,0xDB,0x37,0x45,0xDE,0xFD,0x8E,0x2F,0x03,0xFF,0x6A,0x72,0x6D,0x6C,0x5B,0x51,
    0x8D,0x1B,0xAF,0x92,0xBB,0xDD,0xBC,0x7F,0x11,0xD9,0x5C,0x41,0x1F,0x10,0x5A,0xD8,
    0x0A,0xC1,0x31,0x88,0xA5,0xCD,0x7B,0xBD,0x2D,0x74,0xD0,0x12,0xB8,0xE5,0xB4,0xB0,
    0x89,0x69,0x97,0x4A,0x0C,0x96,0x77,0x7E,0x65,0xB9,0xF1,0x09,0xC5,0x6E,0xC6,0x84,
    0x18,0xF0,0x7D,0xEC,0x3A,0xDC,0x4D,0x20,0x79,0xEE,0x5F,0x3E,0xD7,0xCB,0x39,0x48
};

static inline uint32_t rotl32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32U - n));
}

static inline uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
}

static inline void store_be32(uint8_t *p, uint32_t x)
{
    p[0]=(uint8_t)(x>>24);p[1]=(uint8_t)(x>>16);
    p[2]=(uint8_t)(x>>8);p[3]=(uint8_t)x;
}

static inline uint32_t sm4_tau(uint32_t x)
{
    return ((uint32_t)S[(x>>24)&0xffU]<<24)|((uint32_t)S[(x>>16)&0xffU]<<16)|((uint32_t)S[(x>>8)&0xffU]<<8)|S[x&0xffU];
}

static inline uint32_t sm4_t(uint32_t x)
{
    uint32_t b=sm4_tau(x);
    return b^rotl32(b,2)^rotl32(b,10)^rotl32(b,18)^rotl32(b,24);
}

static inline uint32_t sm4_t_key(uint32_t x)
{
    uint32_t b=sm4_tau(x);
    return b^rotl32(b,13)^rotl32(b,23);
}

void sm4_sse_shuffle_key_expand(BlockCipherCtx *ctx, const uint8_t *key)
{
    uint32_t k0=load_be32(key)^FK[0];
    uint32_t k1=load_be32(key+4)^FK[1];
    uint32_t k2=load_be32(key+8)^FK[2];
    uint32_t k3=load_be32(key+12)^FK[3];
    ctx->block_bits=128;ctx->key_bits=128;
    for(unsigned i=0;i<32;i+=4){
        k0^=sm4_t_key(k1^k2^k3^CK[i]); ctx->rk[i]=k0;
        k1^=sm4_t_key(k2^k3^k0^CK[i+1]); ctx->rk[i+1]=k1;
        k2^=sm4_t_key(k3^k0^k1^CK[i+2]); ctx->rk[i+2]=k2;
        k3^=sm4_t_key(k0^k1^k2^CK[i+3]); ctx->rk[i+3]=k3;
    }
}

#define SM4_R(x0,x1,x2,x3,rk) do{(x0)^=sm4_t((x1)^(x2)^(x3)^(rk));}while(0)
static void sm4_crypt_one(const uint32_t rk[32], int decrypt, const uint8_t in[16], uint8_t out[16])
{
    uint32_t x0=load_be32(in),x1=load_be32(in+4),x2=load_be32(in+8),x3=load_be32(in+12);
    if(!decrypt){
        for(unsigned i=0;i<32;i+=4){
            SM4_R(x0,x1,x2,x3,rk[i]);
            SM4_R(x1,x0,x2,x3,rk[i+1]);
            SM4_R(x2,x0,x1,x3,rk[i+2]);
            SM4_R(x3,x0,x1,x2,rk[i+3]);
        }
    }else{
        for(int i=31;i>=0;i-=4){
            SM4_R(x0,x1,x2,x3,rk[i]);
            SM4_R(x1,x0,x2,x3,rk[i-1]);
            SM4_R(x2,x0,x1,x3,rk[i-2]);
            SM4_R(x3,x0,x1,x2,rk[i-3]);
        }
    }
    store_be32(out,x3); store_be32(out+4,x2);
    store_be32(out+8,x1); store_be32(out+12,x0);
}

void sm4_sse_shuffle_encrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    sm4_crypt_one(ctx->rk,0,in,out);
}

void sm4_sse_shuffle_decrypt_block(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    sm4_crypt_one(ctx->rk,1,in,out);
}

#define SM4_AESNI_TARGET __attribute__((target("aes,ssse3")))
SM4_AESNI_TARGET static inline __m128i sm4_bswap32x4(__m128i x)
{
    const __m128i mask=_mm_set_epi8(12,13,14,15,8,9,10,11,4,5,6,7,0,1,2,3);
    return _mm_shuffle_epi8(x,mask);
}

SM4_AESNI_TARGET static inline void sm4_transpose4x4(__m128i a0,__m128i a1,__m128i a2,__m128i a3,__m128i *b0,__m128i *b1,__m128i *b2,__m128i *b3)
{
    __m128i t0=_mm_unpacklo_epi32(a0,a1),t1=_mm_unpackhi_epi32(a0,a1);
    __m128i t2=_mm_unpacklo_epi32(a2,a3),t3=_mm_unpackhi_epi32(a2,a3);
    *b0=_mm_unpacklo_epi64(t0,t2);*b1=_mm_unpackhi_epi64(t0,t2);
    *b2=_mm_unpacklo_epi64(t1,t3);*b3=_mm_unpackhi_epi64(t1,t3);
}

SM4_AESNI_TARGET static inline __m128i sm4_xor4(__m128i a,__m128i b,__m128i c,__m128i d)
{
    return _mm_xor_si128(_mm_xor_si128(a,b),_mm_xor_si128(c,d));
}

SM4_AESNI_TARGET static inline __m128i sm4_tau_l_vec(__m128i x){
    const __m128i c0f=_mm_set1_epi8(0x0f);
    const __m128i shr=_mm_set_epi64x(0x0306090C0F020508ULL,0x0B0E0104070A0D00ULL);
    const __m128i m1l=_mm_set_epi64x(0xC7C1B4B222245157ULL,0x9197E2E474720701ULL);
    const __m128i m1h=_mm_set_epi64x(0xF052B91BF95BB012ULL,0xE240AB09EB49A200ULL);
    const __m128i m2l=_mm_set_epi64x(0xEDD14478172BBE82ULL,0x5B67F2CEA19D0834ULL);
    const __m128i m2h=_mm_set_epi64x(0x11CDBE62CC1063BFULL,0xAE7201DD73AFDC00ULL);
    const __m128i r08=_mm_set_epi64x(0x0E0D0C0F0A09080BULL,0x0605040702010003ULL);
    const __m128i r16=_mm_set_epi64x(0x0D0C0F0E09080B0AULL,0x0504070601000302ULL);
    const __m128i r24=_mm_set_epi64x(0x0C0F0E0D080B0A09ULL,0x0407060500030201ULL);
    __m128i y=_mm_and_si128(x,c0f); y=_mm_shuffle_epi8(m1l,y);
    x=_mm_and_si128(_mm_srli_epi64(x,4),c0f); x=_mm_xor_si128(_mm_shuffle_epi8(m1h,x),y);
    x=_mm_shuffle_epi8(x,shr); x=_mm_aesenclast_si128(x,c0f);
    y=_mm_shuffle_epi8(m2l,_mm_andnot_si128(x,c0f));
    x=_mm_and_si128(_mm_srli_epi64(x,4),c0f); x=_mm_xor_si128(_mm_shuffle_epi8(m2h,x),y);
    y=_mm_xor_si128(x,_mm_xor_si128(_mm_shuffle_epi8(x,r08),_mm_shuffle_epi8(x,r16)));
    y=_mm_xor_si128(_mm_slli_epi32(y,2),_mm_srli_epi32(y,30));
    return _mm_xor_si128(x,_mm_xor_si128(y,_mm_shuffle_epi8(x,r24)));
}

SM4_AESNI_TARGET static void sm4_aesni_crypt4(const uint32_t rk[32], int decrypt, const uint8_t in[64], uint8_t out[64])
{
    __m128i b0=sm4_bswap32x4(_mm_loadu_si128((const __m128i*)(const void*)in));
    __m128i b1=sm4_bswap32x4(_mm_loadu_si128((const __m128i*)(const void*)(in+16)));
    __m128i b2=sm4_bswap32x4(_mm_loadu_si128((const __m128i*)(const void*)(in+32)));
    __m128i b3=sm4_bswap32x4(_mm_loadu_si128((const __m128i*)(const void*)(in+48)));
    __m128i t0,t1,t2,t3,x;
    sm4_transpose4x4(b0,b1,b2,b3,&t0,&t1,&t2,&t3);
    for(unsigned j=0;j<32;j+=4){
        unsigned i0=31U-j;
        unsigned i1=30U-j;
        unsigned i2=29U-j;
        unsigned i3=28U-j;
        if(!decrypt){
            i0=j;i1=j+1U;i2=j+2U;i3=j+3U;
        }
        x=sm4_xor4(t1,t2,t3,_mm_set1_epi32((int)rk[i0])); t0=_mm_xor_si128(t0,sm4_tau_l_vec(x));
        x=sm4_xor4(t0,t2,t3,_mm_set1_epi32((int)rk[i1])); t1=_mm_xor_si128(t1,sm4_tau_l_vec(x));
        x=sm4_xor4(t0,t1,t3,_mm_set1_epi32((int)rk[i2])); t2=_mm_xor_si128(t2,sm4_tau_l_vec(x));
        x=sm4_xor4(t0,t1,t2,_mm_set1_epi32((int)rk[i3])); t3=_mm_xor_si128(t3,sm4_tau_l_vec(x));
    }
    sm4_transpose4x4(t3,t2,t1,t0,&b0,&b1,&b2,&b3);
    _mm_storeu_si128((__m128i*)(void*)(out),sm4_bswap32x4(b0));
    _mm_storeu_si128((__m128i*)(void*)(out+16),sm4_bswap32x4(b1));
    _mm_storeu_si128((__m128i*)(void*)(out+32),sm4_bswap32x4(b2));
    _mm_storeu_si128((__m128i*)(void*)(out+48),sm4_bswap32x4(b3));
}

static int sm4_cpu_has_aesni_ssse3(void)
{
    return __builtin_cpu_supports("aes") && __builtin_cpu_supports("ssse3");
}

void sm4_sse_shuffle_encrypt4_blocks(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    if(sm4_cpu_has_aesni_ssse3()){
        sm4_aesni_crypt4(ctx->rk,0,in,out);
        return;
    }
    for(unsigned i=0;i<4;++i) sm4_crypt_one(ctx->rk,0,in+16U*i,out+16U*i);
}

void sm4_sse_shuffle_decrypt4_blocks(BlockCipherCtx *ctx, const uint8_t *in, uint8_t *out)
{
    if(sm4_cpu_has_aesni_ssse3()){
        sm4_aesni_crypt4(ctx->rk,1,in,out);
        return;
    }
    for(unsigned i=0;i<4;++i) sm4_crypt_one(ctx->rk,1,in+16U*i,out+16U*i);
}

