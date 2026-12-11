/*
 * AES-256 (FIPS 197) and GCM (SP 800-38D). C89, byte-oriented.
 *
 * Tradeoff: the S-box is a lookup table, so this is not hardened against
 * cache-timing side channels. GHASH is a bitwise shift-and-add multiply
 * and is constant time. Both choices favour code that compiles anywhere.
 */
#include <string.h>
#include "mu_crypto.h"

static const mu_u8 SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

#define XT(x) ((mu_u8)((((x) << 1) ^ (((x) & 0x80) ? 0x1b : 0)) & 0xff))

static void key_expand(mu_u8 rk[240], const mu_u8 key[32])
{
    mu_u8 t[4], rcon = 1, tmp;
    int i;

    memcpy(rk, key, 32);
    for (i = 32; i < 240; i += 4) {
        memcpy(t, rk + i - 4, 4);
        if (i % 32 == 0) {
            tmp = t[0];
            t[0] = (mu_u8)(SBOX[t[1]] ^ rcon);
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[tmp];
            rcon = XT(rcon);
        } else if (i % 32 == 16) {
            t[0] = SBOX[t[0]]; t[1] = SBOX[t[1]];
            t[2] = SBOX[t[2]]; t[3] = SBOX[t[3]];
        }
        rk[i + 0] = (mu_u8)(rk[i - 32] ^ t[0]);
        rk[i + 1] = (mu_u8)(rk[i - 31] ^ t[1]);
        rk[i + 2] = (mu_u8)(rk[i - 30] ^ t[2]);
        rk[i + 3] = (mu_u8)(rk[i - 29] ^ t[3]);
    }
}

static void aes_encrypt(const mu_u8 rk[240], const mu_u8 in[16], mu_u8 out[16])
{
    mu_u8 s[16], t[16];
    int r, c, i;

    for (i = 0; i < 16; i++)
        s[i] = (mu_u8)(in[i] ^ rk[i]);
    for (r = 1; r <= 14; r++) {
        /* SubBytes + ShiftRows (column-major state) */
        for (c = 0; c < 4; c++)
            for (i = 0; i < 4; i++)
                t[4 * c + i] = SBOX[s[4 * ((c + i) & 3) + i]];
        if (r != 14) {
            for (c = 0; c < 4; c++) {
                mu_u8 a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
                mu_u8 x = (mu_u8)(a0 ^ a1 ^ a2 ^ a3);
                s[4 * c + 0] = (mu_u8)(a0 ^ x ^ XT((mu_u8)(a0 ^ a1)));
                s[4 * c + 1] = (mu_u8)(a1 ^ x ^ XT((mu_u8)(a1 ^ a2)));
                s[4 * c + 2] = (mu_u8)(a2 ^ x ^ XT((mu_u8)(a2 ^ a3)));
                s[4 * c + 3] = (mu_u8)(a3 ^ x ^ XT((mu_u8)(a3 ^ a0)));
            }
        } else {
            memcpy(s, t, 16);
        }
        for (i = 0; i < 16; i++)
            s[i] ^= rk[16 * r + i];
    }
    memcpy(out, s, 16);
    mu_wipe(s, sizeof s);
    mu_wipe(t, sizeof t);
}

/* x = x * H in GF(2^128), GCM bit order, 32-bit words big-endian. */
static void gf_mul(mu_u32 x[4], const mu_u32 h[4])
{
    mu_u32 z[4] = {0, 0, 0, 0}, v[4], mask, lsb;
    int i, j;

    v[0] = h[0]; v[1] = h[1]; v[2] = h[2]; v[3] = h[3];
    for (i = 0; i < 128; i++) {
        mask = (mu_u32)0 - ((x[i >> 5] >> (31 - (i & 31))) & 1);
        mask &= MU_M32;
        for (j = 0; j < 4; j++)
            z[j] ^= v[j] & mask;
        lsb = v[3] & 1;
        v[3] = ((v[3] >> 1) | (v[2] << 31)) & MU_M32;
        v[2] = ((v[2] >> 1) | (v[1] << 31)) & MU_M32;
        v[1] = ((v[1] >> 1) | (v[0] << 31)) & MU_M32;
        v[0] = (v[0] >> 1) ^ (((mu_u32)0 - lsb) & 0xe1000000UL);
        v[0] &= MU_M32;
    }
    x[0] = z[0]; x[1] = z[1]; x[2] = z[2]; x[3] = z[3];
}

static void ghash_block(mu_u32 y[4], const mu_u32 h[4], const mu_u8 *b, size_t n)
{
    mu_u8 blk[16];
    int i;
    memset(blk, 0, 16);
    memcpy(blk, b, n);
    for (i = 0; i < 4; i++)
        y[i] ^= MU_LOAD32_BE(blk + 4 * i);
    gf_mul(y, h);
}

static void ghash_data(mu_u32 y[4], const mu_u32 h[4], const mu_u8 *d, size_t n)
{
    while (n > 0) {
        size_t take = n > 16 ? 16 : n;
        ghash_block(y, h, d, take);
        d += take;
        n -= take;
    }
}

void mu_gcm_init(mu_gcm *g, const mu_u8 key[32])
{
    mu_u8 zero[16], hb[16];
    int i;
    key_expand(g->rk, key);
    memset(zero, 0, 16);
    aes_encrypt(g->rk, zero, hb);
    for (i = 0; i < 4; i++)
        g->hk[i] = MU_LOAD32_BE(hb + 4 * i);
    mu_wipe(hb, sizeof hb);
}

static void ctr_inc(mu_u8 ctr[16])
{
    int i;
    for (i = 15; i >= 12; i--)
        if (++ctr[i] != 0)
            break;
}

/* Length in bytes -> 64-bit bit count, big-endian, without 64-bit types. */
static void put_bitlen(mu_u8 *p, size_t n)
{
    mu_u32 lo, hi;
    lo = (mu_u32)(n & 0x1fffffffUL) << 3;
    /* size_t may be 16..64 bits; two shifts avoid shifting by >= width. */
    hi = (mu_u32)(((n >> 15) >> 14) & MU_M32);
    MU_STORE32_BE(p, hi);
    MU_STORE32_BE(p + 4, lo & MU_M32);
}

static void gcm_tag(const mu_gcm *g, const mu_u8 j0[16], const mu_u8 *ad,
                    size_t ad_len, const mu_u8 *ct, size_t len, mu_u8 tag[16])
{
    mu_u32 y[4] = {0, 0, 0, 0};
    mu_u8 lens[16], ek[16];
    int i;

    ghash_data(y, g->hk, ad, ad_len);
    ghash_data(y, g->hk, ct, len);
    put_bitlen(lens, ad_len);
    put_bitlen(lens + 8, len);
    ghash_block(y, g->hk, lens, 16);
    aes_encrypt(g->rk, j0, ek);
    for (i = 0; i < 4; i++)
        MU_STORE32_BE(tag + 4 * i, y[i]);
    for (i = 0; i < 16; i++)
        tag[i] ^= ek[i];
}

static void gcm_ctr(const mu_gcm *g, const mu_u8 j0[16], const mu_u8 *in,
                    size_t len, mu_u8 *out)
{
    mu_u8 ctr[16], ks[16];
    size_t i, take;

    memcpy(ctr, j0, 16);
    while (len > 0) {
        ctr_inc(ctr);
        aes_encrypt(g->rk, ctr, ks);
        take = len > 16 ? 16 : len;
        for (i = 0; i < take; i++)
            out[i] = (mu_u8)(in[i] ^ ks[i]);
        in += take;
        out += take;
        len -= take;
    }
    mu_wipe(ks, sizeof ks);
}

void mu_gcm_encrypt(const mu_gcm *g, const mu_u8 iv[12],
                    const mu_u8 *ad, size_t ad_len,
                    const mu_u8 *in, size_t len, mu_u8 *out, mu_u8 tag[16])
{
    mu_u8 j0[16];
    memcpy(j0, iv, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    gcm_ctr(g, j0, in, len, out);
    gcm_tag(g, j0, ad, ad_len, out, len, tag);
}

int mu_gcm_decrypt(const mu_gcm *g, const mu_u8 iv[12],
                   const mu_u8 *ad, size_t ad_len,
                   const mu_u8 *in, size_t len, const mu_u8 tag[16],
                   mu_u8 *out)
{
    mu_u8 j0[16], t[16];
    memcpy(j0, iv, 12);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    gcm_tag(g, j0, ad, ad_len, in, len, t);
    if (mu_ct_cmp(t, tag, 16) != 0) {
        return -1;
    }
    gcm_ctr(g, j0, in, len, out);
    return 0;
}
