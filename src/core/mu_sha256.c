/* SHA-256 (FIPS 180-4), HMAC-SHA-256 (RFC 2104) and Noise HKDF. C89. */
#include <string.h>
#include "mu_crypto.h"

static const mu_u32 K[64] = {
    0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL, 0x3956c25bUL,
    0x59f111f1UL, 0x923f82a4UL, 0xab1c5ed5UL, 0xd807aa98UL, 0x12835b01UL,
    0x243185beUL, 0x550c7dc3UL, 0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL,
    0xc19bf174UL, 0xe49b69c1UL, 0xefbe4786UL, 0x0fc19dc6UL, 0x240ca1ccUL,
    0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL, 0x983e5152UL,
    0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL, 0xc6e00bf3UL, 0xd5a79147UL,
    0x06ca6351UL, 0x14292967UL, 0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL,
    0x53380d13UL, 0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL,
    0xa2bfe8a1UL, 0xa81a664bUL, 0xc24b8b70UL, 0xc76c51a3UL, 0xd192e819UL,
    0xd6990624UL, 0xf40e3585UL, 0x106aa070UL, 0x19a4c116UL, 0x1e376c08UL,
    0x2748774cUL, 0x34b0bcb5UL, 0x391c0cb3UL, 0x4ed8aa4aUL, 0x5b9cca4fUL,
    0x682e6ff3UL, 0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
    0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL
};

static void compress(mu_u32 h[8], const mu_u8 *p)
{
    mu_u32 w[64], a, b, c, d, e, f, g, hh, t1, t2;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = MU_LOAD32_BE(p + 4 * i);
    for (i = 16; i < 64; i++) {
        mu_u32 s0 = MU_ROR32(w[i - 15], 7) ^ MU_ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        mu_u32 s1 = MU_ROR32(w[i - 2], 17) ^ MU_ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MU_M32;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 64; i++) {
        t1 = (hh + (MU_ROR32(e, 6) ^ MU_ROR32(e, 11) ^ MU_ROR32(e, 25)) +
              ((e & f) ^ (~e & g)) + K[i] + w[i]) & MU_M32;
        t2 = ((MU_ROR32(a, 2) ^ MU_ROR32(a, 13) ^ MU_ROR32(a, 22)) +
              ((a & b) ^ (a & c) ^ (b & c))) & MU_M32;
        hh = g; g = f; f = e;
        e = (d + t1) & MU_M32;
        d = c; c = b; b = a;
        a = (t1 + t2) & MU_M32;
    }
    h[0] = (h[0] + a) & MU_M32; h[1] = (h[1] + b) & MU_M32;
    h[2] = (h[2] + c) & MU_M32; h[3] = (h[3] + d) & MU_M32;
    h[4] = (h[4] + e) & MU_M32; h[5] = (h[5] + f) & MU_M32;
    h[6] = (h[6] + g) & MU_M32; h[7] = (h[7] + hh) & MU_M32;
    mu_wipe(w, sizeof w);
}

void mu_sha256_init(mu_sha256 *s)
{
    s->h[0] = 0x6a09e667UL; s->h[1] = 0xbb67ae85UL;
    s->h[2] = 0x3c6ef372UL; s->h[3] = 0xa54ff53aUL;
    s->h[4] = 0x510e527fUL; s->h[5] = 0x9b05688cUL;
    s->h[6] = 0x1f83d9abUL; s->h[7] = 0x5be0cd19UL;
    s->len_lo = s->len_hi = 0;
    s->buf_len = 0;
}

void mu_sha256_update(mu_sha256 *s, const void *data, size_t n)
{
    const mu_u8 *p = (const mu_u8 *)data;
    while (n > 0) {
        size_t take = 64 - s->buf_len;
        if (take > n)
            take = n;
        memcpy(s->buf + s->buf_len, p, take);
        s->buf_len += (unsigned)take;
        p += take;
        n -= take;
        s->len_lo = (s->len_lo + (mu_u32)take) & MU_M32;
        if (s->len_lo < (mu_u32)take)
            s->len_hi = (s->len_hi + 1) & MU_M32;
        if (s->buf_len == 64) {
            compress(s->h, s->buf);
            s->buf_len = 0;
        }
    }
}

void mu_sha256_final(mu_sha256 *s, mu_u8 out[MU_SHA256_LEN])
{
    mu_u32 bits_hi = ((s->len_hi << 3) | (s->len_lo >> 29)) & MU_M32;
    mu_u32 bits_lo = (s->len_lo << 3) & MU_M32;
    mu_u8 pad = 0x80, zero = 0, lenb[8];
    int i;

    mu_sha256_update(s, &pad, 1);
    while (s->buf_len != 56)
        mu_sha256_update(s, &zero, 1);
    MU_STORE32_BE(lenb, bits_hi);
    MU_STORE32_BE(lenb + 4, bits_lo);
    mu_sha256_update(s, lenb, 8);
    for (i = 0; i < 8; i++)
        MU_STORE32_BE(out + 4 * i, s->h[i]);
    mu_wipe(s, sizeof *s);
}

void mu_sha256_buf(const void *data, size_t n, mu_u8 out[MU_SHA256_LEN])
{
    mu_sha256 s;
    mu_sha256_init(&s);
    mu_sha256_update(&s, data, n);
    mu_sha256_final(&s, out);
}

void mu_hmac_init(mu_hmac *h, const mu_u8 *key, size_t key_len)
{
    mu_u8 k[64], pad[64];
    int i;

    memset(k, 0, sizeof k);
    if (key_len > 64)
        mu_sha256_buf(key, key_len, k);
    else if (key_len > 0)
        memcpy(k, key, key_len);
    for (i = 0; i < 64; i++)
        pad[i] = (mu_u8)(k[i] ^ 0x36);
    mu_sha256_init(&h->inner);
    mu_sha256_update(&h->inner, pad, 64);
    for (i = 0; i < 64; i++)
        pad[i] = (mu_u8)(k[i] ^ 0x5c);
    mu_sha256_init(&h->outer);
    mu_sha256_update(&h->outer, pad, 64);
    mu_wipe(k, sizeof k);
    mu_wipe(pad, sizeof pad);
}

void mu_hmac_update(mu_hmac *h, const void *data, size_t n)
{
    mu_sha256_update(&h->inner, data, n);
}

void mu_hmac_final(mu_hmac *h, mu_u8 out[MU_SHA256_LEN])
{
    mu_u8 ih[MU_SHA256_LEN];
    mu_sha256_final(&h->inner, ih);
    mu_sha256_update(&h->outer, ih, sizeof ih);
    mu_sha256_final(&h->outer, out);
    mu_wipe(ih, sizeof ih);
}

void mu_hmac_buf(const mu_u8 *key, size_t key_len, const void *data, size_t n,
                 mu_u8 out[MU_SHA256_LEN])
{
    mu_hmac h;
    mu_hmac_init(&h, key, key_len);
    mu_hmac_update(&h, data, n);
    mu_hmac_final(&h, out);
}

void mu_noise_hkdf2(const mu_u8 ck[32], const mu_u8 *ikm, size_t ikm_len,
                    mu_u8 out1[32], mu_u8 out2[32])
{
    mu_u8 temp[32], buf[33];
    mu_u8 one = 1;

    mu_hmac_buf(ck, 32, ikm, ikm_len, temp);
    mu_hmac_buf(temp, 32, &one, 1, out1);
    memcpy(buf, out1, 32);
    buf[32] = 2;
    mu_hmac_buf(temp, 32, buf, 33, out2);
    mu_wipe(temp, sizeof temp);
    mu_wipe(buf, sizeof buf);
}

void mu_wipe(void *p, size_t n)
{
    volatile mu_u8 *v = (volatile mu_u8 *)p;
    while (n--)
        *v++ = 0;
}

int mu_ct_cmp(const void *a, const void *b, size_t n)
{
    const mu_u8 *x = (const mu_u8 *)a, *y = (const mu_u8 *)b;
    unsigned d = 0;
    size_t i;
    for (i = 0; i < n; i++)
        d |= (unsigned)(x[i] ^ y[i]);
    return d != 0;
}
