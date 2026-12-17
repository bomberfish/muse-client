/*
 * libsodium-compatible sealed boxes (crypto_box_seal), C89.
 *
 * Needed for password login: the app seals a random AES key to the
 * server's X25519 key with libsodium's crypto_box_seal. Pieces:
 *   BLAKE2b (RFC 7693), 64-bit words held as two 32-bit halves
 *   Salsa20 / HSalsa20 / XSalsa20
 *   Poly1305, NaCl "ref" style: 17 limbs of 8 bits, so every product and
 *   sum fits in 32 bits
 *   crypto_box (X25519 + HSalsa20 + XSalsa20-Poly1305) and the sealed-box
 *   wrapper: epk || box(m, nonce = BLAKE2b-192(epk || pk), pk, esk)
 * Slow and simple, like the rest of the in-tree crypto.
 */
#include <string.h>
#include "mu_crypto.h"

#define LOAD32_LE(p) \
    ((mu_u32)(p)[0] | ((mu_u32)(p)[1] << 8) | ((mu_u32)(p)[2] << 16) | \
     ((mu_u32)(p)[3] << 24))

static void store32_le(mu_u8 *p, mu_u32 v)
{
    p[0] = (mu_u8)(v & 255);
    p[1] = (mu_u8)((v >> 8) & 255);
    p[2] = (mu_u8)((v >> 16) & 255);
    p[3] = (mu_u8)((v >> 24) & 255);
}

/* ---- BLAKE2b ------------------------------------------------------------ */

/* word i of a 64-bit array stored as [lo, hi] pairs */
#define LO(v, i) (v)[2 * (i)]
#define HI(v, i) (v)[2 * (i) + 1]

static const mu_u32 B2_IV[16] = {
    0xf3bcc908UL, 0x6a09e667UL, 0x84caa73bUL, 0xbb67ae85UL,
    0xfe94f82bUL, 0x3c6ef372UL, 0x5f1d36f1UL, 0xa54ff53aUL,
    0xade682d1UL, 0x510e527fUL, 0x2b3e6c1fUL, 0x9b05688cUL,
    0xfb41bd6bUL, 0x1f83d9abUL, 0x137e2179UL, 0x5be0cd19UL
};

static const unsigned char B2_SIGMA[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }
};

/* v[a] += v[b] + m[k] */
static void add3(mu_u32 *v, int a, int b, const mu_u32 *m, int k)
{
    mu_u32 lo = (LO(v, a) + LO(v, b)) & MU_M32;
    mu_u32 c = lo < LO(v, a);
    mu_u32 hi = (HI(v, a) + HI(v, b) + c) & MU_M32;
    mu_u32 lo2 = (lo + LO(m, k)) & MU_M32;
    c = lo2 < lo;
    LO(v, a) = lo2;
    HI(v, a) = (hi + HI(m, k) + c) & MU_M32;
}

/* v[a] += v[b] */
static void add2(mu_u32 *v, int a, int b)
{
    mu_u32 lo = (LO(v, a) + LO(v, b)) & MU_M32;
    HI(v, a) = (HI(v, a) + HI(v, b) + (lo < LO(v, a))) & MU_M32;
    LO(v, a) = lo;
}

/* v[a] = rotr64(v[a] ^ v[b], n) */
static void xror(mu_u32 *v, int a, int b, int n)
{
    mu_u32 lo = LO(v, a) ^ LO(v, b), hi = HI(v, a) ^ HI(v, b), t;
    if (n >= 32) {
        t = lo;
        lo = hi;
        hi = t;
        n -= 32;
    }
    if (n) {
        t = ((lo >> n) | (hi << (32 - n))) & MU_M32;
        hi = ((hi >> n) | (lo << (32 - n))) & MU_M32;
        lo = t;
    }
    LO(v, a) = lo;
    HI(v, a) = hi;
}

static void b2_g(mu_u32 *v, const mu_u32 *m, int r, int i, int a, int b,
                 int c, int d)
{
    add3(v, a, b, m, B2_SIGMA[r][2 * i]);
    xror(v, d, a, 32);
    add2(v, c, d);
    xror(v, b, c, 24);
    add3(v, a, b, m, B2_SIGMA[r][2 * i + 1]);
    xror(v, d, a, 16);
    add2(v, c, d);
    xror(v, b, c, 63);
}

static void b2_compress(mu_u32 h[16], const mu_u8 block[128], mu_u32 t_lo,
                        mu_u32 t_hi, int last)
{
    mu_u32 v[32], m[32];
    int i, r;
    for (i = 0; i < 32; i++)
        m[i] = LOAD32_LE(block + 4 * i);
    for (i = 0; i < 16; i++) {
        v[i] = h[i];
        v[16 + i] = B2_IV[i];
    }
    LO(v, 12) ^= t_lo;
    HI(v, 12) ^= t_hi;
    if (last) {
        LO(v, 14) ^= MU_M32;
        HI(v, 14) ^= MU_M32;
    }
    for (r = 0; r < 12; r++) {
        b2_g(v, m, r, 0, 0, 4, 8, 12);
        b2_g(v, m, r, 1, 1, 5, 9, 13);
        b2_g(v, m, r, 2, 2, 6, 10, 14);
        b2_g(v, m, r, 3, 3, 7, 11, 15);
        b2_g(v, m, r, 4, 0, 5, 10, 15);
        b2_g(v, m, r, 5, 1, 6, 11, 12);
        b2_g(v, m, r, 6, 2, 7, 8, 13);
        b2_g(v, m, r, 7, 3, 4, 9, 14);
    }
    for (i = 0; i < 16; i++)
        h[i] ^= v[i] ^ v[16 + i];
    mu_wipe(v, sizeof v);
    mu_wipe(m, sizeof m);
}

void mu_blake2b(mu_u8 *out, size_t outlen, const void *data, size_t n)
{
    const mu_u8 *in = (const mu_u8 *)data;
    mu_u32 h[16], t_lo = 0, t_hi = 0;
    mu_u8 block[128];
    size_t i;

    for (i = 0; i < 16; i++)
        h[i] = B2_IV[i];
    h[0] ^= 0x01010000UL ^ (mu_u32)outlen;
    while (n > 128) {
        t_lo = (t_lo + 128) & MU_M32;
        if (t_lo < 128)
            t_hi = (t_hi + 1) & MU_M32;
        b2_compress(h, in, t_lo, t_hi, 0);
        in += 128;
        n -= 128;
    }
    memset(block, 0, sizeof block);
    if (n)
        memcpy(block, in, n);
    t_lo = (t_lo + (mu_u32)n) & MU_M32;
    if (t_lo < (mu_u32)n)
        t_hi = (t_hi + 1) & MU_M32;
    b2_compress(h, block, t_lo, t_hi, 1);
    for (i = 0; i < outlen; i++)
        out[i] = (mu_u8)((h[i / 4] >> (8 * (i % 4))) & 255);
    mu_wipe(h, sizeof h);
    mu_wipe(block, sizeof block);
}

/* ---- Salsa20 ------------------------------------------------------------- */

static const mu_u8 SIGMA[17] = "expand 32-byte k";

/* x ^= rotl(a + b, n) */
#define QR(x, a, b, n) ((x) ^= MU_ROL32(((a) + (b)) & MU_M32, n))

static void salsa_rounds(mu_u32 x[16])
{
    int i;
    for (i = 0; i < 20; i += 2) {
        QR(x[4], x[0], x[12], 7);   QR(x[8], x[4], x[0], 9);
        QR(x[12], x[8], x[4], 13);  QR(x[0], x[12], x[8], 18);
        QR(x[9], x[5], x[1], 7);    QR(x[13], x[9], x[5], 9);
        QR(x[1], x[13], x[9], 13);  QR(x[5], x[1], x[13], 18);
        QR(x[14], x[10], x[6], 7);  QR(x[2], x[14], x[10], 9);
        QR(x[6], x[2], x[14], 13);  QR(x[10], x[6], x[2], 18);
        QR(x[3], x[15], x[11], 7);  QR(x[7], x[3], x[15], 9);
        QR(x[11], x[7], x[3], 13);  QR(x[15], x[11], x[7], 18);

        QR(x[1], x[0], x[3], 7);    QR(x[2], x[1], x[0], 9);
        QR(x[3], x[2], x[1], 13);   QR(x[0], x[3], x[2], 18);
        QR(x[6], x[5], x[4], 7);    QR(x[7], x[6], x[5], 9);
        QR(x[4], x[7], x[6], 13);   QR(x[5], x[4], x[7], 18);
        QR(x[11], x[10], x[9], 7);  QR(x[8], x[11], x[10], 9);
        QR(x[9], x[8], x[11], 13);  QR(x[10], x[9], x[8], 18);
        QR(x[12], x[15], x[14], 7); QR(x[13], x[12], x[15], 9);
        QR(x[14], x[13], x[12], 13); QR(x[15], x[14], x[13], 18);
    }
}

static void salsa_setup(mu_u32 x[16], const mu_u8 in[16], const mu_u8 k[32])
{
    x[0] = LOAD32_LE(SIGMA);
    x[5] = LOAD32_LE(SIGMA + 4);
    x[10] = LOAD32_LE(SIGMA + 8);
    x[15] = LOAD32_LE(SIGMA + 12);
    x[1] = LOAD32_LE(k);
    x[2] = LOAD32_LE(k + 4);
    x[3] = LOAD32_LE(k + 8);
    x[4] = LOAD32_LE(k + 12);
    x[11] = LOAD32_LE(k + 16);
    x[12] = LOAD32_LE(k + 20);
    x[13] = LOAD32_LE(k + 24);
    x[14] = LOAD32_LE(k + 28);
    x[6] = LOAD32_LE(in);
    x[7] = LOAD32_LE(in + 4);
    x[8] = LOAD32_LE(in + 8);
    x[9] = LOAD32_LE(in + 12);
}

void mu_hsalsa20(mu_u8 out[32], const mu_u8 in[16], const mu_u8 key[32])
{
    static const int idx[8] = { 0, 5, 10, 15, 6, 7, 8, 9 };
    mu_u32 x[16];
    int i;
    salsa_setup(x, in, key);
    salsa_rounds(x);
    for (i = 0; i < 8; i++)
        store32_le(out + 4 * i, x[idx[i]]);
    mu_wipe(x, sizeof x);
}

/* Salsa20 block: in = nonce(8) || counter(8, LE). */
static void salsa20_block(mu_u8 out[64], const mu_u8 in[16],
                          const mu_u8 key[32])
{
    mu_u32 x[16], j[16];
    int i;
    salsa_setup(x, in, key);
    memcpy(j, x, sizeof j);
    salsa_rounds(x);
    for (i = 0; i < 16; i++)
        store32_le(out + 4 * i, (x[i] + j[i]) & MU_M32);
    mu_wipe(x, sizeof x);
    mu_wipe(j, sizeof j);
}

/* XOR len bytes with the XSalsa20 stream, skipping the first `skip`
 * bytes of keystream (skip < 64). in may be NULL (keystream only). */
static void xsalsa20_xor(mu_u8 *out, const mu_u8 *in, size_t len,
                         const mu_u8 nonce[24], const mu_u8 key[32],
                         size_t skip)
{
    mu_u8 sub[32], blk[16], ks[64];
    size_t i, off = skip;
    int b;

    mu_hsalsa20(sub, nonce, key);
    memset(blk, 0, sizeof blk);
    memcpy(blk, nonce + 16, 8);
    while (len) {
        salsa20_block(ks, blk, sub);
        for (i = off; i < 64 && len; i++, len--)
            *out++ = (mu_u8)((in ? *in++ : 0) ^ ks[i]);
        off = 0;
        for (b = 8; b < 16 && ++blk[b] == 0; b++)
            ;
    }
    mu_wipe(sub, sizeof sub);
    mu_wipe(ks, sizeof ks);
}

/* ---- Poly1305 ------------------------------------------------------------------ */

static void p_add(mu_u32 h[17], const mu_u32 c[17])
{
    mu_u32 u = 0;
    int j;
    for (j = 0; j < 17; j++) {
        u += h[j] + c[j];
        h[j] = u & 255;
        u >>= 8;
    }
}

static void p_squeeze(mu_u32 h[17])
{
    mu_u32 u = 0;
    int j;
    for (j = 0; j < 16; j++) {
        u += h[j];
        h[j] = u & 255;
        u >>= 8;
    }
    u += h[16];
    h[16] = u & 3;
    u = 5 * (u >> 2);
    for (j = 0; j < 16; j++) {
        u += h[j];
        h[j] = u & 255;
        u >>= 8;
    }
    h[16] += u;
}

static void p_freeze(mu_u32 h[17])
{
    static const mu_u32 minusp[17] = { 5, 0, 0, 0, 0, 0, 0, 0, 0,
                                       0, 0, 0, 0, 0, 0, 0, 252 };
    mu_u32 orig[17], neg;
    int j;
    memcpy(orig, h, sizeof orig);
    p_add(h, minusp);
    neg = ((mu_u32)0 - ((h[16] >> 7) & 1)) & MU_M32;
    for (j = 0; j < 17; j++)
        h[j] ^= neg & (orig[j] ^ h[j]);
}

static void p_mulmod(mu_u32 h[17], const mu_u32 r[17])
{
    mu_u32 hr[17], u;
    int i, j;
    for (i = 0; i < 17; i++) {
        u = 0;
        for (j = 0; j <= i; j++)
            u += h[j] * r[i - j];
        for (j = i + 1; j < 17; j++)
            u += 320 * h[j] * r[i + 17 - j];
        hr[i] = u & MU_M32;
    }
    memcpy(h, hr, sizeof hr);
    p_squeeze(h);
}

void mu_poly1305(mu_u8 out[16], const mu_u8 *in, size_t n,
                 const mu_u8 key[32])
{
    mu_u32 r[17], h[17], c[17];
    size_t j;

    for (j = 0; j < 16; j++)
        r[j] = key[j];
    r[3] &= 15;  r[4] &= 252;
    r[7] &= 15;  r[8] &= 252;
    r[11] &= 15; r[12] &= 252;
    r[15] &= 15;
    r[16] = 0;
    memset(h, 0, sizeof h);
    while (n > 0) {
        memset(c, 0, sizeof c);
        for (j = 0; j < 16 && j < n; j++)
            c[j] = in[j];
        c[j] = 1;
        in += j;
        n -= j;
        p_add(h, c);
        p_mulmod(h, r);
    }
    p_freeze(h);
    for (j = 0; j < 16; j++)
        c[j] = key[16 + j];
    c[16] = 0;
    p_add(h, c);
    for (j = 0; j < 16; j++)
        out[j] = (mu_u8)(h[j] & 255);
    mu_wipe(r, sizeof r);
    mu_wipe(h, sizeof h);
    mu_wipe(c, sizeof c);
}

/* ---- secretbox / box / seal ------------------------------------------------------ */

void mu_secretbox(mu_u8 *out, const mu_u8 *m, size_t n,
                  const mu_u8 nonce[24], const mu_u8 key[32])
{
    mu_u8 pk[32];
    xsalsa20_xor(pk, NULL, 32, nonce, key, 0);
    xsalsa20_xor(out + 16, m, n, nonce, key, 32);
    mu_poly1305(out, out + 16, n, pk);
    mu_wipe(pk, sizeof pk);
}

int mu_secretbox_open(mu_u8 *out, const mu_u8 *c, size_t n,
                      const mu_u8 nonce[24], const mu_u8 key[32])
{
    mu_u8 pk[32], tag[16];
    int bad;
    if (n < 16)
        return -1;
    xsalsa20_xor(pk, NULL, 32, nonce, key, 0);
    mu_poly1305(tag, c + 16, n - 16, pk);
    bad = mu_ct_cmp(tag, c, 16);
    mu_wipe(pk, sizeof pk);
    if (bad)
        return -1;
    xsalsa20_xor(out, c + 16, n - 16, nonce, key, 32);
    return 0;
}

static int box_key(mu_u8 k[32], const mu_u8 pk[32], const mu_u8 sk[32])
{
    static const mu_u8 zero[16] = { 0 };
    mu_u8 s[32];
    int rc = mu_x25519(s, sk, pk);
    mu_hsalsa20(k, zero, s);
    mu_wipe(s, sizeof s);
    return rc;
}

static void seal_nonce(mu_u8 nonce[24], const mu_u8 epk[32],
                       const mu_u8 pk[32])
{
    mu_u8 two[64];
    memcpy(two, epk, 32);
    memcpy(two + 32, pk, 32);
    mu_blake2b(nonce, 24, two, sizeof two);
}

int mu_box_seal(mu_u8 *out, const mu_u8 *m, size_t n, const mu_u8 pk[32],
                const mu_u8 esk[32])
{
    mu_u8 k[32], nonce[24];
    int rc;
    mu_x25519_base(out, esk);
    seal_nonce(nonce, out, pk);
    rc = box_key(k, pk, esk);
    if (rc == 0)
        mu_secretbox(out + 32, m, n, nonce, k);
    mu_wipe(k, sizeof k);
    return rc;
}

int mu_box_seal_open(mu_u8 *out, const mu_u8 *c, size_t n,
                     const mu_u8 pk[32], const mu_u8 sk[32])
{
    mu_u8 k[32], nonce[24];
    int rc;
    if (n < MU_SEAL_OVERHEAD)
        return -1;
    seal_nonce(nonce, c, pk);
    rc = box_key(k, c, sk);
    if (rc == 0)
        rc = mu_secretbox_open(out, c + 32, n - 32, nonce, k);
    mu_wipe(k, sizeof k);
    return rc;
}
