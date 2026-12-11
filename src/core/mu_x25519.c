/*
 * X25519 (RFC 7748), C89.
 *
 * Field elements are 32 limbs of 8 bits held in unsigned long, following
 * the structure of D. J. Bernstein's public-domain reference
 * implementation (crypto_scalarmult/curve25519/ref). Intermediate sums stay
 * below 2^29, so only the C89 guarantee of a 32-bit unsigned long is needed.
 * Slow but obviously portable; the Montgomery ladder and conditional swaps
 * are branch-free.
 */
#include <string.h>
#include "mu_crypto.h"

typedef mu_u32 fe[32];

static void fadd(mu_u32 *out, const mu_u32 *a, const mu_u32 *b)
{
    mu_u32 u = 0;
    int j;
    for (j = 0; j < 31; j++) {
        u += a[j] + b[j];
        out[j] = u & 255;
        u >>= 8;
    }
    out[31] = (u + a[31] + b[31]) & MU_M32;
}

static void fsub(mu_u32 *out, const mu_u32 *a, const mu_u32 *b)
{
    mu_u32 u = 218;
    int j;
    for (j = 0; j < 31; j++) {
        u += a[j] + 65280UL - b[j];
        out[j] = u & 255;
        u >>= 8;
    }
    out[31] = (u + a[31] - b[31]) & MU_M32;
}

static void squeeze(mu_u32 *a)
{
    mu_u32 u = 0;
    int j;
    for (j = 0; j < 31; j++) {
        u += a[j];
        a[j] = u & 255;
        u >>= 8;
    }
    u += a[31];
    a[31] = u & 127;
    u = 19 * (u >> 7);
    for (j = 0; j < 31; j++) {
        u += a[j];
        a[j] = u & 255;
        u >>= 8;
    }
    a[31] += u;
}

static const mu_u32 minusp[32] = {
    19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128
};

static void freeze(mu_u32 *a)
{
    mu_u32 orig[32], neg;
    int j;
    for (j = 0; j < 32; j++)
        orig[j] = a[j];
    fadd(a, a, minusp);
    neg = ((mu_u32)0 - ((a[31] >> 7) & 1)) & MU_M32;
    for (j = 0; j < 32; j++)
        a[j] ^= neg & (orig[j] ^ a[j]);
}

static void fmul(mu_u32 *out, const mu_u32 *a, const mu_u32 *b)
{
    mu_u32 t[32], u;
    int i, j;
    for (i = 0; i < 32; i++) {
        u = 0;
        for (j = 0; j <= i; j++)
            u += a[j] * b[i - j];
        for (j = i + 1; j < 32; j++)
            u += 38 * a[j] * b[i + 32 - j];
        t[i] = u & MU_M32;
    }
    squeeze(t);
    memcpy(out, t, sizeof t);
}

static void fmul121665(mu_u32 *out, const mu_u32 *a)
{
    mu_u32 u = 0;
    int j;
    for (j = 0; j < 31; j++) {
        u += 121665UL * a[j];
        out[j] = u & 255;
        u >>= 8;
    }
    u += 121665UL * a[31];
    out[31] = u & 127;
    u = 19 * (u >> 7);
    for (j = 0; j < 31; j++) {
        u += out[j];
        out[j] = u & 255;
        u >>= 8;
    }
    out[31] += u;
}

static void cswap(mu_u32 *p, mu_u32 *q, const mu_u32 *r, const mu_u32 *s, mu_u32 b)
{
    mu_u32 m = (b - 1) & MU_M32, t;
    int j;
    for (j = 0; j < 64; j++) {
        t = m & (r[j] ^ s[j]);
        p[j] = s[j] ^ t;
        q[j] = r[j] ^ t;
    }
}

static void ladder(mu_u32 work[64], const mu_u8 e[32])
{
    mu_u32 xzm1[64], xzm[64], xzmb[64], xzm1b[64], xznb[64], xzn1b[64];
    mu_u32 a0[64], a1[64], b0[64], b1[64], c1[64];
    mu_u32 r[32], s[32], t[32], u[32], b;
    int j, pos;

    for (j = 0; j < 32; j++)
        xzm1[j] = work[j];
    xzm1[32] = 1;
    for (j = 33; j < 64; j++)
        xzm1[j] = 0;
    xzm[0] = 1;
    for (j = 1; j < 64; j++)
        xzm[j] = 0;

    for (pos = 254; pos >= 0; pos--) {
        b = (mu_u32)((e[pos / 8] >> (pos & 7)) & 1);
        cswap(xzmb, xzm1b, xzm, xzm1, b);
        fadd(a0, xzmb, xzmb + 32);
        fsub(a0 + 32, xzmb, xzmb + 32);
        fadd(a1, xzm1b, xzm1b + 32);
        fsub(a1 + 32, xzm1b, xzm1b + 32);
        fmul(b0, a0, a0);
        fmul(b0 + 32, a0 + 32, a0 + 32);
        fmul(b1, a1, a0 + 32);
        fmul(b1 + 32, a1 + 32, a0);
        fadd(c1, b1, b1 + 32);
        fsub(c1 + 32, b1, b1 + 32);
        fmul(r, c1 + 32, c1 + 32);
        fsub(s, b0, b0 + 32);
        fmul121665(t, s);
        fadd(u, t, b0);
        fmul(xznb, b0, b0 + 32);
        fmul(xznb + 32, s, u);
        fmul(xzn1b, c1, c1);
        fmul(xzn1b + 32, r, work);
        cswap(xzm, xzm1, xznb, xzn1b, b);
    }
    for (j = 0; j < 64; j++)
        work[j] = xzm[j];
    mu_wipe(xzm1, sizeof xzm1); mu_wipe(xzm, sizeof xzm);
    mu_wipe(xzmb, sizeof xzmb); mu_wipe(xzm1b, sizeof xzm1b);
    mu_wipe(xznb, sizeof xznb); mu_wipe(xzn1b, sizeof xzn1b);
    mu_wipe(a0, sizeof a0); mu_wipe(a1, sizeof a1);
    mu_wipe(b0, sizeof b0); mu_wipe(b1, sizeof b1); mu_wipe(c1, sizeof c1);
}

/* out = z^(p-2) */
static void finv(mu_u32 *out, const mu_u32 *z)
{
    fe c;
    int a;
    memcpy(c, z, sizeof c);
    for (a = 253; a >= 0; a--) {
        fmul(c, c, c);
        if (a != 2 && a != 4)
            fmul(c, c, z);
    }
    memcpy(out, c, sizeof c);
}

int mu_x25519(mu_u8 out[32], const mu_u8 scalar[32], const mu_u8 point[32])
{
    mu_u32 work[96];
    mu_u8 e[32];
    unsigned acc = 0;
    int i;

    memcpy(e, scalar, 32);
    e[0] &= 248;
    e[31] &= 127;
    e[31] |= 64;
    for (i = 0; i < 32; i++)
        work[i] = point[i];
    work[31] &= 127;
    ladder(work, e);
    finv(work + 32, work + 32);
    fmul(work + 64, work, work + 32);
    freeze(work + 64);
    for (i = 0; i < 32; i++) {
        out[i] = (mu_u8)(work[64 + i] & 255);
        acc |= out[i];
    }
    mu_wipe(work, sizeof work);
    mu_wipe(e, sizeof e);
    return acc == 0 ? -1 : 0;
}

void mu_x25519_base(mu_u8 pub[32], const mu_u8 scalar[32])
{
    mu_u8 nine[32];
    memset(nine, 0, 32);
    nine[0] = 9;
    (void)mu_x25519(pub, scalar, nine);
}
