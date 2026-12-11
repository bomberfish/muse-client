/* Noise_XX_25519_AESGCM_SHA256 initiator. C89. See mu_noise.h. */
#include <string.h>
#include "mu_noise.h"

static const char PROTOCOL_NAME[] = "Noise_XX_25519_AESGCM_SHA256";

static void nonce_bytes(const mu_cipher *c, mu_u8 iv[12])
{
    iv[0] = iv[1] = iv[2] = iv[3] = 0;
    MU_STORE32_BE(iv + 4, c->n_hi);
    MU_STORE32_BE(iv + 8, c->n_lo);
}

static int nonce_next(mu_cipher *c)
{
    /* The reference client caps at 2^53-1; we cap at 2^64-2 per spec. */
    if (c->n_hi == MU_M32 && c->n_lo >= MU_M32 - 1)
        return -1;
    c->n_lo = (c->n_lo + 1) & MU_M32;
    if (c->n_lo == 0)
        c->n_hi = (c->n_hi + 1) & MU_M32;
    return 0;
}

void mu_cipher_init_key(mu_cipher *c, const mu_u8 key[32])
{
    mu_gcm_init(&c->gcm, key);
    c->n_lo = c->n_hi = 0;
    c->has_key = 1;
    c->dead = 0;
}

void mu_cipher_wipe(mu_cipher *c)
{
    mu_wipe(c, sizeof *c);
}

long mu_cipher_encrypt(mu_cipher *c, const mu_u8 *ad, size_t ad_len,
                       const mu_u8 *in, size_t len, mu_u8 *out)
{
    mu_u8 iv[12];
    if (c->dead)
        return -1;
    if (!c->has_key) {
        if (out != in)
            memmove(out, in, len);
        return (long)len;
    }
    nonce_bytes(c, iv);
    if (nonce_next(c) != 0) {
        c->dead = 1;
        return -1;
    }
    mu_gcm_encrypt(&c->gcm, iv, ad, ad_len, in, len, out, out + len);
    return (long)(len + MU_NOISE_TAG);
}

long mu_cipher_decrypt(mu_cipher *c, const mu_u8 *ad, size_t ad_len,
                       const mu_u8 *in, size_t len, mu_u8 *out)
{
    mu_u8 iv[12];
    if (c->dead)
        return -1;
    if (!c->has_key) {
        if (out != in)
            memmove(out, in, len);
        return (long)len;
    }
    if (len < MU_NOISE_TAG) {
        c->dead = 1;
        return -1;
    }
    nonce_bytes(c, iv);
    if (nonce_next(c) != 0 ||
        mu_gcm_decrypt(&c->gcm, iv, ad, ad_len, in, len - MU_NOISE_TAG,
                       in + len - MU_NOISE_TAG, out) != 0) {
        c->dead = 1;
        return -1;
    }
    return (long)(len - MU_NOISE_TAG);
}

static void mix_hash(mu_noise_hs *hs, const mu_u8 *data, size_t n)
{
    mu_sha256 s;
    mu_sha256_init(&s);
    mu_sha256_update(&s, hs->h, 32);
    mu_sha256_update(&s, data, n);
    mu_sha256_final(&s, hs->h);
}

static void mix_key(mu_noise_hs *hs, const mu_u8 *ikm, size_t n)
{
    mu_u8 ck[32], k[32];
    mu_noise_hkdf2(hs->ck, ikm, n, ck, k);
    memcpy(hs->ck, ck, 32);
    mu_cipher_init_key(&hs->cs, k);
    mu_wipe(ck, sizeof ck);
    mu_wipe(k, sizeof k);
}

static long encrypt_and_hash(mu_noise_hs *hs, const mu_u8 *in, size_t n, mu_u8 *out)
{
    long r = mu_cipher_encrypt(&hs->cs, hs->h, 32, in, n, out);
    if (r >= 0)
        mix_hash(hs, out, (size_t)r);
    return r;
}

static long decrypt_and_hash(mu_noise_hs *hs, const mu_u8 *in, size_t n, mu_u8 *out)
{
    mu_u8 h[32];
    long r;
    memcpy(h, hs->h, 32);
    r = mu_cipher_decrypt(&hs->cs, h, 32, in, n, out);
    if (r >= 0)
        mix_hash(hs, in, n);
    return r;
}

/* Low-order points rejected by the reference client, plus all-zero output. */
static int dh(mu_u8 out[32], const mu_u8 priv[32], const mu_u8 pub[32])
{
    static const mu_u8 bad[7][32] = {
        {0},
        {1},
        {224,235,122,124,59,65,184,174,22,86,227,250,241,159,196,106,218,9,141,
         235,156,50,177,253,134,98,5,22,95,73,184,0},
        {95,156,149,188,163,80,140,36,177,208,177,85,156,131,239,91,4,68,92,196,
         88,28,142,134,216,34,78,221,208,159,17,87},
        {236,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
         255,255,255,255,255,255,255,255,255,255,255,255,255,127},
        {237,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
         255,255,255,255,255,255,255,255,255,255,255,255,255,127},
        {238,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
         255,255,255,255,255,255,255,255,255,255,255,255,255,127}
    };
    int i;
    for (i = 0; i < 7; i++)
        if (memcmp(pub, bad[i], 32) == 0)
            return -1;
    return mu_x25519(out, priv, pub);
}

static int gen_keypair(mu_random_fn rnd, void *rctx, mu_u8 priv[32], mu_u8 pub[32])
{
    if (rnd(rctx, priv, 32) != 0)
        return -1;
    mu_x25519_base(pub, priv);
    return 0;
}

void mu_noise_init(mu_noise_hs *hs)
{
    memset(hs, 0, sizeof *hs);
    /* Name is 28 bytes <= 32, so h = name zero-padded; ck = h. */
    memcpy(hs->h, PROTOCOL_NAME, sizeof PROTOCOL_NAME - 1);
    memcpy(hs->ck, hs->h, 32);
    mix_hash(hs, (const mu_u8 *)"", 0); /* empty prologue */
}

static void die(mu_noise_hs *hs)
{
    mu_wipe(hs, sizeof *hs);
    hs->phase = -1;
}

long mu_noise_write1(mu_noise_hs *hs, mu_random_fn rnd, void *rctx,
                     const mu_u8 *payload, size_t plen,
                     mu_u8 *out, size_t out_cap)
{
    long r;
    if (hs->phase != 0 || out_cap < 32 + plen) {
        die(hs);
        return -1;
    }
    if (gen_keypair(rnd, rctx, hs->e_priv, hs->e_pub) != 0) {
        die(hs);
        return -1;
    }
    memcpy(out, hs->e_pub, 32);
    mix_hash(hs, hs->e_pub, 32);
    r = encrypt_and_hash(hs, payload, plen, out + 32);
    if (r < 0) {
        die(hs);
        return -1;
    }
    hs->phase = 1;
    return 32 + r;
}

long mu_noise_read2(mu_noise_hs *hs, const mu_u8 *msg, size_t len,
                    mu_u8 *payload_out, size_t cap)
{
    mu_u8 k[32];
    long r;

    if (hs->phase != 1 || len < 96 || cap < len - 96)
        goto fail;
    memcpy(hs->re, msg, 32);
    mix_hash(hs, hs->re, 32);
    if (dh(k, hs->e_priv, hs->re) != 0)
        goto fail;
    mix_key(hs, k, 32);
    if (decrypt_and_hash(hs, msg + 32, 48, hs->rs) != 32)
        goto fail;
    if (dh(k, hs->e_priv, hs->rs) != 0)
        goto fail;
    mix_key(hs, k, 32);
    r = decrypt_and_hash(hs, msg + 80, len - 80, payload_out);
    if (r < 0)
        goto fail;
    mu_wipe(k, sizeof k);
    hs->phase = 2;
    return r;
fail:
    mu_wipe(k, sizeof k);
    die(hs);
    return -1;
}

long mu_noise_write3(mu_noise_hs *hs, mu_random_fn rnd, void *rctx,
                     const mu_u8 *payload, size_t plen,
                     mu_u8 *out, size_t out_cap)
{
    mu_u8 k[32];
    long a, b;

    if (hs->phase != 2 || out_cap < 48 + plen + 16)
        goto fail;
    if (gen_keypair(rnd, rctx, hs->s_priv, hs->s_pub) != 0)
        goto fail;
    a = encrypt_and_hash(hs, hs->s_pub, 32, out);
    if (a != 48)
        goto fail;
    if (dh(k, hs->s_priv, hs->re) != 0)
        goto fail;
    mix_key(hs, k, 32);
    b = encrypt_and_hash(hs, payload, plen, out + 48);
    if (b < 0)
        goto fail;
    mu_wipe(k, sizeof k);
    hs->phase = 3;
    return a + b;
fail:
    mu_wipe(k, sizeof k);
    die(hs);
    return -1;
}

void mu_noise_split(mu_noise_hs *hs, mu_cipher *send, mu_cipher *recv)
{
    mu_u8 k1[32], k2[32];
    mu_noise_hkdf2(hs->ck, NULL, 0, k1, k2);
    mu_cipher_init_key(send, k1);
    mu_cipher_init_key(recv, k2);
    mu_wipe(k1, sizeof k1);
    mu_wipe(k2, sizeof k2);
    mu_wipe(hs, sizeof *hs);
    hs->phase = -1;
}

void mu_noise_hash(const mu_noise_hs *hs, mu_u8 out[32])
{
    memcpy(out, hs->h, 32);
}
