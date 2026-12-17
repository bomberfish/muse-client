/*
 * mu_crypto.h - internal crypto primitives used by the Noise channel.
 *
 * Everything here is plain C89 with no 64-bit integer types, so it builds
 * on 16/32-bit era compilers. Speed was traded for portability: X25519
 * uses radix-2^8 limbs and AES uses byte-oriented S-box lookups (see README,
 * "Portability tradeoffs").
 */
#ifndef MU_CRYPTO_H
#define MU_CRYPTO_H

#include "mu_int.h"

/* ---- SHA-256 / HMAC-SHA-256 ---------------------------------------- */
#define MU_SHA256_LEN 32

typedef struct {
    mu_u32 h[8];
    mu_u32 len_lo, len_hi; /* total length in bytes, 64-bit split */
    mu_u8 buf[64];
    unsigned buf_len;
} mu_sha256;

void mu_sha256_init(mu_sha256 *s);
void mu_sha256_update(mu_sha256 *s, const void *data, size_t n);
void mu_sha256_final(mu_sha256 *s, mu_u8 out[MU_SHA256_LEN]);
void mu_sha256_buf(const void *data, size_t n, mu_u8 out[MU_SHA256_LEN]);

typedef struct {
    mu_sha256 inner, outer;
} mu_hmac;

void mu_hmac_init(mu_hmac *h, const mu_u8 *key, size_t key_len);
void mu_hmac_update(mu_hmac *h, const void *data, size_t n);
void mu_hmac_final(mu_hmac *h, mu_u8 out[MU_SHA256_LEN]);
void mu_hmac_buf(const mu_u8 *key, size_t key_len, const void *data, size_t n,
                 mu_u8 out[MU_SHA256_LEN]);

/* Noise HKDF (HMAC-SHA-256), two outputs. ikm may be NULL when ikm_len 0. */
void mu_noise_hkdf2(const mu_u8 ck[32], const mu_u8 *ikm, size_t ikm_len,
                    mu_u8 out1[32], mu_u8 out2[32]);

/* SHA-1: WebSocket accept-key check only. */
void mu_sha1_buf(const void *data, size_t n, mu_u8 out[20]);

/* ---- AES-256-GCM ---------------------------------------------------- */
typedef struct {
    mu_u8 rk[240]; /* expanded key, 15 round keys */
    mu_u32 hk[4];  /* GHASH key H as big-endian words */
} mu_gcm;

void mu_gcm_init(mu_gcm *g, const mu_u8 key[32]);
/* out may alias in. tag is 16 bytes. */
void mu_gcm_encrypt(const mu_gcm *g, const mu_u8 iv[12],
                    const mu_u8 *ad, size_t ad_len,
                    const mu_u8 *in, size_t len, mu_u8 *out, mu_u8 tag[16]);
/* Returns 0 on success, -1 on tag mismatch (out is wiped). */
int mu_gcm_decrypt(const mu_gcm *g, const mu_u8 iv[12],
                   const mu_u8 *ad, size_t ad_len,
                   const mu_u8 *in, size_t len, const mu_u8 tag[16],
                   mu_u8 *out);

/* ---- X25519 --------------------------------------------------------- */
/* Returns 0 on success, -1 if the shared secret is all zero. */
int mu_x25519(mu_u8 out[32], const mu_u8 scalar[32], const mu_u8 point[32]);
void mu_x25519_base(mu_u8 pub[32], const mu_u8 scalar[32]);

/* ---- NaCl / libsodium-compatible pieces (mu_nacl.c) -------------------- */
/* Unkeyed BLAKE2b, outlen 1..64. */
void mu_blake2b(mu_u8 *out, size_t outlen, const void *data, size_t n);
void mu_hsalsa20(mu_u8 out[32], const mu_u8 in[16], const mu_u8 key[32]);
void mu_poly1305(mu_u8 out[16], const mu_u8 *in, size_t n,
                 const mu_u8 key[32]);
/* XSalsa20-Poly1305, libsodium "easy" layout: out = tag(16) || ct(n). */
void mu_secretbox(mu_u8 *out, const mu_u8 *m, size_t n,
                  const mu_u8 nonce[24], const mu_u8 key[32]);
/* in = tag || ct, n >= 16; out gets n - 16 bytes. 0 or -1 (bad tag). */
int mu_secretbox_open(mu_u8 *out, const mu_u8 *c, size_t n,
                      const mu_u8 nonce[24], const mu_u8 key[32]);

/* crypto_box_seal: out (n + MU_SEAL_OVERHEAD bytes) = epk || tag || ct,
 * with the ephemeral secret esk supplied by the caller (32 random bytes).
 * Returns 0, or -1 for a degenerate public key. */
#define MU_SEAL_OVERHEAD 48
int mu_box_seal(mu_u8 *out, const mu_u8 *m, size_t n, const mu_u8 pk[32],
                const mu_u8 esk[32]);
/* Inverse (tests and mocks): out gets n - MU_SEAL_OVERHEAD bytes. */
int mu_box_seal_open(mu_u8 *out, const mu_u8 *c, size_t n,
                     const mu_u8 pk[32], const mu_u8 sk[32]);

#endif
