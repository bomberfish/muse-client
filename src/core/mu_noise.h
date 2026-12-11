/*
 * mu_noise.h - Noise_XX_25519_AESGCM_SHA256 initiator (internal).
 *
 * Matches the Muse web client (NoiseXX class in the hatch bundle):
 *   -> e
 *   <- e, ee, s, es
 *   -> s, se
 * Prologue is empty. Nonces are 4 zero bytes || u64 big-endian counter.
 * The client static key is ephemeral per connection (generated in msg3).
 */
#ifndef MU_NOISE_H
#define MU_NOISE_H

#include "mu_crypto.h"

#define MU_NOISE_TAG 16
#define MU_NOISE_DH 32

typedef struct {
    mu_gcm gcm;
    mu_u32 n_lo, n_hi; /* 64-bit nonce split into two 32-bit halves */
    int has_key;
    int dead;
} mu_cipher;

typedef struct {
    mu_u8 ck[32];
    mu_u8 h[32];
    mu_cipher cs;
    mu_u8 e_priv[32], e_pub[32];
    mu_u8 s_priv[32], s_pub[32];
    mu_u8 re[32], rs[32];
    int phase; /* 0 init, 1 wrote1, 2 read2, 3 wrote3, -1 dead */
} mu_noise_hs;

/* Random bytes callback supplied by the embedder. Must return 0 on success. */
typedef int (*mu_random_fn)(void *ctx, mu_u8 *buf, size_t n);

void mu_noise_init(mu_noise_hs *hs);

/* msg1 = e_pub || payload (no key yet, so payload is plaintext).
 * Returns written length or -1. */
long mu_noise_write1(mu_noise_hs *hs, mu_random_fn rnd, void *rctx,
                     const mu_u8 *payload, size_t plen,
                     mu_u8 *out, size_t out_cap);

/* Parse msg2; decrypted payload goes to payload_out. Returns payload length
 * or -1. Minimum msg2 size is 96 bytes (32 + 48 + 16). */
long mu_noise_read2(mu_noise_hs *hs, const mu_u8 *msg, size_t len,
                    mu_u8 *payload_out, size_t cap);

/* msg3 = enc(s_pub) || enc(payload). Returns written length or -1. */
long mu_noise_write3(mu_noise_hs *hs, mu_random_fn rnd, void *rctx,
                     const mu_u8 *payload, size_t plen,
                     mu_u8 *out, size_t out_cap);

/* Derive transport keys; first is initiator->responder. Wipes hs. */
void mu_noise_split(mu_noise_hs *hs, mu_cipher *send, mu_cipher *recv);

/* Copy of the handshake hash h at the current point. */
void mu_noise_hash(const mu_noise_hs *hs, mu_u8 out[32]);

/* Transport: empty associated data, as in the Muse client.
 * Encrypt writes len+16 bytes. Decrypt writes len-16 bytes.
 * Both return the output length or -1 (cipher becomes dead). */
long mu_cipher_encrypt(mu_cipher *c, const mu_u8 *ad, size_t ad_len,
                       const mu_u8 *in, size_t len, mu_u8 *out);
long mu_cipher_decrypt(mu_cipher *c, const mu_u8 *ad, size_t ad_len,
                       const mu_u8 *in, size_t len, mu_u8 *out);
void mu_cipher_init_key(mu_cipher *c, const mu_u8 key[32]);
void mu_cipher_wipe(mu_cipher *c);

#endif
