/* Cross-checks the C Noise_XX initiator against vectors produced by an
 * independent implementation (tests/gen_noise_vectors.mjs). C89. */
#include <stdio.h>
#include <string.h>
#include "../src/core/mu_noise.h"

static const char *V_IE =
    "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
static const char *V_IS =
    "65666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081828384";
static const char *V_M1 =
    "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c1001";
static const char *V_M2 =
    "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b00b3aff25b3d82c729de225f5564ba476253f9b472152396516f44f2905b0500719ebe9ad6919679ea68313894d783ff5788c1d7f8e974d802802ba0767d60d9027267aee701ff3946722cc7fcd90819";
static const char *V_M3 =
    "6dc18df077a756fd00ffa26ba59ed1f25cf8a87ae4f317a728b4f4a82c87bc502a3be5808e8dc320be9d442deb54e39e1060443276003d2ac93f52e685751533";
static const char *V_HH =
    "aa7b7f721fc94e743f94c40c66f3c73e74f97ba45f51a7aa10154b90b6229757";
static const char *V_C1 =
    "8b60db53cf51c6a507eea3137cf6e7b1d08d90843ad03e517d8ee493170c9864c89cfcdf";
static const char *V_C2 =
    "fd04d450bea4f882f6546d97dd6223f2d3f8eb38059c8a89eec59a58c9eddb8df509ed9a";

static int failures = 0;

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return 0;
}

static size_t unhex(const char *h, mu_u8 *out)
{
    size_t n = 0;
    while (h[0] && h[1]) {
        out[n++] = (mu_u8)(hexval(h[0]) * 16 + hexval(h[1]));
        h += 2;
    }
    return n;
}

static void expect(const char *name, int cond)
{
    printf("%s %s\n", cond ? "ok  " : "FAIL", name);
    if (!cond)
        failures++;
}

/* Deterministic "RNG": hands out V_IE then V_IS. */
struct fixed_rng { int calls; };

static int fixed_random(void *ctx, mu_u8 *buf, size_t n)
{
    struct fixed_rng *r = (struct fixed_rng *)ctx;
    mu_u8 tmp[32];
    if (n != 32 || r->calls > 1)
        return -1;
    unhex(r->calls == 0 ? V_IE : V_IS, tmp);
    memcpy(buf, tmp, 32);
    r->calls++;
    return 0;
}

int main(void)
{
    mu_noise_hs hs;
    mu_cipher tx, rx;
    struct fixed_rng rng;
    mu_u8 buf[512], want[512], pl[256], hh[32];
    size_t wn;
    long n;
    static const mu_u8 p1[2] = {0x10, 0x01};

    rng.calls = 0;
    mu_noise_init(&hs);

    n = mu_noise_write1(&hs, fixed_random, &rng, p1, 2, buf, sizeof buf);
    wn = unhex(V_M1, want);
    expect("msg1 matches", n == (long)wn && memcmp(buf, want, wn) == 0);

    wn = unhex(V_M2, want);
    n = mu_noise_read2(&hs, want, wn, pl, sizeof pl);
    expect("msg2 decrypts", n == 16 && memcmp(pl, "attestation-blob", 16) == 0);

    n = mu_noise_write3(&hs, fixed_random, &rng, NULL, 0, buf, sizeof buf);
    wn = unhex(V_M3, want);
    expect("msg3 matches", n == (long)wn && memcmp(buf, want, wn) == 0);

    mu_noise_hash(&hs, hh);
    wn = unhex(V_HH, want);
    expect("handshake hash", memcmp(hh, want, 32) == 0);

    mu_noise_split(&hs, &tx, &rx);
    n = mu_cipher_encrypt(&tx, NULL, 0, (const mu_u8 *)"hello from initiator", 20, buf);
    wn = unhex(V_C1, want);
    expect("transport send", n == (long)wn && memcmp(buf, want, wn) == 0);

    wn = unhex(V_C2, want);
    n = mu_cipher_decrypt(&rx, NULL, 0, want, wn, buf);
    expect("transport recv", n == 20 && memcmp(buf, "hello from responder", 20) == 0);

    /* Replaying the same ciphertext must fail (nonce advanced). */
    n = mu_cipher_decrypt(&rx, NULL, 0, want, wn, buf);
    expect("replay rejected", n < 0);

    /* Tampered msg2 must kill the handshake. */
    rng.calls = 0;
    mu_noise_init(&hs);
    mu_noise_write1(&hs, fixed_random, &rng, p1, 2, buf, sizeof buf);
    wn = unhex(V_M2, want);
    want[60] ^= 0x01;
    n = mu_noise_read2(&hs, want, wn, pl, sizeof pl);
    expect("tampered msg2 rejected", n < 0 && hs.phase == -1);

    if (failures) {
        printf("%d FAILURE(S)\n", failures);
        return 1;
    }
    printf("all noise tests passed\n");
    return 0;
}
