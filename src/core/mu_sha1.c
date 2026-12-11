/* SHA-1 (FIPS 180-4), used only for the WebSocket Sec-WebSocket-Accept
 * check (RFC 6455 4.1). Not used for anything security relevant. C89. */
#include <string.h>
#include "mu_crypto.h"

static void sha1_block(mu_u32 h[5], const mu_u8 *blk)
{
    mu_u32 w[80], a, b, c, d, e, f, k, t;
    int j;

    for (j = 0; j < 16; j++)
        w[j] = MU_LOAD32_BE(blk + 4 * j);
    for (j = 16; j < 80; j++)
        w[j] = MU_ROL32(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4];
    for (j = 0; j < 80; j++) {
        if (j < 20) { f = (b & c) | (~b & d); k = 0x5a827999UL; }
        else if (j < 40) { f = b ^ c ^ d; k = 0x6ed9eba1UL; }
        else if (j < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdcUL; }
        else { f = b ^ c ^ d; k = 0xca62c1d6UL; }
        t = (MU_ROL32(a, 5) + (f & MU_M32) + e + k + w[j]) & MU_M32;
        e = d; d = c; c = MU_ROL32(b, 30); b = a; a = t;
    }
    h[0] = (h[0] + a) & MU_M32; h[1] = (h[1] + b) & MU_M32;
    h[2] = (h[2] + c) & MU_M32; h[3] = (h[3] + d) & MU_M32;
    h[4] = (h[4] + e) & MU_M32;
}

void mu_sha1_buf(const void *data, size_t n, mu_u8 out[20])
{
    const mu_u8 *p = (const mu_u8 *)data;
    mu_u32 h[5];
    mu_u8 tail[128];
    size_t rest, tl, i;
    int j;

    h[0] = 0x67452301UL; h[1] = 0xefcdab89UL; h[2] = 0x98badcfeUL;
    h[3] = 0x10325476UL; h[4] = 0xc3d2e1f0UL;
    for (i = 0; n - i >= 64; i += 64)
        sha1_block(h, p + i);
    rest = n - i;
    memset(tail, 0, sizeof tail);
    memcpy(tail, p + i, rest);
    tail[rest] = 0x80;
    tl = rest + 9 <= 64 ? 64 : 128;
    MU_STORE32_BE(tail + tl - 8, (mu_u32)(((n >> 15) >> 14) & MU_M32));
    MU_STORE32_BE(tail + tl - 4, (mu_u32)((n << 3) & MU_M32));
    sha1_block(h, tail);
    if (tl == 128)
        sha1_block(h, tail + 64);
    for (j = 0; j < 5; j++)
        MU_STORE32_BE(out + 4 * j, h[j]);
}
