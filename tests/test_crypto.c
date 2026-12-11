/* Known-answer tests for the internal crypto primitives. C89. */
#include <stdio.h>
#include <string.h>
#include "../src/core/mu_crypto.h"

static int failures = 0;

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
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

static void check(const char *name, const mu_u8 *got, const char *want_hex)
{
    mu_u8 want[256];
    size_t n = unhex(want_hex, want);
    if (memcmp(got, want, n) != 0) {
        size_t i;
        printf("FAIL %s\n  got  ", name);
        for (i = 0; i < n; i++) printf("%02x", got[i]);
        printf("\n  want %s\n", want_hex);
        failures++;
    } else {
        printf("ok   %s\n", name);
    }
}

static void test_sha(void)
{
    mu_u8 out[32], big[1000];
    mu_sha256 s;
    int i;

    mu_sha256_buf("abc", 3, out);
    check("sha256 abc", out,
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    mu_sha256_buf("", 0, out);
    check("sha256 empty", out,
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    memset(big, 'a', sizeof big);
    mu_sha256_init(&s);
    for (i = 0; i < 1000; i++)
        mu_sha256_update(&s, big, sizeof big);
    mu_sha256_final(&s, out);
    check("sha256 million a", out,
          "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

static void test_hmac(void)
{
    mu_u8 key[131], out[32];
    memset(key, 0x0b, 20);
    mu_hmac_buf(key, 20, "Hi There", 8, out);
    check("hmac rfc4231 #1", out,
          "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    memset(key, 0xaa, 131);
    mu_hmac_buf(key, 131,
                "Test Using Larger Than Block-Size Key - Hash Key First", 54, out);
    check("hmac rfc4231 #6", out,
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
}

static void test_gcm(void)
{
    mu_u8 key[32], iv[12], pt[64], ct[64], tag[16], back[64];
    mu_gcm g;
    size_t n;

    /* NIST GCM test case 13 (zero key, empty) and 16 (with AD). */
    memset(key, 0, 32);
    memset(iv, 0, 12);
    mu_gcm_init(&g, key);
    mu_gcm_encrypt(&g, iv, NULL, 0, NULL, 0, ct, tag);
    check("gcm tc13 tag", tag, "530f8afbc74536b9a963b4f1c4cb738b");

    memset(pt, 0, 16);
    mu_gcm_encrypt(&g, iv, NULL, 0, pt, 16, ct, tag);
    check("gcm tc14 ct", ct, "cea7403d4d606b6e074ec5d3baf39d18");
    check("gcm tc14 tag", tag, "d0d1c8a799996bf0265b98b5d48ab919");

    unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", key);
    unhex("cafebabefacedbaddecaf888", iv);
    n = unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
              "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", pt);
    {
        mu_u8 ad[20];
        unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", ad);
        mu_gcm_init(&g, key);
        mu_gcm_encrypt(&g, iv, ad, 20, pt, n, ct, tag);
        check("gcm tc16 ct", ct,
              "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
              "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662");
        check("gcm tc16 tag", tag, "76fc6ece0f4e1768cddf8853bb2d551b");
        if (mu_gcm_decrypt(&g, iv, ad, 20, ct, n, tag, back) != 0 ||
            memcmp(back, pt, n) != 0) {
            printf("FAIL gcm tc16 decrypt\n");
            failures++;
        } else {
            printf("ok   gcm tc16 decrypt\n");
        }
        tag[0] ^= 1;
        if (mu_gcm_decrypt(&g, iv, ad, 20, ct, n, tag, back) == 0) {
            printf("FAIL gcm tamper accepted\n");
            failures++;
        } else {
            printf("ok   gcm tamper rejected\n");
        }
    }
}

static void test_x25519(void)
{
    mu_u8 k[32], u[32], out[32], a[32], b[32], pa[32], pb[32], s1[32], s2[32];

    unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k);
    unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u);
    mu_x25519(out, k, u);
    check("x25519 rfc7748 #1", out,
          "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");

    unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a);
    unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", b);
    mu_x25519_base(pa, a);
    check("x25519 alice pub", pa,
          "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    mu_x25519_base(pb, b);
    check("x25519 bob pub", pb,
          "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    mu_x25519(s1, a, pb);
    mu_x25519(s2, b, pa);
    check("x25519 shared a", s1,
          "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    check("x25519 shared b", s2,
          "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
}

int main(void)
{
    test_sha();
    test_hmac();
    test_gcm();
    test_x25519();
    if (failures) {
        printf("%d FAILURE(S)\n", failures);
        return 1;
    }
    printf("all crypto tests passed\n");
    return 0;
}
