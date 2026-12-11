/* Tests for the JSON reader/escaper and util encoders. C89. */
#include <stdio.h>
#include <string.h>
#include "muse/muse_json.h"
#include "../src/core/mu_util.h"
#include "../src/core/mu_crypto.h"

static int failures = 0;

#define T(name, cond) do { if (cond) printf("ok   %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } } while (0)

static int get_str(const char *j, const char *path, char *buf, size_t cap)
{
    muse_json_val v;
    if (muse_json_get(j, strlen(j), path, &v) != 0)
        return -1;
    return (int)muse_json_str(&v, buf, cap);
}

static void test_parse(void)
{
    static const char *good[] = {
        "{}", "[]", "0", "-0.5e+10", "\"\"", "true", "false", "null",
        " {\"a\" : [1, 2, {\"b\": null}], \"c\": \"\\u00e9\\n\"} ",
        "[[[[[]]]]]"
    };
    static const char *bad[] = {
        "", "{", "[1,]", "{\"a\"}", "{\"a\":1,}", "01", "1.", "-", "\"\\x\"",
        "\"a", "tru", "{} {}", "[1 2]", "\"\x01\"", "{1:2}"
    };
    size_t i;
    muse_json_val v;
    int ok = 1;
    for (i = 0; i < sizeof good / sizeof good[0]; i++)
        if (muse_json_parse(good[i], strlen(good[i]), &v) != 0) {
            printf("  should parse: %s\n", good[i]);
            ok = 0;
        }
    T("parse valid", ok);
    ok = 1;
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++)
        if (muse_json_parse(bad[i], strlen(bad[i]), &v) == 0) {
            printf("  should fail: %s\n", bad[i]);
            ok = 0;
        }
    T("reject invalid", ok);

    {
        char deep[200];
        memset(deep, '[', 100);
        memset(deep + 100, ']', 100);
        T("depth limit", muse_json_parse(deep, 200, &v) != 0);
    }
}

static void test_get(void)
{
    const char *ev =
        "{\"type\":\"event\",\"event\":\"delta.text_append\",\"seq\":4294967295,"
        "\"payload\":{\"message_id\":\"m1\",\"text\":\"h\\u00e9llo \\ud83d\\ude00\\\"\"},"
        "\"arr\":[10,{\"k\":\"v\"}],\"e\\u0078\":1}";
    char buf[64];
    muse_json_val v;
    unsigned long n;
    long l;

    T("get event", get_str(ev, "event", buf, sizeof buf) == 17 &&
      strcmp(buf, "delta.text_append") == 0);
    l = get_str(ev, "payload.text", buf, sizeof buf);
    T("get nested + unescape utf8/surrogates",
      l == 12 && strcmp(buf, "h\xc3\xa9llo \xf0\x9f\x98\x80\"") == 0);
    T("get seq", muse_json_get(ev, strlen(ev), "seq", &v) == 0 &&
      muse_json_ulong(&v, &n) == 0 && n == 4294967295UL);
    T("get array index", get_str(ev, "arr.1.k", buf, sizeof buf) == 1 &&
      buf[0] == 'v');
    T("get escaped key", muse_json_get(ev, strlen(ev), "ex", &v) == 0 &&
      v.type == MUSE_JSON_NUMBER);
    T("missing key", muse_json_get(ev, strlen(ev), "payload.nope", &v) != 0);
    T("index past end", muse_json_get(ev, strlen(ev), "arr.2", &v) != 0);
    T("truncation reports full length",
      get_str(ev, "event", buf, 6) == 17 && strcmp(buf, "delta") == 0);
}

static void test_iter(void)
{
    const char *j = "{\"a\":1,\"b\":[true,false],\"c\":{}}";
    muse_json_val root, k, e;
    size_t it = 0;
    int count = 0;
    char key[8];
    muse_json_parse(j, strlen(j), &root);
    while (muse_json_iter(&root, &it, &k, &e) == 1) {
        muse_json_str(&k, key, sizeof key);
        if ((count == 0 && strcmp(key, "a") == 0 && e.type == MUSE_JSON_NUMBER) ||
            (count == 1 && strcmp(key, "b") == 0 && e.type == MUSE_JSON_ARRAY) ||
            (count == 2 && strcmp(key, "c") == 0 && e.type == MUSE_JSON_OBJECT))
            count++;
        else
            count = 100;
    }
    T("iterate object", count == 3);
}

static void test_escape(void)
{
    char buf[64];
    size_t n = muse_json_escape("a\"b\\c\n\x01\xc3\xa9", 9, buf, sizeof buf);
    T("escape", strcmp(buf, "\"a\\\"b\\\\c\\n\\u0001\xc3\xa9\"") == 0 &&
      n == strlen(buf));
    n = muse_json_escape("abcdef", 6, buf, 4);
    T("escape truncation", n == 8 && strcmp(buf, "\"ab") == 0);
}

static void test_util(void)
{
    mu_buf b;
    mu_u8 rnd[16], d[20];
    int i;
    mu_buf_init(&b, NULL);
    mu_buf_put_urlenc(&b, "a b&c=d/\xc3\xa9~*");
    mu_buf_putc(&b, 0);
    T("urlenc", strcmp((char *)b.p, "a%20b%26c%3Dd%2F%C3%A9~*") == 0);
    mu_buf_reset(&b);
    mu_buf_put_base64(&b, (const mu_u8 *)"foobar", 6);
    mu_buf_putc(&b, ' ');
    mu_buf_put_base64(&b, (const mu_u8 *)"fooba", 5);
    mu_buf_putc(&b, ' ');
    mu_buf_put_base64(&b, (const mu_u8 *)"foob", 4);
    mu_buf_putc(&b, 0);
    T("base64", strcmp((char *)b.p, "Zm9vYmFy Zm9vYmE= Zm9vYg==") == 0);
    mu_buf_reset(&b);
    for (i = 0; i < 16; i++)
        rnd[i] = 0xff;
    mu_buf_put_uuid(&b, rnd);
    mu_buf_putc(&b, 0);
    T("uuid v4 bits", strcmp((char *)b.p, "ffffffff-ffff-4fff-bfff-ffffffffffff") == 0);
    mu_buf_reset(&b);
    mu_buf_put_ulong(&b, 0);
    mu_buf_putc(&b, ',');
    mu_buf_put_ulong(&b, 4294967295UL);
    mu_buf_putc(&b, 0);
    T("ulong", strcmp((char *)b.p, "0,4294967295") == 0);

    /* SHA-1 FIPS vectors + RFC 6455 accept key example */
    mu_buf_reset(&b);
    mu_sha1_buf("abc", 3, d);
    mu_buf_put_hex(&b, d, 20);
    mu_buf_putc(&b, 0);
    T("sha1 abc", strcmp((char *)b.p, "a9993e364706816aba3e25717850c26c9cd0d89d") == 0);
    mu_buf_reset(&b);
    mu_sha1_buf("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, d);
    mu_buf_put_hex(&b, d, 20);
    mu_buf_putc(&b, 0);
    T("sha1 448-bit", strcmp((char *)b.p, "84983e441c3bd26ebaae4aa1f95129e5e54670f1") == 0);
    mu_buf_reset(&b);
    {
        const char *k = "dGhlIHNhbXBsZSBub25jZQ==258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        mu_sha1_buf(k, strlen(k), d);
    }
    mu_buf_put_base64(&b, d, 20);
    mu_buf_putc(&b, 0);
    T("websocket accept (RFC 6455)", strcmp((char *)b.p, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
    mu_buf_free(&b);
}

int main(void)
{
    test_parse();
    test_get();
    test_iter();
    test_escape();
    test_util();
    if (failures) {
        printf("%d FAILED\n", failures);
        return 1;
    }
    printf("all json tests passed\n");
    return 0;
}
