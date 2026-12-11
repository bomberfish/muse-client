/* Tests for the protobuf codec, NoiseTransportFrame reassembly and
 * ServiceFrame encode/decode. C89. */
#include <stdio.h>
#include <string.h>
#include "../src/core/mu_proto.h"

static int failures = 0;

#define T(name, cond) do { if (cond) printf("ok   %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } } while (0)

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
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

static int buf_eq_hex(const mu_buf *b, const char *hex)
{
    mu_u8 want[512];
    size_t n = unhex(hex, want);
    if (b->err || b->len != n || memcmp(b->p, want, n) != 0) {
        size_t i;
        printf("  got  ");
        for (i = 0; i < b->len; i++)
            printf("%02x", b->p[i]);
        printf("\n  want %s\n", hex);
        return 0;
    }
    return 1;
}

static void test_varint(void)
{
    mu_buf b;
    mu_u64 v;
    mu_pb_reader r;
    mu_pb_field f;

    mu_buf_init(&b, NULL);
    mu_pb_put_uvarint(&b, 300);
    T("varint 300", buf_eq_hex(&b, "ac02"));
    mu_buf_reset(&b);
    v.lo = 0xffffffffUL; v.hi = 0xffffffffUL; /* int64 -1 */
    mu_pb_put_varint(&b, v);
    T("varint -1 (10 bytes)", buf_eq_hex(&b, "ffffffffffffffffff01"));
    mu_buf_reset(&b);
    v.lo = 0x00000000UL; v.hi = 0x00000001UL; /* 2^32 */
    mu_pb_put_varint(&b, v);
    T("varint 2^32", buf_eq_hex(&b, "8080808010"));

    /* round trip a few 64-bit values through a field */
    {
        static const mu_u32 vals[][2] = {
            {0, 0}, {1, 0}, {0x7f, 0}, {0x80, 0}, {0xfffffff, 0},
            {0x10000000UL, 0}, {0xffffffffUL, 0x7fffffffUL},
            {0x12345678UL, 0x9abcdef0UL}, {0xffffffffUL, 0xffffffffUL}
        };
        size_t i;
        int ok = 1;
        for (i = 0; i < sizeof vals / sizeof vals[0]; i++) {
            mu_buf_reset(&b);
            v.lo = vals[i][0];
            v.hi = vals[i][1];
            mu_pb_put_u64_field(&b, 7, v);
            mu_pb_reader_init(&r, b.p, b.len);
            if (mu_pb_next(&r, &f) != 1 || f.field != 7 ||
                f.wire != MU_PB_VARINT || f.v.lo != v.lo || f.v.hi != v.hi ||
                mu_pb_next(&r, &f) != 0)
                ok = 0;
        }
        T("varint 64-bit round trip", ok);
    }

    /* malformed: truncated varint, LEN past end, 11-byte varint */
    {
        mu_u8 bad1[] = {0x08, 0x80};
        mu_u8 bad2[] = {0x12, 0x05, 0x61};
        mu_u8 bad3[] = {0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                        0xff, 0xff, 0xff, 0x01};
        mu_pb_reader_init(&r, bad1, sizeof bad1);
        T("reject truncated varint", mu_pb_next(&r, &f) == -1);
        mu_pb_reader_init(&r, bad2, sizeof bad2);
        T("reject LEN overflow", mu_pb_next(&r, &f) == -1);
        mu_pb_reader_init(&r, bad3, sizeof bad3);
        T("reject 11-byte varint", mu_pb_next(&r, &f) == -1);
    }
    mu_buf_free(&b);
}

static void test_service_frame(void)
{
    mu_buf b;
    mu_u64 sid;
    mu_hdr_out h[1];

    mu_buf_init(&b, NULL);
    sid.lo = 1; sid.hi = 0;
    h[0].k = "a";
    h[0].v = "b";
    mu_sf_encode_request(&b, 0, sid, "GET", "/x", h, 1,
                         (const mu_u8 *)"{}", 2, 1);
    /* ServiceRequest{payload: ServiceFrame{stream_id:1, request:{verb:"GET",
     * path:"/x", headers:[{a,b}], body:"{}", end_body:true}}}
     * Expected bytes from `protoc --encode` with the descriptors extracted
     * from the app bundle. */
    T("encode request", buf_eq_hex(&b,
        "121b" "0801" "1217" "0a03474554" "12022f78" "1a060a0161120162"
        "22027b7d" "2801"));

    mu_buf_reset(&b);
    mu_sf_encode_body(&b, 0, sid, NULL, 0, 0);
    T("encode empty body chunk keeps oneof", buf_eq_hex(&b, "1204" "0801" "2200"));

    mu_buf_reset(&b);
    sid.lo = 3;
    mu_sf_encode_reset(&b, 0, sid, MU_RESET_CANCELLED, NULL);
    T("encode reset", buf_eq_hex(&b, "1206" "0803" "2a020801"));

    mu_buf_reset(&b);
    mu_sf_encode_body(&b, 5, sid, (const mu_u8 *)"x", 1, 1);
    T("encode body service=YOLK", buf_eq_hex(&b,
        "0805" "1209" "0803" "2205" "0a0178" "1001"));
    mu_buf_free(&b);
}

static void test_decode_response(void)
{
    mu_u8 m[256];
    size_t n;
    mu_sf sf;

    /* ServiceResponse{payload: ServiceFrame{stream_id:2, response:{
     *   status:200, headers:[{content-type, application/x-ndjson}],
     *   body:"hi", end_body:false}}} */
    n = unhex("0a31" "0802" "1a2d" "08c801"
              "12240a0c636f6e74656e742d74797065"
              "1214" "6170706c69636174696f6e2f782d6e646a736f6e"
              "1a026869", m);
    T("decode response ok", mu_sf_decode_response(m, n, &sf) == 0);
    T("decode response fields", sf.kind == MU_SF_RESPONSE &&
      sf.stream_id.lo == 2 && sf.status == 200 && sf.n_headers == 1 &&
      sf.headers[0].kn == 12 && memcmp(sf.headers[0].k, "content-type", 12) == 0 &&
      sf.headers[0].vn == 20 && sf.body_n == 2 && memcmp(sf.body, "hi", 2) == 0 &&
      !sf.end_body);

    n = unhex("0a09" "0802" "2205" "0a0141" "1001", m);
    T("decode body chunk", mu_sf_decode_response(m, n, &sf) == 0 &&
      sf.kind == MU_SF_BODY && sf.body_n == 1 && sf.body[0] == 'A' &&
      sf.end_body);

    n = unhex("0a0b" "0802" "2a07" "0806" "1203" "626164", m); /* protoc */
    T("decode reset", mu_sf_decode_response(m, n, &sf) == 0 &&
      sf.kind == MU_SF_RESET && sf.reset_code == 6 && sf.reason_n == 3);

    n = unhex("0a06" "0802" "1202" "0a00", m);
    T("reject request from server", mu_sf_decode_response(m, n, &sf) == -1);
    n = unhex("0a00", m);
    T("reject empty payload", mu_sf_decode_response(m, n, &sf) == -1);

    /* negative int32 status (sign-extended 10-byte varint) */
    n = unhex("0a0f" "0802" "1a0b" "08ffffffffffffffffff01", m);
    T("decode negative status", mu_sf_decode_response(m, n, &sf) == 0 &&
      sf.status == -1);
}

static void test_reasm(void)
{
    mu_reasm r;
    mu_buf b;
    mu_u64 id;
    mu_u8 *out, big[3000];
    size_t out_n, i;
    int rc;

    for (i = 0; i < sizeof big; i++)
        big[i] = (mu_u8)(i * 7);
    mu_buf_init(&b, NULL);
    mu_reasm_init(&r, NULL, 1 << 20);

    /* protoc: chunk_id:-1 chunk_index:0 total_chunks:1 payload:"" */
    id.lo = id.hi = 0xffffffffUL;
    mu_ntf_encode(&b, id, 0, 1, NULL, 0);
    T("ntf encode matches protoc", buf_eq_hex(&b,
        "08ffffffffffffffffff01" "1000" "1801" "2200"));
    mu_buf_reset(&b);

    /* single chunk */
    id.lo = 0xdeadbeefUL; id.hi = 0xcafef00dUL;
    mu_ntf_encode(&b, id, 0, 1, big, 10);
    rc = mu_reasm_feed(&r, b.p, b.len, &out, &out_n);
    T("reasm single", rc == 1 && out_n == 10 && memcmp(out, big, 10) == 0);
    mu_free(NULL, out);

    /* empty message: chunk_index 0, total 1, empty payload */
    mu_buf_reset(&b);
    mu_ntf_encode(&b, id, 0, 1, NULL, 0);
    rc = mu_reasm_feed(&r, b.p, b.len, &out, &out_n);
    T("reasm empty", rc == 1 && out_n == 0);
    mu_free(NULL, out);

    /* three chunks out of order, interleaved with a second message */
    {
        mu_u64 id2;
        size_t order[3];
        int ok = 1;
        order[0] = 2; order[1] = 0; order[2] = 1;
        id2.lo = 5; id2.hi = 0;
        for (i = 0; i < 3; i++) {
            size_t k = order[i];
            mu_buf_reset(&b);
            mu_ntf_encode(&b, id, (unsigned long)k, 3, big + k * 1000, 1000);
            rc = mu_reasm_feed(&r, b.p, b.len, &out, &out_n);
            if (i < 2 && rc != 0)
                ok = 0;
            if (i == 0) {
                /* another single-chunk message in between */
                mu_buf_reset(&b);
                mu_ntf_encode(&b, id2, 0, 1, big, 3);
                if (mu_reasm_feed(&r, b.p, b.len, &out, &out_n) != 1 ||
                    out_n != 3)
                    ok = 0;
                mu_free(NULL, out);
            }
        }
        T("reasm 3 chunks out of order", ok && rc == 1 && out_n == 3000 &&
          memcmp(out, big, 3000) == 0);
        mu_free(NULL, out);
    }

    /* duplicate chunk poisons */
    mu_buf_reset(&b);
    mu_ntf_encode(&b, id, 0, 2, big, 5);
    mu_reasm_feed(&r, b.p, b.len, &out, &out_n);
    rc = mu_reasm_feed(&r, b.p, b.len, &out, &out_n);
    T("reasm duplicate rejected", rc == -1 && r.poisoned);
    rc = mu_reasm_feed(&r, b.p, b.len, &out, &out_n);
    T("reasm stays poisoned", rc == -1);
    mu_reasm_free(&r);

    /* index out of range, budget */
    mu_reasm_init(&r, NULL, 100);
    mu_buf_reset(&b);
    mu_ntf_encode(&b, id, 2, 2, big, 5);
    T("reasm index >= total rejected", mu_reasm_feed(&r, b.p, b.len, &out, &out_n) == -1);
    mu_reasm_free(&r);
    mu_reasm_init(&r, NULL, 100);
    mu_buf_reset(&b);
    mu_ntf_encode(&b, id, 0, 2, big, 60);
    mu_reasm_feed(&r, b.p, b.len, &out, &out_n);
    mu_buf_reset(&b);
    mu_ntf_encode(&b, id, 1, 2, big, 60);
    T("reasm budget enforced", mu_reasm_feed(&r, b.p, b.len, &out, &out_n) == -1);
    mu_reasm_free(&r);

    /* too many pending */
    mu_reasm_init(&r, NULL, 1 << 20);
    for (i = 0; i <= MU_NTF_MAX_PENDING; i++) {
        mu_buf_reset(&b);
        id.lo = (mu_u32)(100 + i);
        mu_ntf_encode(&b, id, 0, 2, big, 1);
        rc = mu_reasm_feed(&r, b.p, b.len, &out, &out_n);
    }
    T("reasm pending limit", rc == -1);
    mu_reasm_free(&r);
    mu_buf_free(&b);
}

int main(void)
{
    test_varint();
    test_service_frame();
    test_decode_response();
    test_reasm();
    if (failures) {
        printf("%d FAILED\n", failures);
        return 1;
    }
    printf("all proto tests passed\n");
    return 0;
}
