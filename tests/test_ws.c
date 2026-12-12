/* Tests for WebSocket framing and the HTTP upgrade. C89. */
#include <stdio.h>
#include <string.h>
#include "../src/core/mu_ws.h"

static int failures = 0;

#define T(name, cond) do { if (cond) printf("ok   %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } } while (0)

static void test_url(void)
{
    mu_url u;
    T("url default", mu_url_parse("wss://hatch.metaaivm.com/v1/noise", &u) == 0 &&
      u.tls == 1 && u.port == 443 && strcmp(u.host, "hatch.metaaivm.com") == 0 &&
      strcmp(u.path, "/v1/noise") == 0);
    T("url port + trailing slash", mu_url_parse("ws://h:8080/a/", &u) == 0 &&
      u.tls == 0 && u.port == 8080 && strcmp(u.path, "/a") == 0);
    T("url no path", mu_url_parse("WSS://h", &u) == 0 &&
      strcmp(u.path, "/") == 0);
    T("url rejects userinfo", mu_url_parse("wss://u:p@h/x", &u) != 0);
    T("url rejects query", mu_url_parse("wss://h/x?a=1", &u) != 0);
    T("url rejects fragment", mu_url_parse("wss://h/x#f", &u) != 0);
    T("url rejects scheme", mu_url_parse("https://h/x", &u) != 0);
    T("url rejects bad port", mu_url_parse("wss://h:0/", &u) != 0 &&
      mu_url_parse("wss://h:65536/", &u) != 0 &&
      mu_url_parse("wss://h:/", &u) != 0);
    T("url rejects empty host", mu_url_parse("wss:///x", &u) != 0);
}

static const char KEY[] = "dGhlIHNhbXBsZSBub25jZQ==";
static const char ACCEPT[] = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

static int check(const char *head)
{
    int st;
    return mu_ws_check_upgrade(head, strlen(head), KEY, &st) == 0 ? st : -st;
}

static void test_upgrade(void)
{
    mu_url u;
    mu_buf b;
    char ok[256];
    int st;

    mu_url_parse("wss://example.com:444/v1/noise", &u);
    mu_buf_init(&b, NULL);
    mu_ws_build_upgrade(&b, &u, "/v1/noise?x=1", KEY, "ua/1", NULL);
    mu_buf_putc(&b, 0);
    T("upgrade request", !b.err && strcmp((char *)b.p,
      "GET /v1/noise?x=1 HTTP/1.1\r\nHost: example.com:444\r\n"
      "Upgrade: websocket\r\nConnection: Upgrade\r\n"
      "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
      "dGhlIHNhbXBsZSBub25jZQ==\r\nUser-Agent: ua/1\r\n\r\n") == 0);
    mu_buf_free(&b);

    strcpy(ok, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\n"
           "Connection: keep-alive, Upgrade\r\nsec-websocket-accept:  ");
    strcat(ok, ACCEPT);
    strcat(ok, " \r\n\r\n");
    T("head_len", mu_ws_head_len((const mu_u8 *)ok, strlen(ok)) == strlen(ok) &&
      mu_ws_head_len((const mu_u8 *)ok, strlen(ok) - 1) == 0);
    T("accept RFC 6455 sample", check(ok) == 101);
    T("reject 401", mu_ws_check_upgrade("HTTP/1.1 401 No\r\n\r\n", 19, KEY, &st)
      != 0 && st == 401);
    T("reject bad accept", check("HTTP/1.1 101 x\r\nUpgrade: websocket\r\n"
      "Connection: upgrade\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n") < 0);
    T("reject missing upgrade", check("HTTP/1.1 101 x\r\nConnection: upgrade\r\n"
      "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n") < 0);
    T("reject extensions", check("HTTP/1.1 101 x\r\nUpgrade: websocket\r\n"
      "Connection: upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
      "Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n") < 0);
    T("reject garbage", check("SSH-2.0\r\n\r\n") <= 0);
}

static void test_frames(void)
{
    static const mu_u8 mask[4] = { 0x37, 0xfa, 0x21, 0x3d };
    mu_u8 big[70000], srv[16];
    mu_ws_frame f;
    mu_buf b;
    size_t i;
    int ok = 1;

    /* RFC 6455 5.7: masked "Hello" */
    mu_buf_init(&b, NULL);
    mu_ws_put_frame(&b, MU_WS_TEXT, 1, (const mu_u8 *)"Hello", 5, mask);
    T("masked Hello", b.len == 11 && memcmp(b.p,
      "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58", 11) == 0);
    mu_buf_reset(&b);
    for (i = 0; i < sizeof big; i++)
        big[i] = (mu_u8)i;
    mu_ws_put_frame(&b, MU_WS_BINARY, 1, big, 300, mask);
    T("16-bit length", b.len == 4 + 4 + 300 && b.p[1] == (0x80 | 126) &&
      b.p[2] == 1 && b.p[3] == 44);
    mu_buf_reset(&b);
    mu_ws_put_frame(&b, MU_WS_BINARY, 1, big, sizeof big, mask);
    T("64-bit length", b.len == 10 + 4 + sizeof big && b.p[1] == 0xff &&
      b.p[7] == 0x01 && b.p[8] == 0x11 && b.p[9] == 0x70);
    for (i = 0; i < sizeof big; i++)
        if ((b.p[14 + i] ^ mask[i & 3]) != big[i])
            ok = 0;
    T("64-bit payload masked", ok);
    mu_buf_free(&b);

    /* server frames (unmasked) */
    T("parse unmasked Hello", mu_ws_parse((const mu_u8 *)"\x81\x05Hello", 7,
      100, &f) == 1 && f.fin && f.opcode == 1 && f.header_len == 2 &&
      f.payload_len == 5);
    T("parse incomplete", mu_ws_parse((const mu_u8 *)"\x81\x05Hel", 5, 100, &f) == 0 &&
      mu_ws_parse((const mu_u8 *)"\x82", 1, 100, &f) == 0 &&
      mu_ws_parse((const mu_u8 *)"\x82\x7e\x01", 3, 1000, &f) == 0);
    T("parse 16-bit", mu_ws_parse((const mu_u8 *)"\x02\x7e\x01\x00", 4, 1000, &f) == 0 &&
      f.payload_len == 256 && !f.fin && f.header_len == 4);
    memcpy(srv, "\x82\x7f\x00\x00\x00\x00\x00\x01\x00\x00", 10);
    T("parse 64-bit", mu_ws_parse(srv, 10, 70000, &f) == 0 &&
      f.payload_len == 65536 && f.header_len == 10);
    T("reject over max", mu_ws_parse(srv, 10, 65535, &f) == -1);
    srv[2] = 0x80;
    T("reject 64-bit msb", mu_ws_parse(srv, 10, 70000, &f) == -1);
    T("reject masked server frame",
      mu_ws_parse((const mu_u8 *)"\x82\x81\x00\x00\x00\x00x", 7, 100, &f) == -1);
    T("reject rsv", mu_ws_parse((const mu_u8 *)"\xc2\x00", 2, 100, &f) == -1);
    T("reject fragmented control",
      mu_ws_parse((const mu_u8 *)"\x09\x00", 2, 100, &f) == -1);
    T("reject long control",
      mu_ws_parse((const mu_u8 *)"\x89\x7e\x00\x80", 4, 1000, &f) == -1);
    T("reject reserved opcode",
      mu_ws_parse((const mu_u8 *)"\x83\x00", 2, 100, &f) == -1 &&
      mu_ws_parse((const mu_u8 *)"\x8b\x00", 2, 100, &f) == -1);
}

int main(void)
{
    test_url();
    test_upgrade();
    test_frames();
    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("all ws tests passed\n");
    return 0;
}
