/* Voyager dictation (mu_voyager.c) against an in-process mock WebSocket
 * server. The messages follow docs/VOICE.md 3. C89. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/core/mu_ws.h"
#include "../src/core/mu_crypto.h"
#include "muse/muse_voyager.h"

static int failures = 0;

#define T(name, cond) do { if (cond) printf("ok   %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } } while (0)

static unsigned long g_now = 0xfffffff0UL; /* the clock wraps in the tests */
static unsigned long g_rng = 3;

static int p_random(void *u, unsigned char *b, size_t n)
{
    (void)u;
    while (n--) {
        g_rng = (g_rng * 69069UL + 1UL) & 0xffffffffUL;
        *b++ = (unsigned char)(g_rng >> 24);
    }
    return 0;
}

static unsigned long p_now(void *u) { (void)u; return g_now; }

/* ---- server ---- */

typedef struct {
    int connects, closes, tls, fail_send, eof;
    int upgraded, refuse, bad;
    char host[64], head[1024], first[512], last_text[128];
    int n_text, n_bin, close_code, pongs;
    mu_buf in, out, audio;
} srv;

static srv S;

static void s_text(const char *s);

static int s_connect(void *u, const char *host, unsigned port, int tls,
                     const char *url)
{
    (void)u; (void)port;
    S.connects++;
    S.tls = tls;
    strcpy(S.host, host);
    return url ? -1 : 0;
}

static void s_frame(int op, int fin, const char *p, size_t n)
{
    mu_buf_putc(&S.out, (fin ? 0x80 : 0) | op);
    if (n < 126) {
        mu_buf_putc(&S.out, (int)n);
    } else {
        mu_buf_putc(&S.out, 126);
        mu_buf_putc(&S.out, (int)(n >> 8));
        mu_buf_putc(&S.out, (int)(n & 255));
    }
    mu_buf_put(&S.out, p, n);
}

static void s_text(const char *s) { s_frame(1, 1, s, strlen(s)); }

static void upgrade(size_t hl)
{
    const char *k;
    mu_u8 cat[64], dig[20];
    memcpy(S.head, S.in.p, hl);
    S.head[hl] = '\0';
    mu_buf_consume(&S.in, hl);
    if (S.refuse) {
        mu_buf_puts(&S.out, "HTTP/1.1 ");
        mu_buf_put_ulong(&S.out, (unsigned long)S.refuse);
        mu_buf_puts(&S.out, " No\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    k = strstr(S.head, "Sec-WebSocket-Key: ") + 19;
    memcpy(cat, k, 24);
    memcpy(cat + 24, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", 36);
    mu_sha1_buf(cat, 60, dig);
    mu_buf_puts(&S.out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: "
                "websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
    mu_buf_put_base64(&S.out, dig, 20);
    mu_buf_puts(&S.out, "\r\n\r\n");
    S.upgraded = 1;
}

static long s_send(void *u, const unsigned char *b, size_t n)
{
    (void)u;
    if (S.fail_send)
        return -1;
    mu_buf_put(&S.in, b, n);
    if (!S.upgraded) {
        size_t hl = mu_ws_head_len(S.in.p, S.in.len);
        if (hl)
            upgrade(hl);
        return (long)n;
    }
    while (S.in.len >= 6) {
        mu_u8 *p = S.in.p;
        size_t len = p[1] & 127, hl = 2, i;
        if (!(p[1] & 0x80) || !(p[0] & 0x80))
            S.bad++;
        if (len == 126) {
            len = ((size_t)p[2] << 8) | p[3];
            hl = 4;
        }
        if (S.in.len < hl + 4 + len)
            break;
        for (i = 0; i < len; i++)
            p[hl + 4 + i] ^= p[hl + (i & 3)];
        p += hl + 4;
        switch (S.in.p[0] & 15) {
        case 1: {
            char *dst = S.n_text++ ? S.last_text : S.first;
            size_t cap = dst == S.first ? sizeof S.first : sizeof S.last_text;
            if (len >= cap) { S.bad++; break; }
            memcpy(dst, p, len);
            dst[len] = '\0';
            break;
        }
        case 2: S.n_bin++; mu_buf_put(&S.audio, p, len); break;
        case 8: S.close_code = (p[0] << 8) | p[1]; break;
        case 10: S.pongs++; break;
        default: S.bad++;
        }
        mu_buf_consume(&S.in, hl + 4 + len);
    }
    return (long)n;
}

static size_t g_recv_max = 4096;

static long s_recv(void *u, unsigned char *b, size_t cap, long tmo)
{
    size_t n = S.out.len < cap ? S.out.len : cap;
    (void)u;
    if (n > g_recv_max)
        n = g_recv_max;
    if (n == 0) {
        if (S.eof)
            return -1;
        g_now = (g_now + (unsigned long)(tmo > 0 ? tmo : 0)) & 0xffffffffUL;
        return 0;
    }
    memcpy(b, S.out.p, n);
    mu_buf_consume(&S.out, n);
    return (long)n;
}

static void s_close(void *u) { (void)u; S.closes++; }

static void s_reset(void)
{
    mu_buf_free(&S.in);
    mu_buf_free(&S.out);
    mu_buf_free(&S.audio);
    memset(&S, 0, sizeof S);
    g_recv_max = 4096;
}

/* ---- client side ---- */

typedef struct {
    int sessions, partials, finals, done, err, status;
    char sid[64], partial[128], final[128], code[64], msg[128];
} sink;

static void c_session(void *u, const char *s, const char *r)
{
    sink *k = (sink *)u;
    k->sessions++;
    strcpy(k->sid, s);
    if (*r) k->sessions = 99;
}
static void c_partial(void *u, const char *t)
{
    ((sink *)u)->partials++;
    strcpy(((sink *)u)->partial, t);
}
static void c_final(void *u, const char *t)
{
    ((sink *)u)->finals++;
    strcpy(((sink *)u)->final, t);
}
static void c_done(void *u, int err, int status, const char *code,
                   const char *msg)
{
    sink *k = (sink *)u;
    k->done++;
    k->err = err;
    k->status = status;
    strcpy(k->code, code ? code : "");
    strcpy(k->msg, msg ? msg : "");
}

static muse_voyager_config g_cfg;

static muse_voyager *start(sink *k)
{
    muse_dictation_handlers h;
    muse_voyager *v = NULL;
    memset(k, 0, sizeof *k);
    memset(&h, 0, sizeof h);
    h.on_session = c_session;
    h.on_partial = c_partial;
    h.on_final = c_final;
    h.on_done = c_done;
    if (muse_voyager_open(&g_cfg, &h, k, &v) != MUSE_OK) {
        printf("  open failed\n");
        failures++;
    }
    return v;
}

static void pump(muse_voyager *v)
{
    int i;
    for (i = 0; i < 2000 && (S.out.len || i < 2); i++)
        muse_voyager_poll(v, 0);
}

static const char ACK[] = "{\"sessionId\":\"x\"}";

/* Connected, acknowledged session. */
static muse_voyager *live(sink *k)
{
    muse_voyager *v;
    s_reset();
    v = start(k);
    pump(v);
    s_text(ACK);
    pump(v);
    return v;
}

static void test_turn(void)
{
    static const char F1[] = "{\"transcript\":{\"transcript\":\"hello w";
    static const char F2[] = "\\u00f6rld\",\"final\":true}}";
    static short pcm[6000];
    muse_voyager *v;
    sink k;
    size_t i;

    for (i = 0; i < 6000; i++)
        pcm[i] = (short)((long)i - 3000);
    s_reset();
    g_recv_max = 1; /* byte by byte */
    v = start(&k);
    T("connect", S.connects == 1 && S.tls == 1 &&
      strcmp(S.host, "shortwave.facebook.com") == 0);
    T("no token before the upgrade", strstr(S.head, "ABRA") == NULL);
    T("audio before ack accepted",
      muse_voyager_write(v, pcm, 6000) == MUSE_OK);
    pump(v);
    T("hello frame", strcmp(S.first, "{\"mode\":\"PUSH_TO_TALK\","
      "\"authorization\":{\"accessToken\":\"ABRA-T\"},\"audioEncoding\":"
      "\"PCM_24KHZ\",\"model\":\"prod_hatch_macos\"}") == 0);
    T("audio held until ack", S.n_bin == 0 && k.sessions == 0);
    s_text(ACK);
    pump(v);
    T("session id in URL", k.sessions == 1 && strlen(k.sid) == 36 &&
      strstr(S.head, "GET /voyager/v1/asr/duplex?sessionId=") == S.head &&
      strncmp(S.head + 37, k.sid, 36) == 0);
    T("audio s16le", S.n_bin == 2 && S.audio.len == 12000 &&
      S.audio.p[0] == 0x48 && S.audio.p[1] == 0xf4 && S.n_text == 1);
    s_frame(9, 1, "hi", 2);
    s_text("{\"audioProgress\":{\"audioProcessedMs\":100}}");
    s_text("{\"transcript\":{\"transcript\":\"hel\",\"final\":false}}");
    pump(v);
    T("ping answered", S.pongs == 1);
    T("partial", k.partials == 1 && strcmp(k.partial, "hel") == 0);
    T("finish", muse_voyager_finish(v) == MUSE_OK &&
      strcmp(S.last_text, "{\"endStream\":{}}") == 0);
    T("write after finish", muse_voyager_write(v, pcm, 1) == MUSE_ESTATE &&
      muse_voyager_finish(v) == MUSE_ESTATE);
    /* fragmented message */
    s_frame(1, 0, F1, sizeof F1 - 1);
    s_frame(0, 1, F2, sizeof F2 - 1);
    pump(v);
    T("final", k.finals == 1 && strcmp(k.final, "hello w\xc3\xb6rld") == 0 &&
      k.done == 1 && k.err == MUSE_OK);
    T("closed 1000", S.close_code == 1000 && S.closes == 1 && S.bad == 0);
    T("write after done", muse_voyager_write(v, pcm, 1) == MUSE_EARG &&
      muse_voyager_poll(v, 0) == MUSE_OK);
    muse_voyager_free(v);
    T("done once", k.done == 1);
}

static void test_segments(void)
{
    muse_voyager *v;
    sink k;

    /* finals before the end of audio are segments, not the end */
    v = live(&k);
    s_text("{\"transcript\":{\"transcript\":\"One.\",\"final\":true}}");
    s_text("{\"speechComplete\":{\"transcript\":\"One.\",\"turnId\":1}}");
    s_text("{\"transcript\":{\"transcript\":\"tw\",\"final\":false}}");
    pump(v);
    T("segments joined", k.done == 0 && strcmp(k.partial, "One. tw") == 0);
    muse_voyager_finish(v);
    s_text("{\"transcript\":{\"transcript\":\"Two.\",\"final\":true}}");
    pump(v);
    T("segment final", k.done == 1 && strcmp(k.final, "One. Two.") == 0);
    muse_voyager_free(v);

    /* cumulative transcripts are not doubled */
    v = live(&k);
    s_text("{\"transcript\":{\"transcript\":\"One.\",\"final\":true}}");
    pump(v);
    muse_voyager_finish(v);
    s_text("{\"transcript\":{\"transcript\":\"One. Two.\",\"final\":true}}");
    pump(v);
    T("cumulative final", strcmp(k.final, "One. Two.") == 0);
    muse_voyager_free(v);

    /* everything was finalized before the end: a close completes it */
    v = live(&k);
    s_text("{\"transcript\":{\"transcript\":\"One.\",\"final\":true}}");
    pump(v);
    muse_voyager_finish(v);
    s_frame(8, 1, "\x03\xe8", 2);
    pump(v);
    T("close after final", k.done == 1 && k.err == MUSE_OK &&
      strcmp(k.final, "One.") == 0);
    muse_voyager_free(v);
}

static void test_errors(void)
{
    static short pcm[4096];
    muse_dictation_handlers h;
    muse_voyager *v;
    sink k;
    int i;

    v = live(&k);
    s_text("{\"error\":{\"message\":\"Voyager is at capacity\",\"errorCode\":"
           "\"rate_limit_exceeded\",\"errorType\":\"t\"}}");
    pump(v);
    T("error message", k.done == 1 && k.err == MUSE_EREMOTE &&
      strcmp(k.code, "rate_limit_exceeded") == 0 &&
      strcmp(k.msg, "Voyager is at capacity") == 0 && k.finals == 0);
    muse_voyager_free(v);

    /* rejected token: error instead of the ack, numeric code */
    s_reset();
    v = start(&k);
    pump(v);
    s_text("{\"error\":{\"message\":\"bad token\",\"errorCode\":401}}");
    pump(v);
    T("error before ack", k.done == 1 && k.err == MUSE_EREMOTE &&
      strcmp(k.code, "401") == 0 && k.sessions == 0);
    muse_voyager_free(v);

    s_reset();
    S.refuse = 403;
    v = start(&k);
    pump(v);
    T("upgrade refused", k.done == 1 && k.err == MUSE_EAUTH &&
      k.status == 403 && S.n_text == 0);
    muse_voyager_free(v);

    v = live(&k);
    s_frame(8, 1, "\x0f\xa1" "go away", 9);
    pump(v);
    T("server close", k.done == 1 && k.err == MUSE_ECLOSED &&
      strcmp(k.code, "ws_close_4001") == 0 && strcmp(k.msg, "go away") == 0);
    muse_voyager_free(v);

    v = live(&k);
    S.eof = 1;
    pump(v);
    T("eof", k.done == 1 && k.err == MUSE_EIO);
    muse_voyager_free(v);

    v = live(&k);
    S.fail_send = 1;
    T("send failure", muse_voyager_write(v, pcm, 10) == MUSE_EIO &&
      k.done == 1 && k.err == MUSE_EIO);
    muse_voyager_free(v);

    v = live(&k);
    s_frame(3, 1, "x", 1);
    pump(v);
    T("bad frame", k.done == 1 && k.err == MUSE_EPROTO);
    muse_voyager_free(v);

    /* timeouts */
    s_reset();
    v = start(&k);
    for (i = 0; i < 14; i++)
        muse_voyager_poll(v, 1000);
    T("waiting for the ack", k.done == 0);
    muse_voyager_poll(v, -1);
    T("poll waits until the timeout only", k.done == 0);
    muse_voyager_poll(v, 0);
    T("ack timeout", k.done == 1 && k.err == MUSE_ETIMEOUT);
    muse_voyager_free(v);

    v = live(&k);
    for (i = 0; i < 60; i++)
        muse_voyager_poll(v, 1000);
    T("no timeout while recording", k.done == 0);
    muse_voyager_finish(v);
    for (i = 0; i < 17; i++)
        muse_voyager_poll(v, 1000);
    T("final timeout", k.done == 1 && k.err == MUSE_ETIMEOUT);
    muse_voyager_free(v);

    /* never acknowledged: the buffer is bounded */
    s_reset();
    v = start(&k);
    for (i = 0; i < 600 && !k.done; i++)
        muse_voyager_write(v, pcm, 4096);
    T("pending audio bounded", k.done == 1 && k.err == MUSE_ETOOBIG);
    muse_voyager_free(v);

    v = live(&k);
    muse_voyager_free(v);
    T("free cancels", k.done == 1 && k.err == MUSE_ECANCELLED &&
      S.closes == 1);

    /* arguments */
    s_reset();
    memset(&h, 0, sizeof h);
    g_cfg.access_token = "a\nb";
    T("bad token", muse_voyager_open(&g_cfg, &h, NULL, &v) == MUSE_EARG && !v);
    g_cfg.access_token = "ABRA-T";
    g_cfg.url = "http://x/";
    T("bad url", muse_voyager_open(&g_cfg, &h, NULL, &v) == MUSE_EARG && !v);
    g_cfg.url = NULL;
    g_cfg.transport.kind = MUSE_TRANSPORT_WEBSOCKET;
    T("STREAM only", muse_voyager_open(&g_cfg, &h, NULL, &v) ==
      MUSE_EUNSUPPORTED && S.connects == 0);
    g_cfg.transport.kind = MUSE_TRANSPORT_STREAM;
}

int main(void)
{
    memset(&g_cfg, 0, sizeof g_cfg);
    g_cfg.platform.random = p_random;
    g_cfg.platform.now_ms = p_now;
    g_cfg.transport.connect = s_connect;
    g_cfg.transport.send = s_send;
    g_cfg.transport.recv = s_recv;
    g_cfg.transport.close = s_close;
    g_cfg.access_token = "ABRA-T";
    test_turn();
    test_segments();
    test_errors();
    s_reset();
    printf(failures ? "%d FAILED\n" : "all voyager tests passed\n", failures);
    return failures != 0;
}
