/* Tests of backends/bearssl. C89 (plus POSIX sockets for the network
 * modes).
 *
 *   test_bearssl                        offline suite: an in-process
 *                                       BearSSL server on a memory pipe,
 *                                       with the sample chains shipped in
 *                                       third_party/bearssl/samples
 *   test_bearssl tls HOST PORT CA [bad] TLS 1.2 echo with "openssl s_server
 *                                       -rev" over TCP; with "bad" the
 *                                       connection must be refused
 *   test_bearssl gw URL CA              Noise + chat through the mock
 *                                       gateway (tests/cli/mock_gw_server)
 *
 * Run from the repository root (reads the sample PEM files).
 * tests/bearssl/run.sh drives the network modes. */
#define _POSIX_C_SOURCE 200112L
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 199901L
#define inline __inline__
#endif
#include "bearssl.h"

#include "muse/muse.h"
#include "muse_bearssl.h"
#include "../mock_gw.h"

/* upstream sample server chains and keys (both chains share CHAIN names) */
#define CERT0 EC_CERT0
#define CERT1 EC_CERT1
#define CHAIN EC_CHAIN
#include "../../third_party/bearssl/samples/chain-ec.h"
#undef CERT0
#undef CERT1
#undef CHAIN
#undef CHAIN_LEN
#define CERT0 RSA_CERT0
#define CERT1 RSA_CERT1
#define CHAIN RSA_CHAIN
#include "../../third_party/bearssl/samples/chain-rsa.h"
#undef CERT0
#undef CERT1
#undef CHAIN
#include "../../third_party/bearssl/samples/key-ec.h"
#include "../../third_party/bearssl/samples/key-rsa.h"

#define SAMPLES "third_party/bearssl/samples/"

static int failures;

#define T(name, cond) do { if (cond) printf("ok   %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } } while (0)

/* ---- host hooks ---------------------------------------------------------- */

static unsigned long g_rng = 7, g_now, g_unix = 1765000000UL; /* 2025-12 */
static int g_random_fail;

static int h_random(void *u, unsigned char *b, size_t n)
{
    size_t i;
    (void)u;
    if (g_random_fail)
        return -1;
    for (i = 0; i < n; i++) {
        g_rng = (g_rng * 69069UL + 1UL) & 0xffffffffUL;
        b[i] = (unsigned char)(g_rng >> 24);
    }
    return 0;
}

/* each call advances 10 ms, so waits end without real time passing */
static unsigned long h_now(void *u) { (void)u; return g_now += 10; }
static unsigned long h_unix(void *u) { (void)u; return g_unix; }

static size_t read_file(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    size_t n;
    if (!f)
        return 0;
    n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}

/* ---- in-process server on a memory pipe ---------------------------------- */

typedef struct {
    unsigned char *b;
    size_t n, cap;
} fifo;

static unsigned char c2s_mem[65536], s2c_mem[1 << 19], pend_mem[1 << 19];
static unsigned char srv_iobuf[BR_SSL_BUFSIZE_BIDI];

static struct {
    br_ssl_server_context sc;
    fifo c2s, s2c, pend;   /* pend: plaintext to send back */
    int mode;              /* 0 echo, 1 mock gateway */
    mock_gw *mock;
    muse_transport mt;
    size_t max_read;       /* client reads at most this per call (0: any) */
    int connected, plain;
    char plain_seen[64];
    size_t plain_n;
} srv;

static size_t fifo_put(fifo *f, const unsigned char *p, size_t n)
{
    if (n > f->cap - f->n)
        n = f->cap - f->n;
    memcpy(f->b + f->n, p, n);
    f->n += n;
    return n;
}

static void fifo_take(fifo *f, size_t n)
{
    memmove(f->b, f->b + n, f->n - n);
    f->n -= n;
}

static void server_run(void)
{
    br_ssl_engine_context *e = &srv.sc.eng;
    int progress = 1;

    while (progress) {
        unsigned st = br_ssl_engine_current_state(e);
        unsigned char *buf;
        size_t len, k;

        progress = 0;
        if (st & BR_SSL_CLOSED)
            return;
        if (st & BR_SSL_SENDREC) {
            buf = br_ssl_engine_sendrec_buf(e, &len);
            k = fifo_put(&srv.s2c, buf, len);
            if (k) {
                br_ssl_engine_sendrec_ack(e, k);
                progress = 1;
                continue;
            }
        }
        if (st & BR_SSL_RECVAPP) {
            buf = br_ssl_engine_recvapp_buf(e, &len);
            if (srv.mode == 1) {
                unsigned char out[4096];
                long r;
                srv.mt.send(srv.mt.user, buf, len);
                while ((r = srv.mt.recv(srv.mt.user, out, sizeof out, 0)) > 0)
                    fifo_put(&srv.pend, out, (size_t)r);
            } else {
                fifo_put(&srv.pend, buf, len);
            }
            br_ssl_engine_recvapp_ack(e, len);
            progress = 1;
            continue;
        }
        if ((st & BR_SSL_SENDAPP) && srv.pend.n) {
            buf = br_ssl_engine_sendapp_buf(e, &len);
            if (len > srv.pend.n)
                len = srv.pend.n;
            memcpy(buf, srv.pend.b, len);
            br_ssl_engine_sendapp_ack(e, len);
            fifo_take(&srv.pend, len);
            br_ssl_engine_flush(e, 0);
            progress = 1;
            continue;
        }
        if ((st & BR_SSL_RECVREC) && srv.c2s.n) {
            buf = br_ssl_engine_recvrec_buf(e, &len);
            if (len > srv.c2s.n)
                len = srv.c2s.n;
            memcpy(buf, srv.c2s.b, len);
            br_ssl_engine_recvrec_ack(e, len);
            fifo_take(&srv.c2s, len);
            progress = 1;
        }
    }
}

static void server_start(int rsa)
{
    unsigned char seed[32];

    memset(&srv, 0, sizeof srv);
    srv.c2s.b = c2s_mem;
    srv.c2s.cap = sizeof c2s_mem;
    srv.s2c.b = s2c_mem;
    srv.s2c.cap = sizeof s2c_mem;
    srv.pend.b = pend_mem;
    srv.pend.cap = sizeof pend_mem;
    if (rsa)
        br_ssl_server_init_full_rsa(&srv.sc, RSA_CHAIN, 2, &RSA);
    else
        br_ssl_server_init_full_ec(&srv.sc, EC_CHAIN, 2, BR_KEYTYPE_EC, &EC);
    br_ssl_engine_set_buffer(&srv.sc.eng, srv_iobuf, sizeof srv_iobuf, 1);
    h_random(NULL, seed, sizeof seed);
    br_ssl_engine_inject_entropy(&srv.sc.eng, seed, sizeof seed);
    br_ssl_server_reset(&srv.sc);
}

static int server_closed_cleanly(void)
{
    return (br_ssl_engine_current_state(&srv.sc.eng) & BR_SSL_CLOSED) &&
           br_ssl_engine_last_error(&srv.sc.eng) == BR_ERR_OK;
}

/* lower transport for the client */
static int p_connect(void *u, const char *host, unsigned port, int tls,
                     const char *url)
{
    (void)u;
    (void)host;
    (void)port;
    srv.connected = 1;
    return tls || url ? -1 : 0; /* the backend must never pass these */
}

static long p_send(void *u, const unsigned char *b, size_t n)
{
    size_t k;
    (void)u;
    if (srv.plain) {
        k = n < sizeof srv.plain_seen - srv.plain_n
            ? n : sizeof srv.plain_seen - srv.plain_n;
        memcpy(srv.plain_seen + srv.plain_n, b, k);
        srv.plain_n += k;
        return (long)n;
    }
    k = fifo_put(&srv.c2s, b, n);
    server_run();
    return (long)k;
}

static long p_recv(void *u, unsigned char *b, size_t cap, long tmo)
{
    size_t n;
    (void)u;
    (void)tmo;
    if (srv.plain)
        return 0;
    server_run();
    if (srv.s2c.n == 0)
        return (br_ssl_engine_current_state(&srv.sc.eng) & BR_SSL_CLOSED)
               ? -1 : 0;
    n = srv.s2c.n < cap ? srv.s2c.n : cap;
    if (srv.max_read && n > srv.max_read)
        n = srv.max_read;
    memcpy(b, srv.s2c.b, n);
    fifo_take(&srv.s2c, n);
    return (long)n;
}

static void p_close(void *u)
{
    (void)u;
    srv.connected = 0;
    server_run(); /* let the server see close_notify */
}

/* ---- backend context ----------------------------------------------------- */

static muse_bearssl_align mem[120000 / sizeof(muse_bearssl_align)];

static void pipe_config(muse_bearssl_config *cfg)
{
    muse_bearssl_config_init(cfg);
    cfg->lower.kind = MUSE_TRANSPORT_STREAM;
    cfg->lower.connect = p_connect;
    cfg->lower.send = p_send;
    cfg->lower.recv = p_recv;
    cfg->lower.close = p_close;
    cfg->random = h_random;
    cfg->now_ms = h_now;
    cfg->unix_time = h_unix;
    cfg->connect_timeout_ms = 2000;
}

/* new context with the given PEM files as anchors */
static muse_bearssl_tls *ctx_with(const muse_bearssl_config *cfg,
                                  const char *pem1, const char *pem2)
{
    static char pem[16384];
    muse_bearssl_tls *t;
    size_t n;

    if (muse_bearssl_tls_init(mem, sizeof mem, 8, cfg, &t) != MUSE_OK)
        return NULL;
    if (pem1) {
        n = read_file(pem1, pem, sizeof pem);
        if (!n || muse_bearssl_tls_add_pem(t, pem, n, NULL) != MUSE_OK)
            return NULL;
    }
    if (pem2) {
        n = read_file(pem2, pem, sizeof pem);
        if (!n || muse_bearssl_tls_add_pem(t, pem, n, NULL) != MUSE_OK)
            return NULL;
    }
    return t;
}

/* ---- offline tests ------------------------------------------------------- */

static void test_setup(void)
{
    muse_bearssl_config cfg;
    muse_bearssl_tls *t;
    static char pem[16384];
    size_t n;
    unsigned added;

    pipe_config(&cfg);
    printf("     (context %lu bytes for 8 anchors)\n",
           (unsigned long)muse_bearssl_tls_size(8));
    T("size: grows with anchors",
      muse_bearssl_tls_size(1) < muse_bearssl_tls_size(2));
    T("size: absurd anchor count refused", muse_bearssl_tls_size(100000) == 0);
    T("init: too small", muse_bearssl_tls_init(mem, muse_bearssl_tls_size(8) - 1,
                                               8, &cfg, &t) == MUSE_ETOOBIG);
    cfg.random = NULL;
    T("init: random required",
      muse_bearssl_tls_init(mem, sizeof mem, 8, &cfg, &t) == MUSE_EARG && !t);
    pipe_config(&cfg);
    cfg.lower.kind = MUSE_TRANSPORT_WEBSOCKET;
    T("init: lower must be a stream",
      muse_bearssl_tls_init(mem, sizeof mem, 8, &cfg, &t) == MUSE_EARG);
    pipe_config(&cfg);
    T("init: ok", muse_bearssl_tls_init(mem, sizeof mem, 2, &cfg, &t) == MUSE_OK);

    n = read_file(SAMPLES "cert-root-ec.pem", pem, sizeof pem);
    T("pem: read sample root", n > 0);
    T("pem: add EC root", muse_bearssl_tls_add_pem(t, pem, n, &added) ==
      MUSE_OK && added == 1 && muse_bearssl_tls_anchor_count(t) == 1);
    /* a file without its final newline still decodes */
    while (n && (pem[n - 1] == '\n' || pem[n - 1] == '\r'))
        n--;
    T("pem: no final newline", muse_bearssl_tls_add_pem(t, pem, n, &added) ==
      MUSE_OK && added == 1);
    T("pem: out of room", muse_bearssl_tls_add_pem(t, pem, n, &added) ==
      MUSE_ETOOBIG && added == 0 && muse_bearssl_tls_anchor_count(t) == 2);

    muse_bearssl_tls_init(mem, sizeof mem, 8, &cfg, &t);
    n = read_file(SAMPLES "key-ee-ec.pem", pem, sizeof pem);
    T("pem: private key skipped", n > 0 &&
      muse_bearssl_tls_add_pem(t, pem, n, &added) == MUSE_OK && added == 0);
    strcpy(pem, "-----BEGIN CERTIFICATE-----\nnot*base64\n"
                "-----END CERTIFICATE-----\n");
    T("pem: bad base64", muse_bearssl_tls_add_pem(t, pem, strlen(pem), NULL) ==
      MUSE_EPROTO);
    strcpy(pem, "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIJ\n");
    T("pem: truncated", muse_bearssl_tls_add_pem(t, pem, strlen(pem), NULL) ==
      MUSE_EPROTO);
    strcpy(pem, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    T("pem: not a certificate", muse_bearssl_tls_add_pem(t, pem, strlen(pem),
      NULL) == MUSE_EPROTO && muse_bearssl_tls_anchor_count(t) == 0);
    n = read_file(SAMPLES "cert-ee-ec+rsa.pem", pem, sizeof pem);
    n += read_file(SAMPLES "cert-root-rsa.pem", pem + n, sizeof pem - n);
    T("pem: bundle of two", muse_bearssl_tls_add_pem(t, pem, n, &added) ==
      MUSE_OK && added == 2);
    muse_bearssl_tls_free(t);
}

static int expect_refused(const char *name, muse_bearssl_tls *t, int rsa,
                          const char *host, int br_err)
{
    muse_transport tr;
    int rc;

    server_start(rsa);
    muse_bearssl_tls_transport(t, &tr);
    rc = tr.connect(tr.user, host, 443, 1, NULL);
    printf("     (refused: %s)\n", muse_bearssl_tls_error(t));
    T(name, rc != 0 && muse_bearssl_tls_br_error(t) == br_err &&
      strncmp(muse_bearssl_tls_error(t), "certificate: ", 13) == 0 &&
      !srv.connected);
    muse_bearssl_tls_free(t);
    return rc;
}

static void test_tls(void)
{
    muse_bearssl_config cfg;
    muse_bearssl_tls *t;
    muse_transport tr;
    static unsigned char big[100000], back[100000];
    unsigned char buf[64];
    size_t i, got;
    long n;
    int rc;

    pipe_config(&cfg);
    t = ctx_with(&cfg, SAMPLES "cert-root-ec.pem", SAMPLES "cert-root-rsa.pem");
    T("tls: context with two roots", t && muse_bearssl_tls_anchor_count(t) == 2);
    if (!t)
        return;
    server_start(0);
    muse_bearssl_tls_transport(t, &tr);
    rc = tr.connect(tr.user, "localhost", 443, 1, NULL);
    if (rc)
        printf("     (%s)\n", muse_bearssl_tls_error(t));
    T("tls: EC chain, handshake + verify", rc == 0);
    T("tls: TLS 1.2, ECDHE-ECDSA-CHACHA20-POLY1305 (first offered)",
      br_ssl_engine_get_version(&srv.sc.eng) == BR_TLS12 &&
      srv.sc.eng.session.cipher_suite ==
      BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
    T("tls: send", tr.send(tr.user, (const unsigned char *)"hello", 5) == 5);
    n = tr.recv(tr.user, buf, sizeof buf, 100);
    T("tls: echo", n == 5 && memcmp(buf, "hello", 5) == 0);
    T("tls: recv timeout", tr.recv(tr.user, buf, sizeof buf, 100) == 0);
    T("tls: recv no wait", tr.recv(tr.user, buf, sizeof buf, 0) == 0);

    for (i = 0; i < sizeof big; i++)
        big[i] = (unsigned char)(i * 7 + (i >> 8));
    T("tls: send 100 KB (several records)",
      tr.send(tr.user, big, sizeof big) == (long)sizeof big);
    srv.max_read = 7;
    for (got = 0; got < sizeof back; got += (size_t)n) {
        size_t want = sizeof back - got < 1000 ? sizeof back - got : 1000;
        n = tr.recv(tr.user, back + got, want, 100);
        if (n <= 0)
            break;
    }
    T("tls: 100 KB echoed through 7-byte lower reads",
      got == sizeof back && memcmp(big, back, sizeof big) == 0);
    srv.max_read = 0;

    tr.close(tr.user);
    T("tls: close_notify seen by the server", server_closed_cleanly());
    T("tls: send after close fails",
      tr.send(tr.user, (const unsigned char *)"x", 1) < 0);
    T("tls: recv after close fails", tr.recv(tr.user, buf, 8, 0) < 0);

    /* reconnect on the same context, RSA chain */
    server_start(1);
    rc = tr.connect(tr.user, "localhost", 443, 1, NULL);
    T("tls: reconnect, RSA chain", rc == 0 &&
      tr.send(tr.user, (const unsigned char *)"rsa", 3) == 3 &&
      tr.recv(tr.user, buf, sizeof buf, 100) == 3 && memcmp(buf, "rsa", 3) == 0);

    T("tls: RSA chain uses ECDHE-RSA",
      srv.sc.eng.session.cipher_suite ==
      BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256);

    /* tampered record */
    T("tls: send before tamper", tr.send(tr.user, (const unsigned char *)"abc", 3) == 3);
    T("tls: server replied", srv.s2c.n > 5);
    srv.s2c.b[srv.s2c.n - 1] ^= 0x01;
    n = tr.recv(tr.user, buf, sizeof buf, 100);
    printf("     (tampered: %s)\n", muse_bearssl_tls_error(t));
    T("tls: tampered record rejected", n < 0 &&
      muse_bearssl_tls_br_error(t) == BR_ERR_BAD_MAC);
    tr.close(tr.user);

    /* a server without forward-secret suites */
    {
        static const uint16_t static_rsa[] = {
            BR_TLS_RSA_WITH_AES_128_GCM_SHA256
        };
        server_start(1);
        br_ssl_engine_set_suites(&srv.sc.eng, static_rsa, 1);
        br_ssl_server_reset(&srv.sc);
        rc = tr.connect(tr.user, "localhost", 443, 1, NULL);
        printf("     (refused: %s)\n", muse_bearssl_tls_error(t));
        T("tls: static RSA key exchange refused", rc != 0 &&
          muse_bearssl_tls_br_error(t) != 0);
    }
    muse_bearssl_tls_free(t);

    /* refusals */
    expect_refused("tls: chain from another CA refused",
                   ctx_with(&cfg, SAMPLES "cert-root-rsa.pem", NULL), 0,
                   "localhost", BR_ERR_X509_NOT_TRUSTED);
    expect_refused("tls: no anchors, refused", ctx_with(&cfg, NULL, NULL), 0,
                   "localhost", BR_ERR_X509_NOT_TRUSTED);
    expect_refused("tls: host name mismatch refused",
                   ctx_with(&cfg, SAMPLES "cert-root-ec.pem", NULL), 0,
                   "muse.example", BR_ERR_X509_BAD_SERVER_NAME);
    g_unix = 2240000000UL; /* 2040, after notAfter (2037) */
    expect_refused("tls: expired certificate refused",
                   ctx_with(&cfg, SAMPLES "cert-root-ec.pem", NULL), 0,
                   "localhost", BR_ERR_X509_EXPIRED);
    g_unix = 1100000000UL; /* 2004, before notBefore (2010) */
    expect_refused("tls: not yet valid certificate refused",
                   ctx_with(&cfg, SAMPLES "cert-root-ec.pem", NULL), 0,
                   "localhost", BR_ERR_X509_EXPIRED);
    g_unix = 1765000000UL;

    /* without unix_time, BearSSL's own clock (time() here) is used */
    cfg.unix_time = NULL;
    t = ctx_with(&cfg, SAMPLES "cert-root-ec.pem", NULL);
    server_start(0);
    muse_bearssl_tls_transport(t, &tr);
    T("tls: OS clock fallback", tr.connect(tr.user, "localhost", 443, 1, NULL)
      == 0);
    tr.close(tr.user);
    muse_bearssl_tls_free(t);
    cfg.unix_time = h_unix;

    t = ctx_with(&cfg, SAMPLES "cert-root-ec.pem", NULL);
    server_start(0);
    muse_bearssl_tls_transport(t, &tr);
    g_random_fail = 1;
    T("tls: random failure refused", tr.connect(tr.user, "localhost", 443, 1,
      NULL) != 0 && strstr(muse_bearssl_tls_error(t), "random") != NULL);
    g_random_fail = 0;

    /* a peer that never answers: handshake times out (fake clock) */
    srv.plain = 1;
    T("tls: handshake timeout", tr.connect(tr.user, "localhost", 443, 1, NULL)
      != 0 && strstr(muse_bearssl_tls_error(t), "timed out") != NULL);
    /* ws:// and http://: straight through to the lower transport */
    srv.plain_n = 0;
    T("plain: connect", tr.connect(tr.user, "localhost", 80, 0, NULL) == 0);
    T("plain: send passes through",
      tr.send(tr.user, (const unsigned char *)"GET /", 5) == 5 &&
      srv.plain_n == 5 && memcmp(srv.plain_seen, "GET /", 5) == 0);
    tr.close(tr.user);
    srv.plain = 0;
    muse_bearssl_tls_free(t);
    T("free: context wiped", ((unsigned char *)mem)[0] == 0 &&
      ((unsigned char *)mem)[muse_bearssl_tls_size(8) - 1] == 0);
}

/* ---- chat over the mock gateway ------------------------------------------ */

typedef struct {
    int subscribed, done, failed, have_seq;
    char text[256];
    size_t n;
} chat;

static int creds(void *u, muse_credentials *c)
{
    (void)u;
    c->vm_id = "vm";
    c->gateway_token = "t";
    c->notary_token = NULL;
    return 0;
}

static void on_sub(void *u, int err) { ((chat *)u)->subscribed = err ? -1 : 1; }

static void on_text(void *u, const char *id, const char *text, size_t n)
{
    chat *c = (chat *)u;
    (void)id;
    if (n < sizeof c->text - c->n) {
        memcpy(c->text + c->n, text, n);
        c->n += n;
        c->text[c->n] = '\0';
    }
}

static void on_mdone(void *u, const char *id, const char *re, const char *st)
{
    (void)id;
    (void)re;
    (void)st;
    ((chat *)u)->done = 1;
}

static void on_hist(void *u, int err, int status, const char *body, size_t n)
{
    (void)body;
    (void)n;
    ((chat *)u)->have_seq = err == MUSE_OK && status == 200 ? 1 : -1;
}

static void on_ack(void *u, int err, const char *mid, const char *sid,
                   const char *detail)
{
    (void)mid;
    (void)sid;
    (void)detail;
    if (err)
        ((chat *)u)->failed = 1;
}

static int pump(muse_client *c, int *flag, long ms)
{
    while (!*flag && ms > 0) {
        if (muse_poll(c, 50) != MUSE_OK)
            return -1;
        ms -= 50;
    }
    return *flag ? 0 : -1;
}

/* the chat routes of tests/cli/mock_gw_server.c */
static void chat_routes(mock_gw *m, mock_req *r, int ev)
{
    if (ev != 1)
        return;
    if (strncmp(r->path, "/chat/history", 13) == 0) {
        static const char b[] = "{\"chat_events\":[{\"seq\":5}]}";
        mock_response(m, r->stream, 200, b, sizeof b - 1, 1);
    } else if (strcmp(r->path, "/chat/subscribe") == 0) {
        static const char ack[] = "{\"subscribed\":true,\"conn_id\":\"c1\"}\n";
        m->sub_stream = r->stream;
        mock_response(m, r->stream, 200, ack, sizeof ack - 1, 0);
    } else if (strcmp(r->path, "/chat/stream") == 0) {
        static const char a[] = "{\"message_id\":\"u1\",\"session_id\":\"s0\"}\n";
        static const char evs[] =
            "{\"type\":\"event\",\"event\":\"delta.message_start\",\"seq\":6,"
            "\"payload\":{\"message_id\":\"a1\",\"reply_to_message_id\":"
            "\"u1\"}}\n"
            "{\"type\":\"event\",\"event\":\"delta.text_append\",\"seq\":7,"
            "\"payload\":{\"message_id\":\"a1\",\"text\":\"Hello from the"
            " mock.\"}}\n";
        static const char done[] =
            "{\"type\":\"event\",\"event\":\"delta.message_done\",\"seq\":8,"
            "\"payload\":{\"message_id\":\"a1\",\"status\":\"completed\"}}\n";
        mock_response(m, r->stream, 200, a, sizeof a - 1, 1);
        mock_body(m, m->sub_stream, evs, sizeof evs - 1, 0);
        mock_body(m, m->sub_stream, done, sizeof done - 1, 0);
    } else {
        mock_response(m, r->stream, 404, "{}", 2, 1);
    }
}

static int run_chat(muse_bearssl_tls *t, const muse_platform *pf,
                    const char *url, const char *tag)
{
    muse_config cfg;
    muse_client *c;
    muse_chat_handlers h;
    chat ch;
    int rc;

    memset(&ch, 0, sizeof ch);
    muse_config_init(&cfg);
    cfg.platform = *pf;
    muse_bearssl_tls_transport(t, &cfg.transport);
    cfg.get_credentials = creds;
    cfg.gateway_url = url;
    rc = muse_client_new(&cfg, &c);
    T("gw: client", rc == MUSE_OK);
    if (rc != MUSE_OK)
        return 1;
    rc = muse_connect_wait(c, 15000);
    if (rc != MUSE_OK)
        printf("     (%s; %s)\n", muse_strerror(rc), muse_bearssl_tls_error(t));
    T("gw: connect (TLS + Noise handshake)", rc == MUSE_OK);
    if (rc == MUSE_OK) {
        T("gw: history", muse_chat_history(c, 1, 0, NULL, on_hist, &ch) > 0 &&
          pump(c, &ch.have_seq, 5000) == 0 && ch.have_seq == 1);
        memset(&h, 0, sizeof h);
        h.on_subscribed = on_sub;
        h.on_text = on_text;
        h.on_message_done = on_mdone;
        T("gw: subscribe", muse_chat_subscribe(c, NULL, NULL, &h, &ch) > 0 &&
          pump(c, &ch.subscribed, 5000) == 0 && ch.subscribed == 1);
        T("gw: send", muse_chat_send(c, tag, NULL, on_ack, &ch) > 0);
        T("gw: reply streamed", pump(c, &ch.done, 10000) == 0 && !ch.failed &&
          strcmp(ch.text, "Hello from the mock.") == 0);
        muse_disconnect(c);
    }
    muse_client_free(c);
    return 0;
}

static void test_gw_pipe(void)
{
    muse_bearssl_config cfg;
    muse_bearssl_tls *t;
    muse_platform pf;
    mock_gw m;

    pipe_config(&cfg);
    t = ctx_with(&cfg, SAMPLES "cert-root-ec.pem", NULL);
    server_start(0);
    mock_init(&m);
    m.handler = chat_routes;
    mock_transport(&m, &srv.mt);
    srv.mode = 1;
    srv.mock = &m;
    srv.mt.connect(srv.mt.user, "localhost", 443, 0, NULL);
    memset(&pf, 0, sizeof pf);
    pf.random = h_random;
    pf.now_ms = h_now;
    run_chat(t, &pf, "wss://localhost/v1/noise", "hi over bearssl");
    T("gw: mock saw the upgrade", m.upgraded && m.bad == 0);
    muse_bearssl_tls_free(t);
    mock_free(&m);
}

/* ---- network modes: plain TCP lower transport (POSIX) -------------------- */

static int tcp_fd = -1;

static unsigned long mono_ms(void *u)
{
    struct timespec ts;
    (void)u;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long)ts.tv_sec * 1000UL +
           (unsigned long)(ts.tv_nsec / 1000000L);
}

static unsigned long wall(void *u)
{
    (void)u;
    return (unsigned long)time(NULL);
}

static int os_random(void *u, unsigned char *b, size_t n)
{
    FILE *f = fopen("/dev/urandom", "rb");
    size_t got;
    (void)u;
    if (!f)
        return -1;
    got = fread(b, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
}

static int tcp_connect(void *u, const char *host, unsigned port, int tls,
                       const char *url)
{
    struct addrinfo hints, *res, *ai;
    char ps[8];
    (void)u;
    if (tls || url)
        return -1;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    sprintf(ps, "%u", port);
    if (getaddrinfo(host, ps, &hints, &res) != 0)
        return -1;
    for (ai = res; ai; ai = ai->ai_next) {
        tcp_fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (tcp_fd >= 0 && connect(tcp_fd, ai->ai_addr, ai->ai_addrlen) == 0)
            break;
        if (tcp_fd >= 0)
            close(tcp_fd);
        tcp_fd = -1;
    }
    freeaddrinfo(res);
    return tcp_fd >= 0 ? 0 : -1;
}

static long tcp_send(void *u, const unsigned char *b, size_t n)
{
    size_t done = 0;
    (void)u;
    while (done < n) {
        long w = (long)write(tcp_fd, b + done, n - done);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        done += (size_t)w;
    }
    return (long)n;
}

static long tcp_recv(void *u, unsigned char *b, size_t cap, long tmo)
{
    struct pollfd p;
    long r;
    (void)u;
    p.fd = tcp_fd;
    p.events = POLLIN;
    p.revents = 0;
    r = poll(&p, 1, tmo < 0 ? -1 : (int)tmo);
    if (r == 0)
        return 0;
    if (r < 0)
        return errno == EINTR ? 0 : -1;
    r = (long)read(tcp_fd, b, cap);
    return r > 0 ? r : -1;
}

static void tcp_close(void *u)
{
    (void)u;
    if (tcp_fd >= 0)
        close(tcp_fd);
    tcp_fd = -1;
}

static muse_bearssl_tls *net_ctx(const char *ca)
{
    static char pem[65536];
    muse_bearssl_config cfg;
    muse_bearssl_tls *t;
    size_t n;
    int rc;

    muse_bearssl_config_init(&cfg);
    cfg.lower.connect = tcp_connect;
    cfg.lower.send = tcp_send;
    cfg.lower.recv = tcp_recv;
    cfg.lower.close = tcp_close;
    cfg.random = os_random;
    cfg.now_ms = mono_ms;
    cfg.unix_time = wall;
    cfg.connect_timeout_ms = 5000;
    T("net: init", muse_bearssl_tls_init(mem, sizeof mem, 8, &cfg, &t) ==
      MUSE_OK);
    n = read_file(ca, pem, sizeof pem);
    rc = muse_bearssl_tls_add_pem(t, pem, n, NULL);
    T("net: CA file loaded", n > 0 && rc == MUSE_OK &&
      muse_bearssl_tls_anchor_count(t) > 0);
    return t;
}

static void test_net_tls(const char *host, unsigned port, const char *ca,
                         int bad)
{
    muse_bearssl_tls *t = net_ctx(ca);
    muse_transport tr;
    static const char msg[] = "hello bearssl\n";
    char buf[256];
    size_t got = 0;
    int rc, tries;

    muse_bearssl_tls_transport(t, &tr);
    rc = tr.connect(tr.user, host, port, 1, NULL);
    if (bad) {
        printf("     (refused: %s)\n", muse_bearssl_tls_error(t));
        T("net: refused", rc != 0 && muse_bearssl_tls_error(t)[0]);
        muse_bearssl_tls_free(t);
        return;
    }
    if (rc != 0)
        printf("     (%s)\n", muse_bearssl_tls_error(t));
    T("net: handshake + verify", rc == 0);
    if (rc != 0) {
        muse_bearssl_tls_free(t);
        return;
    }
    T("net: send", tr.send(tr.user, (const unsigned char *)msg,
                           sizeof msg - 1) == (long)(sizeof msg - 1));
    /* s_server -rev answers each line reversed */
    for (tries = 0; tries < 50 && (got == 0 || buf[got - 1] != '\n'); tries++) {
        long n = tr.recv(tr.user, (unsigned char *)buf + got,
                         sizeof buf - 1 - got, 200);
        if (n < 0)
            break;
        got += (size_t)n;
    }
    buf[got] = '\0';
    T("net: echo reversed", strstr(buf, "lssraeb olleh") != NULL);
    T("net: recv timeout", tr.recv(tr.user, (unsigned char *)buf, 8, 100) == 0);
    tr.close(tr.user);
    muse_bearssl_tls_free(t);
}

static void test_net_gw(const char *url, const char *ca)
{
    muse_bearssl_tls *t = net_ctx(ca);
    muse_platform pf;

    memset(&pf, 0, sizeof pf);
    pf.random = os_random;
    pf.now_ms = mono_ms;
    run_chat(t, &pf, url, "hi over bearssl and tcp");
    muse_bearssl_tls_free(t);
}

int main(int argc, char **argv)
{
    if (argc >= 5 && strcmp(argv[1], "tls") == 0) {
        test_net_tls(argv[2], (unsigned)atoi(argv[3]), argv[4],
                     argc > 5 && strcmp(argv[5], "bad") == 0);
    } else if (argc >= 4 && strcmp(argv[1], "gw") == 0) {
        test_net_gw(argv[2], argv[3]);
    } else {
        test_setup();
        test_tls();
        test_gw_pipe();
    }
    if (failures) {
        printf("%d bearssl test(s) FAILED\n", failures);
        return 1;
    }
    printf("all bearssl tests passed\n");
    return 0;
}
