/* Tests of backends/win32 (run on Windows or under Wine). C89.
 *
 *   test_win32                       platform hooks only
 *   test_win32 tls HOST PORT CA [bad] TLS round trip with an echo server
 *                                    ("openssl s_server -rev"); with "bad"
 *                                    the connection must be refused
 *   test_win32 gw URL                chat send through the mock gateway
 *                                    (tests/cli/mock_gw_server), ws:// or
 *                                    wss:// (MUSE_CA_FILE for the CA)
 *
 * tests/win32/run.sh drives the network cases. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "muse/muse.h"
#include "muse_win32.h"

static int failures;

#define T(name, cond) do { if (cond) printf("ok   %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } } while (0)

static void test_platform(void)
{
    muse_platform p;
    unsigned char a[64], b[64];
    unsigned long t0, t1;
    int i, zeros = 0, rc;
    volatile unsigned long spin = 0;

    muse_win32_platform(&p, -1);
    T("platform: hooks set", p.random && p.now_ms && !p.log);
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    rc = p.random(p.user, a, sizeof a) | p.random(p.user, b, sizeof b);
    for (i = 0; i < (int)sizeof a; i++)
        zeros += a[i] == 0;
    T("random: ok", rc == 0);
    T("random: differs", memcmp(a, b, sizeof a) != 0 && zeros < 16);
    T("random: zero length", p.random(p.user, a, 0) == 0);
    t0 = p.now_ms(p.user);
    do {
        spin++;
        t1 = p.now_ms(p.user);
    } while (t1 - t0 < 20 && spin < 400000000UL);
    T("clock: advances", t1 - t0 >= 20 && t1 - t0 < 5000);
    muse_win32_platform(&p, MUSE_LOG_INFO);
    T("platform: log set", p.log != NULL);
}

static int test_tls(const char *host, unsigned port, const char *ca, int bad)
{
    muse_win32_tls *t;
    muse_transport tr;
    static const char msg[] = "hello schannel\n";
    char buf[256];
    size_t got = 0;
    int rc, tries;

    rc = muse_win32_tls_new(ca, 5000, &t);
    T("tls: new", rc == MUSE_OK);
    if (rc != MUSE_OK)
        return 1;
    muse_win32_tls_transport(t, &tr);
    rc = tr.connect(tr.user, host, port, 1, NULL);
    if (bad) {
        printf("     (refused: %s)\n", muse_win32_tls_error(t));
        T("tls: bad certificate refused", rc != 0 &&
          strncmp(muse_win32_tls_error(t), "certificate", 11) == 0);
        muse_win32_tls_free(t);
        return 0;
    }
    if (rc != 0)
        printf("     (%s)\n", muse_win32_tls_error(t));
    T("tls: handshake + verify", rc == 0);
    if (rc != 0) {
        muse_win32_tls_free(t);
        return 1;
    }
    T("tls: send", tr.send(tr.user, (const unsigned char *)msg,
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
    T("tls: echo reversed", strstr(buf, "lennahcs olleh") != NULL);
    T("tls: recv timeout", tr.recv(tr.user, (unsigned char *)buf, 8, 100) == 0);
    tr.close(tr.user);
    T("tls: send after close fails",
      tr.send(tr.user, (const unsigned char *)"x", 1) < 0);
    muse_win32_tls_free(t);
    return 0;
}

/* ---- chat over the mock gateway ---- */

typedef struct {
    int subscribed, done, failed;
    char text[256];
    size_t n;
    unsigned long seq;
    int have_seq;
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
    chat *c = (chat *)u;
    (void)body;
    (void)n;
    c->have_seq = err == MUSE_OK && status == 200 ? 1 : -1;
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

static int test_gw(const char *url)
{
    muse_config cfg;
    muse_win32_tls *t;
    muse_client *c;
    muse_chat_handlers h;
    chat ch;
    int rc;

    memset(&ch, 0, sizeof ch);
    rc = muse_win32_tls_new(NULL, 5000, &t);
    T("gw: transport", rc == MUSE_OK);
    if (rc != MUSE_OK)
        return 1;
    muse_config_init(&cfg);
    muse_win32_platform(&cfg.platform, MUSE_LOG_WARN);
    muse_win32_tls_transport(t, &cfg.transport);
    cfg.get_credentials = creds;
    cfg.gateway_url = url;
    rc = muse_client_new(&cfg, &c);
    T("gw: client", rc == MUSE_OK);
    if (rc != MUSE_OK) {
        muse_win32_tls_free(t);
        return 1;
    }
    rc = muse_connect_wait(c, 15000);
    if (rc != MUSE_OK)
        printf("     (%s; %s)\n", muse_strerror(rc), muse_win32_tls_error(t));
    T("gw: connect (Noise handshake)", rc == MUSE_OK);
    if (rc == MUSE_OK) {
        T("gw: history", muse_chat_history(c, 1, 0, NULL, on_hist, &ch) > 0 &&
          pump(c, &ch.have_seq, 5000) == 0 && ch.have_seq == 1);
        memset(&h, 0, sizeof h);
        h.on_subscribed = on_sub;
        h.on_text = on_text;
        h.on_message_done = on_mdone;
        T("gw: subscribe", muse_chat_subscribe(c, NULL, NULL, &h, &ch) > 0 &&
          pump(c, &ch.subscribed, 5000) == 0 && ch.subscribed == 1);
        T("gw: send", muse_chat_send(c, "hi from win32", NULL, on_ack, &ch) > 0);
        T("gw: reply streamed", pump(c, &ch.done, 10000) == 0 && !ch.failed &&
          strcmp(ch.text, "Hello from the mock.") == 0);
        muse_disconnect(c);
    }
    muse_client_free(c);
    muse_win32_tls_free(t);
    return 0;
}

int main(int argc, char **argv)
{
    test_platform();
    if (argc >= 5 && strcmp(argv[1], "tls") == 0)
        test_tls(argv[2], (unsigned)atoi(argv[3]), argv[4],
                 argc > 5 && strcmp(argv[5], "bad") == 0);
    else if (argc >= 3 && strcmp(argv[1], "gw") == 0)
        test_gw(argv[2]);
    if (failures) {
        printf("%d win32 test(s) FAILED\n", failures);
        return 1;
    }
    printf("all win32 tests passed\n");
    return 0;
}
