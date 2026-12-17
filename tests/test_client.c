/* End-to-end tests of the client against the in-process mock gateway. C89. */
#include <stdio.h>
#include <string.h>
#include "mock_gw.h"

static int failures = 0;

#define T(name, cond) do { if (cond) printf("ok   %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } } while (0)

/* ---- platform ---- */
static unsigned long g_rng = 99, g_now = 1000;

static int p_random(void *u, unsigned char *b, size_t n)
{
    size_t i;
    (void)u;
    for (i = 0; i < n; i++) {
        g_rng = (g_rng * 69069UL + 1UL) & 0xffffffffUL;
        b[i] = (unsigned char)(g_rng >> 24);
    }
    return 0;
}

static unsigned long p_now(void *u) { (void)u; return g_now; }

static int creds(void *u, muse_credentials *c)
{
    (void)u;
    c->vm_id = "vm-test";
    c->gateway_token = "tok en&=";
    c->notary_token = "  notary-1 ";
    return 0;
}

static mu_u8 g_rv[32];
static int g_attest_calls, g_attest_kind;
static size_t g_att_n;

static int attest(void *u, int kind, const unsigned char *att, size_t n,
                  const unsigned char sk[32], const unsigned char hh[32],
                  const unsigned char cn[32])
{
    mock_gw *m = (mock_gw *)u;
    (void)hh; (void)cn; (void)att;
    g_attest_calls++;
    g_attest_kind = kind;
    g_att_n = n;
    return memcmp(sk, m->s_pub, 32) == 0 ? 0 : -1;
}

static int rv_key(void *u, unsigned char k[32])
{
    (void)u;
    memcpy(k, g_rv, 32);
    return 0;
}

static void setup(mock_gw *m, muse_config *cfg)
{
    mock_init(m);
    muse_config_init(cfg);
    mock_transport(m, &cfg->transport);
    cfg->platform.random = p_random;
    cfg->platform.now_ms = p_now;
    cfg->get_credentials = creds;
    cfg->gateway_url = "wss://gw.example:8443/v1/noise";
}

static int pump(muse_client *c, int n)
{
    int rc = MUSE_OK;
    while (n-- > 0 && (rc = muse_poll(c, 0)) == MUSE_OK)
        ;
    return rc;
}

/* ---- tests ---- */

static void test_connect(void)
{
    mock_gw m;
    muse_config cfg;
    muse_client *c;
    int rc;

    setup(&m, &cfg);
    m.fragment = 1;
    m.ping_frames = 1;
    m.recv_chunk = 7;
    cfg.attest = attest;
    cfg.attest_user = &m;
    T("client_new", muse_client_new(&cfg, &c) == MUSE_OK);
    rc = muse_connect_wait(c, 5000);
    T("connect ready", rc == MUSE_OK && muse_state(c) == MUSE_STATE_READY);
    T("standard vm", muse_vm_kind(c) == MUSE_VM_STANDARD &&
      g_attest_calls == 1 && g_attest_kind == MUSE_VM_STANDARD &&
      g_att_n == sizeof MOCK_ATTESTATION - 1);
    T("host/port", strcmp(m.host, "gw.example") == 0 && m.port == 8443);
    T("ws target", strncmp(m.target, "/v1/noise?vm_id=vm-test&auth_token=tok%20en%26%3D"
      "&notary_token=%20%20notary-1%20&app_id=endo-macos&request_id=", 110) == 0 &&
      strlen(m.target) == 110 + 36);
    T("msg1 nonce", m.msg1_nonce_ok && m.ready && m.bad == 0);
    muse_disconnect(c);
    T("close 4001", m.client_close_code == 4001 && m.closed &&
      muse_state(c) == MUSE_STATE_CLOSED);
    muse_client_free(c);
    mock_free(&m);
}

static void test_upgrade_fail(void)
{
    mock_gw m;
    muse_config cfg;
    muse_client *c;
    int rc;

    setup(&m, &cfg);
    m.upgrade_status = 401;
    muse_client_new(&cfg, &c);
    rc = muse_connect_wait(c, 5000);
    T("401 -> EAUTH", rc == MUSE_EAUTH && muse_upgrade_status(c) == 401 &&
      muse_state(c) == MUSE_STATE_CLOSED);
    muse_client_free(c);
    mock_free(&m);
}

static void test_cvm(void)
{
    mock_gw m;
    muse_config cfg;
    muse_client *c;
    int rc, i;

    for (i = 0; i < 32; i++)
        g_rv[i] = (mu_u8)(i * 7 + 1);
    /* without attest + rv key: refused */
    setup(&m, &cfg);
    m.cvm = 2;
    memcpy(m.rv_key, g_rv, 32);
    muse_client_new(&cfg, &c);
    rc = muse_connect_wait(c, 5000);
    T("cvm refused without attest", rc == MUSE_EUNSUPPORTED &&
      muse_vm_kind(c) == MUSE_VM_CONFIDENTIAL && m.client_close_code == 4003);
    muse_client_free(c);
    mock_free(&m);

    /* with both: proofs verified on each side */
    setup(&m, &cfg);
    m.cvm = 2;
    memcpy(m.rv_key, g_rv, 32);
    cfg.attest = attest;
    cfg.attest_user = &m;
    cfg.rv_key = rv_key;
    muse_client_new(&cfg, &c);
    rc = muse_connect_wait(c, 5000);
    T("cvm handshake", rc == MUSE_OK && m.client_proof_ok &&
      strcmp(m.msg3_notary, "notary-1") == 0 && g_att_n == 7);
    muse_client_free(c);
    mock_free(&m);

    /* wrong RV key: vm proof mismatch */
    setup(&m, &cfg);
    m.cvm = 2;
    memcpy(m.rv_key, g_rv, 32);
    m.rv_key[0] ^= 1;
    cfg.attest = attest;
    cfg.attest_user = &m;
    cfg.rv_key = rv_key;
    muse_client_new(&cfg, &c);
    rc = muse_connect_wait(c, 5000);
    T("cvm bad vm proof", rc == MUSE_ETRUST && !m.ready);
    muse_client_free(c);
    mock_free(&m);
}

/* ---- request / response ---- */

typedef struct {
    int done, err, status, calls, records, acks[8];
    char body[4096];
    size_t body_n;
} sink;

static void s_body(void *u, int err, int status, const char *b, size_t n)
{
    sink *s = (sink *)u;
    s->calls++;
    s->err = err;
    s->status = status;
    s->body_n = n;
    if (b && n < sizeof s->body) {
        memcpy(s->body, b, n);
        s->body[n] = '\0';
    }
}

static void echo(mock_gw *m, mock_req *r, int ev)
{
    if (ev != 1)
        return;
    if (strcmp(r->path, "/api/ping") == 0) {
        mock_response(m, r->stream, 200, "{}", 2, 1);
    } else if (strcmp(r->path, "/x/ok") == 0) {
        static const char b[] = "{\"ok\":true,\"result\":{\"v\":[1,2]}}";
        mock_response(m, r->stream, 200, b, 10, 0);
        mock_body(m, r->stream, b + 10, sizeof b - 11, 1);
    } else if (strcmp(r->path, "/x/err") == 0) {
        mock_response(m, r->stream, 500, "{\"error\":\"boom\"}", 16, 1);
    } else if (strcmp(r->path, "/x/okfalse") == 0) {
        mock_response(m, r->stream, 200, "{\"ok\":false}", 12, 1);
    } else if (strcmp(r->path, "/x/reset") == 0) {
        mock_reset(m, r->stream, 6);
    } else if (strcmp(r->path, "/x/echo") == 0) {
        mock_response(m, r->stream, 200, (const char *)r->body.p, r->body.len, 1);
    }
}

static muse_client *ready_client(mock_gw *m, muse_config *cfg)
{
    muse_client *c = NULL;
    setup(m, cfg);
    m->handler = echo;
    muse_client_new(cfg, &c);
    if (muse_connect_wait(c, 5000) != MUSE_OK) {
        printf("  connect failed\n");
        failures++;
    }
    return c;
}

static void test_requests(void)
{
    mock_gw m;
    muse_config cfg;
    muse_client *c;
    sink a, b, d, e, f;
    mock_req *r;
    static char big[200000];
    size_t i;

    c = ready_client(&m, &cfg);
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    memset(&d, 0, sizeof d);
    memset(&e, 0, sizeof e);
    memset(&f, 0, sizeof f);
    T("call ok", muse_call_json(c, "GET", "/x/ok", NULL, s_body, &a) == 1);
    T("call err", muse_call_json(c, "POST", "/x/err", "{}", s_body, &b) == 2);
    T("call ok:false", muse_call_json(c, "POST", "/x/okfalse", NULL, s_body, &d) == 3);
    T("call reset", muse_call_json(c, "POST", "/x/reset", NULL, s_body, &e) == 4);
    pump(c, 20);
    T("unwrap result", a.calls == 1 && a.err == MUSE_OK && a.status == 200 &&
      strcmp(a.body, "{\"v\":[1,2]}") == 0);
    T("http 500", b.calls == 1 && b.err == MUSE_EREMOTE && b.status == 500 &&
      strcmp(b.body, "{\"error\":\"boom\"}") == 0);
    T("ok:false", d.calls == 1 && d.err == MUSE_EREMOTE &&
      strcmp(d.body, "{\"ok\":false}") == 0);
    T("server reset", e.calls == 1 && e.err == MUSE_EREMOTE);
    r = mock_find(&m, "/x/ok");
    T("GET headers", r && strcmp(r->verb, "GET") == 0 &&
      strncmp(r->headers, "x-request-id: ", 14) == 0 &&
      strstr(r->headers, "\nx-app-id: endo-macos\nAccept-Language: en-US\n") &&
      !strstr(r->headers, "Content-Type") && r->ended);
    r = mock_find(&m, "/x/err");
    T("POST headers", r && strncmp(r->headers, "Content-Type: application/json\n"
      "x-request-id: ", 45) == 0 && r->body.len == 2);

    /* large body: split into many NTF chunks both ways */
    for (i = 0; i < sizeof big - 1; i++)
        big[i] = (char)('a' + i % 26);
    big[sizeof big - 1] = '\0';
    m.chunk_size = 1000;
    {
        char *body = big;
        long id = muse_call_json(c, "POST", "/x/echo", body, s_body, &f);
        pump(c, 400);
        r = mock_find(&m, "/x/echo");
        T("large request", id > 0 && r && r->body.len == sizeof big - 1 &&
          memcmp(r->body.p, big, sizeof big - 1) == 0);
        T("large response", f.calls == 1 && f.err == MUSE_OK &&
          f.body_n == sizeof big - 1);
    }
    T("no protocol violations", m.bad == 0);
    muse_client_free(c);
    mock_free(&m);
}

/* ---- NDJSON + chat ---- */

typedef struct {
    int subscribed, ended, end_err, starts, dones, events;
    char text[512];
    char last_status[32];
    int acked, ack_err;
    char ack_mid[64], ack_sid[64];
} chat_sink;

static void on_start(void *u, const char *mid, const char *rid)
{
    (void)mid; (void)rid;
    ((chat_sink *)u)->starts++;
}

static void on_text(void *u, const char *mid, const char *t, size_t n)
{
    chat_sink *s = (chat_sink *)u;
    (void)mid;
    if (strlen(s->text) + n < sizeof s->text)
        strcat(s->text, t);
}

static void on_mdone(void *u, const char *mid, const char *rid, const char *st)
{
    chat_sink *s = (chat_sink *)u;
    (void)mid; (void)rid;
    s->dones++;
    strcpy(s->last_status, st);
}

static void on_event(void *u, const char *ev, const char *j, size_t n)
{
    (void)ev; (void)j; (void)n;
    ((chat_sink *)u)->events++;
}

static void on_sub(void *u, int err)
{
    ((chat_sink *)u)->subscribed = err == MUSE_OK ? 1 : err;
}

static void on_end(void *u, int err)
{
    chat_sink *s = (chat_sink *)u;
    s->ended = 1;
    s->end_err = err;
}

static void on_ack(void *u, int err, const char *mid, const char *sid,
                   const char *detail)
{
    chat_sink *s = (chat_sink *)u;
    (void)detail;
    s->acked++;
    s->ack_err = err;
    if (mid) strcpy(s->ack_mid, mid);
    if (sid) strcpy(s->ack_sid, sid);
}

static void chat_server(mock_gw *m, mock_req *r, int ev)
{
    if (ev == 1 && strcmp(r->path, "/chat/subscribe") == 0) {
        static const char ack[] = "{\"subscribed\":true,\"conn_id\":\"c1\"}\n\n";
        m->sub_stream = r->stream;
        mock_response(m, r->stream, 200, ack, sizeof ack - 1, 0);
    } else if (ev == 1 && strcmp(r->path, "/chat/stream") == 0) {
        static const char a[] = "{\"message_id\":\"u1\",\"session_id\":\"s0\"}\n";
#define EV(s) "{\"type\":\"event\",\"event\":" s "}\n"
        static const char *const lines[] = {
            EV("\"delta.message_start\",\"seq\":11,\"payload\":{\"message_id\":\"a1\",\"reply_to_message_id\":\"u1\",\"stream_lane\":\"main\"}"),
            EV("\"delta.text_append\",\"seq\":12,\"payload\":{\"message_id\":\"a1\",\"text\":\"Hel\"}"),
            EV("\"delta.text_append\",\"seq\":13,\"payload\":{\"message_id\":\"t9\",\"stream_lane\":\"tool\",\"text\":\"XX\"}"),
            "not json\n",
            EV("\"delta.text_append\",\"seq\":14,\"payload\":{\"message_id\":\"a1\",\"text\":\"lo \\u00e9\"}"),
            EV("\"delta.message_done\",\"seq\":15,\"payload\":{\"message_id\":\"a1\",\"status\":\"completed\",\"message_seq\":77}")
        };
#undef EV
        char evs[1024];
        size_t i, n;
        evs[0] = '\0';
        for (i = 0; i < sizeof lines / sizeof lines[0]; i++)
            strcat(evs, lines[i]);
        n = strlen(evs);
        mock_response(m, r->stream, 200, a, sizeof a - 1, 1);
        /* split the event stream at awkward places */
        mock_body(m, m->sub_stream, evs, 50, 0);
        mock_body(m, m->sub_stream, evs + 50, 1, 0);
        mock_body(m, m->sub_stream, evs + 51, n - 51, 0);
    } else if (ev == 1 && strcmp(r->path, "/api/ping") == 0) {
        mock_response(m, r->stream, 200, "{}", 2, 1);
    }
}

static void test_chat(void)
{
    mock_gw m;
    muse_config cfg;
    muse_client *c;
    muse_chat_handlers h;
    muse_chat_cursor cur;
    chat_sink s;
    mock_req *r;
    long sid;

    c = ready_client(&m, &cfg);
    m.handler = chat_server;
    memset(&s, 0, sizeof s);
    memset(&h, 0, sizeof h);
    h.on_message_start = on_start;
    h.on_text = on_text;
    h.on_message_done = on_mdone;
    h.on_event = on_event;
    h.on_subscribed = on_sub;
    h.on_end = on_end;
    cur.stream_seq = 0;
    cur.chat_event_seq = 42;
    sid = muse_chat_subscribe(c, &cur, NULL, &h, &s);
    T("subscribe started", sid > 0);
    T("second subscribe refused", muse_chat_subscribe(c, NULL, NULL, &h, &s) == MUSE_ESTATE);
    pump(c, 5);
    T("subscribed", s.subscribed == 1);
    r = mock_find(&m, "/chat/subscribe");
    T("subscribe body", r && r->body.len > 0 &&
      strncmp((char *)r->body.p, "{\"after_stream_seq\":0,\"after_chat_event_seq\":42,"
              "\"capabilities\":[\"chat_cancel\",\"delta_stream\"]}", r->body.len) == 0);
    T("send", muse_chat_send(c, "hi \"there\"", NULL, on_ack, &s) > 0);
    pump(c, 20);
    r = mock_find(&m, "/chat/stream");
    T("send body", r && r->body.len > 40 &&
      strncmp((char *)r->body.p, "{\"items\":[{\"type\":\"text\",\"text\":\"hi \\\"there\\\"\"}],"
              "\"node_id\":\"", 60) == 0);
    T("ack", s.acked == 1 && s.ack_err == MUSE_OK && strcmp(s.ack_mid, "u1") == 0 &&
      strcmp(s.ack_sid, "s0") == 0);
    T("streamed text", s.starts == 1 && s.dones == 1 &&
      strcmp(s.text, "Hello \xc3\xa9") == 0 &&
      strcmp(s.last_status, "completed") == 0);
    T("events", s.events == 5);
    muse_chat_cursor_get(c, &cur);
    T("cursor", cur.stream_seq == 15 && cur.chat_event_seq == 77);

    /* heartbeat: advance the clock past the interval */
    g_now += 10001;
    pump(c, 3);
    T("ping sent", mock_find(&m, "/api/ping") != NULL &&
      muse_state(c) == MUSE_STATE_READY);

    /* end of subscription by the server */
    mock_body(&m, m.sub_stream, "", 0, 1);
    pump(c, 3);
    T("sub ended", s.ended && s.end_err == MUSE_OK);
    T("no protocol violations", m.bad == 0);
    muse_client_free(c);
    mock_free(&m);
}

static void test_failures(void)
{
    mock_gw m;
    muse_config cfg;
    muse_client *c;
    sink a, b;
    int rc;

    /* heartbeat timeout */
    setup(&m, &cfg);
    muse_client_new(&cfg, &c);
    muse_connect_wait(c, 5000);
    g_now += 10001;
    pump(c, 2);
    T("ping pending", mock_find(&m, "/api/ping") != NULL);
    g_now += 10001;
    rc = pump(c, 2);
    T("heartbeat timeout", rc == MUSE_ETIMEOUT && m.client_close_code == 4002);
    muse_client_free(c);
    mock_free(&m);

    /* request timeout + stream closed on disconnect */
    c = ready_client(&m, &cfg);
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    muse_call_json(c, "POST", "/x/none", NULL, s_body, &a);
    g_now += 60001;
    pump(c, 2);
    T("request timeout", a.calls == 1 && a.err == MUSE_ETIMEOUT);
    T("timeout sends reset", mock_find(&m, "/x/none")->reset &&
      mock_find(&m, "/x/none")->reset_code == MU_RESET_CANCELLED);
    muse_call_json(c, "POST", "/x/none2", NULL, s_body, &b);
    muse_disconnect(c);
    T("disconnect closes streams", b.calls == 1 && b.err == MUSE_ECLOSED);
    T("request needs READY", muse_call_json(c, "GET", "/x", NULL, s_body, &b) ==
      MUSE_ESTATE);
    muse_client_free(c);
    mock_free(&m);

    /* tampered ciphertext */
    c = ready_client(&m, &cfg);
    memset(&a, 0, sizeof a);
    m.corrupt_next = 1;
    muse_call_json(c, "GET", "/x/ok", NULL, s_body, &a);
    rc = pump(c, 5);
    T("decrypt failure closes", rc == MUSE_ECRYPTO && m.client_close_code == 4004 &&
      a.err == MUSE_ECLOSED);
    muse_client_free(c);
    mock_free(&m);

    /* server close */
    c = ready_client(&m, &cfg);
    mock_close(&m, 4100);
    rc = pump(c, 3);
    T("server close", rc == MUSE_ECLOSED && muse_close_code(c) == 4100 &&
      m.client_close_code == 4100);
    /* reconnect on the same client */
    mock_free(&m);
    mock_init(&m);
    m.handler = echo;
    rc = muse_connect_wait(c, 5000);
    T("reconnect", rc == MUSE_OK);
    memset(&a, 0, sizeof a);
    T("stream ids restart", muse_call_json(c, "GET", "/x/ok", NULL, s_body, &a) == 1);
    pump(c, 5);
    T("works after reconnect", a.err == MUSE_OK && a.calls == 1);
    muse_client_free(c);
    mock_free(&m);

    /* push mode: the transport reports EOF on its own */
    c = ready_client(&m, &cfg);
    memset(&a, 0, sizeof a);
    muse_call_json(c, "POST", "/x/none", NULL, s_body, &a);
    rc = muse_feed_eof(c);
    T("feed_eof fails EIO", rc == MUSE_EIO && muse_last_error(c) == MUSE_EIO &&
      muse_state(c) == MUSE_STATE_CLOSED && m.closed);
    T("feed_eof closes streams", a.calls == 1 && a.err == MUSE_ECLOSED);
    T("feed_eof again", muse_feed_eof(c) == MUSE_EIO);
    T("feed after eof", muse_feed(c, (const unsigned char *)"x", 1) ==
      MUSE_ESTATE);
    muse_client_free(c);
    mock_free(&m);
}

int main(void)
{
    test_connect();
    test_upgrade_fail();
    test_cvm();
    test_requests();
    test_chat();
    test_failures();
    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("all client tests passed\n");
    return 0;
}
