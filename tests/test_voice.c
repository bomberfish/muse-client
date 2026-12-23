/* Voice lite against the in-process mock gateway, plus the PCM helpers.
 * C89. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mock_gw.h"
#include "muse/muse_voice.h"
#include "muse/muse_audio.h"

static int failures = 0;

#define T(name, cond) do { if (cond) printf("ok   %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } } while (0)

/* ---- platform ---- */
static unsigned long g_rng = 7, g_now = 1000;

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
    c->gateway_token = "tok";
    c->notary_token = NULL;
    return 0;
}

static int pump(muse_client *c, int n)
{
    int rc = MUSE_OK;
    while (n-- > 0 && (rc = muse_poll(c, 0)) == MUSE_OK)
        ;
    return rc;
}

/* Let ms pass in 1 s steps (heartbeats keep being answered). */
static void wait_ms(muse_client *c, long ms)
{
    while (ms > 0) {
        long k = ms > 1000 ? 1000 : ms;
        g_now += (unsigned long)k;
        ms -= k;
        pump(c, 2);
    }
}

/* ---- server behaviour, selected per test ---- */

static int g_mode;
#define M_DICT_OK       1 /* session, partials, final after end of audio */
#define M_DICT_ERROR    2 /* error record */
#define M_DICT_404      3
#define M_DICT_NOFINAL  4 /* body ends without final */
#define M_DICT_RESET    5
#define M_DICT_SILENT   6 /* head, then nothing */
#define M_DICT_LATE     7 /* no head until the test sends it */
#define M_DICT_500      8 /* the live failure: 500 + error envelope */
#define M_DICT_502      9 /* error body that is not JSON */
#define M_SPEAK_OK      10
#define M_SPEAK_JSON    11 /* 200 application/json error envelope */
#define M_SPEAK_DISABLED 12 /* 403 {"error":{"code":"tts_unavailable"}} */
#define M_SPEAK_BIG     13
#define M_VOICE         20

static void server(mock_gw *m, mock_req *r, int ev)
{
    if (strncmp(r->path, "/api/voice/dictation", 20) == 0) {
        if (ev == 0) {
            if (g_mode == M_DICT_404) {
                static const char b[] = "{\"error\":{\"code\":\"not_found\","
                                        "\"message\":\"no route\"}}";
                mock_response(m, r->stream, 404, b, sizeof b - 1, 1);
            } else if (g_mode == M_DICT_RESET) {
                mock_reset(m, r->stream, 2);
            } else if (g_mode == M_DICT_500) {
                static const char b[] = "{\"ok\":false,\"error\":{\"code\":"
                    "\"internal_error\",\"message\":\"streaming asr upstream"
                    " closed the session\"}}";
                mock_response(m, r->stream, 500, b, sizeof b - 1, 1);
            } else if (g_mode == M_DICT_502) {
                static const char b[] = "<h1>Bad\r\n  gateway</h1>\n";
                mock_response(m, r->stream, 502, b, sizeof b - 1, 1);
            } else if (g_mode != M_DICT_LATE) {
                static const char s[] = "{\"type\":\"session\",\"session_id\":"
                    "\"ds1\",\"request_id\":\"rq1\"}\n";
                mock_response_ct(m, r->stream, 200, "application/x-ndjson",
                                 g_mode == M_DICT_SILENT ? NULL : s,
                                 g_mode == M_DICT_SILENT ? 0 : sizeof s - 1, 0);
            }
        } else if (ev == 3 && g_mode == M_DICT_OK && r->n_chunks == 1) {
            static const char p[] = "{\"type\":\"partial\",\"text\":\"hel\"}\n"
                                    "{\"type\":\"partial\",\"text\":\"hello\"}";
            mock_body(m, r->stream, p, sizeof p - 1, 0);
            mock_body(m, r->stream, "\n", 1, 0);
        } else if (ev == 1 && g_mode == M_DICT_OK) {
            static const char f[] = "{\"type\":\"unknown\"}\n"
                "{\"type\":\"final\",\"text\":\"hello w\\u00f6rld\"}\n";
            mock_body(m, r->stream, f, sizeof f - 1, 0);
        } else if (ev == 1 && g_mode == M_DICT_ERROR) {
            static const char e[] = "{\"type\":\"error\",\"message\":"
                "\"dictation reached the server's session limit\","
                "\"code\":\"session_limit\"}\n";
            mock_body(m, r->stream, e, sizeof e - 1, 0);
        } else if (ev == 1 && g_mode == M_DICT_NOFINAL) {
            mock_body(m, r->stream, NULL, 0, 1);
        }
    } else if (strcmp(r->path, "/api/voice/speak") == 0 && ev == 1) {
        if (g_mode == M_SPEAK_OK) {
            mock_response_ct(m, r->stream, 200, "audio/mpeg", "ID3", 3, 0);
            mock_body(m, r->stream, "\xff\xfb\x90\x00", 4, 0);
            mock_body(m, r->stream, "tail", 4, 1);
        } else if (g_mode == M_SPEAK_JSON) {
            static const char b[] = "{\"ok\":false,\"error\":{\"code\":"
                "\"voice_calling_not_enabled\",\"message\":\"off\"}}";
            mock_response(m, r->stream, 200, b, sizeof b - 1, 1);
        } else if (g_mode == M_SPEAK_DISABLED) {
            static const char b[] = "{\"error\":{\"code\":\"tts_unavailable\"}}";
            mock_response(m, r->stream, 403, b, sizeof b - 1, 1);
        } else if (g_mode == M_SPEAK_BIG) {
            static char big[60000];
            int i;
            mock_response_ct(m, r->stream, 200, "Audio/MPEG; x=1", NULL, 0, 0);
            for (i = 0; i < 80; i++)
                mock_body(m, r->stream, big, sizeof big, 0);
            mock_body(m, r->stream, NULL, 0, 1);
        }
    } else if (strcmp(r->path, "/api/voice/active-voice") == 0 && ev == 1) {
        static const char b[] = "{\"ok\":true,\"result\":{\"voiceId\":\"v:2\"}}";
        if (g_mode == M_VOICE)
            mock_response(m, r->stream, 200, b, sizeof b - 1, 1);
        else
            mock_response(m, r->stream, 500, "{}", 2, 1);
    } else if (strcmp(r->path, "/api/ping") == 0 && ev == 1) {
        mock_response(m, r->stream, 200, "{}", 2, 1);
    } else if (strcmp(r->path, "/chat/stream") == 0 && ev == 1) {
        static const char a[] = "{\"message_id\":\"u1\"}\n";
        mock_response(m, r->stream, 200, a, sizeof a - 1, 1);
    }
}

/* Request body equals the string s. */
static int body_is(const mock_req *r, const char *s)
{
    return r && r->body.len == strlen(s) &&
           memcmp(r->body.p, s, r->body.len) == 0;
}

/* Request body contains the string s. */
static int body_has(const mock_req *r, const char *s)
{
    size_t i, n = strlen(s);
    if (!r)
        return 0;
    for (i = 0; i + n <= r->body.len; i++)
        if (memcmp(r->body.p + i, s, n) == 0)
            return 1;
    return 0;
}

static muse_client *ready(mock_gw *m)
{
    muse_config cfg;
    muse_client *c = NULL;
    mock_init(m);
    m->handler = server;
    muse_config_init(&cfg);
    mock_transport(m, &cfg.transport);
    cfg.platform.random = p_random;
    cfg.platform.now_ms = p_now;
    cfg.get_credentials = creds;
    cfg.gateway_url = "wss://gw.example/v1/noise";
    muse_client_new(&cfg, &c);
    if (muse_connect_wait(c, 5000) != MUSE_OK) {
        printf("  connect failed\n");
        failures++;
    }
    return c;
}

/* ---- dictation ---- */

typedef struct {
    int done, err, status, finals, partials, sessions;
    char final[128], partial[128], sid[32], rid[32];
    char code[64], msg[128];
    muse_client *c;
    long id;
    int write_in_cb;
} dsink;

static void d_session(void *u, const char *sid, const char *rid)
{
    dsink *d = (dsink *)u;
    d->sessions++;
    strcpy(d->sid, sid);
    strcpy(d->rid, rid);
}

static void d_partial(void *u, const char *t)
{
    dsink *d = (dsink *)u;
    d->partials++;
    strcpy(d->partial, t);
}

static void d_final(void *u, const char *t)
{
    dsink *d = (dsink *)u;
    d->finals++;
    strcpy(d->final, t);
}

static void v_done(void *u, int err, int status, const char *code,
                   const char *msg)
{
    dsink *d = (dsink *)u;
    d->done++;
    d->err = err;
    d->status = status;
    d->code[0] = d->msg[0] = '\0';
    if (code)
        strcpy(d->code, code);
    if (msg)
        strcpy(d->msg, msg);
    if (d->write_in_cb) {
        short s[2] = { 1, 2 };
        d->write_in_cb = muse_dictation_write(d->c, d->id, s, 2);
    }
}

static long dict(muse_client *c, dsink *d)
{
    muse_dictation_handlers h;
    memset(&h, 0, sizeof h);
    memset(d, 0, sizeof *d);
    h.on_session = d_session;
    h.on_partial = d_partial;
    h.on_final = d_final;
    h.on_done = v_done;
    d->c = c;
    d->id = muse_dictation_start(c, 0, &h, d);
    return d->id;
}

static void test_dictation(void)
{
    mock_gw m;
    muse_client *c;
    dsink d;
    mock_req *r;
    short pcm[3000];
    size_t i;
    long id;

    for (i = 0; i < 3000; i++)
        pcm[i] = (short)((long)i * 21 - 32000L);
    pcm[1] = -32768;

    /* happy path */
    g_mode = M_DICT_OK;
    c = ready(&m);
    id = dict(c, &d);
    T("dictation start", id > 0);
    pump(c, 3);
    T("session record", d.sessions == 1 && strcmp(d.sid, "ds1") == 0 &&
      strcmp(d.rid, "rq1") == 0);
    T("write audio", muse_dictation_write(c, id, pcm, 3000) == MUSE_OK);
    pump(c, 3);
    T("partials", d.partials == 2 && strcmp(d.partial, "hello") == 0 &&
      d.finals == 0 && d.done == 0);
    T("finish", muse_dictation_finish(c, id) == MUSE_OK);
    pump(c, 3);
    T("final transcript", d.finals == 1 &&
      strcmp(d.final, "hello w\xc3\xb6rld") == 0);
    T("done ok", d.done == 1 && d.err == MUSE_OK && d.status == 200);
    r = mock_find(&m, "/api/voice/dictation");
    T("dictation path", r && strcmp(r->path,
      "/api/voice/dictation?sample_rate_hz=24000") == 0 &&
      strcmp(r->verb, "POST") == 0);
    T("web headers by default", r && !strstr(r->headers, "Authorization") &&
      strstr(r->headers, "x-app-id: endo-macos\n"));
    T("dictation headers", r && strstr(r->headers, "Accept: application/x-ndjson\n") &&
      !strstr(r->headers, "Content-Type") && strstr(r->headers, "x-request-id: "));
    T("pcm s16le body", r && r->body.len == 6000 && r->body.p[0] == 0x00 &&
      r->body.p[1] == 0x83 && r->body.p[2] == 0x00 && r->body.p[3] == 0x80 &&
      r->body.p[5999] == (((2999L * 21 - 32000L) >> 8) & 0xff));
    T("upload chunks", r && r->n_chunks == 2); /* audio, end */
    T("empty end chunk", r && r->ended && r->last_chunk_len == 0);
    T("closed after final", r && r->reset && r->reset_code == MU_RESET_CANCELLED);
    T("write after done", muse_dictation_write(c, id, pcm, 1) == MUSE_EARG &&
      muse_dictation_finish(c, id) == MUSE_EARG);
    T("not a dictation stream",
      muse_dictation_write(c, muse_call_json(c, "GET", "/x", NULL, NULL, NULL),
                           pcm, 1) == MUSE_EARG);
    T("no violations", m.bad == 0);
    muse_client_free(c);
    mock_free(&m);

    /* error record */
    g_mode = M_DICT_ERROR;
    c = ready(&m);
    id = dict(c, &d);
    muse_dictation_write(c, id, pcm, 100);
    muse_dictation_finish(c, id);
    pump(c, 3);
    T("error record", d.done == 1 && d.err == MUSE_EREMOTE && d.finals == 0 &&
      strcmp(d.code, "session_limit") == 0 &&
      strcmp(d.msg, "dictation reached the server's session limit") == 0);
    muse_client_free(c);
    mock_free(&m);

    /* 404: route not offered by this VM */
    g_mode = M_DICT_404;
    c = ready(&m);
    id = dict(c, &d);
    d.write_in_cb = 1;
    pump(c, 3);
    T("404 -> unsupported", d.done == 1 && d.err == MUSE_EUNSUPPORTED &&
      d.status == 404 && strcmp(d.code, "not_found") == 0 &&
      strcmp(d.msg, "no route") == 0);
    T("write from on_done fails", d.write_in_cb == MUSE_EARG);
    muse_client_free(c);
    mock_free(&m);

    /* stream ends without a transcript */
    g_mode = M_DICT_NOFINAL;
    c = ready(&m);
    id = dict(c, &d);
    muse_dictation_finish(c, id);
    pump(c, 3);
    T("no final -> eproto", d.done == 1 && d.err == MUSE_EPROTO &&
      strstr(d.msg, "without a transcript") != NULL);
    muse_client_free(c);
    mock_free(&m);

    /* server reset */
    g_mode = M_DICT_RESET;
    c = ready(&m);
    id = dict(c, &d);
    pump(c, 3);
    T("reset -> eremote + reason", d.done == 1 && d.err == MUSE_EREMOTE &&
      strcmp(d.msg, "mock reset") == 0);
    muse_client_free(c);
    mock_free(&m);

    /* no final within the deadline after end of audio */
    g_mode = M_DICT_SILENT;
    c = ready(&m);
    id = dict(c, &d);
    pump(c, 3);
    wait_ms(c, 100000); /* long gaps while recording are fine */
    T("no timeout while recording", d.done == 0);
    muse_dictation_finish(c, id);
    wait_ms(c, 14000);
    T("still waiting", d.done == 0);
    wait_ms(c, 2000);
    T("final timeout", d.done == 1 && d.err == MUSE_ETIMEOUT);
    muse_client_free(c);
    mock_free(&m);

    /* cancel */
    g_mode = M_DICT_SILENT;
    c = ready(&m);
    id = dict(c, &d);
    pump(c, 2);
    T("cancel", muse_stream_cancel(c, id) == MUSE_OK && d.done == 1 &&
      d.err == MUSE_ECANCELLED);
    T("bad rate", muse_dictation_start(c, 100, NULL, NULL) == MUSE_EARG);
    muse_client_free(c);
    mock_free(&m);
}

/* Audio is held until the response head arrives. */
static void test_dictation_hold(void)
{
    static const char f[] = "{\"type\":\"final\",\"text\":\"late\"}\n";
    static short pcm[24000];
    mock_gw m;
    muse_client *c;
    dsink d;
    mock_req *r;
    size_t i;
    long id;

    for (i = 0; i < 24000; i++)
        pcm[i] = (short)(i & 0x7fff);

    /* a whole short utterance fits in before the server opens */
    g_mode = M_DICT_LATE;
    c = ready(&m);
    id = dict(c, &d);
    T("hold: write", muse_dictation_write(c, id, pcm, 6000) == MUSE_OK);
    T("hold: finish", muse_dictation_finish(c, id) == MUSE_OK);
    T("hold: write after finish", muse_dictation_write(c, id, pcm, 1) ==
      MUSE_ESTATE && muse_dictation_finish(c, id) == MUSE_ESTATE);
    wait_ms(c, 4000);
    r = mock_find(&m, "/api/voice/dictation");
    T("hold: nothing sent before the head", r && r->n_chunks == 0 && !r->ended);
    mock_response_ct(&m, r->stream, 200, "application/x-ndjson", NULL, 0, 0);
    pump(c, 2);
    T("hold: all sent after the head", r->body.len == 12000 && r->ended &&
      r->n_chunks == 3 && r->last_chunk_len == 0 && r->body.p[2] == 1 &&
      r->body.p[3] == 0 && r->body.p[11998] == (5999 & 0xff));
    mock_body(&m, r->stream, f, sizeof f - 1, 0);
    pump(c, 2);
    T("hold: transcript", d.done == 1 && d.err == MUSE_OK &&
      strcmp(d.final, "late") == 0 && m.bad == 0);
    muse_client_free(c);
    mock_free(&m);

    /* a server that only answers once it hears audio still works */
    c = ready(&m);
    id = dict(c, &d);
    muse_dictation_write(c, id, pcm, 6000);
    muse_dictation_finish(c, id);
    wait_ms(c, 4000);
    r = mock_find(&m, "/api/voice/dictation");
    T("hold: still held", r && r->n_chunks == 0);
    wait_ms(c, 2000);
    T("hold: released after 5 s", r->body.len == 12000 && r->ended);
    mock_response_ct(&m, r->stream, 200, "application/x-ndjson", f,
                     sizeof f - 1, 0);
    pump(c, 2);
    T("hold: late head and final", d.done == 1 && d.err == MUSE_OK);
    muse_client_free(c);
    mock_free(&m);

    /* full pre-buffer: 11 s of audio */
    c = ready(&m);
    id = dict(c, &d);
    r = mock_find(&m, "/api/voice/dictation");
    for (i = 0; i < 10; i++)
        muse_dictation_write(c, id, pcm, 24000);
    T("hold: 10 s held", r && r->n_chunks == 0);
    muse_dictation_write(c, id, pcm, 24000);
    T("hold: released at 11 s", r->body.len == 11UL * 48000);
    muse_stream_cancel(c, id);
    T("hold: cancel", d.done == 1 && d.err == MUSE_ECANCELLED);
    muse_client_free(c);
    mock_free(&m);

    /* connection closed with audio pending */
    c = ready(&m);
    id = dict(c, &d);
    muse_dictation_write(c, id, pcm, 6000);
    muse_disconnect(c);
    T("hold: disconnect", d.done == 1 && d.err == MUSE_ECLOSED);
    muse_client_free(c);
    mock_free(&m);

    /* the send fails while flushing from the timer */
    c = ready(&m);
    id = dict(c, &d);
    muse_dictation_write(c, id, pcm, 6000);
    m.closed = 1;
    g_now += 6000;
    muse_tick(c);
    T("hold: send failure", d.done == 1 && d.err == MUSE_ECLOSED);
    muse_client_free(c);
    mock_free(&m);

    /* reported live failure: refused before opening, nothing uploaded */
    g_mode = M_DICT_500;
    c = ready(&m);
    id = dict(c, &d);
    muse_dictation_write(c, id, pcm, 6000);
    muse_dictation_finish(c, id);
    pump(c, 3);
    r = mock_find(&m, "/api/voice/dictation");
    T("500: reported verbatim", d.done == 1 && d.err == MUSE_EREMOTE &&
      d.status == 500 && strcmp(d.code, "internal_error") == 0 &&
      strcmp(d.msg, "streaming asr upstream closed the session") == 0);
    T("500: no audio uploaded", r && r->body.len == 0);
    muse_client_free(c);
    mock_free(&m);
}

/* Native client headers, and error bodies that are not JSON. */
static void test_dictation_opts(void)
{
    muse_dictation_handlers h;
    muse_dictation_opts o;
    mock_gw m;
    muse_client *c;
    dsink d;
    mock_req *r;
    long id;

    g_mode = M_DICT_502;
    c = ready(&m);
    memset(&h, 0, sizeof h);
    h.on_done = v_done;
    memset(&d, 0, sizeof d);
    memset(&o, 0, sizeof o);
    o.sample_rate_hz = 16000;
    o.app_id = MUSE_DICTATION_NATIVE_APP_ID;
    o.bearer = "gw-token";
    id = muse_dictation_start_opts(c, &o, &h, &d);
    T("opts: start", id > 0);
    pump(c, 3);
    r = mock_find(&m, "/api/voice/dictation");
    T("opts: rate", r && strstr(r->path, "sample_rate_hz=16000") != NULL);
    T("opts: native headers", r &&
      strstr(r->headers, "x-app-id: 1181158755084833\n") &&
      strstr(r->headers, "Authorization: Bearer gw-token\n") &&
      !strstr(r->headers, "endo-macos"));
    T("error text body kept", d.done == 1 && d.err == MUSE_EREMOTE &&
      d.status == 502 && !d.code[0] &&
      strcmp(d.msg, "<h1>Bad gateway</h1>") == 0);
    o.bearer = "a\r\nb";
    T("opts: bad bearer", muse_dictation_start_opts(c, &o, &h, &d) ==
      MUSE_EARG);
    o.bearer = NULL;
    o.app_id = "";
    T("opts: bad app id", muse_dictation_start_opts(c, &o, &h, &d) ==
      MUSE_EARG);
    muse_client_free(c);
    mock_free(&m);
}

/* ---- speak ---- */

typedef struct {
    dsink d;
    unsigned char audio[64];
    size_t n, total;
} ssink;

static void s_audio(void *u, const unsigned char *p, size_t n)
{
    ssink *s = (ssink *)u;
    if (s->n + n <= sizeof s->audio) {
        memcpy(s->audio + s->n, p, n);
        s->n += n;
    }
    s->total += n;
}

static void s_done(void *u, int err, int status, const char *code,
                   const char *msg)
{
    v_done(&((ssink *)u)->d, err, status, code, msg);
}

static long speak(muse_client *c, ssink *s, const char *voice,
                  const char *text)
{
    muse_speak_handlers h;
    memset(s, 0, sizeof *s);
    h.on_audio = s_audio;
    h.on_done = s_done;
    return muse_voice_speak(c, voice, text, &h, s);
}

static void test_speak(void)
{
    mock_gw m;
    muse_client *c;
    ssink s;
    mock_req *r;

    g_mode = M_SPEAK_OK;
    c = ready(&m);
    T("speak start", speak(c, &s, NULL, "Hi \"there\"") > 0);
    pump(c, 3);
    T("speak audio", s.d.done == 1 && s.d.err == MUSE_OK && s.n == 11 &&
      memcmp(s.audio, "ID3\xff\xfb\x90\x00tail", 11) == 0);
    r = mock_find(&m, "/api/voice/speak");
    T("speak body", body_is(r,
      "{\"voice_id\":\"avocado_v2:MAI_01\",\"text\":\"Hi \\\"there\\\"\","
      "\"format\":\"mp3\",\"stream\":true}") &&
      strstr(r->headers, "Content-Type: application/json\n"));
    T("speak args", speak(c, &s, "", "x") == MUSE_EARG &&
      speak(c, &s, NULL, "") == MUSE_EARG);
    muse_client_free(c);
    mock_free(&m);

    g_mode = M_SPEAK_JSON;
    c = ready(&m);
    speak(c, &s, "v:1", "x");
    pump(c, 3);
    T("json instead of audio", s.d.done == 1 && s.d.err == MUSE_EUNSUPPORTED &&
      s.n == 0 && strcmp(s.d.code, "voice_calling_not_enabled") == 0 &&
      strcmp(s.d.msg, "off") == 0);
    r = mock_find(&m, "/api/voice/speak");
    T("voice id passed", body_has(r, "\"v:1\""));
    muse_client_free(c);
    mock_free(&m);

    g_mode = M_SPEAK_DISABLED;
    c = ready(&m);
    speak(c, &s, NULL, "x");
    pump(c, 3);
    T("disabled code", s.d.done == 1 && s.d.err == MUSE_EUNSUPPORTED &&
      s.d.status == 403 && strcmp(s.d.code, "tts_unavailable") == 0);
    muse_client_free(c);
    mock_free(&m);

    g_mode = M_SPEAK_BIG;
    c = ready(&m);
    speak(c, &s, NULL, "x");
    pump(c, 200);
    T("4 MiB cap", s.d.done == 1 && s.d.err == MUSE_ETOOBIG &&
      s.total <= MUSE_SPEAK_MAX_BYTES && s.total > 4000000UL);
    T("cap resets stream", mock_find(&m, "/api/voice/speak")->reset);
    muse_client_free(c);
    mock_free(&m);
}

/* ---- active voice, chat metadata ---- */

static int g_av_err;
static char g_av[64];

static void av(void *u, int err, const char *v)
{
    (void)u;
    g_av_err = err;
    strcpy(g_av, v);
}

static void test_misc(void)
{
    mock_gw m;
    muse_client *c;
    muse_chat_send_opts o;
    mock_req *r;

    g_mode = M_VOICE;
    c = ready(&m);
    muse_voice_active_voice(c, av, NULL);
    pump(c, 3);
    T("active voice", g_av_err == MUSE_OK && strcmp(g_av, "v:2") == 0);
    r = mock_find(&m, "/api/voice/active-voice");
    T("active voice GET", r && strcmp(r->verb, "GET") == 0);

    memset(&o, 0, sizeof o);
    o.node_id = "n1";
    o.dictation_used = 1;
    o.output_modality = "voice";
    T("voice chat send", muse_chat_send(c, "hi", &o, NULL, NULL) > 0);
    pump(c, 3);
    r = mock_find(&m, "/chat/stream");
    T("voice chat body", body_is(r,
      "{\"items\":[{\"type\":\"text\",\"text\":\"hi\"}],\"node_id\":\"n1\","
      "\"capabilities\":[\"chat_cancel\",\"delta_stream\"],"
      "\"metadata\":{\"thread_is_dictation_used\":true},"
      "\"output_modality\":\"voice\"}"));
    muse_client_free(c);
    mock_free(&m);

    g_mode = 0;
    c = ready(&m);
    muse_voice_active_voice(c, av, NULL);
    pump(c, 3);
    T("active voice fallback", g_av_err == MUSE_EREMOTE &&
      strcmp(g_av, MUSE_VOICE_DEFAULT) == 0);
    muse_client_free(c);
    mock_free(&m);
}

/* ---- PCM helpers ---- */

static size_t wav(unsigned char *b, unsigned tag, unsigned ch, unsigned long rate,
                  unsigned bits, const void *data, size_t n, int extra)
{
    unsigned block = ch * bits / 8;
    unsigned long br = rate * block;
    size_t o = 0, fmt_len = tag == 0xFFFE ? 40 : 16;
#define P4(v) do { unsigned long v_ = (v); b[o++] = (unsigned char)(v_ & 255); \
    b[o++] = (unsigned char)((v_ >> 8) & 255); \
    b[o++] = (unsigned char)((v_ >> 16) & 255); \
    b[o++] = (unsigned char)((v_ >> 24) & 255); } while (0)
#define P2(v) do { b[o++] = (unsigned char)((v) & 255); \
    b[o++] = (unsigned char)(((v) >> 8) & 255); } while (0)
    memcpy(b, "RIFF", 4);
    o = 4;
    P4(0);
    memcpy(b + o, "WAVE", 4);
    o += 4;
    if (extra) { /* odd-sized LIST chunk before fmt */
        memcpy(b + o, "LIST", 4);
        o += 4;
        P4(3);
        memcpy(b + o, "abc\0", 4);
        o += 4;
    }
    memcpy(b + o, "fmt ", 4);
    o += 4;
    P4(fmt_len);
    P2(tag);
    P2(ch);
    P4(rate);
    P4(br);
    P2(block);
    P2(bits);
    if (tag == 0xFFFE) {
        static const unsigned char tail[14] = { 0, 0, 0, 0, 0x10, 0, 0x80, 0,
                                                0, 0xAA, 0, 0x38, 0x9B, 0x71 };
        P2(22);
        P2(bits);
        P4(3);
        P2(1);
        memcpy(b + o, tail, 14);
        o += 14;
    }
    memcpy(b + o, "data", 4);
    o += 4;
    P4(n);
    memcpy(b + o, data, n);
    return o + n;
#undef P4
#undef P2
}

static void test_audio(void)
{
    static unsigned char buf[4096];
    muse_wav_info w;
    short out[512], in[1000];
    static short out_big[1000];
    unsigned char st[8] = { 0x00, 0x10, 0x00, 0x30,   /* L 4096, R 12288 */
                            0x00, 0x80, 0xff, 0x7f }; /* -32768, 32767 */
    unsigned char u8[3] = { 0, 128, 255 };
    unsigned char s24[6] = { 0x11, 0x00, 0x40, 0xff, 0xff, 0xff };
    unsigned char fl[16] = { 0, 0, 0x80, 0x3f,   /* 1.0 */
                             0, 0, 0x80, 0xbf,   /* -1.0 */
                             0, 0, 0, 0x3f,      /* 0.5 */
                             0, 0, 0xc0, 0x40 }; /* 6.0 (clipped) */
    muse_resampler r;
    size_t n, i, total;
    int ok;

    n = wav(buf, 1, 2, 44100, 16, st, 8, 1);
    T("wav parse stereo", muse_wav_parse(buf, n, &w) == 0 &&
      w.format == MUSE_WAV_PCM && w.channels == 2 && w.rate == 44100 &&
      w.bits == 16 && w.frames == 2 && w.block == 4);
    muse_pcm_to_mono16(buf + w.data_off, w.frames, &w, out);
    T("downmix", out[0] == 8192 && out[1] == -1 + 0); /* (-32768+32767)/2 */
    T("wav truncated data clipped", muse_wav_parse(buf, n - 3, &w) == 0 &&
      w.frames == 1);
    T("wav bad", muse_wav_parse(buf, 11, &w) == -1);
    buf[0] = 'X';
    T("wav not riff", muse_wav_parse(buf, n, &w) == -1);

    n = wav(buf, 1, 1, 8000, 8, u8, 3, 0);
    T("wav u8", muse_wav_parse(buf, n, &w) == 0 && w.frames == 3);
    muse_pcm_to_mono16(buf + w.data_off, 3, &w, out);
    T("u8 -> s16", out[0] == -32768 && out[1] == 0 && out[2] == 32512);

    n = wav(buf, 0xFFFE, 1, 48000, 24, s24, 6, 0);
    T("wav extensible 24", muse_wav_parse(buf, n, &w) == 0 && w.bits == 24 &&
      w.frames == 2);
    muse_pcm_to_mono16(buf + w.data_off, 2, &w, out);
    T("s24 -> s16", out[0] == 0x4000 && out[1] == -1);

    n = wav(buf, 3, 1, 24000, 32, fl, 16, 0);
    T("wav float", muse_wav_parse(buf, n, &w) == 0 &&
      w.format == MUSE_WAV_FLOAT && w.frames == 4);
    muse_pcm_to_mono16(buf + w.data_off, 4, &w, out);
    T("float -> s16 (reference scaling)", out[0] == 32767 && out[1] == -32768 &&
      out[2] == 16383 && out[3] == 32767);

    n = wav(buf, 2, 1, 8000, 16, st, 4, 0); /* ADPCM */
    T("wav unsupported", muse_wav_parse(buf, n, &w) == -2);

    {
        unsigned char hdr[MUSE_WAV_HEADER_LEN + 4];
        unsigned char pcm[4] = { 0x34, 0x12, 0xff, 0xff };
        T("wav header", muse_wav_header(hdr, 1, 24000, 2) == 44);
        memcpy(hdr + 44, pcm, 4);
        T("wav header round trip", muse_wav_parse(hdr, 48, &w) == 0 &&
          w.format == MUSE_WAV_PCM && w.channels == 1 && w.rate == 24000 &&
          w.bits == 16 && w.frames == 2 && w.data_off == 44 &&
          hdr[4] == 40 && hdr[24] == 0xc0 && hdr[25] == 0x5d && hdr[28] == 0x80 && hdr[29] == 0xbb);
        muse_pcm_to_mono16(hdr + 44, 2, &w, out);
        T("wav header samples", out[0] == 0x1234 && out[1] == -1);
        T("wav header too big", muse_wav_header(hdr, 2, 8000, 0x40000000UL)
          == 0 && muse_wav_header(hdr, 0, 8000, 1) == 0);
    }

    /* resampler: identity */
    for (i = 0; i < 1000; i++)
        in[i] = (short)(i * 30 - 15000);
    muse_resampler_init(&r, 24000, 24000);
    T("identity", muse_resampler_run(&r, in, 10, out) == 10 &&
      memcmp(out, in, 20) == 0);

    /* 48k -> 24k: every second sample, independent of block size */
    muse_resampler_init(&r, 48000, 24000);
    total = 0;
    ok = 1;
    for (i = 0; i < 1000; i += 7) {
        size_t k = i + 7 > 1000 ? 1000 - i : 7;
        size_t j, got = muse_resampler_run(&r, in + i, k, out);
        if (got > muse_resampler_max_out(&r, k))
            ok = 0;
        for (j = 0; j < got; j++)
            if (out[j] != in[2 * (total + j)])
                ok = 0;
        total += got;
    }
    T("decimate 2:1", ok && total == 500);

    /* 16k -> 24k: linear interpolation, exact on a ramp */
    muse_resampler_init(&r, 16000, 24000);
    n = muse_resampler_run(&r, in, 100, out);
    ok = n == 149 || n == 148;
    for (i = 0; i < n && ok; i++) {
        long want = (long)(i * 2) * 30 / 3 - 15000; /* in at i*2/3 */
        long d = out[i] - want;
        if (d < -1 || d > 1)
            ok = 0;
    }
    T("upsample 2:3 ramp", ok);

    /* 44.1k -> 24k: output count tracks the ratio over many blocks */
    muse_resampler_init(&r, 44100, 24000);
    total = 0;
    ok = 1;
    for (i = 0; i < 441; i++) {
        size_t got = muse_resampler_run(&r, in, 1000, out_big);
        if (got > muse_resampler_max_out(&r, 1000))
            ok = 0;
        total += got;
    }
    /* 441000 inputs -> 240000 outputs, give or take the edge */
    T("44.1k -> 24k count", ok && total >= 239998UL && total <= 240001UL);
    T("resampler init bad", muse_resampler_init(&r, 0, 24000) == -1 &&
      muse_resampler_init(&r, 8000, 70000) == -1);
}

int main(void)
{
    test_dictation();
    test_dictation_hold();
    test_dictation_opts();
    test_speak();
    test_misc();
    test_audio();
    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("all voice tests passed\n");
    return 0;
}
