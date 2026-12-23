/* Voice lite: dictation (speech to text), speak (text to MP3) and the
 * active voice, on top of mu_start(). C89. See include/muse/muse_voice.h
 * and docs/VOICE.md. */
#include <string.h>
#include "muse/muse_voice.h"
#include "mu_client.h"

#define DICT_OPEN_TIMEOUT_MS  30000L /* reference: 30 s to open */
#define DICT_FINAL_TIMEOUT_MS 15000L /* reference waits 10 s; allow for
                                        slow links */
#define DICT_HOLD_MS          5000L  /* longest wait for the response head
                                        before audio is sent anyway */
#define DICT_HOLD_SECS        11UL   /* reference pre-buffer: 11 s */
#define DICT_PIECE            8192U  /* 4096 samples, the reference frame */
#define SPEAK_IDLE_TIMEOUT_MS 30000L /* reference responseIdleTimeoutMs */
#define ERR_BODY_MAX          65536UL

/* ---- shared helpers ------------------------------------------------------ */

typedef struct {
    int status;
    char code[64];
    char message[256];
} verr;

static void copy_str(const muse_json_val *v, char *buf, size_t cap)
{
    long n;
    if (v->type != MUSE_JSON_STRING) {
        if (v->type == MUSE_JSON_NUMBER && v->n < cap) {
            memcpy(buf, v->p, v->n);
            buf[v->n] = '\0';
        }
        return;
    }
    n = muse_json_str(v, buf, cap);
    if (n < 0)
        buf[0] = '\0';
}

/* Pull an error code and message out of any of the envelopes the gateway
 * uses: {"error":{"code","message"}}, {"error":"..."}, {"code","message"},
 * {"ok":false,"error":...}, {"type":"error","code","message"} and problem
 * documents ({"type","detail"}). */
static void err_fields(const char *json, size_t n, verr *e)
{
    muse_json_val root, v, w;
    if (!json || !n || muse_json_parse(json, n, &root) != 0 ||
        root.type != MUSE_JSON_OBJECT)
        return;
    if (muse_json_get_in(&root, "error", &v) == 0) {
        if (v.type == MUSE_JSON_OBJECT) {
            if (muse_json_get_in(&v, "code", &w) == 0)
                copy_str(&w, e->code, sizeof e->code);
            if (muse_json_get_in(&v, "message", &w) == 0)
                copy_str(&w, e->message, sizeof e->message);
        } else if (v.type == MUSE_JSON_STRING) {
            copy_str(&v, e->code, sizeof e->code);
        }
    }
    if (!e->code[0] && muse_json_get_in(&root, "code", &v) == 0)
        copy_str(&v, e->code, sizeof e->code);
    if (!e->message[0] && (muse_json_get_in(&root, "message", &v) == 0 ||
                           muse_json_get_in(&root, "detail", &v) == 0))
        copy_str(&v, e->message, sizeof e->message);
}

/* A failed response's body: the envelope fields, else the text itself, so
 * that an unexpected error body is never lost. */
static void err_body(const unsigned char *d, size_t n, verr *e)
{
    size_t i, k = 0;
    err_fields((const char *)d, n, e);
    if (e->code[0] || e->message[0])
        return;
    for (i = 0; i < n && k + 1 < sizeof e->message; i++) {
        if (d[i] > 0x20 && d[i] != 0x7f)
            e->message[k++] = (char)d[i];
        else if (k && e->message[k - 1] != ' ')
            e->message[k++] = ' ';
    }
    while (k && e->message[k - 1] == ' ')
        k--;
    e->message[k] = '\0';
}

/* Codes that make the reference client treat the feature as switched off
 * for the gateway. */
static int disabled_code(const char *code)
{
    static const char *const D[] = { "not_found", "preview_audio_disabled",
                                     "tts_unavailable",
                                     "voice_calling_not_enabled",
                                     "voice_dictation_not_enabled", NULL };
    size_t i;
    for (i = 0; D[i]; i++)
        if (strcmp(code, D[i]) == 0)
            return 1;
    return 0;
}

/* Final error code for a failed request. */
static int map_err(int err, const verr *e)
{
    if (err == MUSE_EREMOTE || err == MUSE_OK) {
        if (e->status == 404 || e->status == 501 || disabled_code(e->code))
            return MUSE_EUNSUPPORTED;
    }
    return err;
}

static void report(muse_client *c, muse_voice_done_fn fn, void *user, int err,
                   const verr *e)
{
    if (fn)
        MU_CB(c, fn(user, err, e->status, e->code[0] ? e->code : NULL,
                    e->message[0] ? e->message : NULL));
}

/* Reset reason as the message when the server gave nothing better. */
static void take_reset(const mu_stream *s, verr *e)
{
    if (!e->message[0] && s->reset_reason[0]) {
        size_t k = strlen(s->reset_reason);
        if (k >= sizeof e->message)
            k = sizeof e->message - 1;
        memcpy(e->message, s->reset_reason, k);
        e->message[k] = '\0';
    }
}

/* ---- dictation ------------------------------------------------------------- */

typedef struct {
    muse_dictation_handlers h;
    void *user;
    int got_final, finished;
    /* Audio waits in pend until the server has opened the stream (2xx
     * response head), as in the web client. */
    int open, refused, want_end;
    size_t hold_max;
    mu_buf pend;
    verr e;
} dict_ctx;

/* After the end of audio the stream waits for the transcript with its own
 * deadline. The stream layer drops NDJSON deadlines at the response head
 * and the first record, so re-arm it from those callbacks. */
static void dict_rearm(mu_stream *s)
{
    if (((dict_ctx *)s->aux)->finished && !s->done)
        mu_stream_deadline(s->c, s, DICT_FINAL_TIMEOUT_MS);
}

/* Send the pending audio and, if asked for, the end of the body. Reaping
 * is held off so that s stays valid when the connection fails here. */
static int dict_flush(mu_stream *s)
{
    muse_client *c = s->c;
    dict_ctx *x = (dict_ctx *)s->aux;
    size_t off = 0, k;
    int rc = MUSE_OK;

    c->depth++;
    while (off < x->pend.len) {
        k = x->pend.len - off > DICT_PIECE ? DICT_PIECE : x->pend.len - off;
        rc = muse_stream_write(c, s->id, x->pend.p + off, k, 0);
        if (rc != MUSE_OK)
            break;
        off += k;
    }
    if (rc == MUSE_OK) {
        x->pend.len = 0;
        if (x->want_end && !x->finished) {
            /* an empty chunk with end_body, as the reference client sends */
            rc = muse_stream_write(c, s->id, NULL, 0, 1);
            if (rc == MUSE_OK) {
                x->finished = 1;
                dict_rearm(s);
            }
        }
    }
    c->depth--;
    mu_reap(c);
    return rc;
}

/* No response head in time. The server may be waiting for audio before it
 * answers, so stop holding it back. */
static void dict_hold_over(mu_stream *s)
{
    dict_ctx *x = (dict_ctx *)s->aux;
    if (x->open || x->refused)
        return;
    mu_log(s->c, MUSE_LOG_INFO,
           "dictation: no response head yet, sending audio anyway");
    x->open = 1;
    (void)dict_flush(s);
}

/* NUL-terminated copy of a JSON string field; NULL if absent. */
static char *dup_field(muse_client *c, const muse_json_val *o,
                       const char *key)
{
    muse_json_val v;
    char *s;
    if (muse_json_get_in(o, key, &v) != 0 || v.type != MUSE_JSON_STRING)
        return NULL;
    s = (char *)mu_malloc(&c->alloc, v.n + 1);
    if (!s)
        return NULL;
    if (muse_json_str(&v, s, v.n + 1) < 0) {
        mu_free(&c->alloc, s);
        return NULL;
    }
    return s;
}

static void dict_record(void *user, long id, const char *json, size_t n,
                        int is_ack)
{
    mu_stream *s = (mu_stream *)user;
    dict_ctx *x = (dict_ctx *)s->aux;
    muse_client *c = s->c;
    muse_json_val root, t;
    char *a, *b;
    (void)id;
    (void)is_ack;

    dict_rearm(s);
    if (muse_json_parse(json, n, &root) != 0)
        return;
    if (muse_json_get_in(&root, "type", &t) != 0) {
        /* not a dictation record: an error envelope is fatal (the stream
         * layer aborts after an error ack), anything else is ignored */
        err_fields(json, n, &x->e);
        return;
    }
    if (mu_json_eq(&t, "session")) {
        if (!x->h.on_session)
            return;
        a = dup_field(c, &root, "session_id");
        b = dup_field(c, &root, "request_id");
        MU_CB(c, x->h.on_session(x->user, a ? a : "", b ? b : ""));
        if (a)
            mu_free(&c->alloc, a);
        if (b)
            mu_free(&c->alloc, b);
    } else if (mu_json_eq(&t, "partial")) {
        if (!x->h.on_partial)
            return;
        a = dup_field(c, &root, "text");
        if (a) {
            MU_CB(c, x->h.on_partial(x->user, a));
            mu_free(&c->alloc, a);
        }
    } else if (mu_json_eq(&t, "final")) {
        a = dup_field(c, &root, "text");
        x->got_final = 1;
        if (x->h.on_final)
            MU_CB(c, x->h.on_final(x->user, a ? a : ""));
        if (a)
            mu_free(&c->alloc, a);
        /* the turn is over; the reference client closes here */
        mu_stream_abort(c, s, MUSE_OK);
    } else if (mu_json_eq(&t, "error")) {
        err_fields(json, n, &x->e);
        mu_stream_abort(c, s, MUSE_EREMOTE);
    }
}

static void dict_response(void *user, long id, int status,
                          const muse_header *hv, size_t nh)
{
    mu_stream *s = (mu_stream *)user;
    dict_ctx *x = (dict_ctx *)s->aux;
    (void)id;
    (void)hv;
    (void)nh;
    dict_rearm(s);
    s->wake = NULL;
    if (status < 200 || status >= 300) {
        x->refused = 1; /* the error body follows; keep the audio here */
        x->pend.len = 0;
        return;
    }
    x->open = 1;
    (void)dict_flush(s);
}

static void dict_body(void *user, long id, const unsigned char *d, size_t n)
{
    mu_stream *s = (mu_stream *)user;
    dict_ctx *x = (dict_ctx *)s->aux;
    (void)id;
    if (s->status >= 300 || s->status < 200)
        err_body(d, n, &x->e);
}

static void dict_done(void *user, long id, int err)
{
    mu_stream *s = (mu_stream *)user;
    dict_ctx *x = (dict_ctx *)s->aux;
    (void)id;
    mu_buf_wipe_free(&x->pend);
    x->e.status = s->status;
    take_reset(s, &x->e);
    if (err == MUSE_OK && !x->got_final) {
        err = MUSE_EPROTO;
        if (!x->e.message[0])
            strcpy(x->e.message, "stream ended without a transcript");
    }
    if (err != MUSE_OK)
        err = map_err(err, &x->e);
    report(s->c, x->h.on_done, x->user, err, &x->e);
}

long muse_dictation_start(muse_client *c, unsigned long rate,
                          const muse_dictation_handlers *h, void *user)
{
    muse_dictation_opts o;
    memset(&o, 0, sizeof o);
    o.sample_rate_hz = rate;
    return muse_dictation_start_opts(c, &o, h, user);
}

/* Usable as a header value: not empty, no control characters. */
static int header_ok(const char *s)
{
    if (!*s)
        return 0;
    for (; *s; s++)
        if ((unsigned char)*s < 0x20 || *s == 0x7f)
            return 0;
    return 1;
}

long muse_dictation_start_opts(muse_client *c, const muse_dictation_opts *opts,
                               const muse_dictation_handlers *h, void *user)
{
    muse_stream_handlers sh;
    muse_request_opts o;
    muse_header hd[3];
    dict_ctx *x;
    mu_stream *s;
    mu_buf p, auth;
    unsigned long rate;
    long id;

    if (!c || !h)
        return MUSE_EARG;
    if (opts && ((opts->app_id && !header_ok(opts->app_id)) ||
                 (opts->bearer && !header_ok(opts->bearer))))
        return MUSE_EARG;
    rate = opts ? opts->sample_rate_hz : 0;
    if (!rate)
        rate = MUSE_DICTATION_RATE;
    if (rate < 8000UL || rate > 192000UL)
        return MUSE_EARG;
    x = (dict_ctx *)mu_malloc(&c->alloc, sizeof *x);
    if (!x)
        return MUSE_ENOMEM;
    memset(x, 0, sizeof *x);
    x->h = *h;
    x->user = user;
    x->hold_max = (size_t)(rate * 2 * DICT_HOLD_SECS);
    mu_buf_init(&x->pend, &c->alloc);

    mu_buf_init(&p, &c->alloc);
    mu_buf_puts(&p, "/api/voice/dictation?sample_rate_hz=");
    mu_buf_put_ulong(&p, rate);
    mu_buf_putc(&p, 0);
    mu_buf_init(&auth, &c->alloc);
    if (opts && opts->bearer) {
        mu_buf_puts(&auth, "Bearer ");
        mu_buf_puts(&auth, opts->bearer);
        mu_buf_putc(&auth, 0);
    }
    if (p.err || auth.err) {
        mu_buf_free(&p);
        mu_buf_wipe_free(&auth);
        mu_free(&c->alloc, x);
        return MUSE_ENOMEM;
    }
    memset(&sh, 0, sizeof sh);
    memset(&o, 0, sizeof o);
    sh.on_response = dict_response;
    sh.on_record = dict_record;
    sh.on_body = dict_body;
    sh.on_done = dict_done;
    hd[0].key = "Accept";
    hd[0].value = "application/x-ndjson";
    o.mode = MUSE_MODE_NDJSON;
    o.open_body = 1;
    o.content_type = ""; /* raw PCM; the reference sends no content type */
    o.headers = hd;
    o.n_headers = 1;
    if (opts && opts->app_id) {
        hd[o.n_headers].key = "x-app-id";
        hd[o.n_headers++].value = opts->app_id;
    }
    if (auth.p) {
        hd[o.n_headers].key = "Authorization";
        hd[o.n_headers++].value = (const char *)auth.p;
    }
    o.timeout_ms = DICT_OPEN_TIMEOUT_MS;
    id = mu_start(c, "POST", (const char *)p.p, NULL, 0, &o, &sh, NULL, &s);
    mu_buf_free(&p);
    mu_buf_wipe_free(&auth);
    if (id < 0) {
        mu_free(&c->alloc, x);
        return id;
    }
    s->user = s;
    s->aux = x;
    (void)mu_stream_wake(c, s, DICT_HOLD_MS, dict_hold_over);
    return id;
}

static mu_stream *dict_stream(muse_client *c, long id)
{
    mu_stream *s = mu_find_stream(c, id);
    if (!s || !s->aux || s->h.on_done != dict_done)
        return NULL;
    return s;
}

int muse_dictation_write(muse_client *c, long stream, const short *samples,
                         size_t n)
{
    mu_stream *s;
    dict_ctx *x;
    unsigned char b[2];
    size_t i, k;
    int rc;

    if (!c || (n && !samples) || !(s = dict_stream(c, stream)))
        return MUSE_EARG;
    x = (dict_ctx *)s->aux;
    if (x->want_end)
        return MUSE_ESTATE;
    while (n && !x->refused) {
        k = n > DICT_PIECE / 2 ? DICT_PIECE / 2 : n;
        for (i = 0; i < k; i++) {
            unsigned v = (unsigned)samples[i] & 0xffffU;
            b[0] = (unsigned char)(v & 0xff);
            b[1] = (unsigned char)(v >> 8);
            mu_buf_put(&x->pend, b, 2);
        }
        if (x->pend.err) {
            mu_stream_abort(c, s, MUSE_ENOMEM);
            mu_reap(c);
            return MUSE_ENOMEM;
        }
        samples += k;
        n -= k;
        if (!x->open && x->pend.len >= x->hold_max)
            x->open = 1; /* the reference pre-buffer is full */
        if (x->open && (rc = dict_flush(s)) != MUSE_OK)
            return rc;
    }
    return MUSE_OK;
}

int muse_dictation_finish(muse_client *c, long stream)
{
    mu_stream *s;
    dict_ctx *x;
    if (!c || !(s = dict_stream(c, stream)))
        return MUSE_EARG;
    x = (dict_ctx *)s->aux;
    if (x->want_end)
        return MUSE_ESTATE;
    x->want_end = 1;
    if (x->refused)
        return MUSE_OK; /* on_done follows with the server's error */
    if (!x->open && s->wake)
        return MUSE_OK; /* sent once the stream opens, or by the timer */
    x->open = 1;
    return dict_flush(s);
}

/* ---- speak -------------------------------------------------------------------- */

typedef struct {
    muse_speak_handlers h;
    void *user;
    int audio;          /* response is audio/mpeg */
    size_t total;
    mu_buf other;       /* non-audio 2xx body, kept for diagnostics */
    verr e;
} speak_ctx;

/* Does a Content-Type value name audio/mpeg (parameters allowed)? */
static int is_mpeg(const char *v)
{
    while (*v == ' ' || *v == '\t')
        v++;
    if (mu_strncasecmp(v, "audio/mpeg", 10) != 0)
        return 0;
    v += 10;
    return *v == '\0' || *v == ';' || *v == ' ' || *v == '\t';
}

static void speak_response(void *user, long id, int status,
                           const muse_header *hv, size_t nh)
{
    mu_stream *s = (mu_stream *)user;
    speak_ctx *x = (speak_ctx *)s->aux;
    size_t i;
    (void)id;
    if (status < 200 || status >= 300)
        return;
    for (i = 0; i < nh; i++)
        if (strlen(hv[i].key) == 12 &&
            mu_strncasecmp(hv[i].key, "content-type", 12) == 0 &&
            is_mpeg(hv[i].value))
            x->audio = 1;
}

static void speak_body(void *user, long id, const unsigned char *d, size_t n)
{
    mu_stream *s = (mu_stream *)user;
    speak_ctx *x = (speak_ctx *)s->aux;
    (void)id;
    if (s->status < 200 || s->status >= 300) {
        err_body(d, n, &x->e);
        return;
    }
    if (!x->audio) {
        if (n > ERR_BODY_MAX - x->other.len) {
            mu_stream_abort(s->c, s, MUSE_EPROTO);
            return;
        }
        mu_buf_put(&x->other, d, n);
        return;
    }
    if (n > MUSE_SPEAK_MAX_BYTES - x->total) {
        mu_stream_abort(s->c, s, MUSE_ETOOBIG);
        return;
    }
    x->total += n;
    if (x->h.on_audio)
        MU_CB(s->c, x->h.on_audio(x->user, d, n));
}

static void speak_done(void *user, long id, int err)
{
    mu_stream *s = (mu_stream *)user;
    speak_ctx *x = (speak_ctx *)s->aux;
    (void)id;
    x->e.status = s->status;
    take_reset(s, &x->e);
    if (err == MUSE_OK && !x->audio) {
        /* 2xx without audio: usually a JSON error envelope */
        err_fields((const char *)x->other.p, x->other.len, &x->e);
        err = x->e.code[0] ? MUSE_EREMOTE : MUSE_EPROTO;
        if (!x->e.code[0] && !x->e.message[0])
            strcpy(x->e.message, "response is not audio/mpeg");
    } else if (err == MUSE_OK && x->total == 0) {
        err = MUSE_EPROTO;
        strcpy(x->e.message, "no audio");
    }
    if (err != MUSE_OK)
        err = map_err(err, &x->e);
    mu_buf_free(&x->other);
    report(s->c, x->h.on_done, x->user, err, &x->e);
}

long muse_voice_speak(muse_client *c, const char *voice_id, const char *text,
                      const muse_speak_handlers *h, void *user)
{
    muse_stream_handlers sh;
    muse_request_opts o;
    speak_ctx *x;
    mu_stream *s;
    mu_buf b;
    long id;

    if (!c || !h || !text || !text[0] || (voice_id && !voice_id[0]))
        return MUSE_EARG;
    x = (speak_ctx *)mu_malloc(&c->alloc, sizeof *x);
    if (!x)
        return MUSE_ENOMEM;
    memset(x, 0, sizeof *x);
    x->h = *h;
    x->user = user;
    mu_buf_init(&x->other, &c->alloc);

    mu_buf_init(&b, &c->alloc);
    mu_buf_puts(&b, "{\"voice_id\":");
    mu_buf_put_json_str(&b, voice_id ? voice_id : MUSE_VOICE_DEFAULT);
    mu_buf_puts(&b, ",\"text\":");
    mu_buf_put_json_str(&b, text);
    mu_buf_puts(&b, ",\"format\":\"mp3\",\"stream\":true}");
    if (b.err) {
        mu_buf_wipe_free(&b);
        mu_free(&c->alloc, x);
        return MUSE_ENOMEM;
    }
    memset(&sh, 0, sizeof sh);
    memset(&o, 0, sizeof o);
    sh.on_response = speak_response;
    sh.on_body = speak_body;
    sh.on_done = speak_done;
    o.mode = MUSE_MODE_RAW;
    o.timeout_ms = SPEAK_IDLE_TIMEOUT_MS;
    id = mu_start(c, "POST", "/api/voice/speak", b.p, b.len, &o, &sh, NULL,
                  &s);
    mu_buf_wipe_free(&b);
    if (id < 0) {
        mu_free(&c->alloc, x);
        return id;
    }
    s->user = s;
    s->aux = x;
    return id;
}

/* ---- active voice ---------------------------------------------------------------- */

typedef struct {
    muse_voice_id_fn fn;
    void *user;
} av_ctx;

static int voice_in(const muse_json_val *o, char *buf, size_t cap)
{
    muse_json_val v;
    long n;
    if (o->type != MUSE_JSON_OBJECT)
        return 0;
    if ((muse_json_get_in(o, "voice_id", &v) == 0 &&
         v.type == MUSE_JSON_STRING) ||
        (muse_json_get_in(o, "voiceId", &v) == 0 &&
         v.type == MUSE_JSON_STRING)) {
        n = muse_json_str(&v, buf, cap);
        return n > 0 && (size_t)n < cap;
    }
    return 0;
}

static void av_done(void *user, long id, int err)
{
    mu_stream *s = (mu_stream *)user;
    av_ctx *x = (av_ctx *)s->aux;
    muse_json_val root, v;
    char voice[256];
    int found = 0;
    (void)id;

    voice[0] = '\0';
    if (err == MUSE_OK && s->body.p &&
        muse_json_parse((const char *)s->body.p, s->body.len, &root) == 0) {
        /* reference Tc(): payload or result object, else the root */
        if (muse_json_get_in(&root, "payload", &v) == 0 &&
            v.type == MUSE_JSON_OBJECT)
            found = voice_in(&v, voice, sizeof voice);
        if (!found && muse_json_get_in(&root, "result", &v) == 0 &&
            v.type == MUSE_JSON_OBJECT)
            found = voice_in(&v, voice, sizeof voice);
        if (!found)
            found = voice_in(&root, voice, sizeof voice);
    }
    if (x->fn)
        MU_CB(s->c, x->fn(x->user, err, found ? voice : MUSE_VOICE_DEFAULT));
}

long muse_voice_active_voice(muse_client *c, muse_voice_id_fn fn, void *user)
{
    muse_stream_handlers sh;
    muse_request_opts o;
    av_ctx *x;
    mu_stream *s;
    long id;

    if (!c)
        return MUSE_EARG;
    x = (av_ctx *)mu_malloc(&c->alloc, sizeof *x);
    if (!x)
        return MUSE_ENOMEM;
    x->fn = fn;
    x->user = user;
    memset(&sh, 0, sizeof sh);
    memset(&o, 0, sizeof o);
    sh.on_done = av_done;
    o.mode = MUSE_MODE_BUFFER;
    id = mu_start(c, "GET", "/api/voice/active-voice", NULL, 0, &o, &sh, NULL,
                  &s);
    if (id < 0) {
        mu_free(&c->alloc, x);
        return id;
    }
    s->user = s;
    s->aux = x;
    return id;
}
