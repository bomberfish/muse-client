/* Unary JSON calls and chat helpers on top of muse_request(). C89. */
#include <string.h>
#include "mu_client.h"

/* Capabilities announced to the agent. The reference client also sends
 * hotel_results, custom_reactions(_facebook_thumbs_up_v1) and voice
 * captions; a text-only client should not ask for content it cannot show. */
static const char *const CAPS[] = { "chat_cancel", "delta_stream" };

static void put_caps(mu_buf *b)
{
    size_t i;
    mu_buf_puts(b, "\"capabilities\":[");
    for (i = 0; i < sizeof CAPS / sizeof CAPS[0]; i++) {
        if (i)
            mu_buf_putc(b, ',');
        mu_buf_put_json_str(b, CAPS[i]);
    }
    mu_buf_putc(b, ']');
}

/* Envelope check (reference Dqt/Oqt). Returns 1 for an error envelope,
 * 0 otherwise; *inner is the unwrapped value (or the whole object). */
static int unwrap(const muse_json_val *root, muse_json_val *inner)
{
    muse_json_val v, w;
    *inner = *root;
    if (root->type != MUSE_JSON_OBJECT)
        return 0;
    if (muse_json_get_in(root, "ok", &v) == 0 && v.type == MUSE_JSON_TRUE &&
        muse_json_get_in(root, "result", &w) == 0) {
        *inner = w;
        return 0;
    }
    if (muse_json_get_in(root, "type", &v) == 0 && mu_json_eq(&v, "res") &&
        muse_json_get_in(root, "status", &w) == 0 && mu_json_eq(&w, "ok")) {
        if (muse_json_get_in(root, "payload", &w) == 0)
            *inner = w;
        return 0;
    }
    if (muse_json_get_in(root, "ok", &v) == 0 && v.type == MUSE_JSON_FALSE)
        return 1;
    if (muse_json_get_in(root, "status", &v) == 0 && mu_json_eq(&v, "err"))
        return 1;
    if (muse_json_get_in(root, "error", &v) == 0 && v.type != MUSE_JSON_NULL)
        return 1;
    return 0;
}

/* ---- muse_call_json ------------------------------------------------------ */

typedef struct {
    muse_body_fn fn;
    void *user;
} call_ctx;

static void call_done(void *user, long id, int err)
{
    mu_stream *s = (mu_stream *)user;
    call_ctx *x = (call_ctx *)s->aux;
    muse_json_val root, inner;
    char *p = (char *)s->body.p;
    size_t n = s->body.len;
    (void)id;

    if (!p && (err == MUSE_OK || err == MUSE_EREMOTE)) {
        p = (char *)"";
        n = 0;
    }
    if (p && n && muse_json_parse(p, n, &root) == 0) {
        if (unwrap(&root, &inner)) {
            if (err == MUSE_OK)
                err = MUSE_EREMOTE;
        } else if (err == MUSE_OK && inner.p != root.p) {
            /* the span is inside our own buffer: terminate in place */
            p = (char *)inner.p;
            n = inner.n;
            p[n] = '\0';
        }
    }
    if (x->fn)
        MU_CB(s->c, x->fn(x->user, err, s->status, p, n));
}

static long start_json(muse_client *c, const char *verb, const char *path,
                       const char *json, muse_body_fn fn, void *user)
{
    muse_stream_handlers h;
    muse_request_opts o;
    call_ctx *x;
    mu_stream *s;
    long id;

    if (!c)
        return MUSE_EARG;
    x = (call_ctx *)mu_malloc(&c->alloc, sizeof *x);
    if (!x)
        return MUSE_ENOMEM;
    x->fn = fn;
    x->user = user;
    memset(&h, 0, sizeof h);
    memset(&o, 0, sizeof o);
    h.on_done = call_done;
    o.mode = MUSE_MODE_BUFFER;
    id = mu_start(c, verb, path, (const mu_u8 *)json, json ? strlen(json) : 0,
                  &o, &h, NULL, &s);
    if (id < 0) {
        mu_free(&c->alloc, x);
        return id;
    }
    s->user = s;
    s->aux = x;
    return id;
}

long muse_call_json(muse_client *c, const char *verb, const char *path,
                    const char *json_body, muse_body_fn fn, void *user)
{
    return start_json(c, verb, path, json_body, fn, user);
}

/* ---- chat.subscribe --------------------------------------------------------- */

typedef struct {
    muse_chat_handlers h;
    void *user;
    int subscribed;
    char session[128];
    int has_session;
} sub_ctx;

/* Copy a string field of obj into buf; "" when absent. */
static void get_str(const muse_json_val *obj, const char *key, char *buf,
                    size_t cap)
{
    muse_json_val v;
    long n;
    buf[0] = '\0';
    if (muse_json_get_in(obj, key, &v) != 0 || v.type != MUSE_JSON_STRING)
        return;
    n = muse_json_str(&v, buf, cap);
    if (n < 0 || (size_t)n >= cap)
        buf[0] = '\0'; /* ids never legitimately exceed the buffer */
}

/* Field from the record, falling back to record.payload. */
static int get_any(const muse_json_val *rec, const muse_json_val *pl,
                   const char *key, muse_json_val *out)
{
    if (muse_json_get_in(rec, key, out) == 0 && out->type != MUSE_JSON_NULL)
        return 0;
    if (pl && muse_json_get_in(pl, key, out) == 0 &&
        out->type != MUSE_JSON_NULL)
        return 0;
    return -1;
}

static void advance(unsigned long *cur, const muse_json_val *v)
{
    unsigned long n;
    if (v->type == MUSE_JSON_NUMBER && muse_json_ulong(v, &n) == 0 && n > *cur)
        *cur = n;
}

/* Reference Hr(Ur(e)): does the event belong to the subscribed chat? */
static int in_scope(const sub_ctx *x, const muse_json_val *rec,
                    const muse_json_val *pl)
{
    muse_json_val v;
    char sid[128], tid[128];
    int is_thread = -1;

    sid[0] = tid[0] = '\0';
    if (get_any(rec, pl, "session_id", &v) == 0 && v.type == MUSE_JSON_STRING)
        if (muse_json_str(&v, sid, sizeof sid) < 0)
            sid[0] = '\0';
    if (get_any(rec, pl, "thread_id", &v) == 0 && v.type == MUSE_JSON_STRING)
        if (muse_json_str(&v, tid, sizeof tid) < 0)
            tid[0] = '\0';
    if (get_any(rec, pl, "is_thread", &v) == 0)
        is_thread = v.type == MUSE_JSON_TRUE ? 1
                  : v.type == MUSE_JSON_FALSE ? 0 : -1;
    if (x->has_session) {
        if (tid[0])
            return strcmp(tid, x->session) == 0;
        if (!sid[0])
            return is_thread != 0;
        return strcmp(sid, x->session) == 0;
    }
    if (tid[0])
        return 0;
    if (is_thread == 0)
        return 1;
    return !sid[0] && is_thread != 1;
}

/* Reference a(e): main lane only (no tool/subagent side lanes). */
static int main_lane(const muse_json_val *pl)
{
    muse_json_val v;
    int has = 0;
    if (muse_json_get_in(pl, "stream_lane", &v) == 0 &&
        v.type == MUSE_JSON_STRING) {
        has = 1;
        if (mu_json_eq(&v, "main"))
            return 1;
    }
    if (muse_json_get_in(pl, "transcript_surface", &v) == 0 &&
        v.type == MUSE_JSON_STRING) {
        has = 1;
        if (mu_json_eq(&v, "main") || mu_json_eq(&v, "main_chat"))
            return 1;
    }
    return !has;
}

static void chat_event(muse_client *c, sub_ctx *x, const char *line, size_t n)
{
    muse_json_val rec, pl, v, *plp = NULL;
    char ev[64], mid[128], rid[128], st[32];
    long len;

    if (muse_json_parse(line, n, &rec) != 0 || rec.type != MUSE_JSON_OBJECT)
        return;
    if (muse_json_get_in(&rec, "event", &v) != 0 || v.type != MUSE_JSON_STRING)
        return;
    len = muse_json_str(&v, ev, sizeof ev);
    if (len <= 0 || (size_t)len >= sizeof ev)
        return;
    if (muse_json_get_in(&rec, "payload", &pl) == 0 &&
        pl.type == MUSE_JSON_OBJECT)
        plp = &pl;

    /* cursors (reference: Ar(meta.seq ?? payload.seq), jr(message_seq)) */
    if (get_any(&rec, plp, "seq", &v) == 0)
        advance(&c->cursor.stream_seq, &v);
    if (plp) {
        if (muse_json_get_in(plp, "message_seq", &v) == 0)
            advance(&c->cursor.chat_event_seq, &v);
        if (muse_json_get_in(plp, "chat_event_seq", &v) == 0)
            advance(&c->cursor.chat_event_seq, &v);
    }

    if (x->h.on_event)
        MU_CB(c, x->h.on_event(x->user, ev, line, n));
    if (!plp || (strncmp(ev, "delta.message_", 14) != 0 &&
                 strcmp(ev, "delta.text_append") != 0))
        return;
    if (!main_lane(plp) || !in_scope(x, &rec, plp))
        return;
    get_str(plp, "message_id", mid, sizeof mid);
    get_str(plp, "reply_to_message_id", rid, sizeof rid);
    if (!mid[0])
        return;
    if (strcmp(ev, "delta.message_start") == 0) {
        muse_json_val src;
        if (muse_json_get_in(plp, "metadata.source", &src) == 0 &&
            mu_json_eq(&src, "runtime.user_live_transcript"))
            return; /* the user's own voice transcript */
        if (x->h.on_message_start)
            MU_CB(c, x->h.on_message_start(x->user, mid, rid[0] ? rid : NULL));
    } else if (strcmp(ev, "delta.text_append") == 0) {
        char *txt;
        if (muse_json_get_in(plp, "text", &v) != 0 ||
            v.type != MUSE_JSON_STRING || !x->h.on_text)
            return;
        txt = (char *)mu_malloc(&c->alloc, v.n + 1);
        if (!txt)
            return;
        len = muse_json_str(&v, txt, v.n + 1);
        if (len > 0)
            MU_CB(c, x->h.on_text(x->user, mid, txt, (size_t)len));
        mu_free(&c->alloc, txt);
    } else if (strcmp(ev, "delta.message_done") == 0) {
        get_str(plp, "status", st, sizeof st);
        if (x->h.on_message_done)
            MU_CB(c, x->h.on_message_done(x->user, mid, rid[0] ? rid : NULL,
                                          st[0] ? st : "completed"));
    }
}

static void sub_record(void *user, long id, const char *json, size_t n,
                       int is_ack)
{
    mu_stream *s = (mu_stream *)user;
    sub_ctx *x = (sub_ctx *)s->aux;
    muse_json_val root, inner;
    (void)id;

    if (is_ack) {
        if (is_ack == 1 && muse_json_parse(json, n, &root) == 0 &&
            unwrap(&root, &inner))
            return; /* rejected: reported from sub_done */
        x->subscribed = 1;
        if (x->h.on_subscribed)
            MU_CB(s->c, x->h.on_subscribed(x->user, MUSE_OK));
        if (is_ack == 1 || s->done)
            return;
    }
    chat_event(s->c, x, json, n);
}

static void sub_done(void *user, long id, int err)
{
    mu_stream *s = (mu_stream *)user;
    sub_ctx *x = (sub_ctx *)s->aux;
    if (s->c->chat_sub == id)
        s->c->chat_sub = 0;
    if (!x->subscribed) {
        if (x->h.on_subscribed)
            MU_CB(s->c, x->h.on_subscribed(x->user,
                                           err == MUSE_OK ? MUSE_EPROTO : err));
        return;
    }
    if (x->h.on_end)
        MU_CB(s->c, x->h.on_end(x->user, err));
}

static int session_ok(const char *s)
{
    return !s || (s[0] && strlen(s) < 128);
}

long muse_chat_subscribe(muse_client *c, const muse_chat_cursor *after,
                         const char *session_id,
                         const muse_chat_handlers *h, void *user)
{
    muse_stream_handlers sh;
    muse_request_opts o;
    muse_chat_cursor cur;
    sub_ctx *x;
    mu_stream *s;
    mu_buf b;
    long id;

    if (!c || !h || !session_ok(session_id))
        return MUSE_EARG;
    if (c->chat_sub)
        return MUSE_ESTATE;
    if (after) {
        cur = *after;
    } else {
        cur.stream_seq = 0;
        cur.chat_event_seq = 0;
    }
    x = (sub_ctx *)mu_malloc(&c->alloc, sizeof *x);
    if (!x)
        return MUSE_ENOMEM;
    memset(x, 0, sizeof *x);
    x->h = *h;
    x->user = user;
    if (session_id) {
        x->has_session = 1;
        strcpy(x->session, session_id);
    }
    mu_buf_init(&b, &c->alloc);
    mu_buf_puts(&b, "{\"after_stream_seq\":");
    mu_buf_put_ulong(&b, cur.stream_seq);
    mu_buf_puts(&b, ",\"after_chat_event_seq\":");
    mu_buf_put_ulong(&b, cur.chat_event_seq);
    mu_buf_putc(&b, ',');
    put_caps(&b);
    if (session_id) {
        mu_buf_puts(&b, ",\"session_id\":");
        mu_buf_put_json_str(&b, session_id);
    }
    mu_buf_putc(&b, '}');
    if (b.err) {
        mu_buf_free(&b);
        mu_free(&c->alloc, x);
        return MUSE_ENOMEM;
    }
    memset(&sh, 0, sizeof sh);
    memset(&o, 0, sizeof o);
    sh.on_record = sub_record;
    sh.on_done = sub_done;
    o.mode = MUSE_MODE_NDJSON;
    o.timeout_ms = 30000L; /* reference: chat.subscribe requestTimeoutMs */
    id = mu_start(c, "POST", "/chat/subscribe", b.p, b.len, &o, &sh, NULL, &s);
    mu_buf_free(&b);
    if (id < 0) {
        mu_free(&c->alloc, x);
        return id;
    }
    s->user = s;
    s->aux = x;
    c->chat_sub = id;
    c->cursor = cur;
    return id;
}

void muse_chat_cursor_get(const muse_client *c, muse_chat_cursor *out)
{
    *out = c->cursor;
}

/* ---- chat.stream (send) -------------------------------------------------------- */

typedef struct {
    muse_chat_ack_fn fn;
    void *user;
    int acked;
} send_ctx;

static void ack_from(muse_client *c, send_ctx *x, int err, const char *json,
                     size_t n)
{
    muse_json_val root, inner, v;
    char mid[128], rid[128], sid[128], detail[256];

    if (x->acked)
        return;
    x->acked = 1;
    mid[0] = rid[0] = sid[0] = detail[0] = '\0';
    if (json && n && muse_json_parse(json, n, &root) == 0) {
        if (unwrap(&root, &inner)) {
            if (err == MUSE_OK)
                err = MUSE_EREMOTE;
            if (muse_json_get_in(&root, "error.code", &v) == 0 ||
                muse_json_get_in(&root, "error.message", &v) == 0 ||
                muse_json_get_in(&root, "error", &v) == 0 ||
                muse_json_get_in(&root, "message", &v) == 0) {
                if (v.type != MUSE_JSON_STRING ||
                    muse_json_str(&v, detail, sizeof detail) < 0)
                    detail[0] = '\0';
            }
        } else if (err == MUSE_OK && inner.type == MUSE_JSON_OBJECT) {
            get_str(&inner, "message_id", mid, sizeof mid);
            get_str(&inner, "reply_to_message_id", rid, sizeof rid);
            get_str(&inner, "session_id", sid, sizeof sid);
        }
    }
    if (!x->fn)
        return;
    if (err != MUSE_OK) {
        MU_CB(c, x->fn(x->user, err, NULL, NULL, detail[0] ? detail : NULL));
        return;
    }
    /* reference: accepted user message id is reply_to_message_id ??
     * message_id */
    MU_CB(c, x->fn(x->user, MUSE_OK, rid[0] ? rid : mid[0] ? mid : NULL,
                   sid[0] ? sid : NULL, NULL));
}

static void send_record(void *user, long id, const char *json, size_t n,
                        int is_ack)
{
    mu_stream *s = (mu_stream *)user;
    (void)id;
    if (is_ack)
        ack_from(s->c, (send_ctx *)s->aux, MUSE_OK, json, n);
}

static void send_done(void *user, long id, int err)
{
    mu_stream *s = (mu_stream *)user;
    send_ctx *x = (send_ctx *)s->aux;
    (void)id;
    if (!x->acked)
        ack_from(s->c, x, err == MUSE_OK ? MUSE_EPROTO : err,
                 (const char *)s->body.p, s->body.len);
}

long muse_chat_send(muse_client *c, const char *text,
                    const muse_chat_send_opts *opts, muse_chat_ack_fn ack,
                    void *user)
{
    muse_stream_handlers sh;
    muse_request_opts o;
    send_ctx *x;
    mu_stream *s;
    mu_buf b;
    const char *node;
    long id;

    if (!c || !text || !text[0] ||
        (opts && !session_ok(opts->session_id)))
        return MUSE_EARG;
    node = opts && opts->node_id && opts->node_id[0] ? opts->node_id : NULL;
    if (!node) {
        if (!c->node_id[0]) {
            mu_u8 r[16];
            mu_buf u;
            if (mu_random(c, r, 16) != 0)
                return MUSE_ERANDOM;
            mu_buf_init(&u, NULL);
            mu_buf_put_uuid(&u, r);
            if (u.err || u.len >= sizeof c->node_id) {
                mu_buf_free(&u);
                return MUSE_ENOMEM;
            }
            memcpy(c->node_id, u.p, u.len);
            c->node_id[u.len] = '\0';
            mu_buf_free(&u);
        }
        node = c->node_id;
    }
    x = (send_ctx *)mu_malloc(&c->alloc, sizeof *x);
    if (!x)
        return MUSE_ENOMEM;
    x->fn = ack;
    x->user = user;
    x->acked = 0;

    mu_buf_init(&b, &c->alloc);
    mu_buf_puts(&b, "{\"items\":[{\"type\":\"text\",\"text\":");
    mu_buf_put_json_str(&b, text);
    mu_buf_puts(&b, "}],\"node_id\":");
    mu_buf_put_json_str(&b, node);
    mu_buf_putc(&b, ',');
    put_caps(&b);
    if (opts && opts->session_id) {
        mu_buf_puts(&b, ",\"session_id\":");
        mu_buf_put_json_str(&b, opts->session_id);
    }
    if (opts && opts->timezone && opts->timezone[0]) {
        mu_buf_puts(&b, ",\"timezone\":");
        mu_buf_put_json_str(&b, opts->timezone);
    }
    if (opts && opts->dictation_used)
        mu_buf_puts(&b, ",\"metadata\":{\"thread_is_dictation_used\":true}");
    if (opts && opts->output_modality && opts->output_modality[0]) {
        mu_buf_puts(&b, ",\"output_modality\":");
        mu_buf_put_json_str(&b, opts->output_modality);
    }
    mu_buf_putc(&b, '}');
    if (b.err) {
        mu_buf_wipe_free(&b);
        mu_free(&c->alloc, x);
        return MUSE_ENOMEM;
    }
    memset(&sh, 0, sizeof sh);
    memset(&o, 0, sizeof o);
    sh.on_record = send_record;
    sh.on_done = send_done;
    o.mode = MUSE_MODE_NDJSON;
    id = mu_start(c, "POST", "/chat/stream", b.p, b.len, &o, &sh, NULL, &s);
    mu_buf_wipe_free(&b);
    if (id < 0) {
        mu_free(&c->alloc, x);
        return id;
    }
    s->user = s;
    s->aux = x;
    return id;
}

/* ---- chat.history / chat.cancel ---------------------------------------------- */

long muse_chat_history(muse_client *c, unsigned limit, unsigned long before_seq,
                       const char *session_id, muse_body_fn fn, void *user)
{
    mu_buf p;
    long id;

    if (!c || !session_ok(session_id))
        return MUSE_EARG;
    mu_buf_init(&p, &c->alloc);
    mu_buf_puts(&p, "/chat/history?limit=");
    mu_buf_put_ulong(&p, limit ? limit : 40);
    mu_buf_puts(&p, "&transcript_mode=messages");
    if (before_seq) {
        mu_buf_puts(&p, "&before_seq=");
        mu_buf_put_ulong(&p, before_seq);
    }
    if (session_id) {
        mu_buf_puts(&p, "&session_id=");
        mu_buf_put_urlenc(&p, session_id);
    }
    /* the reference transport always caps history responses at 4 MiB */
    mu_buf_puts(&p, "&max_bytes=4194304");
    mu_buf_putc(&p, 0);
    if (p.err) {
        mu_buf_free(&p);
        return MUSE_ENOMEM;
    }
    id = start_json(c, "GET", (const char *)p.p, NULL, fn, user);
    mu_buf_free(&p);
    return id;
}

long muse_chat_cancel(muse_client *c, const char *session_id, muse_body_fn fn,
                      void *user)
{
    mu_buf b;
    long id;

    if (!c || !session_ok(session_id))
        return MUSE_EARG;
    mu_buf_init(&b, &c->alloc);
    mu_buf_putc(&b, '{');
    if (session_id) {
        mu_buf_puts(&b, "\"session_id\":");
        mu_buf_put_json_str(&b, session_id);
    }
    mu_buf_putc(&b, '}');
    mu_buf_putc(&b, 0);
    if (b.err) {
        mu_buf_free(&b);
        return MUSE_ENOMEM;
    }
    id = start_json(c, "POST", "/chat/cancel", (const char *)b.p, fn, user);
    mu_buf_free(&b);
    return id;
}
