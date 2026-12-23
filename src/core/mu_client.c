/* Muse client: WebSocket + Noise connection, stream table, timers. C89.
 *
 * Receive path:
 *   transport bytes -> WebSocket frames (STREAM transports only) -> one
 *   Noise message -> handshake (msg2) or transport decrypt -> NTF
 *   reassembly -> ServiceResponse -> ServiceFrame -> stream dispatch.
 * Send path is the reverse; see send_service().
 */
#include <string.h>
#include "mu_client.h"
#include "muse/muse_json.h"

#define DEFAULT_GATEWAY "wss://hatch.metaaivm.com/v1/noise"
#define DEFAULT_APP_ID  "endo-macos"
#define DEFAULT_LANG    "en-US"

#define INLINE_BODY_MAX (4UL * 1024 * 1024) /* larger bodies go as chunks */
#define BODY_PIECE      (256UL * 1024)

/* ---- small helpers ----------------------------------------------------- */

const char *muse_strerror(int err)
{
    switch (err) {
    case MUSE_OK:           return "ok";
    case MUSE_ENOMEM:       return "out of memory";
    case MUSE_EARG:         return "invalid argument";
    case MUSE_ESTATE:       return "invalid state";
    case MUSE_EIO:          return "transport error";
    case MUSE_EPROTO:       return "protocol error";
    case MUSE_ECRYPTO:      return "handshake or decryption failure";
    case MUSE_EAUTH:        return "gateway rejected credentials";
    case MUSE_ETIMEOUT:     return "timeout";
    case MUSE_ECLOSED:      return "connection closed";
    case MUSE_EUNSUPPORTED: return "unsupported";
    case MUSE_ETOOBIG:      return "size limit exceeded";
    case MUSE_EREMOTE:      return "server error";
    case MUSE_ERANDOM:      return "random source failed";
    case MUSE_ETRUST:       return "VM attestation rejected";
    case MUSE_ECANCELLED:   return "cancelled";
    default:                return "unknown error";
    }
}

void mu_log(muse_client *c, int level, const char *msg)
{
    if (c->cfg.platform.log)
        c->cfg.platform.log(c->cfg.platform.user, level, msg);
}

void mu_log_num(muse_client *c, int level, const char *msg, long num)
{
    char tmp[160], d[24];
    size_t n = strlen(msg), i = 0;
    unsigned long u;

    if (!c->cfg.platform.log)
        return;
    if (n > sizeof tmp - 28)
        n = sizeof tmp - 28;
    memcpy(tmp, msg, n);
    tmp[n++] = ' ';
    if (num < 0) {
        tmp[n++] = '-';
        u = 0UL - (unsigned long)num;
    } else {
        u = (unsigned long)num;
    }
    do {
        d[i++] = (char)('0' + (int)(u % 10));
        u /= 10;
    } while (u);
    while (i)
        tmp[n++] = d[--i];
    tmp[n] = '\0';
    c->cfg.platform.log(c->cfg.platform.user, level, tmp);
}

int mu_random(muse_client *c, mu_u8 *buf, size_t n)
{
    return c->cfg.platform.random(c->cfg.platform.user, buf, n) == 0 ? 0 : -1;
}

static int rnd_cb(void *ctx, mu_u8 *buf, size_t n)
{
    return mu_random((muse_client *)ctx, buf, n);
}

void mu_buf_put_json_str(mu_buf *b, const char *s)
{
    size_t n = strlen(s), need = muse_json_escape(s, n, NULL, 0);
    if (mu_buf_reserve(b, need + 1) != 0)
        return;
    muse_json_escape(s, n, (char *)b->p + b->len, need + 1);
    b->len += need;
}

int mu_json_eq(const muse_json_val *v, const char *s)
{
    char tmp[64];
    long n;
    if (v->type != MUSE_JSON_STRING)
        return 0;
    n = muse_json_str(v, tmp, sizeof tmp);
    return n >= 0 && (size_t)n < sizeof tmp && strcmp(tmp, s) == 0;
}

static int have_clock(const muse_client *c)
{
    return c->cfg.platform.now_ms != NULL;
}

static unsigned long now_ms(muse_client *c)
{
    return have_clock(c) ? c->cfg.platform.now_ms(c->cfg.platform.user) & MU_M32
                         : 0;
}

/* Milliseconds since t (clock wraps at 2^32). */
static long since(muse_client *c, unsigned long t)
{
    return (long)(((now_ms(c) - t) & MU_M32) & 0x7fffffffUL);
}

static void set_state(muse_client *c, int st, int err)
{
    if (c->state == st)
        return;
    c->state = st;
    if (c->state_fn)
        MU_CB(c, c->state_fn(c->state_user, st, err));
}

/* ---- lifecycle ----------------------------------------------------------- */

void muse_config_init(muse_config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
}

static int dup_opt(muse_client *c, char **dst, const char *src, const char *def)
{
    const char *s = src ? src : def;
    *dst = NULL;
    if (!s)
        return 0;
    *dst = mu_strdup(&c->alloc, s);
    return *dst ? 0 : -1;
}

int muse_client_new(const muse_config *cfg, muse_client **out)
{
    muse_client *c;
    mu_alloc a;

    if (!out)
        return MUSE_EARG;
    *out = NULL;
    if (!cfg || !cfg->platform.random || !cfg->get_credentials ||
        !cfg->transport.connect || !cfg->transport.send ||
        (cfg->transport.kind != MUSE_TRANSPORT_STREAM &&
         cfg->transport.kind != MUSE_TRANSPORT_WEBSOCKET) ||
        (!cfg->platform.alloc) != (!cfg->platform.free))
        return MUSE_EARG;
    a.user = cfg->platform.user;
    a.alloc = cfg->platform.alloc;
    a.free = cfg->platform.free;
    c = (muse_client *)mu_malloc(&a, sizeof *c);
    if (!c)
        return MUSE_ENOMEM;
    memset(c, 0, sizeof *c);
    c->cfg = *cfg;
    c->alloc = a;
    c->vm_kind = MUSE_VM_UNKNOWN;
    c->state = MUSE_STATE_IDLE;
    mu_buf_init(&c->in, &c->alloc);
    mu_buf_init(&c->frag, &c->alloc);
    mu_buf_init(&c->wbuf, &c->alloc);
    mu_buf_init(&c->pt, &c->alloc);
    mu_buf_init(&c->nbuf, &c->alloc);
    mu_reasm_init(&c->reasm, &c->alloc, 1);
    if (dup_opt(c, &c->s_gateway, cfg->gateway_url, DEFAULT_GATEWAY) ||
        dup_opt(c, &c->s_app_id, cfg->app_id, DEFAULT_APP_ID) ||
        dup_opt(c, &c->s_app_version, cfg->app_version, NULL) ||
        dup_opt(c, &c->s_ua, cfg->user_agent,
                "muse-client/" MUSE_VERSION_STRING) ||
        dup_opt(c, &c->s_origin, cfg->origin, NULL) ||
        dup_opt(c, &c->s_lang, cfg->accept_language, DEFAULT_LANG))
        goto nomem;
    c->cfg.gateway_url = c->s_gateway;
    c->cfg.app_id = c->s_app_id;
    c->cfg.app_version = c->s_app_version;
    c->cfg.user_agent = c->s_ua;
    c->cfg.origin = c->s_origin;
    c->cfg.accept_language = c->s_lang;
    if (!c->cfg.max_message) c->cfg.max_message = 16UL * 1024 * 1024;
    if (!c->cfg.max_body) c->cfg.max_body = 8UL * 1024 * 1024;
    if (!c->cfg.max_record) c->cfg.max_record = 4UL * 1024 * 1024;
    if (!c->cfg.handshake_timeout_ms) c->cfg.handshake_timeout_ms = 10000L;
    if (!c->cfg.heartbeat_ms) c->cfg.heartbeat_ms = 10000L;
    if (!c->cfg.request_timeout_ms) c->cfg.request_timeout_ms = 60000L;
    if (mu_url_parse(c->s_gateway, &c->url) != 0) {
        muse_client_free(c);
        return MUSE_EARG;
    }
    c->rx = (mu_u8 *)mu_malloc(&a, MU_SCRATCH);
    c->cbuf = (mu_u8 *)mu_malloc(&a, MU_SCRATCH + MU_NOISE_TAG);
    if (!c->rx || !c->cbuf)
        goto nomem;
    *out = c;
    return MUSE_OK;
nomem:
    muse_client_free(c);
    return MUSE_ENOMEM;
}

static void free_stream(muse_client *c, mu_stream *s)
{
    mu_buf_wipe_free(&s->body);
    mu_buf_wipe_free(&s->line);
    if (s->aux)
        mu_free(&c->alloc, s->aux);
    mu_free(&c->alloc, s);
}

void mu_reap(muse_client *c)
{
    mu_stream **pp = &c->streams;
    if (c->in_cb || c->depth)
        return;
    while (*pp) {
        mu_stream *s = *pp;
        if (s->done) {
            *pp = s->next;
            free_stream(c, s);
        } else {
            pp = &s->next;
        }
    }
}

void muse_client_free(muse_client *c)
{
    mu_alloc a;
    if (!c)
        return;
    muse_disconnect(c);
    c->in_cb = 0;
    c->depth = 0;
    { mu_stream *s; for (s = c->streams; s; s = s->next) s->done = 1; }
    mu_reap(c);
    mu_free(&c->alloc, c->s_gateway);
    mu_free(&c->alloc, c->s_app_id);
    mu_free(&c->alloc, c->s_app_version);
    mu_free(&c->alloc, c->s_ua);
    mu_free(&c->alloc, c->s_origin);
    mu_free(&c->alloc, c->s_lang);
    if (c->rx) {
        mu_wipe(c->rx, MU_SCRATCH);
        mu_free(&c->alloc, c->rx);
    }
    if (c->cbuf) {
        mu_wipe(c->cbuf, MU_SCRATCH + MU_NOISE_TAG);
        mu_free(&c->alloc, c->cbuf);
    }
    mu_buf_wipe_free(&c->in);
    mu_buf_wipe_free(&c->frag);
    mu_buf_wipe_free(&c->wbuf);
    mu_buf_wipe_free(&c->pt);
    mu_buf_wipe_free(&c->nbuf);
    mu_reasm_free(&c->reasm);
    a = c->alloc;
    mu_wipe(c, sizeof *c);
    mu_free(&a, c);
}

void muse_set_state_callback(muse_client *c, muse_state_fn fn, void *user)
{
    c->state_fn = fn;
    c->state_user = user;
}

int muse_state(const muse_client *c) { return c->state; }
int muse_last_error(const muse_client *c) { return c->last_err; }
int muse_vm_kind(const muse_client *c) { return c->vm_kind; }
int muse_close_code(const muse_client *c) { return c->close_code; }
int muse_upgrade_status(const muse_client *c) { return c->upgrade_status; }

/* ---- streams --------------------------------------------------------------- */

static mu_stream *find_stream(muse_client *c, long id)
{
    mu_stream *s;
    for (s = c->streams; s; s = s->next)
        if (s->id == id && !s->done)
            return s;
    return NULL;
}

mu_stream *mu_find_stream(muse_client *c, long id)
{
    return find_stream(c, id);
}

void mu_stream_deadline(muse_client *c, mu_stream *s, long ms)
{
    if (!have_clock(c) || ms <= 0)
        return;
    s->has_deadline = 1;
    s->timeout_ms = ms;
    s->t0 = now_ms(c);
}

int mu_stream_wake(muse_client *c, mu_stream *s, long ms,
                   void (*fn)(mu_stream *s))
{
    if (!have_clock(c))
        return -1;
    s->wake = fn;
    s->wake_ms = ms;
    s->wake_t0 = now_ms(c);
    return 0;
}

/* Finish a stream: deliver the buffered error body, then on_done. */
static void finish(muse_client *c, mu_stream *s, int err)
{
    if (s->done)
        return;
    s->done = 1;
    if (s->err_body && s->h.on_body)
        MU_CB(c, s->h.on_body(s->user, s->id, s->body.p ? s->body.p
                              : (const mu_u8 *)"", s->body.len));
    if (s->h.on_done)
        MU_CB(c, s->h.on_done(s->user, s->id, err));
}

/* ---- WebSocket / transport output ------------------------------------------ */

static int raw_send(muse_client *c, const mu_u8 *p, size_t n)
{
    long r = c->cfg.transport.send(c->cfg.transport.user, p, n);
    return r == (long)n ? 0 : -1;
}

/* Send one WebSocket message (binary or control). */
static int ws_send(muse_client *c, int opcode, const mu_u8 *p, size_t n)
{
    mu_u8 mask[4];
    int rc;

    if (!c->transport_open)
        return MUSE_ECLOSED;
    if (c->cfg.transport.kind == MUSE_TRANSPORT_WEBSOCKET) {
        if (opcode != MU_WS_BINARY)
            return MUSE_OK; /* the embedder owns control frames */
        if (raw_send(c, p, n) != 0)
            goto io;
        return MUSE_OK;
    }
    if (mu_random(c, mask, 4) != 0) {
        mu_conn_fail(c, MUSE_ERANDOM, 0);
        return MUSE_ERANDOM;
    }
    mu_buf_reset(&c->wbuf);
    mu_ws_put_frame(&c->wbuf, opcode, 1, p, n, mask);
    if (c->wbuf.err) {
        mu_buf_free(&c->wbuf);
        return MUSE_ENOMEM;
    }
    rc = raw_send(c, c->wbuf.p, c->wbuf.len);
    mu_wipe(c->wbuf.p, c->wbuf.len);
    c->wbuf.len = 0;
    if (rc != 0)
        goto io;
    return MUSE_OK;
io:
    if (!c->closing)
        mu_conn_fail(c, MUSE_EIO, 0);
    return MUSE_EIO;
}

static void send_close(muse_client *c, int code, const char *reason)
{
    mu_u8 b[2 + 123];
    size_t n = strlen(reason);
    if (!c->ws_up || c->close_sent || !c->transport_open ||
        c->cfg.transport.kind != MUSE_TRANSPORT_STREAM)
        return;
    if (n > 123)
        n = 123;
    b[0] = (mu_u8)((code >> 8) & 0xff);
    b[1] = (mu_u8)(code & 0xff);
    memcpy(b + 2, reason, n);
    c->close_sent = 1;
    (void)ws_send(c, MU_WS_CLOSE, b, 2 + n);
}

/* Chunk, encrypt and send the ServiceRequest held in c->pt. */
static int send_service(muse_client *c)
{
    size_t n = c->pt.len, off = 0, take;
    unsigned long total, i;
    mu_u8 id[8];
    mu_u64 cid;
    long el;
    int rc;

    if (c->pt.err) {
        mu_buf_wipe_free(&c->pt);
        return MUSE_ENOMEM;
    }
    total = n == 0 ? 1 : (unsigned long)((n + MU_NTF_MAX_CHUNK - 1) / MU_NTF_MAX_CHUNK);
    if (total > MU_NTF_MAX_CHUNKS)
        return MUSE_ETOOBIG;
    if (mu_random(c, id, 8) != 0) {
        mu_conn_fail(c, MUSE_ERANDOM, 0);
        return MUSE_ERANDOM;
    }
    cid.lo = MU_LOAD32_BE(id);
    cid.hi = MU_LOAD32_BE(id + 4);
    for (i = 0; i < total; i++) {
        take = n - off > MU_NTF_MAX_CHUNK ? MU_NTF_MAX_CHUNK : n - off;
        mu_buf_reset(&c->nbuf);
        mu_ntf_encode(&c->nbuf, cid, i, total, c->pt.p + off, take);
        off += take;
        if (c->nbuf.err) {
            mu_buf_wipe_free(&c->nbuf);
            return MUSE_ENOMEM;
        }
        if (c->nbuf.len + MU_NOISE_TAG > MU_WS_MAX)
            return MUSE_EPROTO; /* cannot happen with MU_NTF_MAX_CHUNK */
        el = mu_cipher_encrypt(&c->tx, NULL, 0, c->nbuf.p, c->nbuf.len,
                               c->cbuf);
        mu_wipe(c->nbuf.p, c->nbuf.len);
        if (el < 0) {
            send_close(c, MU_CLOSE_ENCRYPT, "encrypt error");
            mu_conn_fail(c, MUSE_ECRYPTO, 0);
            return MUSE_ECRYPTO;
        }
        rc = ws_send(c, MU_WS_BINARY, c->cbuf, (size_t)el);
        if (rc != MUSE_OK)
            return rc;
    }
    return MUSE_OK;
}

static mu_u64 sid64(long id)
{
    mu_u64 v;
    v.lo = (mu_u32)id & MU_M32;
    v.hi = 0;
    return v;
}

static void send_reset(muse_client *c, mu_stream *s, unsigned long code,
                       const char *reason)
{
    if (c->state != MUSE_STATE_READY)
        return;
    mu_buf_reset(&c->pt);
    mu_sf_encode_reset(&c->pt, s->service, sid64(s->id), code, reason);
    (void)send_service(c);
    mu_wipe(c->pt.p, c->pt.len);
    c->pt.len = 0;
}

void mu_stream_abort(muse_client *c, mu_stream *s, int err)
{
    if (s->done)
        return;
    if (!s->remote_done)
        send_reset(c, s, MU_RESET_CANCELLED,
                   err == MUSE_ETIMEOUT ? "client timeout" : "client cancel");
    s->err_body = 0;
    finish(c, s, err);
}

/* ---- connection teardown -------------------------------------------------- */

static void wipe_session(muse_client *c)
{
    mu_wipe(&c->hs, sizeof c->hs);
    mu_cipher_wipe(&c->tx);
    mu_cipher_wipe(&c->rxc);
    mu_wipe(c->cnonce, sizeof c->cnonce);
    mu_wipe(c->h1, sizeof c->h1);
    if (c->notary) {
        mu_wipe(c->notary, strlen(c->notary));
        mu_free(&c->alloc, c->notary);
        c->notary = NULL;
    }
    mu_reasm_free(&c->reasm);
    mu_reasm_init(&c->reasm, &c->alloc, c->cfg.max_message);
    if (c->in.p)
        mu_wipe(c->in.p, c->in.cap);
    c->in.len = 0;
    if (c->frag.p)
        mu_wipe(c->frag.p, c->frag.cap);
    c->frag.len = 0;
    c->frag_active = 0;
}

static void teardown(muse_client *c, int err, int close_code)
{
    mu_stream *s;
    if (c->closing)
        return;
    if ((c->state == MUSE_STATE_IDLE || c->state == MUSE_STATE_CLOSED) &&
        !c->transport_open)
        return;
    c->closing = 1;
    if (close_code)
        send_close(c, close_code, close_code == MU_CLOSE_NORMAL
                   ? "client disconnect" : "client error");
    if (c->transport_open) {
        c->transport_open = 0;
        if (c->cfg.transport.close)
            c->cfg.transport.close(c->cfg.transport.user);
    }
    c->ws_up = 0;
    c->gen++;
    wipe_session(c);
    c->ping_stream = 0;
    c->chat_sub = 0;
    if (err != MUSE_OK)
        c->last_err = err;
    c->closing = 0;
    set_state(c, MUSE_STATE_CLOSED, err);
    for (s = c->streams; s; s = s->next) {
        if (!s->done) {
            s->err_body = 0;
            finish(c, s, MUSE_ECLOSED);
        }
    }
    mu_reap(c);
}

void mu_conn_fail(muse_client *c, int err, int close_code)
{
    if (err != MUSE_OK && c->cfg.platform.log)
        mu_log_num(c, MUSE_LOG_WARN, "connection failed: error", err);
    teardown(c, err, close_code);
}

void muse_disconnect(muse_client *c)
{
    if (!c)
        return;
    teardown(c, MUSE_OK, MU_CLOSE_NORMAL);
}

/* ---- connect ------------------------------------------------------------- */

static int start_handshake(muse_client *c)
{
    mu_u8 payload[34];
    long n;

    if (mu_random(c, c->cnonce, 32) != 0)
        return MUSE_ERANDOM;
    payload[0] = 0x0a; /* field 1, bytes: client freshness nonce */
    payload[1] = 32;
    memcpy(payload + 2, c->cnonce, 32);
    mu_noise_init(&c->hs);
    n = mu_noise_write1(&c->hs, rnd_cb, c, payload, sizeof payload, c->cbuf,
                        MU_SCRATCH);
    mu_wipe(payload, sizeof payload);
    if (n < 0)
        return MUSE_ECRYPTO;
    mu_noise_hash(&c->hs, c->h1);
    set_state(c, MUSE_STATE_HANDSHAKE, MUSE_OK);
    return ws_send(c, MU_WS_BINARY, c->cbuf, (size_t)n);
}

static void put_param(mu_buf *q, const char *k, const char *v)
{
    if (q->len)
        mu_buf_putc(q, '&');
    mu_buf_puts(q, k);
    mu_buf_putc(q, '=');
    mu_buf_put_urlenc(q, v);
}

static int valid_str(const char *s, size_t max)
{
    size_t n;
    if (!s)
        return 0;
    n = strlen(s);
    return n > 0 && n <= max;
}

/* Build "k=v&..." exactly as the reference client's _pt() does. */
static void build_query(muse_client *c, mu_buf *q, const muse_credentials *cr,
                        const mu_u8 rid[16])
{
    mu_buf u;
    put_param(q, "vm_id", cr->vm_id);
    put_param(q, "auth_token", cr->gateway_token);
    if (cr->notary_token && cr->notary_token[0])
        put_param(q, "notary_token", cr->notary_token);
    put_param(q, "app_id", c->cfg.app_id);
    if (c->cfg.app_version && c->cfg.app_version[0])
        put_param(q, "app_version", c->cfg.app_version);
    mu_buf_init(&u, &c->alloc);
    mu_buf_put_uuid(&u, rid);
    mu_buf_putc(&u, 0);
    if (u.err)
        q->err = 1;
    else
        put_param(q, "request_id", (const char *)u.p);
    mu_buf_free(&u);
}

int muse_connect(muse_client *c)
{
    muse_credentials cr;
    mu_buf q, out;
    mu_u8 rnd[16];
    int rc = MUSE_OK;

    if (!c)
        return MUSE_EARG;
    if (c->in_cb || c->depth)
        return MUSE_ESTATE;
    if (c->state != MUSE_STATE_IDLE && c->state != MUSE_STATE_CLOSED)
        return MUSE_ESTATE;
    mu_reap(c);
    c->last_err = MUSE_OK;
    c->close_code = 0;
    c->upgrade_status = 0;
    c->vm_kind = MUSE_VM_UNKNOWN;
    c->close_sent = 0;
    c->ws_up = 0;
    c->ping_stream = 0;
    c->next_id = 0;
    c->chat_sub = 0;
    wipe_session(c);

    memset(&cr, 0, sizeof cr);
    if (c->cfg.get_credentials(c->cfg.credentials_user, &cr) != 0)
        return MUSE_EAUTH;
    mu_buf_init(&q, &c->alloc);
    mu_buf_init(&out, &c->alloc);
    if (!valid_str(cr.vm_id, 255) || !valid_str(cr.gateway_token, 1UL << 16)) {
        rc = MUSE_EAUTH;
        goto done;
    }
    if (mu_random(c, rnd, 16) != 0) {
        rc = MUSE_ERANDOM;
        goto done;
    }
    build_query(c, &q, &cr, rnd);
    /* The notary token is only needed again for confidential VMs (msg3),
     * which require the rv_key callback; otherwise do not keep it. */
    if (c->cfg.rv_key && cr.notary_token && cr.notary_token[0]) {
        c->notary = mu_strdup(&c->alloc, cr.notary_token);
        if (!c->notary)
            rc = MUSE_ENOMEM;
    }
    if (c->cfg.transport.kind == MUSE_TRANSPORT_STREAM) {
        mu_buf_puts(&out, c->url.path);
        mu_buf_putc(&out, '?');
        mu_buf_put(&out, q.p, q.len);
        mu_buf_putc(&out, 0);
        if (mu_random(c, rnd, 16) != 0) {
            rc = MUSE_ERANDOM;
            goto done;
        }
        mu_buf_reset(&q);
        mu_buf_put_base64(&q, rnd, 16);
        if (q.err || out.err || q.len >= sizeof c->ws_key) {
            rc = MUSE_ENOMEM;
            goto done;
        }
        memcpy(c->ws_key, q.p, q.len);
        c->ws_key[q.len] = '\0';
        /* reuse q for the upgrade request */
        mu_buf_reset(&q);
        mu_ws_build_upgrade(&q, &c->url, (const char *)out.p, c->ws_key,
                            c->cfg.user_agent, c->cfg.origin);
        if (q.err) {
            rc = MUSE_ENOMEM;
            goto done;
        }
    } else {
        mu_buf_puts(&out, c->url.tls ? "wss://" : "ws://");
        mu_buf_puts(&out, c->url.host);
        if (c->url.port != (c->url.tls ? 443u : 80u)) {
            mu_buf_putc(&out, ':');
            mu_buf_put_ulong(&out, c->url.port);
        }
        mu_buf_puts(&out, c->url.path);
        mu_buf_putc(&out, '?');
        mu_buf_put(&out, q.p, q.len);
        mu_buf_putc(&out, 0);
    }
    if (rc != MUSE_OK || q.err || out.err) {
        rc = rc != MUSE_OK ? rc : MUSE_ENOMEM;
        goto done;
    }

    set_state(c, MUSE_STATE_CONNECTING, MUSE_OK);
    c->t_connect = now_ms(c);
    if (c->cfg.transport.connect(c->cfg.transport.user, c->url.host,
                                 c->url.port, c->url.tls,
                                 c->cfg.transport.kind == MUSE_TRANSPORT_STREAM
                                     ? NULL : (const char *)out.p) != 0) {
        rc = MUSE_EIO;
        goto done;
    }
    c->transport_open = 1;
    if (c->cfg.transport.kind == MUSE_TRANSPORT_STREAM) {
        if (raw_send(c, q.p, q.len) != 0)
            rc = MUSE_EIO;
    } else {
        c->ws_up = 1;
        rc = start_handshake(c);
    }

done:
    mu_buf_wipe_free(&q);
    mu_buf_wipe_free(&out);
    mu_wipe(rnd, sizeof rnd);
    if (c->cfg.release_credentials)
        c->cfg.release_credentials(c->cfg.credentials_user, &cr);
    mu_wipe(&cr, sizeof cr);
    if (rc != MUSE_OK) {
        c->last_err = rc;
        if (c->state == MUSE_STATE_CONNECTING ||
            c->state == MUSE_STATE_HANDSHAKE || c->transport_open)
            teardown(c, rc, 0);
        else
            wipe_session(c);
    }
    return rc;
}

/* ---- handshake ----------------------------------------------------------- */

typedef struct {
    const mu_u8 *att, *nonce, *proof;
    size_t att_n, nonce_n, proof_n;
    long state;
} rv_challenge;

/* Mirror of the reference MRt(): 1 = confidential (RV challenge),
 * 0 = standard (payload is a raw attestation), -1 = malformed chip
 * binding (always fatal). */
static int parse_rv(const mu_u8 *p, size_t n, rv_challenge *o)
{
    mu_pb_reader r;
    mu_pb_field f;
    int rc, have_state = 0, chip = 0;

    memset(o, 0, sizeof *o);
    mu_pb_reader_init(&r, p, n);
    while ((rc = mu_pb_next(&r, &f)) == 1) {
        switch (f.field) {
        case 1:
            if (f.wire != MU_PB_LEN || o->att) goto bad;
            o->att = f.data ? f.data : p;
            o->att_n = f.len;
            break;
        case 2:
            if (f.wire != MU_PB_VARINT || have_state) goto bad;
            have_state = 1;
            o->state = f.v.hi ? -1 : (long)(f.v.lo & 0x7fffffffUL);
            break;
        case 3:
            if (f.wire != MU_PB_LEN || o->nonce) goto bad;
            o->nonce = f.data ? f.data : p;
            o->nonce_n = f.len;
            break;
        case 4:
            if (f.wire != MU_PB_LEN || o->proof) goto bad;
            o->proof = f.data ? f.data : p;
            o->proof_n = f.len;
            break;
        case 5:
            if (f.wire != MU_PB_LEN || chip)
                return -1;
            chip = 1;
            break;
        default:
            break;
        }
    }
    if (rc < 0)
        goto bad;
    if (!o->att || o->nonce_n != 32 || !have_state ||
        (o->state != 1 && o->state != 2))
        goto bad;
    if (o->state == 1 && o->proof)
        goto bad;
    if (o->state == 2 && o->proof_n != 32)
        goto bad;
    return 1;
bad:
    return chip ? -1 : 0;
}

static void proof_key(const mu_u8 rv[32], const char *label, mu_u8 out[32])
{
    static const char K[] = "hatch.noise-auth.key.v1";
    mu_hmac h;
    mu_hmac_init(&h, rv, 32);
    mu_hmac_update(&h, K, sizeof K - 1);
    mu_hmac_update(&h, label, strlen(label));
    mu_hmac_final(&h, out);
    mu_wipe(&h, sizeof h);
}

static void proof(const mu_u8 key[32], const char *label, const mu_u8 *a,
                  const mu_u8 *b, const mu_u8 *d, mu_u8 out[32])
{
    mu_hmac h;
    mu_hmac_init(&h, key, 32);
    mu_hmac_update(&h, label, strlen(label));
    mu_hmac_update(&h, a, 32);
    mu_hmac_update(&h, b, 32);
    mu_hmac_update(&h, d, 32);
    mu_hmac_final(&h, out);
    mu_wipe(&h, sizeof h);
}

/* Confidential VM msg3 payload {1: notary, 3: client_proof}. */
static int cvm_payload(muse_client *c, const rv_challenge *rv,
                       const mu_u8 h2[32], mu_buf *m3)
{
    mu_u8 key[32], k[32], vp[32], cp[32];
    const char *nt = c->notary, *ne;
    int rc = MUSE_OK;

    if (!c->cfg.rv_key)
        return MUSE_EUNSUPPORTED;
    /* Unprovisioned VMs expect the raw RV key; only safe with a pinned
     * chip verdict, which this library cannot produce. */
    if (rv->state != 2)
        return MUSE_EUNSUPPORTED;
    if (!nt)
        return MUSE_EAUTH;
    while (*nt == ' ' || *nt == '\t' || *nt == '\n' || *nt == '\r')
        nt++;
    ne = nt + strlen(nt);
    while (ne > nt && (ne[-1] == ' ' || ne[-1] == '\t' || ne[-1] == '\n' ||
                       ne[-1] == '\r'))
        ne--;
    if (ne == nt)
        return MUSE_EAUTH;
    if (c->cfg.rv_key(c->cfg.rv_key_user, key) != 0)
        return MUSE_EAUTH;
    proof_key(key, "vm-proof-key", k);
    proof(k, "hatch.noise-auth.vm-proof.v1", c->h1, c->cnonce, rv->nonce, vp);
    if (mu_ct_cmp(vp, rv->proof, 32) != 0) {
        rc = MUSE_ETRUST;
        goto out;
    }
    proof_key(key, "client-proof-key", k);
    proof(k, "hatch.noise-auth.client-proof.v1", h2, rv->nonce, c->cnonce, cp);
    mu_pb_put_tag(m3, 1, MU_PB_LEN);
    mu_pb_put_uvarint(m3, (unsigned long)(ne - nt));
    mu_buf_put(m3, nt, (size_t)(ne - nt));
    mu_pb_put_bytes_field(m3, 3, cp, 32);
    if (m3->err)
        rc = MUSE_ENOMEM;
out:
    mu_wipe(key, sizeof key);
    mu_wipe(k, sizeof k);
    mu_wipe(vp, sizeof vp);
    mu_wipe(cp, sizeof cp);
    return rc;
}

static void handle_msg2(muse_client *c, const mu_u8 *p, size_t n)
{
    rv_challenge rv;
    mu_u8 h2[32], dummy = 0;
    mu_buf m3;
    const mu_u8 *att;
    size_t att_n;
    long pl, n3;
    int kind, rc = MUSE_OK;

    pl = mu_noise_read2(&c->hs, p, n, c->cbuf, MU_SCRATCH);
    if (pl < 0) {
        mu_conn_fail(c, MUSE_ECRYPTO, MU_CLOSE_HANDSHAKE);
        return;
    }
    mu_noise_hash(&c->hs, h2);
    kind = parse_rv(c->cbuf, (size_t)pl, &rv);
    if (kind < 0) {
        mu_conn_fail(c, MUSE_ETRUST, MU_CLOSE_HANDSHAKE);
        return;
    }
    c->vm_kind = kind ? MUSE_VM_CONFIDENTIAL : MUSE_VM_STANDARD;
    mu_log(c, MUSE_LOG_INFO, kind ? "noise: confidential VM"
                                  : "noise: standard VM");
    att = kind ? rv.att : c->cbuf;
    att_n = kind ? rv.att_n : (size_t)pl;
    if (c->cfg.attest) {
        int r;
        MU_CB(c, r = c->cfg.attest(c->cfg.attest_user, c->vm_kind, att, att_n,
                                   c->hs.rs, h2, c->cnonce));
        if (r != 0)
            rc = MUSE_ETRUST;
    } else if (kind) {
        rc = MUSE_EUNSUPPORTED; /* never disclose key material unverified */
    }
    if (c->state != MUSE_STATE_HANDSHAKE)
        return; /* callback disconnected */
    mu_buf_init(&m3, &c->alloc);
    if (rc == MUSE_OK && kind)
        rc = cvm_payload(c, &rv, h2, &m3);
    if (rc != MUSE_OK) {
        mu_buf_wipe_free(&m3);
        mu_conn_fail(c, rc, MU_CLOSE_HANDSHAKE);
        return;
    }
    n3 = mu_noise_write3(&c->hs, rnd_cb, c, m3.p ? m3.p : &dummy, m3.len,
                         c->cbuf, MU_SCRATCH);
    mu_buf_wipe_free(&m3);
    mu_wipe(h2, sizeof h2);
    if (n3 < 0) {
        mu_conn_fail(c, MUSE_ECRYPTO, MU_CLOSE_HANDSHAKE);
        return;
    }
    if (ws_send(c, MU_WS_BINARY, c->cbuf, (size_t)n3) != MUSE_OK)
        return;
    mu_wipe(c->cbuf, (size_t)n3);
    mu_noise_split(&c->hs, &c->tx, &c->rxc);
    mu_wipe(c->cnonce, sizeof c->cnonce);
    mu_wipe(c->h1, sizeof c->h1);
    if (c->notary) {
        mu_wipe(c->notary, strlen(c->notary));
        mu_free(&c->alloc, c->notary);
        c->notary = NULL;
    }
    c->t_hb = now_ms(c);
    set_state(c, MUSE_STATE_READY, MUSE_OK);
}

/* ---- stream dispatch ------------------------------------------------------- */

static int ws_only(const char *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (p[i] != ' ' && p[i] != '\t' && p[i] != '\r' && p[i] != '\n' &&
            p[i] != '\f' && p[i] != '\v')
            return 0;
    return 1;
}

/* Is a parsed JSON object an error envelope (reference Oqt())? */
static int is_error_envelope(const muse_json_val *o)
{
    muse_json_val v;
    if (muse_json_get_in(o, "ok", &v) == 0 && v.type == MUSE_JSON_FALSE)
        return 1;
    if (muse_json_get_in(o, "status", &v) == 0 && mu_json_eq(&v, "err"))
        return 1;
    if (muse_json_get_in(o, "error", &v) == 0 && v.type != MUSE_JSON_NULL)
        return 1;
    return 0;
}

/* One NDJSON line, NUL-terminated at p[n]. Returns 0 to continue. */
static int ndjson_line(muse_client *c, mu_stream *s, char *p, size_t n)
{
    muse_json_val v, t;
    int valid, is_ack = 0;

    if (n && p[n - 1] == '\r')
        p[--n] = '\0';
    if (ws_only(p, n))
        return 0;
    valid = muse_json_parse(p, n, &v) == 0 && v.type == MUSE_JSON_OBJECT;
    if (!s->ack_seen) {
        if (!valid) {
            mu_log(c, MUSE_LOG_WARN, "invalid subscription ack");
            mu_stream_abort(c, s, MUSE_EPROTO);
            return -1;
        }
        s->ack_seen = 1;
        s->has_deadline = 0;
        is_ack = (muse_json_get_in(&v, "type", &t) == 0 &&
                  mu_json_eq(&t, "event") &&
                  muse_json_get_in(&v, "event", &t) == 0) ? 2 : 1;
    } else if (!valid) {
        mu_log(c, MUSE_LOG_WARN, "skipping non-JSON record line");
        return 0;
    }
    if (s->h.on_record)
        MU_CB(c, s->h.on_record(s->user, s->id, p, n, is_ack));
    if (s->done)
        return -1;
    if (is_ack == 1 && is_error_envelope(&v)) {
        mu_stream_abort(c, s, MUSE_EREMOTE);
        return -1;
    }
    return 0;
}

static int ndjson_feed(muse_client *c, mu_stream *s, const mu_u8 *d, size_t n,
                       int end)
{
    size_t i, start = 0;
    char *p;

    mu_buf_put(&s->line, d, n);
    if (mu_buf_reserve(&s->line, 1) != 0) {
        mu_stream_abort(c, s, MUSE_ENOMEM);
        return -1;
    }
    p = (char *)s->line.p;
    for (i = s->scan; i < s->line.len; i++) {
        if (p[i] != '\n')
            continue;
        p[i] = '\0';
        if (ndjson_line(c, s, p + start, i - start) != 0)
            return -1;
        start = i + 1;
    }
    mu_buf_consume(&s->line, start);
    s->scan = s->line.len;
    if (end && s->line.len) {
        p = (char *)s->line.p;
        p[s->line.len] = '\0';
        if (ndjson_line(c, s, p, s->line.len) != 0)
            return -1;
        s->line.len = 0;
        s->scan = 0;
    }
    if (s->line.len > c->cfg.max_record) {
        mu_stream_abort(c, s, MUSE_ETOOBIG);
        return -1;
    }
    return 0;
}

static void stream_body(muse_client *c, mu_stream *s, const mu_u8 *d, size_t n,
                        int end)
{
    if (have_clock(c))
        s->t0 = now_ms(c);
    if (end)
        s->remote_done = 1;
    if (s->err_body || s->mode == MUSE_MODE_BUFFER) {
        if (n > c->cfg.max_body - s->body.len || n > c->cfg.max_body) {
            s->err_body = 0;
            mu_stream_abort(c, s, MUSE_ETOOBIG);
            return;
        }
        mu_buf_put(&s->body, d, n);
        if (mu_buf_reserve(&s->body, 1) != 0) {
            s->err_body = 0;
            mu_stream_abort(c, s, MUSE_ENOMEM);
            return;
        }
        s->body.p[s->body.len] = 0; /* bodies are NUL-terminated */
        if (!end)
            return;
        if (s->err_body) {
            finish(c, s, MUSE_EREMOTE);
            return;
        }
        if (s->h.on_body)
            MU_CB(c, s->h.on_body(s->user, s->id, s->body.p, s->body.len));
        finish(c, s, MUSE_OK);
        return;
    }
    if (s->mode == MUSE_MODE_RAW) {
        if (n && s->h.on_body)
            MU_CB(c, s->h.on_body(s->user, s->id, d, n));
        if (end && !s->done)
            finish(c, s, MUSE_OK);
        return;
    }
    if (ndjson_feed(c, s, d, n, end) == 0 && end)
        finish(c, s, MUSE_OK);
}

static void stream_response(muse_client *c, mu_stream *s, const mu_sf *sf)
{
    muse_header hv[MU_SF_MAX_HEADERS];
    size_t ko[MU_SF_MAX_HEADERS], vo[MU_SF_MAX_HEADERS], i;
    mu_buf hb;

    if (s->got_response) {
        mu_stream_abort(c, s, MUSE_EPROTO);
        return;
    }
    s->got_response = 1;
    s->status = (int)sf->status;
    if (sf->status >= 300 || sf->status < 200)
        s->err_body = 1;
    else if (s->mode == MUSE_MODE_NDJSON)
        s->has_deadline = 0;
    if (s->h.on_response) {
        mu_buf_init(&hb, &c->alloc);
        for (i = 0; i < sf->n_headers; i++) {
            ko[i] = hb.len;
            mu_buf_put(&hb, sf->headers[i].k, sf->headers[i].kn);
            mu_buf_putc(&hb, 0);
            vo[i] = hb.len;
            mu_buf_put(&hb, sf->headers[i].v, sf->headers[i].vn);
            mu_buf_putc(&hb, 0);
        }
        if (hb.err) {
            mu_buf_free(&hb);
            mu_stream_abort(c, s, MUSE_ENOMEM);
            return;
        }
        for (i = 0; i < sf->n_headers; i++) {
            hv[i].key = (const char *)hb.p + ko[i];
            hv[i].value = (const char *)hb.p + vo[i];
        }
        MU_CB(c, s->h.on_response(s->user, s->id, s->status, hv,
                                  sf->n_headers));
        mu_buf_free(&hb);
        if (s->done)
            return;
    }
    stream_body(c, s, sf->body, sf->body_n, sf->end_body);
}

static void dispatch(muse_client *c, const mu_sf *sf)
{
    mu_stream *s;
    if (sf->kind == MU_SF_NONE || sf->stream_id.hi != 0 ||
        sf->stream_id.lo > 0x7fffffffUL)
        return;
    s = find_stream(c, (long)sf->stream_id.lo);
    if (!s)
        return; /* late frame for a finished/cancelled stream */
    switch (sf->kind) {
    case MU_SF_RESPONSE:
        stream_response(c, s, sf);
        break;
    case MU_SF_BODY:
        if (!s->got_response) {
            mu_stream_abort(c, s, MUSE_EPROTO);
            break;
        }
        stream_body(c, s, sf->body, sf->body_n, sf->end_body);
        break;
    case MU_SF_RESET:
        s->remote_done = 1;
        s->reset_code = sf->reset_code;
        if (sf->reason && sf->reason_n) {
            size_t k = sf->reason_n < sizeof s->reset_reason
                           ? sf->reason_n : sizeof s->reset_reason - 1;
            memcpy(s->reset_reason, sf->reason, k);
            s->reset_reason[k] = '\0';
        }
        mu_log_num(c, MUSE_LOG_INFO, "stream reset by server, code",
                   (long)sf->reset_code);
        s->err_body = s->err_body && s->body.len > 0;
        finish(c, s, MUSE_EREMOTE);
        break;
    default:
        break;
    }
}

static void handle_transport(muse_client *c, const mu_u8 *p, size_t n)
{
    mu_sf *sf;
    mu_u8 *msg;
    size_t mn;
    long el;
    int rc;

    el = mu_cipher_decrypt(&c->rxc, NULL, 0, p, n, c->cbuf);
    if (el < 0) {
        mu_conn_fail(c, MUSE_ECRYPTO, MU_CLOSE_DECRYPT);
        return;
    }
    rc = mu_reasm_feed(&c->reasm, c->cbuf, (size_t)el, &msg, &mn);
    mu_wipe(c->cbuf, (size_t)el);
    if (rc < 0) {
        mu_conn_fail(c, MUSE_EPROTO, MU_CLOSE_DECRYPT);
        return;
    }
    if (rc == 0)
        return;
    sf = (mu_sf *)mu_malloc(&c->alloc, sizeof *sf);
    if (!sf) {
        mu_wipe(msg, mn);
        mu_free(&c->alloc, msg);
        mu_conn_fail(c, MUSE_ENOMEM, MU_CLOSE_DECRYPT);
        return;
    }
    if (mu_sf_decode_response(msg, mn, sf) != 0)
        mu_conn_fail(c, MUSE_EPROTO, MU_CLOSE_DECRYPT);
    else
        dispatch(c, sf);
    mu_free(&c->alloc, sf);
    mu_wipe(msg, mn);
    mu_free(&c->alloc, msg);
}

/* One complete WebSocket binary message (= one Noise message). */
static void ws_message(muse_client *c, const mu_u8 *p, size_t n)
{
    if (n > MU_WS_MAX) {
        mu_conn_fail(c, MUSE_ETOOBIG, MU_CLOSE_DECRYPT);
        return;
    }
    if (c->state == MUSE_STATE_HANDSHAKE)
        handle_msg2(c, p, n);
    else if (c->state == MUSE_STATE_READY)
        handle_transport(c, p, n);
}

/* ---- WebSocket input (STREAM transports) ------------------------------------ */

static void stream_input(muse_client *c)
{
    unsigned long g = c->gen;
    size_t off = 0;
    mu_ws_frame f;
    int rc, st;

    while (c->gen == g && c->transport_open) {
        const mu_u8 *b = c->in.p + off;
        size_t avail = c->in.len - off;
        const mu_u8 *p;
        size_t n;

        if (!c->ws_up) {
            size_t hl = mu_ws_head_len(b, avail);
            if (!hl) {
                if (avail > MU_MAX_HEAD)
                    mu_conn_fail(c, MUSE_EPROTO, 0);
                break;
            }
            rc = mu_ws_check_upgrade((const char *)b, hl, c->ws_key, &st);
            c->upgrade_status = st;
            if (rc != 0) {
                mu_log_num(c, MUSE_LOG_WARN, "websocket upgrade failed, HTTP",
                           st);
                mu_conn_fail(c, (st == 401 || st == 403) ? MUSE_EAUTH
                                                         : MUSE_EPROTO, 0);
                return;
            }
            off += hl;
            c->ws_up = 1;
            mu_wipe(c->ws_key, sizeof c->ws_key);
            rc = start_handshake(c);
            if (rc != MUSE_OK) {
                if (c->gen == g)
                    mu_conn_fail(c, rc, MU_CLOSE_HANDSHAKE);
                return;
            }
            continue;
        }
        rc = mu_ws_parse(b, avail, MU_WS_MAX, &f);
        if (rc == 0)
            break;
        if (rc < 0) {
            send_close(c, 1002, "protocol error");
            mu_conn_fail(c, MUSE_EPROTO, 0);
            return;
        }
        p = b + f.header_len;
        n = f.payload_len;
        off += f.header_len + n;
        switch (f.opcode) {
        case MU_WS_PING:
            (void)ws_send(c, MU_WS_PONG, p, n);
            break;
        case MU_WS_PONG:
            break;
        case MU_WS_CLOSE: {
            int code = n >= 2 ? ((int)p[0] << 8) | p[1] : 1005;
            c->close_code = code;
            mu_log_num(c, MUSE_LOG_INFO, "websocket closed by server, code",
                       code);
            if (!c->close_sent)
                send_close(c, code == 1005 ? 1000 : code, "");
            mu_conn_fail(c, MUSE_ECLOSED, 0);
            return;
        }
        case MU_WS_TEXT:
        case MU_WS_BINARY:
            if (c->frag_active) {
                mu_conn_fail(c, MUSE_EPROTO, 0);
                return;
            }
            if (f.fin) {
                if (f.opcode == MU_WS_BINARY)
                    ws_message(c, p, n);
            } else {
                c->frag_active = 1;
                c->frag_op = f.opcode;
                c->frag.len = 0;
                mu_buf_put(&c->frag, p, n);
            }
            break;
        default: /* continuation */
            if (!c->frag_active || n > MU_WS_MAX - c->frag.len) {
                mu_conn_fail(c, MUSE_EPROTO, 0);
                return;
            }
            mu_buf_put(&c->frag, p, n);
            if (c->frag.err) {
                mu_conn_fail(c, MUSE_ENOMEM, 0);
                return;
            }
            if (f.fin) {
                c->frag_active = 0;
                if (c->frag_op == MU_WS_BINARY)
                    ws_message(c, c->frag.p, c->frag.len);
                if (c->gen == g) {
                    mu_wipe(c->frag.p, c->frag.len);
                    c->frag.len = 0;
                }
            }
            break;
        }
    }
    if (c->gen == g) {
        mu_buf_consume(&c->in, off);
    }
}

static void feed(muse_client *c, const mu_u8 *d, size_t n)
{
    if (c->cfg.transport.kind == MUSE_TRANSPORT_WEBSOCKET) {
        ws_message(c, d, n);
        return;
    }
    mu_buf_put(&c->in, d, n);
    if (c->in.err) {
        mu_conn_fail(c, MUSE_ENOMEM, 0);
        return;
    }
    stream_input(c);
}

int muse_feed(muse_client *c, const unsigned char *data, size_t n)
{
    if (!c || (n && !data))
        return MUSE_EARG;
    if (c->in_cb || c->depth)
        return MUSE_ESTATE;
    if (!c->transport_open)
        return MUSE_ESTATE;
    c->depth++;
    feed(c, data, n);
    c->depth--;
    mu_reap(c);
    if (c->state == MUSE_STATE_CLOSED)
        return c->last_err != MUSE_OK ? c->last_err : MUSE_ECLOSED;
    return MUSE_OK;
}

int muse_feed_eof(muse_client *c)
{
    if (!c)
        return MUSE_EARG;
    if (c->in_cb || c->depth)
        return MUSE_ESTATE;
    if (c->transport_open) {
        c->depth++;
        mu_conn_fail(c, MUSE_EIO, 0);
        c->depth--;
        mu_reap(c);
    }
    return c->last_err != MUSE_OK ? c->last_err : MUSE_ECLOSED;
}

/* ---- requests --------------------------------------------------------------- */

static int hdr_is(const char *k, const char *name)
{
    size_t n = strlen(name);
    return strlen(k) == n && mu_strncasecmp(k, name, n) == 0;
}

static int send_body(muse_client *c, mu_stream *s, const mu_u8 *d, size_t n,
                     int end)
{
    size_t off = 0;
    int rc;
    do {
        size_t take = n - off > BODY_PIECE ? BODY_PIECE : n - off;
        int last = off + take == n;
        mu_buf_reset(&c->pt);
        mu_sf_encode_body(&c->pt, s->service, sid64(s->id), d + off, take,
                          last && end);
        rc = send_service(c);
        if (c->pt.p)
            mu_wipe(c->pt.p, c->pt.len);
        c->pt.len = 0;
        if (rc != MUSE_OK)
            return rc;
        off += take;
    } while (off < n);
    return MUSE_OK;
}

long mu_start(muse_client *c, const char *verb, const char *path,
              const mu_u8 *body, size_t body_len, const muse_request_opts *o,
              const muse_stream_handlers *h, void *user, mu_stream **out)
{
    muse_request_opts def;
    mu_hdr_out hd[MU_SF_MAX_HEADERS];
    char rid[40];
    mu_u8 rnd[16];
    mu_stream *s;
    mu_buf u;
    const char *ct;
    size_t nh = 0, i;
    int has_rid = 0, has_app = 0, rc, inl;
    long tmo;

    if (out)
        *out = NULL;
    if (!o) {
        memset(&def, 0, sizeof def);
        o = &def;
    }
    if (!c || !verb || !verb[0] || !path || path[0] != '/' ||
        (body_len && !body) || o->mode < MUSE_MODE_RAW ||
        o->mode > MUSE_MODE_NDJSON || o->service < 0 ||
        o->n_headers > MU_SF_MAX_HEADERS - 4 || (o->n_headers && !o->headers))
        return MUSE_EARG;
    if (c->state != MUSE_STATE_READY)
        return MUSE_ESTATE;
    if (c->next_id >= 0x7fffffffL)
        return MUSE_ESTATE; /* reconnect to reset stream ids */
    for (i = 0; i < o->n_headers; i++) {
        if (!o->headers[i].key || !o->headers[i].value)
            return MUSE_EARG;
        if (hdr_is(o->headers[i].key, "x-request-id"))
            has_rid = 1;
        if (hdr_is(o->headers[i].key, "x-app-id"))
            has_app = 1;
    }
    s = (mu_stream *)mu_malloc(&c->alloc, sizeof *s);
    if (!s)
        return MUSE_ENOMEM;
    memset(s, 0, sizeof *s);
    s->c = c;
    s->id = ++c->next_id;
    s->service = o->service;
    s->mode = o->mode;
    s->open_body = o->open_body;
    if (h)
        s->h = *h;
    s->user = user;
    mu_buf_init(&s->body, &c->alloc);
    mu_buf_init(&s->line, &c->alloc);
    tmo = o->timeout_ms ? o->timeout_ms : c->cfg.request_timeout_ms;
    if (tmo > 0 && have_clock(c)) {
        s->has_deadline = 1;
        s->timeout_ms = tmo;
        s->t0 = now_ms(c);
    }

    ct = o->content_type;
    if (!ct)
        ct = strcmp(verb, "GET") == 0 ? NULL : "application/json";
    else if (!ct[0])
        ct = NULL;
    if (ct) {
        hd[nh].k = "Content-Type";
        hd[nh++].v = ct;
    }
    if (!has_rid) {
        if (mu_random(c, rnd, 16) != 0) {
            free_stream(c, s);
            c->next_id--;
            return MUSE_ERANDOM;
        }
        mu_buf_init(&u, NULL);
        mu_buf_put_uuid(&u, rnd);
        if (u.err || u.len >= sizeof rid) {
            mu_buf_free(&u);
            free_stream(c, s);
            c->next_id--;
            return MUSE_ENOMEM;
        }
        memcpy(rid, u.p, u.len);
        rid[u.len] = '\0';
        mu_buf_free(&u);
        hd[nh].k = "x-request-id";
        hd[nh++].v = rid;
    }
    if (!has_app) {
        hd[nh].k = "x-app-id";
        hd[nh++].v = c->cfg.app_id;
    }
    hd[nh].k = "Accept-Language";
    hd[nh++].v = c->cfg.accept_language;
    for (i = 0; i < o->n_headers; i++) {
        if (hdr_is(o->headers[i].key, "accept-language"))
            continue;
        hd[nh].k = o->headers[i].key;
        hd[nh++].v = o->headers[i].value;
    }

    inl = body_len <= INLINE_BODY_MAX;
    mu_buf_reset(&c->pt);
    mu_sf_encode_request(&c->pt, s->service, sid64(s->id), verb, path, hd, nh,
                         inl ? body : NULL, inl ? body_len : 0,
                         inl && !o->open_body);
    rc = send_service(c);
    if (c->pt.p)
        mu_wipe(c->pt.p, c->pt.len);
    c->pt.len = 0;
    if (rc == MUSE_OK && !inl)
        rc = send_body(c, s, body, body_len, !o->open_body);
    if (rc != MUSE_OK) {
        if (c->state == MUSE_STATE_READY && rc != MUSE_ETOOBIG)
            send_reset(c, s, MU_RESET_CANCELLED, "client error");
        free_stream(c, s);
        return rc;
    }
    s->next = c->streams;
    c->streams = s;
    if (out)
        *out = s;
    return s->id;
}

long muse_request(muse_client *c, const char *verb, const char *path,
                  const unsigned char *body, size_t body_len,
                  const muse_request_opts *opts,
                  const muse_stream_handlers *h, void *user)
{
    return mu_start(c, verb, path, body, body_len, opts, h, user, NULL);
}

int muse_stream_write(muse_client *c, long stream, const unsigned char *data,
                      size_t n, int end)
{
    mu_stream *s;
    int rc;
    if (!c || (n && !data))
        return MUSE_EARG;
    s = find_stream(c, stream);
    if (!s)
        return MUSE_EARG;
    if (!s->open_body || c->state != MUSE_STATE_READY)
        return MUSE_ESTATE;
    rc = send_body(c, s, data, n, end);
    if (rc == MUSE_OK && end)
        s->open_body = 0;
    if (have_clock(c))
        s->t0 = now_ms(c);
    return rc;
}

int muse_stream_cancel(muse_client *c, long stream)
{
    mu_stream *s;
    if (!c)
        return MUSE_EARG;
    s = find_stream(c, stream);
    if (!s)
        return MUSE_EARG;
    mu_stream_abort(c, s, MUSE_ECANCELLED);
    mu_reap(c);
    return MUSE_OK;
}

/* ---- timers, heartbeat, poll ------------------------------------------------- */

static void ping_done(void *user, long stream, int err)
{
    muse_client *c = (muse_client *)user;
    (void)err;
    if (c->ping_stream == stream)
        c->ping_stream = 0;
}

static void send_ping(muse_client *c)
{
    static const char body[] = "{\"presence\":\"active\"}";
    muse_stream_handlers h;
    muse_request_opts o;
    long id;

    memset(&h, 0, sizeof h);
    memset(&o, 0, sizeof o);
    h.on_done = ping_done;
    o.mode = MUSE_MODE_BUFFER;
    o.timeout_ms = -1; /* covered by the heartbeat timeout */
    c->t_hb = c->t_ping = now_ms(c);
    id = muse_request(c, "POST", "/api/ping", (const mu_u8 *)body,
                      sizeof body - 1, &o, &h, c);
    if (id > 0)
        c->ping_stream = id;
}

/* Milliseconds until the next timer, or -1 when none. */
static long next_timer(muse_client *c)
{
    long best = -1, left;
    mu_stream *s;
#define CONSIDER(x) do { left = (x); if (left < 0) left = 0; \
        if (best < 0 || left < best) best = left; } while (0)
    if (!have_clock(c))
        return -1;
    if (c->state == MUSE_STATE_CONNECTING || c->state == MUSE_STATE_HANDSHAKE)
        CONSIDER(c->cfg.handshake_timeout_ms - since(c, c->t_connect));
    if (c->state == MUSE_STATE_READY && c->cfg.heartbeat_ms > 0) {
        if (c->ping_stream)
            CONSIDER(MU_PING_TIMEOUT_MS - since(c, c->t_ping));
        else
            CONSIDER(c->cfg.heartbeat_ms - since(c, c->t_hb));
    }
    for (s = c->streams; s; s = s->next) {
        if (!s->done && s->has_deadline)
            CONSIDER(s->timeout_ms - since(c, s->t0));
        if (!s->done && s->wake)
            CONSIDER(s->wake_ms - since(c, s->wake_t0));
    }
#undef CONSIDER
    return best;
}

static void tick(muse_client *c)
{
    mu_stream *s;
    unsigned long g = c->gen;

    if (!have_clock(c))
        return;
    if ((c->state == MUSE_STATE_CONNECTING ||
         c->state == MUSE_STATE_HANDSHAKE) &&
        since(c, c->t_connect) >= c->cfg.handshake_timeout_ms) {
        mu_conn_fail(c, MUSE_ETIMEOUT, c->ws_up ? MU_CLOSE_HANDSHAKE : 0);
        return;
    }
    if (c->state != MUSE_STATE_READY)
        return;
    if (c->cfg.heartbeat_ms > 0) {
        if (c->ping_stream) {
            if (since(c, c->t_ping) >= MU_PING_TIMEOUT_MS) {
                mu_conn_fail(c, MUSE_ETIMEOUT, MU_CLOSE_HEARTBEAT);
                return;
            }
        } else if (since(c, c->t_hb) >= c->cfg.heartbeat_ms) {
            send_ping(c);
            if (c->gen != g)
                return;
        }
    }
    for (s = c->streams; s && c->gen == g; s = s->next)
        if (!s->done && s->has_deadline &&
            since(c, s->t0) >= s->timeout_ms)
            mu_stream_abort(c, s, MUSE_ETIMEOUT);
    for (s = c->streams; s && c->gen == g; s = s->next)
        if (!s->done && s->wake && since(c, s->wake_t0) >= s->wake_ms) {
            void (*fn)(mu_stream *) = s->wake;
            s->wake = NULL;
            fn(s);
        }
}

int muse_tick(muse_client *c)
{
    if (!c)
        return MUSE_EARG;
    if (c->in_cb || c->depth)
        return MUSE_ESTATE;
    c->depth++;
    tick(c);
    c->depth--;
    mu_reap(c);
    if (c->state == MUSE_STATE_CLOSED && c->last_err != MUSE_OK)
        return c->last_err;
    return MUSE_OK;
}

int muse_poll(muse_client *c, long timeout_ms)
{
    long wait, t, r;
    if (!c)
        return MUSE_EARG;
    if (c->in_cb || c->depth)
        return MUSE_ESTATE;
    if (c->state == MUSE_STATE_IDLE)
        return MUSE_ESTATE;
    if (c->state == MUSE_STATE_CLOSED)
        return c->last_err != MUSE_OK ? c->last_err : MUSE_ECLOSED;
    c->depth++;
    wait = timeout_ms;
    t = next_timer(c);
    if (t >= 0 && (wait < 0 || t < wait))
        wait = t;
    if (c->cfg.transport.recv && c->transport_open) {
        r = c->cfg.transport.recv(c->cfg.transport.user, c->rx, MU_SCRATCH,
                                  wait);
        if (r < 0) {
            mu_conn_fail(c, MUSE_EIO, 0);
        } else if (r > 0) {
            feed(c, c->rx, (size_t)r > MU_SCRATCH ? MU_SCRATCH : (size_t)r);
            mu_wipe(c->rx, (size_t)r > MU_SCRATCH ? MU_SCRATCH : (size_t)r);
        }
    }
    if (c->state != MUSE_STATE_CLOSED)
        tick(c);
    c->depth--;
    mu_reap(c);
    if (c->state == MUSE_STATE_CLOSED)
        return c->last_err != MUSE_OK ? c->last_err : MUSE_ECLOSED;
    return MUSE_OK;
}

int muse_connect_wait(muse_client *c, long timeout_ms)
{
    unsigned long t0;
    long spent = 0;
    int rc = muse_connect(c);
    if (rc != MUSE_OK)
        return rc;
    t0 = now_ms(c);
    while (c->state != MUSE_STATE_READY) {
        long slice = 100, left;
        if (timeout_ms >= 0) {
            left = timeout_ms - (have_clock(c) ? since(c, t0) : spent);
            if (left <= 0) {
                mu_conn_fail(c, MUSE_ETIMEOUT, 0);
                return MUSE_ETIMEOUT;
            }
            if (left < slice)
                slice = left;
        }
        rc = muse_poll(c, slice);
        if (rc != MUSE_OK)
            return rc;
        spent += slice;
    }
    return MUSE_OK;
}
