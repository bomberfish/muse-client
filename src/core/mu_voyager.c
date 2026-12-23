/* Voyager speech recognition over its own WebSocket. C89.
 * See include/muse/muse_voyager.h and docs/VOICE.md 3. */
#include <string.h>
#include "muse/muse_voyager.h"
#include "muse/muse_json.h"
#include "mu_client.h"

#define OPEN_TIMEOUT_MS  15000L /* connect to session acknowledgement */
#define FINAL_TIMEOUT_MS 15000L /* end of audio to final transcript */
#define MAX_MESSAGE      (1UL << 20)
#define MAX_PENDING      (4UL << 20)
#define PIECE            8192U  /* bytes of audio per frame */
#define RX_SIZE          4096U

enum { V_UPGRADE, V_ACK, V_LIVE, V_DONE };

struct muse_voyager {
    muse_platform pf;
    muse_transport tr;
    mu_alloc alloc;
    muse_dictation_handlers h;
    void *user;
    int state, in_cb, transport_open, close_sent;
    int want_end, end_sent, frag_active, status;
    unsigned long t0;
    long limit; /* ms from t0, 0: none */
    char ws_key[32], sid[40];
    mu_buf in, frag, out, pend;
    mu_buf hello; /* first frame, holds the token until it is sent */
    mu_buf text;  /* finalized transcript, NUL-terminated when len > 0 */
    char code[64], message[256];
};

static void arm(muse_voyager *v, long ms)
{
    v->limit = ms;
    if (v->pf.now_ms)
        v->t0 = v->pf.now_ms(v->pf.user) & 0xffffffffUL;
}

static int raw_send(muse_voyager *v, const mu_buf *b)
{
    if (b->err)
        return MUSE_ENOMEM;
    return v->tr.send(v->tr.user, b->p, b->len) == (long)b->len ? MUSE_OK
                                                                : MUSE_EIO;
}

static int send_frame(muse_voyager *v, int op, const mu_u8 *p, size_t n)
{
    mu_u8 mask[4];
    int rc;
    if (v->pf.random(v->pf.user, mask, 4) != 0)
        return MUSE_ERANDOM;
    mu_buf_reset(&v->out);
    mu_ws_put_frame(&v->out, op, 1, p, n, mask);
    rc = raw_send(v, &v->out);
    if (v->out.p)
        mu_wipe(v->out.p, v->out.len);
    v->out.len = 0;
    return rc;
}

/* End the turn: close the connection and report once. */
static void done(muse_voyager *v, int err)
{
    if (v->state == V_DONE)
        return;
    if (v->transport_open) {
        if (v->state != V_UPGRADE && !v->close_sent && err != MUSE_EIO) {
            static const mu_u8 normal[2] = { 0x03, 0xe8 }; /* 1000 */
            v->close_sent = 1;
            (void)send_frame(v, MU_WS_CLOSE, normal, 2);
        }
        v->transport_open = 0;
        if (v->tr.close)
            v->tr.close(v->tr.user);
    }
    v->state = V_DONE;
    mu_buf_wipe_free(&v->hello);
    mu_buf_wipe_free(&v->pend);
    if (v->h.on_done) {
        v->in_cb++;
        v->h.on_done(v->user, err, v->status, v->code[0] ? v->code : NULL,
                     v->message[0] ? v->message : NULL);
        v->in_cb--;
    }
}

static void fail(muse_voyager *v, int err, const char *msg)
{
    if (v->state == V_DONE)
        return;
    if (msg && !v->message[0])
        strcpy(v->message, msg); /* literals, shorter than the buffer */
    done(v, err);
}

static void succeed(muse_voyager *v)
{
    if (v->h.on_final) {
        v->in_cb++;
        v->h.on_final(v->user, v->text.len ? (const char *)v->text.p : "");
        v->in_cb--;
    }
    done(v, MUSE_OK);
}

/* Send what the state allows: buffered audio, then the end marker. */
static int flush(muse_voyager *v)
{
    static const char END[] = "{\"endStream\":{}}";
    size_t off = 0, k;
    int rc;
    if (v->state != V_LIVE)
        return MUSE_OK;
    while (off < v->pend.len) {
        k = v->pend.len - off > PIECE ? PIECE : v->pend.len - off;
        rc = send_frame(v, MU_WS_BINARY, v->pend.p + off, k);
        if (rc != MUSE_OK)
            goto bad;
        off += k;
    }
    v->pend.len = 0;
    if (v->want_end && !v->end_sent) {
        rc = send_frame(v, MU_WS_TEXT, (const mu_u8 *)END, sizeof END - 1);
        if (rc != MUSE_OK)
            goto bad;
        v->end_sent = 1;
        arm(v, FINAL_TIMEOUT_MS);
    }
    return MUSE_OK;
bad:
    fail(v, rc, "sending failed");
    return rc;
}

/* ---- messages --------------------------------------------------------- */

static void copy_val(const muse_json_val *o, const char *key, char *buf,
                     size_t cap)
{
    muse_json_val f;
    if (muse_json_get_in(o, key, &f) != 0)
        return;
    if (f.type == MUSE_JSON_STRING) {
        if (muse_json_str(&f, buf, cap) < 0)
            buf[0] = '\0';
    } else if (f.type == MUSE_JSON_NUMBER && f.n < cap) {
        memcpy(buf, f.p, f.n);
        buf[f.n] = '\0';
    }
}

/* The finalized text followed by a new segment. A segment that repeats the
 * finalized text (a cumulative transcript) replaces it. */
static int join_text(muse_voyager *v, const muse_json_val *t, mu_buf *out)
{
    size_t have = v->text.len ? v->text.len - 1 : 0;
    char *s = (char *)mu_malloc(&v->alloc, t->n + 1);
    if (!s || muse_json_str(t, s, t->n + 1) < 0) {
        mu_free(&v->alloc, s);
        return -1;
    }
    if (have && strncmp(s, (const char *)v->text.p, have) != 0) {
        mu_buf_put(out, v->text.p, have);
        if (s[0] && s[0] != ' ')
            mu_buf_putc(out, ' ');
    }
    mu_buf_puts(out, s);
    mu_buf_putc(out, 0);
    mu_free(&v->alloc, s);
    return out->err ? -1 : 0;
}

static void on_transcript(muse_voyager *v, const muse_json_val *o, int final)
{
    muse_json_val t, f;
    mu_buf b;
    if (muse_json_get_in(o, "transcript", &t) != 0 ||
        t.type != MUSE_JSON_STRING)
        return;
    if (muse_json_get_in(o, "final", &f) == 0 && f.type == MUSE_JSON_TRUE)
        final = 1;
    mu_buf_init(&b, &v->alloc);
    if (join_text(v, &t, &b) != 0) {
        mu_buf_free(&b);
        fail(v, MUSE_ENOMEM, NULL);
        return;
    }
    if (final) {
        mu_buf_free(&v->text);
        v->text = b;
        if (v->end_sent) {
            succeed(v);
            return;
        }
        if (v->h.on_partial) {
            v->in_cb++;
            v->h.on_partial(v->user, (const char *)v->text.p);
            v->in_cb--;
        }
        return;
    }
    if (v->h.on_partial) {
        v->in_cb++;
        v->h.on_partial(v->user, (const char *)b.p);
        v->in_cb--;
    }
    mu_buf_free(&b);
}

static void on_message(muse_voyager *v, const mu_u8 *p, size_t n)
{
    muse_json_val root, o;
    if (muse_json_parse((const char *)p, n, &root) != 0 ||
        root.type != MUSE_JSON_OBJECT)
        return;
    if (v->end_sent)
        arm(v, FINAL_TIMEOUT_MS); /* still working on it */
    if (muse_json_get_in(&root, "error", &o) == 0 &&
        o.type != MUSE_JSON_NULL) {
        if (o.type == MUSE_JSON_OBJECT) {
            copy_val(&o, "errorCode", v->code, sizeof v->code);
            if (!v->code[0])
                copy_val(&o, "errorType", v->code, sizeof v->code);
            copy_val(&o, "message", v->message, sizeof v->message);
        } else {
            copy_val(&root, "error", v->message, sizeof v->message);
        }
        done(v, MUSE_EREMOTE);
        return;
    }
    if (v->state == V_ACK) {
        if (muse_json_get_in(&root, "sessionId", &o) != 0)
            return;
        v->state = V_LIVE;
        arm(v, 0);
        if (v->h.on_session) {
            v->in_cb++;
            v->h.on_session(v->user, v->sid, "");
            v->in_cb--;
        }
        (void)flush(v);
        return;
    }
    if (muse_json_get_in(&root, "transcript", &o) == 0)
        on_transcript(v, &o, 0);
    else if (muse_json_get_in(&root, "speechComplete", &o) == 0)
        on_transcript(v, &o, 1);
    /* speechStart, speechEnd, audioProgress: not needed */
}

static void on_close(muse_voyager *v, const mu_u8 *p, size_t n)
{
    /* finalized text is the whole answer once all audio was sent */
    if (v->end_sent && v->text.len) {
        succeed(v);
        return;
    }
    if (!v->message[0] && n > 2) {
        size_t k = n - 2 < sizeof v->message ? n - 2 : sizeof v->message - 1;
        memcpy(v->message, p + 2, k);
        v->message[k] = '\0';
    }
    if (!v->code[0] && n >= 2) {
        mu_buf b;
        mu_buf_init(&b, &v->alloc);
        mu_buf_puts(&b, "ws_close_");
        mu_buf_put_ulong(&b, ((unsigned long)p[0] << 8) | p[1]);
        mu_buf_putc(&b, 0);
        if (!b.err && b.len <= sizeof v->code)
            memcpy(v->code, b.p, b.len);
        mu_buf_free(&b);
    }
    fail(v, MUSE_ECLOSED, "closed before a transcript arrived");
}

static void input(muse_voyager *v)
{
    size_t off = 0;
    mu_ws_frame f;
    int rc;

    while (v->state != V_DONE) {
        const mu_u8 *b = v->in.p + off, *p;
        size_t avail = v->in.len - off, n;
        if (v->state == V_UPGRADE) {
            size_t hl = mu_ws_head_len(b, avail);
            int st = 0;
            if (!hl) {
                if (avail > MU_MAX_HEAD)
                    fail(v, MUSE_EPROTO, "upgrade response too large");
                break;
            }
            rc = mu_ws_check_upgrade((const char *)b, hl, v->ws_key, &st);
            if (rc != 0) {
                v->status = st;
                fail(v, st == 401 || st == 403 ? MUSE_EAUTH
                        : st >= 300 ? MUSE_EREMOTE : MUSE_EPROTO,
                     "WebSocket upgrade refused");
                return;
            }
            off += hl;
            v->state = V_ACK;
            rc = send_frame(v, MU_WS_TEXT, v->hello.p, v->hello.len);
            mu_buf_wipe_free(&v->hello);
            if (rc != MUSE_OK) {
                fail(v, rc, "sending failed");
                return;
            }
            continue;
        }
        rc = mu_ws_parse(b, avail, MAX_MESSAGE, &f);
        if (rc == 0)
            break;
        if (rc < 0) {
            fail(v, MUSE_EPROTO, "bad WebSocket frame");
            return;
        }
        p = b + f.header_len;
        n = f.payload_len;
        off += f.header_len + n;
        if (f.opcode == MU_WS_PING) {
            (void)send_frame(v, MU_WS_PONG, p, n);
        } else if (f.opcode == MU_WS_CLOSE) {
            on_close(v, p, n);
        } else if (f.opcode != MU_WS_PONG) {
            if ((f.opcode == MU_WS_CONT) != v->frag_active ||
                n > MAX_MESSAGE - v->frag.len) {
                fail(v, MUSE_EPROTO, "bad WebSocket frame");
                return;
            }
            if (f.fin && !v->frag_active) {
                on_message(v, p, n);
                continue;
            }
            mu_buf_put(&v->frag, p, n);
            if (v->frag.err) {
                fail(v, MUSE_ENOMEM, NULL);
                return;
            }
            v->frag_active = !f.fin;
            if (f.fin) {
                on_message(v, v->frag.p, v->frag.len);
                v->frag.len = 0;
            }
        }
    }
    if (v->state != V_DONE)
        mu_buf_consume(&v->in, off);
}

/* ---- API ---------------------------------------------------------------- */

static int ok_str(const char *s)
{
    if (!*s)
        return 0;
    for (; *s; s++)
        if ((unsigned char)*s < 0x20 || *s == 0x7f)
            return 0;
    return 1;
}

static void release(muse_voyager *v)
{
    mu_alloc a = v->alloc;
    mu_buf_wipe_free(&v->in);
    mu_buf_wipe_free(&v->frag);
    mu_buf_wipe_free(&v->out);
    mu_buf_wipe_free(&v->pend);
    mu_buf_wipe_free(&v->hello);
    mu_buf_wipe_free(&v->text);
    mu_free(&a, v);
}

int muse_voyager_open(const muse_voyager_config *cfg,
                      const muse_dictation_handlers *h, void *user,
                      muse_voyager **out)
{
    const char *model, *mode, *ua;
    muse_voyager *v;
    mu_alloc a;
    mu_url *u;
    mu_buf b, q;
    mu_u8 r[32];
    int rc;

    if (!out)
        return MUSE_EARG;
    *out = NULL;
    if (!cfg || !h || !cfg->access_token || !ok_str(cfg->access_token) ||
        !cfg->platform.random || !cfg->transport.connect ||
        !cfg->transport.send || !cfg->transport.recv)
        return MUSE_EARG;
    if (cfg->transport.kind != MUSE_TRANSPORT_STREAM)
        return MUSE_EUNSUPPORTED;
    model = cfg->model ? cfg->model : MUSE_VOYAGER_MODEL;
    mode = cfg->mode ? cfg->mode : MUSE_VOYAGER_MODE;
    ua = cfg->user_agent ? cfg->user_agent
                         : "muse-client/" MUSE_VERSION_STRING;
    if (!ok_str(model) || !ok_str(mode) || !ok_str(ua))
        return MUSE_EARG;
    a.user = cfg->platform.user;
    a.alloc = cfg->platform.alloc;
    a.free = cfg->platform.free;
    v = (muse_voyager *)mu_malloc(&a, sizeof *v);
    if (!v)
        return MUSE_ENOMEM;
    memset(v, 0, sizeof *v);
    v->pf = cfg->platform;
    v->tr = cfg->transport;
    v->alloc = a;
    v->h = *h;
    v->user = user;
    mu_buf_init(&v->in, &v->alloc);
    mu_buf_init(&v->frag, &v->alloc);
    mu_buf_init(&v->out, &v->alloc);
    mu_buf_init(&v->pend, &v->alloc);
    mu_buf_init(&v->hello, &v->alloc);
    mu_buf_init(&v->text, &v->alloc);
    mu_buf_init(&b, &v->alloc);
    mu_buf_init(&q, &v->alloc);
    u = (mu_url *)mu_malloc(&v->alloc, sizeof *u);
    if (!u) {
        rc = MUSE_ENOMEM;
        goto out;
    }
    if (mu_url_parse(cfg->url ? cfg->url : MUSE_VOYAGER_URL, u) != 0) {
        rc = MUSE_EARG;
        goto out;
    }
    if (v->pf.random(v->pf.user, r, sizeof r) != 0) {
        rc = MUSE_ERANDOM;
        goto out;
    }
    mu_buf_put_uuid(&b, r);
    if (b.err || b.len >= sizeof v->sid) {
        rc = MUSE_ENOMEM;
        goto out;
    }
    memcpy(v->sid, b.p, b.len);
    mu_buf_reset(&b);
    mu_buf_put_base64(&b, r + 16, 16);
    if (b.err || b.len >= sizeof v->ws_key) {
        rc = MUSE_ENOMEM;
        goto out;
    }
    memcpy(v->ws_key, b.p, b.len);

    mu_buf_puts(&v->hello, "{\"mode\":");
    mu_buf_put_json_str(&v->hello, mode);
    mu_buf_puts(&v->hello, ",\"authorization\":{\"accessToken\":");
    mu_buf_put_json_str(&v->hello, cfg->access_token);
    mu_buf_puts(&v->hello, "},\"audioEncoding\":\"PCM_24KHZ\",\"model\":");
    mu_buf_put_json_str(&v->hello, model);
    mu_buf_putc(&v->hello, '}');

    mu_buf_reset(&b);
    mu_buf_puts(&b, u->path);
    mu_buf_puts(&b, "?sessionId=");
    mu_buf_puts(&b, v->sid);
    mu_buf_putc(&b, 0);
    if (!b.err)
        mu_ws_build_upgrade(&q, u, (const char *)b.p, v->ws_key, ua, NULL);
    if (b.err || q.err || v->hello.err) {
        rc = MUSE_ENOMEM;
        goto out;
    }
    arm(v, OPEN_TIMEOUT_MS);
    if (v->tr.connect(v->tr.user, u->host, u->port, u->tls, NULL) != 0) {
        rc = MUSE_EIO;
        goto out;
    }
    v->transport_open = 1;
    rc = raw_send(v, &q);
    if (rc != MUSE_OK && v->tr.close)
        v->tr.close(v->tr.user);
out:
    mu_buf_free(&b);
    mu_buf_free(&q);
    mu_free(&v->alloc, u);
    if (rc != MUSE_OK) {
        release(v);
        return rc;
    }
    *out = v;
    return MUSE_OK;
}

int muse_voyager_write(muse_voyager *v, const short *samples, size_t n)
{
    size_t i, k;
    int rc;
    if (!v || (n && !samples) || v->state == V_DONE)
        return MUSE_EARG;
    if (v->want_end)
        return MUSE_ESTATE;
    while (n) {
        k = n > PIECE / 2 ? PIECE / 2 : n;
        for (i = 0; i < k; i++) {
            mu_u8 b[2];
            unsigned s = (unsigned)samples[i] & 0xffffU;
            b[0] = (mu_u8)(s & 0xff);
            b[1] = (mu_u8)(s >> 8);
            mu_buf_put(&v->pend, b, 2);
        }
        if (v->pend.err || v->pend.len > MAX_PENDING) {
            rc = v->pend.err ? MUSE_ENOMEM : MUSE_ETOOBIG;
            fail(v, rc, NULL);
            return rc;
        }
        samples += k;
        n -= k;
        if ((rc = flush(v)) != MUSE_OK)
            return rc;
    }
    return MUSE_OK;
}

int muse_voyager_finish(muse_voyager *v)
{
    if (!v || v->state == V_DONE)
        return MUSE_EARG;
    if (v->want_end)
        return MUSE_ESTATE;
    v->want_end = 1;
    return flush(v);
}

int muse_voyager_poll(muse_voyager *v, long timeout_ms)
{
    mu_u8 rx[RX_SIZE];
    long r, left, wait = timeout_ms;

    if (!v)
        return MUSE_EARG;
    if (v->in_cb)
        return MUSE_ESTATE;
    if (v->state == V_DONE)
        return MUSE_OK;
    if (v->limit && v->pf.now_ms) {
        left = v->limit - (long)((v->pf.now_ms(v->pf.user) - v->t0) &
                                 0xffffffffUL);
        if (left <= 0) {
            fail(v, MUSE_ETIMEOUT, v->state == V_LIVE
                 ? "no final transcript" : "no session acknowledgement");
            return MUSE_OK;
        }
        if (wait < 0 || wait > left)
            wait = left;
    }
    r = v->tr.recv(v->tr.user, rx, sizeof rx, wait);
    if (r < 0) {
        if (v->end_sent && v->text.len)
            succeed(v);
        else
            fail(v, MUSE_EIO, "connection lost");
    } else if (r > 0) {
        mu_buf_put(&v->in, rx, (size_t)r);
        if (v->in.err)
            fail(v, MUSE_ENOMEM, NULL);
        else
            input(v);
    }
    mu_wipe(rx, sizeof rx);
    return MUSE_OK;
}

void muse_voyager_free(muse_voyager *v)
{
    if (!v || v->in_cb)
        return;
    done(v, MUSE_ECANCELLED);
    release(v);
}
