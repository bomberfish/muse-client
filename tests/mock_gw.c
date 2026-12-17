/* In-process mock gateway for tests. See mock_gw.h. C89. */
#include <stdio.h>
#include <string.h>
#include "mock_gw.h"
#include "../src/core/mu_pb.h"

static const char NAME[] = "Noise_XX_25519_AESGCM_SHA256";

/* ---- deterministic test randomness ---- */
static void mrand(mock_gw *m, mu_u8 *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        m->rng = (m->rng * 1103515245UL + 12345UL) & MU_M32;
        b[i] = (mu_u8)(m->rng >> 16);
    }
}

/* ---- Noise responder ---- */
static void mix_hash(mock_gw *m, const mu_u8 *d, size_t n)
{
    mu_sha256 s;
    mu_sha256_init(&s);
    mu_sha256_update(&s, m->h, 32);
    mu_sha256_update(&s, d, n);
    mu_sha256_final(&s, m->h);
}

static void mix_key(mock_gw *m, const mu_u8 *ikm)
{
    mu_u8 ck[32], k[32];
    mu_noise_hkdf2(m->ck, ikm, 32, ck, k);
    memcpy(m->ck, ck, 32);
    mu_cipher_init_key(&m->cs, k);
}

static long enc_hash(mock_gw *m, const mu_u8 *in, size_t n, mu_u8 *out)
{
    long r = mu_cipher_encrypt(&m->cs, m->h, 32, in, n, out);
    if (r >= 0)
        mix_hash(m, out, (size_t)r);
    return r;
}

static long dec_hash(mock_gw *m, const mu_u8 *in, size_t n, mu_u8 *out)
{
    mu_u8 h[32];
    long r;
    memcpy(h, m->h, 32);
    r = mu_cipher_decrypt(&m->cs, h, 32, in, n, out);
    if (r >= 0)
        mix_hash(m, in, n);
    return r;
}

static void hmac3(const mu_u8 key[32], const char *label, const mu_u8 *a,
                  const mu_u8 *b, const mu_u8 *c, mu_u8 out[32])
{
    mu_hmac h;
    mu_hmac_init(&h, key, 32);
    mu_hmac_update(&h, label, strlen(label));
    mu_hmac_update(&h, a, 32);
    mu_hmac_update(&h, b, 32);
    mu_hmac_update(&h, c, 32);
    mu_hmac_final(&h, out);
}

static void derive(const mu_u8 rv[32], const char *label, mu_u8 out[32])
{
    mu_hmac h;
    mu_hmac_init(&h, rv, 32);
    mu_hmac_update(&h, "hatch.noise-auth.key.v1", 23);
    mu_hmac_update(&h, label, strlen(label));
    mu_hmac_final(&h, out);
}

/* ---- WebSocket output (server frames are not masked) ---- */
static void ws_frame(mock_gw *m, int op, int fin, const mu_u8 *p, size_t n)
{
    mu_u8 h[10];
    size_t hl = 2;
    h[0] = (mu_u8)((fin ? 0x80 : 0) | op);
    if (n < 126) {
        h[1] = (mu_u8)n;
    } else if (n < 65536) {
        h[1] = 126;
        h[2] = (mu_u8)(n >> 8);
        h[3] = (mu_u8)n;
        hl = 4;
    } else {
        h[1] = 127;
        memset(h + 2, 0, 4);
        h[6] = (mu_u8)(n >> 24);
        h[7] = (mu_u8)(n >> 16);
        h[8] = (mu_u8)(n >> 8);
        h[9] = (mu_u8)n;
        hl = 10;
    }
    mu_buf_put(&m->out, h, hl);
    mu_buf_put(&m->out, p, n);
}

static void ws_msg(mock_gw *m, const mu_u8 *p, size_t n)
{
    if (m->ping_frames)
        ws_frame(m, 0x9, 1, (const mu_u8 *)"hi", 2);
    if (m->fragment && n > 1) {
        ws_frame(m, 0x2, 0, p, n / 2);
        if (m->ping_frames)
            ws_frame(m, 0x9, 1, (const mu_u8 *)"mid", 3);
        ws_frame(m, 0x0, 1, p + n / 2, n - n / 2);
    } else {
        ws_frame(m, 0x2, 1, p, n);
    }
}

void mock_close(mock_gw *m, int code)
{
    mu_u8 b[2];
    b[0] = (mu_u8)(code >> 8);
    b[1] = (mu_u8)code;
    ws_frame(m, 0x8, 1, b, 2);
}

/* ---- transport-level send of one ServiceResponse ---- */
static void send_frame(mock_gw *m, const mu_buf *sf)
{
    mu_buf resp, ntf;
    mu_u8 ct[65536 + 16], idb[8];
    size_t cs = m->chunk_size ? m->chunk_size : MU_NTF_MAX_CHUNK;
    size_t n, off = 0;
    unsigned long total, i;
    mu_u64 id;
    long el;

    mu_buf_init(&resp, NULL);
    mu_buf_init(&ntf, NULL);
    mu_pb_put_bytes_field(&resp, 1, sf->p, sf->len);
    n = resp.len;
    total = (unsigned long)((n + cs - 1) / cs);
    mrand(m, idb, 8);
    id.lo = MU_LOAD32_BE(idb);
    id.hi = MU_LOAD32_BE(idb + 4) & 0x7fffffffUL;
    for (i = 0; i < total; i++) {
        size_t take = n - off > cs ? cs : n - off;
        mu_buf_reset(&ntf);
        mu_ntf_encode(&ntf, id, i, total, resp.p + off, take);
        off += take;
        el = mu_cipher_encrypt(&m->tx, NULL, 0, ntf.p, ntf.len, ct);
        if (m->corrupt_next) {
            ct[el / 2] ^= 1;
            m->corrupt_next = 0;
        }
        ws_msg(m, ct, (size_t)el);
    }
    mu_buf_free(&resp);
    mu_buf_free(&ntf);
}

static void frame_head(mu_buf *f, long stream)
{
    mu_u64 v;
    v.lo = (mu_u32)stream;
    v.hi = 0;
    mu_pb_put_u64_field(f, 1, v);
}

static void put_sub(mu_buf *f, unsigned field, const mu_buf *sub)
{
    mu_pb_put_tag(f, field, MU_PB_LEN);
    mu_pb_put_uvarint(f, (unsigned long)sub->len);
    mu_buf_put(f, sub->p, sub->len);
}

void mock_response(mock_gw *m, long stream, int status, const char *body,
                   size_t n, int end)
{
    mock_response_ct(m, stream, status, "application/json", body, n, end);
}

void mock_response_ct(mock_gw *m, long stream, int status, const char *ct,
                      const char *body, size_t n, int end)
{
    mu_buf f, a, h;
    mu_buf_init(&f, NULL);
    mu_buf_init(&a, NULL);
    mu_buf_init(&h, NULL);
    frame_head(&f, stream);
    mu_pb_put_uint_field(&a, 1, (unsigned long)status);
    mu_pb_put_str_field(&h, 1, "content-type");
    mu_pb_put_str_field(&h, 2, ct);
    put_sub(&a, 2, &h);
    if (n)
        mu_pb_put_bytes_field(&a, 3, body, n);
    if (end)
        mu_pb_put_uint_field(&a, 4, 1);
    put_sub(&f, 3, &a);
    send_frame(m, &f);
    mu_buf_free(&f);
    mu_buf_free(&a);
    mu_buf_free(&h);
}

void mock_body(mock_gw *m, long stream, const char *data, size_t n, int end)
{
    mu_buf f, b;
    mu_buf_init(&f, NULL);
    mu_buf_init(&b, NULL);
    frame_head(&f, stream);
    if (n)
        mu_pb_put_bytes_field(&b, 1, data, n);
    if (end)
        mu_pb_put_uint_field(&b, 2, 1);
    put_sub(&f, 4, &b);
    send_frame(m, &f);
    mu_buf_free(&f);
    mu_buf_free(&b);
}

void mock_reset(mock_gw *m, long stream, unsigned long code)
{
    mu_buf f, b;
    mu_buf_init(&f, NULL);
    mu_buf_init(&b, NULL);
    frame_head(&f, stream);
    mu_pb_put_uint_field(&b, 1, code);
    mu_pb_put_str_field(&b, 2, "mock reset");
    put_sub(&f, 5, &b);
    send_frame(m, &f);
    mu_buf_free(&f);
    mu_buf_free(&b);
}

mock_req *mock_find(mock_gw *m, const char *path)
{
    int i;
    size_t n = strlen(path);
    for (i = m->n_req - 1; i >= 0; i--)
        if (strncmp(m->req[i].path, path, n) == 0 &&
            (m->req[i].path[n] == '\0' || m->req[i].path[n] == '?'))
            return &m->req[i];
    return NULL;
}

static mock_req *by_stream(mock_gw *m, long id)
{
    int i;
    for (i = 0; i < m->n_req; i++)
        if (m->req[i].stream == id)
            return &m->req[i];
    return NULL;
}

/* ---- client -> server ServiceRequest handling ---- */
static void copy_str(char *dst, size_t cap, const mu_u8 *p, size_t n)
{
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, p, n);
    dst[n] = '\0';
}

static void on_service(mock_gw *m, const mu_u8 *p, size_t n)
{
    mu_pb_reader r, q;
    mu_pb_field f, g;
    const mu_u8 *frame = NULL, *kd = NULL;
    size_t fn = 0, kn = 0;
    int service = 0, kind = 0;
    long stream = 0;
    mock_req *rq;

    mu_pb_reader_init(&r, p, n);
    while (mu_pb_next(&r, &f) == 1) {
        if (f.field == 1) service = (int)f.v.lo;
        if (f.field == 2) { frame = f.data; fn = f.len; }
    }
    if (r.err || !frame) { m->bad++; return; }
    mu_pb_reader_init(&r, frame, fn);
    while (mu_pb_next(&r, &f) == 1) {
        if (f.field == 1) stream = (long)f.v.lo;
        else { kind = (int)f.field; kd = f.data; kn = f.len; }
    }
    if (r.err || stream <= 0) { m->bad++; return; }
    if (kind == 2) {
        if (m->n_req >= MOCK_MAX_REQ || by_stream(m, stream)) { m->bad++; return; }
        rq = &m->req[m->n_req++];
        memset(rq, 0, sizeof *rq);
        mu_buf_init(&rq->body, NULL);
        rq->stream = stream;
        rq->service = service;
        mu_pb_reader_init(&q, kd, kn);
        while (mu_pb_next(&q, &g) == 1) {
            if (g.field == 1) copy_str(rq->verb, sizeof rq->verb, g.data, g.len);
            if (g.field == 2) copy_str(rq->path, sizeof rq->path, g.data, g.len);
            if (g.field == 3) {
                mu_pb_reader hr;
                mu_pb_field hf;
                size_t l = strlen(rq->headers);
                mu_pb_reader_init(&hr, g.data, g.len);
                while (mu_pb_next(&hr, &hf) == 1 && l + hf.len + 4 < sizeof rq->headers) {
                    memcpy(rq->headers + l, hf.data, hf.len);
                    l += hf.len;
                    rq->headers[l++] = hf.field == 1 ? ':' : '\n';
                    if (hf.field == 1) rq->headers[l++] = ' ';
                    rq->headers[l] = '\0';
                }
            }
            if (g.field == 4) mu_buf_put(&rq->body, g.data, g.len);
            if (g.field == 5) rq->ended = (int)g.v.lo;
        }
        if (m->handler) m->handler(m, rq, 0);
        if (rq->ended && m->handler) m->handler(m, rq, 1);
        if (!m->handler && strcmp(rq->path, "/api/ping") == 0 && m->answer_pings)
            mock_response(m, stream, 200, "{\"ok\":true}", 11, 1);
    } else if (kind == 4) {
        rq = by_stream(m, stream);
        if (!rq || rq->ended) { m->bad++; return; }
        mu_pb_reader_init(&q, kd, kn);
        rq->n_chunks++;
        rq->last_chunk_len = 0;
        while (mu_pb_next(&q, &g) == 1) {
            if (g.field == 1) {
                mu_buf_put(&rq->body, g.data, g.len);
                rq->last_chunk_len = g.len;
            }
            if (g.field == 2) rq->ended = (int)g.v.lo;
        }
        if (m->handler) m->handler(m, rq, 3);
        if (rq->ended && m->handler) m->handler(m, rq, 1);
    } else if (kind == 5) {
        rq = by_stream(m, stream);
        if (!rq) { m->bad++; return; }
        rq->reset = 1;
        mu_pb_reader_init(&q, kd, kn);
        while (mu_pb_next(&q, &g) == 1)
            if (g.field == 1) rq->reset_code = (int)g.v.lo;
        if (m->handler) m->handler(m, rq, 2);
    } else {
        m->bad++;
    }
}

/* ---- Noise messages from the client ---- */
static void on_noise(mock_gw *m, const mu_u8 *p, size_t n)
{
    mu_u8 out[1024], k[32], pl[512], tmp[65536];
    long r;
    size_t o;

    if (m->hs_phase == 0) {
        /* msg1: e || payload */
        if (n != 32 + 34) { m->bad++; return; }
        memcpy(m->re, p, 32);
        mix_hash(m, m->re, 32);
        mix_hash(m, p + 32, n - 32);
        memcpy(m->h1, m->h, 32);
        m->msg1_nonce_ok = p[32] == 0x0a && p[33] == 32;
        memcpy(m->cnonce, p + 34, 32);
        /* msg2: e, ee, s, es + payload */
        mrand(m, m->e_priv, 32);
        mu_x25519_base(m->e_pub, m->e_priv);
        memcpy(out, m->e_pub, 32);
        mix_hash(m, m->e_pub, 32);
        mu_x25519(k, m->e_priv, m->re);
        mix_key(m, k);
        o = 32 + (size_t)enc_hash(m, m->s_pub, 32, out + 32);
        mu_x25519(k, m->s_priv, m->re);
        mix_key(m, k);
        if (m->cvm) {
            mu_buf b;
            mu_u8 kv[32], vp[32];
            mu_buf_init(&b, NULL);
            mu_pb_put_bytes_field(&b, 1, "cvm-att", 7);
            mu_pb_put_uint_field(&b, 2, 2);
            mrand(m, m->vm_nonce, 32);
            mu_pb_put_bytes_field(&b, 3, m->vm_nonce, 32);
            derive(m->rv_key, "vm-proof-key", kv);
            hmac3(kv, "hatch.noise-auth.vm-proof.v1", m->h1, m->cnonce,
                  m->vm_nonce, vp);
            mu_pb_put_bytes_field(&b, 4, vp, 32);
            memcpy(pl, b.p, b.len);
            r = enc_hash(m, pl, b.len, out + o);
            mu_buf_free(&b);
        } else {
            r = enc_hash(m, (const mu_u8 *)MOCK_ATTESTATION,
                         sizeof MOCK_ATTESTATION - 1, out + o);
        }
        o += (size_t)r;
        m->hs_phase = 1;
        ws_msg(m, out, o);
        return;
    }
    if (m->hs_phase == 1) {
        mu_u8 h2[32];
        memcpy(h2, m->h, 32);
        if (n < 64 || dec_hash(m, p, 48, m->rs) != 32) { m->bad++; return; }
        mu_x25519(k, m->e_priv, m->rs);
        mix_key(m, k);
        r = dec_hash(m, p + 48, n - 48, tmp);
        if (r < 0) { m->bad++; return; }
        if (m->cvm) {
            mu_pb_reader rd;
            mu_pb_field f;
            mu_u8 kc[32], cp[32];
            derive(m->rv_key, "client-proof-key", kc);
            hmac3(kc, "hatch.noise-auth.client-proof.v1", h2, m->vm_nonce,
                  m->cnonce, cp);
            mu_pb_reader_init(&rd, tmp, (size_t)r);
            while (mu_pb_next(&rd, &f) == 1) {
                if (f.field == 1) copy_str(m->msg3_notary, sizeof m->msg3_notary, f.data, f.len);
                if (f.field == 3 && f.len == 32 && memcmp(f.data, cp, 32) == 0)
                    m->client_proof_ok = 1;
            }
        } else if (r != 0) {
            m->bad++;
        }
        {
            mu_u8 k1[32], k2[32];
            mu_noise_hkdf2(m->ck, NULL, 0, k1, k2);
            mu_cipher_init_key(&m->rx, k1);
            mu_cipher_init_key(&m->tx, k2);
        }
        m->hs_phase = 2;
        m->ready = 1;
        return;
    }
    r = mu_cipher_decrypt(&m->rx, NULL, 0, p, n, tmp);
    if (r < 0) { m->bad++; return; }
    {
        mu_u8 *msg;
        size_t mn;
        int rc = mu_reasm_feed(&m->reasm, tmp, (size_t)r, &msg, &mn);
        if (rc < 0) { m->bad++; return; }
        if (rc == 1) {
            on_service(m, msg, mn);
            mu_free(NULL, msg);
        }
    }
}

/* ---- client bytes in ---- */
static void process(mock_gw *m)
{
    for (;;) {
        mu_u8 *b = m->in.p;
        size_t n = m->in.len, hl = 2, len, i;
        int op, fin;

        if (!m->upgraded) {
            size_t e = mu_ws_head_len(b, n);
            const char *key, *ke;
            mu_u8 dig[20], cat[128];
            mu_buf acc;
            if (!e) return;
            /* request line: GET <target> HTTP/1.1 */
            {
                const char *s = (const char *)b + 4, *sp = strchr(s, ' ');
                copy_str(m->target, sizeof m->target, (const mu_u8 *)s,
                         (size_t)(sp - s));
            }
            key = strstr((const char *)b, "Sec-WebSocket-Key: ");
            if (!key || (size_t)((const mu_u8 *)key - b) > e) { m->bad++; return; }
            key += 19;
            ke = strstr(key, "\r\n");
            if (m->upgrade_status && m->upgrade_status != 101) {
                mu_buf_puts(&m->out, "HTTP/1.1 ");
                mu_buf_put_ulong(&m->out, (unsigned long)m->upgrade_status);
                mu_buf_puts(&m->out, " Nope\r\nContent-Length: 0\r\n\r\n");
                mu_buf_consume(&m->in, e);
                m->upgraded = -1;
                return;
            }
            memcpy(cat, key, (size_t)(ke - key));
            memcpy(cat + (ke - key), "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", 36);
            mu_sha1_buf(cat, (size_t)(ke - key) + 36, dig);
            mu_buf_init(&acc, NULL);
            mu_buf_put_base64(&acc, dig, 20);
            mu_buf_putc(&acc, 0);
            mu_buf_puts(&m->out, "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        "Sec-WebSocket-Accept: ");
            mu_buf_puts(&m->out, (char *)acc.p);
            mu_buf_puts(&m->out, "\r\n\r\n");
            mu_buf_free(&acc);
            mu_buf_consume(&m->in, e);
            m->upgraded = 1;
            continue;
        }
        if (m->upgraded < 0 || n < 2) return;
        fin = b[0] >> 7;
        op = b[0] & 15;
        if (!(b[1] & 0x80)) { m->bad++; } /* client frames must be masked */
        len = b[1] & 127;
        if (len == 126) {
            if (n < 4) return;
            len = ((size_t)b[2] << 8) | b[3];
            hl = 4;
        } else if (len == 127) {
            if (n < 10) return;
            len = ((size_t)b[6] << 24) | ((size_t)b[7] << 16) |
                  ((size_t)b[8] << 8) | b[9];
            hl = 10;
        }
        if (n < hl + 4 + len) return;
        for (i = 0; i < len; i++)
            b[hl + 4 + i] ^= b[hl + (i & 3)];
        if (!fin) m->bad++;
        if (op == 0x8) {
            m->client_close_code = len >= 2 ? (b[hl + 4] << 8) | b[hl + 5] : 1005;
        } else if (op == 0x2) {
            on_noise(m, b + hl + 4, len);
        } else if (op != 0xA) {
            m->bad++;
        }
        mu_buf_consume(&m->in, hl + 4 + len);
    }
}

/* ---- transport callbacks ---- */
static int t_connect(void *u, const char *host, unsigned port, int tls,
                     const char *url)
{
    mock_gw *m = (mock_gw *)u;
    (void)tls;
    if (url) m->bad++;
    m->connected = 1;
    copy_str(m->host, sizeof m->host, (const mu_u8 *)host, strlen(host));
    m->port = port;
    return 0;
}

static long t_send(void *u, const unsigned char *b, size_t n)
{
    mock_gw *m = (mock_gw *)u;
    if (m->closed) return -1;
    mu_buf_put(&m->in, b, n);
    process(m);
    return (long)n;
}

static long t_recv(void *u, unsigned char *b, size_t cap, long tmo)
{
    mock_gw *m = (mock_gw *)u;
    size_t n = m->out.len;
    (void)tmo;
    if (m->closed) return -1;
    if (n == 0) return 0;
    if (n > cap) n = cap;
    if (m->recv_chunk && n > m->recv_chunk) n = m->recv_chunk;
    memcpy(b, m->out.p, n);
    mu_buf_consume(&m->out, n);
    return (long)n;
}

static void t_close(void *u)
{
    ((mock_gw *)u)->closed = 1;
}

void mock_transport(mock_gw *m, muse_transport *t)
{
    memset(t, 0, sizeof *t);
    t->kind = MUSE_TRANSPORT_STREAM;
    t->user = m;
    t->connect = t_connect;
    t->send = t_send;
    t->recv = t_recv;
    t->close = t_close;
}

void mock_init(mock_gw *m)
{
    memset(m, 0, sizeof *m);
    mu_buf_init(&m->in, NULL);
    mu_buf_init(&m->out, NULL);
    mu_reasm_init(&m->reasm, NULL, 16UL << 20);
    m->rng = 12345;
    mrand(m, m->s_priv, 32);
    mu_x25519_base(m->s_pub, m->s_priv);
    memcpy(m->h, NAME, sizeof NAME - 1);
    memcpy(m->ck, m->h, 32);
    mix_hash(m, (const mu_u8 *)"", 0);
}

void mock_free(mock_gw *m)
{
    int i;
    for (i = 0; i < m->n_req; i++)
        mu_buf_free(&m->req[i].body);
    mu_buf_free(&m->in);
    mu_buf_free(&m->out);
    mu_reasm_free(&m->reasm);
}
