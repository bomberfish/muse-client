/* Minimal HTTP/1.1 client over a STREAM muse_transport. C89, no I/O of its
 * own: everything goes through the transport callbacks. */
#include <string.h>
#include "mu_http.h"

#define HEAD_MAX 16384UL
#define RECV_PIECE 16384UL

void mu_http_response_init(muse_http_response *rs, const mu_alloc *a,
                           size_t max)
{
    rs->status = 0;
    mu_buf_init(&rs->body, a);
    rs->max = max;
}

void mu_http_response_free(muse_http_response *rs)
{
    mu_buf_wipe_free(&rs->body);
    rs->status = 0;
}

int muse_http_response_append(muse_http_response *rs, const void *data,
                              size_t n)
{
    if (!rs)
        return MUSE_EARG;
    if (n > rs->max || rs->body.len > rs->max - n)
        return MUSE_ETOOBIG;
    mu_buf_put(&rs->body, data, n);
    return rs->body.err ? MUSE_ENOMEM : MUSE_OK;
}

void muse_http_response_set_status(muse_http_response *rs, int status)
{
    if (rs)
        rs->status = status;
}

int muse_http_header_is_secret(const char *name)
{
    static const char *const S[] = { "authorization", "cookie", "set-cookie",
                                     "proxy-authorization", NULL };
    size_t i, n;
    if (!name)
        return 0;
    n = strlen(name);
    for (i = 0; S[i]; i++)
        if (strlen(S[i]) == n && mu_strncasecmp(name, S[i], n) == 0)
            return 1;
    return 0;
}

int mu_http_url_parse(const char *url, int *tls, char *host, size_t host_cap,
                      unsigned *port, const char **target)
{
    const char *p = url, *h;
    size_t n;

    if (!url)
        return -1;
    if (mu_strncasecmp(p, "https://", 8) == 0) {
        *tls = 1;
        *port = 443;
        p += 8;
    } else if (mu_strncasecmp(p, "http://", 7) == 0) {
        *tls = 0;
        *port = 80;
        p += 7;
    } else {
        return -1;
    }
    h = p;
    while (*p && *p != '/' && *p != ':' && *p != '?' && *p != '#') {
        if (*p == '@' || *p == ' ' || *p == '\r' || *p == '\n')
            return -1;
        p++;
    }
    n = (size_t)(p - h);
    if (n == 0 || n >= host_cap)
        return -1;
    memcpy(host, h, n);
    host[n] = '\0';
    if (*p == ':') {
        unsigned long v = 0;
        p++;
        if (*p < '0' || *p > '9')
            return -1;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (unsigned long)(*p - '0');
            if (v > 65535)
                return -1;
            p++;
        }
        if (v == 0)
            return -1;
        *port = (unsigned)v;
    }
    if (*p && *p != '/' && *p != '?')
        return -1;
    if (strchr(p, '#') || strchr(p, ' ') || strchr(p, '\r') || strchr(p, '\n'))
        return -1;
    *target = p;
    return 0;
}

int mu_http_find_header(const char *h, size_t n, const char *name,
                        const char **v, size_t *vn)
{
    size_t nl = strlen(name), i = 0;
    while (i < n && h[i] != '\n')
        i++;
    i++;
    while (i < n) {
        size_t s = i, e;
        while (i < n && h[i] != '\n')
            i++;
        e = i;
        i++;
        if (e > s && h[e - 1] == '\r')
            e--;
        if (e - s > nl && h[s + nl] == ':' &&
            mu_strncasecmp(h + s, name, nl) == 0) {
            s += nl + 1;
            while (s < e && (h[s] == ' ' || h[s] == '\t'))
                s++;
            while (e > s && (h[e - 1] == ' ' || h[e - 1] == '\t'))
                e--;
            *v = h + s;
            *vn = e - s;
            return 0;
        }
    }
    return -1;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Find "\r\n" at or after i; returns the index of '\r' or n. */
static size_t find_crlf(const mu_u8 *p, size_t n, size_t i)
{
    for (; i + 1 < n; i++)
        if (p[i] == '\r' && p[i + 1] == '\n')
            return i;
    return n;
}

int mu_http_dechunk(const mu_u8 *p, size_t n, mu_buf *out)
{
    size_t i = 0;
    for (;;) {
        size_t e = find_crlf(p, n, i), k, len = 0;
        int digits = 0;
        if (e == n)
            return 0;
        for (k = i; k < e; k++) {
            int d = hexval(p[k]);
            if (d < 0)
                break;
            if (len > ((size_t)-1 >> 4))
                return -1;
            len = (len << 4) | (size_t)d;
            digits++;
        }
        if (!digits || (k < e && p[k] != ';' && p[k] != ' ' && p[k] != '\t'))
            return -1;
        i = e + 2;
        if (len == 0) {
            /* trailers end with an empty line */
            for (;;) {
                e = find_crlf(p, n, i);
                if (e == n)
                    return 0;
                if (e == i)
                    return 1;
                i = e + 2;
            }
        }
        if (n - i < len || n - i - len < 2)
            return 0;
        if (p[i + len] != '\r' || p[i + len + 1] != '\n')
            return -1;
        if (out)
            mu_buf_put(out, p + i, len);
        i += len + 2;
    }
}

static int parse_status(const char *h, size_t n)
{
    int st = 0;
    size_t i;
    if (n < 12 || memcmp(h, "HTTP/1.", 7) != 0 || h[8] != ' ')
        return -1;
    for (i = 9; i < 12; i++) {
        if (h[i] < '0' || h[i] > '9')
            return -1;
        st = st * 10 + (h[i] - '0');
    }
    return st;
}

static size_t head_len(const mu_u8 *p, size_t n)
{
    size_t i;
    for (i = 3; i < n; i++)
        if (p[i] == '\n' && p[i - 1] == '\r' && p[i - 2] == '\n' &&
            p[i - 3] == '\r')
            return i + 1;
    return 0;
}

/* Header names the library sets itself; callers' duplicates are dropped. */
static int reserved_header(const char *k)
{
    static const char *const R[] = { "host", "content-length", "connection",
                                     "transfer-encoding", NULL };
    size_t i, n = strlen(k);
    for (i = 0; R[i]; i++)
        if (strlen(R[i]) == n && mu_strncasecmp(k, R[i], n) == 0)
            return 1;
    return 0;
}

static int clean_token(const char *s)
{
    for (; *s; s++)
        if (*s == '\r' || *s == '\n')
            return 0;
    return 1;
}

int muse_http_stream_request(const muse_transport *t, const muse_platform *pf,
                             const muse_http_request *rq,
                             muse_http_response *rs)
{
    mu_alloc al;
    mu_buf out, in;
    char host[256];
    const char *target;
    unsigned port;
    int tls, rc = MUSE_OK, connected = 0, chunked = 0, st;
    size_t i, hl = 0, clen = 0, limit;
    int have_clen = 0;
    long tmo;
    unsigned long t0 = 0;

    if (!t || !pf || !rq || !rs || !rq->method || !t->connect || !t->send ||
        !t->recv)
        return MUSE_EARG;
    if (t->kind != MUSE_TRANSPORT_STREAM)
        return MUSE_EUNSUPPORTED;
    if (mu_http_url_parse(rq->url, &tls, host, sizeof host, &port,
                          &target) != 0 || !clean_token(rq->method))
        return MUSE_EARG;
    al.user = pf->user;
    al.alloc = pf->alloc && pf->free ? pf->alloc : NULL;
    al.free = pf->alloc && pf->free ? pf->free : NULL;
    mu_buf_init(&out, &al);
    mu_buf_init(&in, &al);

    mu_buf_puts(&out, rq->method);
    mu_buf_putc(&out, ' ');
    mu_buf_puts(&out, *target ? target : "/");
    mu_buf_puts(&out, " HTTP/1.1\r\nHost: ");
    mu_buf_puts(&out, host);
    if (port != (tls ? 443u : 80u)) {
        mu_buf_putc(&out, ':');
        mu_buf_put_ulong(&out, port);
    }
    mu_buf_puts(&out, "\r\n");
    for (i = 0; i < rq->n_headers; i++) {
        const muse_header *h = &rq->headers[i];
        if (!h->key || !h->value) {
            rc = MUSE_EARG;
            goto done;
        }
        if (reserved_header(h->key))
            continue;
        if (!h->key[0] || !clean_token(h->key) || !clean_token(h->value) ||
            strchr(h->key, ':')) {
            rc = MUSE_EARG;
            goto done;
        }
        mu_buf_puts(&out, h->key);
        mu_buf_puts(&out, ": ");
        mu_buf_puts(&out, h->value);
        mu_buf_puts(&out, "\r\n");
    }
    if (rq->body || strcmp(rq->method, "POST") == 0 ||
        strcmp(rq->method, "PUT") == 0) {
        mu_buf_puts(&out, "Content-Length: ");
        mu_buf_put_ulong(&out, (unsigned long)rq->body_len);
        mu_buf_puts(&out, "\r\n");
    }
    mu_buf_puts(&out, "Connection: close\r\n\r\n");
    if (rq->body && rq->body_len)
        mu_buf_put(&out, rq->body, rq->body_len);
    if (out.err) {
        rc = MUSE_ENOMEM;
        goto done;
    }

    if (t->connect(t->user, host, port, tls, NULL) != 0) {
        rc = MUSE_EIO;
        goto done;
    }
    connected = 1;
    if (t->send(t->user, out.p, out.len) != (long)out.len) {
        rc = MUSE_EIO;
        goto done;
    }

    tmo = rq->timeout_ms > 0 ? rq->timeout_ms : 30000L;
    if (pf->now_ms)
        t0 = pf->now_ms(pf->user) & MU_M32;
    limit = rs->max + HEAD_MAX;
    for (;;) {
        long r, wait = tmo;
        if (pf->now_ms) {
            unsigned long el = ((pf->now_ms(pf->user) & MU_M32) - t0) & MU_M32;
            if ((long)el >= tmo) {
                rc = MUSE_ETIMEOUT;
                goto done;
            }
            wait = tmo - (long)el;
        }
        if (mu_buf_reserve(&in, RECV_PIECE) != 0) {
            rc = MUSE_ENOMEM;
            goto done;
        }
        r = t->recv(t->user, in.p + in.len, RECV_PIECE, wait);
        if (r == 0) {
            rc = MUSE_ETIMEOUT;
            goto done;
        }
        if (r < 0) {
            /* EOF: complete only for close-delimited bodies */
            if (hl && !chunked && !have_clen)
                break;
            rc = MUSE_EIO;
            goto done;
        }
        in.len += (size_t)r;
        if (in.len > limit) {
            rc = MUSE_ETOOBIG;
            goto done;
        }
        if (!hl) {
            const char *v;
            size_t vn;
            hl = head_len(in.p, in.len);
            if (!hl) {
                if (in.len > HEAD_MAX) {
                    rc = MUSE_EPROTO;
                    goto done;
                }
                continue;
            }
            st = parse_status((const char *)in.p, hl);
            if (st < 100) {
                rc = MUSE_EPROTO;
                goto done;
            }
            if (st < 200) {
                /* interim response: drop it */
                mu_buf_consume(&in, hl);
                hl = 0;
                continue;
            }
            rs->status = st;
            if (mu_http_find_header((const char *)in.p, hl, "transfer-encoding",
                                    &v, &vn) == 0 && vn >= 7 &&
                mu_strncasecmp(v + vn - 7, "chunked", 7) == 0) {
                chunked = 1;
            } else if (mu_http_find_header((const char *)in.p, hl,
                                           "content-length", &v, &vn) == 0) {
                size_t k;
                if (vn == 0) {
                    rc = MUSE_EPROTO;
                    goto done;
                }
                for (k = 0; k < vn; k++) {
                    if (v[k] < '0' || v[k] > '9' || clen > rs->max) {
                        rc = v[k] < '0' || v[k] > '9' ? MUSE_EPROTO
                                                       : MUSE_ETOOBIG;
                        goto done;
                    }
                    clen = clen * 10 + (size_t)(v[k] - '0');
                }
                if (clen > rs->max) {
                    rc = MUSE_ETOOBIG;
                    goto done;
                }
                have_clen = 1;
            }
            if (st == 204 || st == 304) {
                have_clen = 1;
                clen = 0;
                chunked = 0;
            }
        }
        if (have_clen && in.len - hl >= clen)
            break;
        if (chunked) {
            int d = mu_http_dechunk(in.p + hl, in.len - hl, NULL);
            if (d < 0) {
                rc = MUSE_EPROTO;
                goto done;
            }
            if (d == 1)
                break;
        }
    }

    if (chunked) {
        mu_buf tmp;
        mu_buf_init(&tmp, &al);
        (void)mu_http_dechunk(in.p + hl, in.len - hl, &tmp);
        rc = tmp.err ? MUSE_ENOMEM
                     : muse_http_response_append(rs, tmp.p, tmp.len);
        mu_buf_wipe_free(&tmp);
    } else {
        size_t n = have_clen ? clen : in.len - hl;
        rc = muse_http_response_append(rs, in.p + hl, n);
    }

done:
    if (connected && t->close)
        t->close(t->user);
    mu_buf_wipe_free(&out);
    mu_buf_wipe_free(&in);
    return rc;
}
