/* RFC 6455 WebSocket client framing and HTTP/1.1 upgrade. C89, no I/O. */
#include <string.h>
#include "mu_ws.h"
#include "mu_crypto.h"

int mu_url_parse(const char *url, mu_url *u)
{
    const char *p = url, *host, *hend, *pend;
    size_t n;

    memset(u, 0, sizeof *u);
    if (mu_strncasecmp(p, "wss://", 6) == 0) {
        u->tls = 1;
        u->port = 443;
        p += 6;
    } else if (mu_strncasecmp(p, "ws://", 5) == 0) {
        u->port = 80;
        p += 5;
    } else {
        return -1;
    }
    host = p;
    while (*p && *p != '/' && *p != ':' && *p != '?' && *p != '#') {
        if (*p == '@')
            return -1; /* no embedded credentials */
        p++;
    }
    hend = p;
    if (hend == host || (size_t)(hend - host) >= sizeof u->host)
        return -1;
    if (*p == ':') {
        unsigned long port = 0;
        p++;
        if (*p < '0' || *p > '9')
            return -1;
        while (*p >= '0' && *p <= '9') {
            port = port * 10 + (unsigned long)(*p - '0');
            if (port > 65535)
                return -1;
            p++;
        }
        if (port == 0)
            return -1;
        u->port = (unsigned)port;
    }
    if (*p && *p != '/')
        return -1;
    pend = p + strlen(p);
    if (memchr(p, '?', (size_t)(pend - p)) || memchr(p, '#', (size_t)(pend - p)))
        return -1;
    memcpy(u->host, host, (size_t)(hend - host));
    n = (size_t)(pend - p);
    if (n == 0) {
        u->path[0] = '/';
        return 0;
    }
    if (n >= sizeof u->path)
        return -1;
    memcpy(u->path, p, n);
    /* strip trailing slashes except the root */
    while (n > 1 && u->path[n - 1] == '/')
        u->path[--n] = '\0';
    return 0;
}

void mu_ws_build_upgrade(mu_buf *o, const mu_url *u, const char *target,
                         const char *key_b64, const char *ua,
                         const char *origin)
{
    mu_buf_puts(o, "GET ");
    mu_buf_puts(o, target);
    mu_buf_puts(o, " HTTP/1.1\r\nHost: ");
    mu_buf_puts(o, u->host);
    if (u->port != (u->tls ? 443u : 80u)) {
        mu_buf_putc(o, ':');
        mu_buf_put_ulong(o, u->port);
    }
    mu_buf_puts(o, "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ");
    mu_buf_puts(o, key_b64);
    mu_buf_puts(o, "\r\n");
    if (ua) {
        mu_buf_puts(o, "User-Agent: ");
        mu_buf_puts(o, ua);
        mu_buf_puts(o, "\r\n");
    }
    if (origin) {
        mu_buf_puts(o, "Origin: ");
        mu_buf_puts(o, origin);
        mu_buf_puts(o, "\r\n");
    }
    mu_buf_puts(o, "\r\n");
}

size_t mu_ws_head_len(const mu_u8 *p, size_t n)
{
    size_t i;
    for (i = 3; i < n; i++)
        if (p[i] == '\n' && p[i - 1] == '\r' && p[i - 2] == '\n' &&
            p[i - 3] == '\r')
            return i + 1;
    return 0;
}

/* Find header `name` (case-insensitive) in head; returns value span. */
static int find_header(const char *h, size_t n, const char *name,
                       const char **v, size_t *vn)
{
    size_t nl = strlen(name), i = 0;
    /* skip status line */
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
        if (e - s > nl && h[s + nl] == ':' && mu_strncasecmp(h + s, name, nl) == 0) {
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

/* Does a comma separated header value contain token (case-insensitive)? */
static int has_token(const char *v, size_t n, const char *tok)
{
    size_t tl = strlen(tok), i = 0;
    while (i < n) {
        size_t s, e;
        while (i < n && (v[i] == ' ' || v[i] == '\t' || v[i] == ','))
            i++;
        s = i;
        while (i < n && v[i] != ',')
            i++;
        e = i;
        while (e > s && (v[e - 1] == ' ' || v[e - 1] == '\t'))
            e--;
        if (e - s == tl && mu_strncasecmp(v + s, tok, tl) == 0)
            return 1;
    }
    return 0;
}

int mu_ws_check_upgrade(const char *h, size_t n, const char *key_b64,
                        int *status)
{
    static const char GUID[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const char *v;
    size_t vn, i;
    int st = 0;
    mu_u8 digest[20], cat[64];
    mu_buf want;
    int ok;

    *status = 0;
    if (n < 12 || memcmp(h, "HTTP/1.", 7) != 0 || h[8] != ' ')
        return -1;
    for (i = 9; i < 12; i++) {
        if (h[i] < '0' || h[i] > '9')
            return -1;
        st = st * 10 + (h[i] - '0');
    }
    *status = st;
    if (st != 101)
        return -1;
    if (find_header(h, n, "upgrade", &v, &vn) != 0 ||
        !has_token(v, vn, "websocket"))
        return -1;
    if (find_header(h, n, "connection", &v, &vn) != 0 ||
        !has_token(v, vn, "upgrade"))
        return -1;
    if (find_header(h, n, "sec-websocket-accept", &v, &vn) != 0)
        return -1;
    /* extensions or subprotocols we did not ask for are a failure */
    {
        const char *x;
        size_t xn;
        if (find_header(h, n, "sec-websocket-extensions", &x, &xn) == 0 && xn)
            return -1;
        if (find_header(h, n, "sec-websocket-protocol", &x, &xn) == 0 && xn)
            return -1;
    }
    i = strlen(key_b64);
    if (i + sizeof GUID - 1 > sizeof cat)
        return -1;
    memcpy(cat, key_b64, i);
    memcpy(cat + i, GUID, sizeof GUID - 1);
    mu_sha1_buf(cat, i + sizeof GUID - 1, digest);
    mu_buf_init(&want, NULL);
    mu_buf_put_base64(&want, digest, 20);
    ok = !want.err && want.len == vn && memcmp(want.p, v, vn) == 0;
    mu_buf_free(&want);
    return ok ? 0 : -1;
}

void mu_ws_put_frame(mu_buf *o, int opcode, int fin, const mu_u8 *d,
                     size_t n, const mu_u8 mask[4])
{
    mu_u8 hdr[14];
    size_t hl = 2, i, start;

    hdr[0] = (mu_u8)((fin ? 0x80 : 0) | (opcode & 0x0f));
    if (n < 126) {
        hdr[1] = (mu_u8)(0x80 | n);
    } else if (n <= 0xffff) {
        hdr[1] = 0x80 | 126;
        hdr[2] = (mu_u8)(n >> 8);
        hdr[3] = (mu_u8)n;
        hl = 4;
    } else {
        unsigned long hi = (unsigned long)((n >> 16) >> 16);
        hdr[1] = 0x80 | 127;
        hdr[2] = (mu_u8)(hi >> 24);
        hdr[3] = (mu_u8)(hi >> 16);
        hdr[4] = (mu_u8)(hi >> 8);
        hdr[5] = (mu_u8)hi;
        hdr[6] = (mu_u8)(n >> 24);
        hdr[7] = (mu_u8)(n >> 16);
        hdr[8] = (mu_u8)(n >> 8);
        hdr[9] = (mu_u8)n;
        hl = 10;
    }
    memcpy(hdr + hl, mask, 4);
    hl += 4;
    mu_buf_put(o, hdr, hl);
    if (mu_buf_reserve(o, n) != 0)
        return;
    start = o->len;
    for (i = 0; i < n; i++)
        o->p[start + i] = (mu_u8)(d[i] ^ mask[i & 3]);
    o->len += n;
}

int mu_ws_parse(const mu_u8 *p, size_t n, size_t max, mu_ws_frame *f)
{
    size_t len, hl = 2;
    int i;

    if (n < 2)
        return 0;
    if (p[0] & 0x70)
        return -1; /* RSV bits: no extensions negotiated */
    if (p[1] & 0x80)
        return -1; /* server frames must not be masked */
    f->fin = (p[0] & 0x80) != 0;
    f->opcode = p[0] & 0x0f;
    len = p[1] & 0x7f;
    if (f->opcode >= 8 && (!f->fin || len > 125))
        return -1;
    if ((f->opcode > 2 && f->opcode < 8) || f->opcode > 10)
        return -1;
    if (len == 126) {
        if (n < 4)
            return 0;
        len = ((size_t)p[2] << 8) | p[3];
        hl = 4;
    } else if (len == 127) {
        if (n < 10)
            return 0;
        if (p[2] & 0x80)
            return -1;
        len = 0;
        for (i = 2; i < 10; i++) {
            if (len > (((size_t)-1) >> 8))
                return -1; /* does not fit size_t */
            len = (len << 8) | p[i];
        }
        hl = 10;
    }
    if (len > max)
        return -1;
    f->header_len = hl;
    f->payload_len = len;
    return n - hl >= len ? 1 : 0;
}
