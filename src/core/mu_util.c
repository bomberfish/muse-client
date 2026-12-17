/* Allocator, buffer and encoding helpers. C89. */
#include <stdlib.h>
#include <string.h>
#include "mu_util.h"

void *mu_malloc(const mu_alloc *a, size_t n)
{
    if (n == 0)
        n = 1;
    if (a && a->alloc)
        return a->alloc(a->user, n);
    return malloc(n);
}

void mu_free(const mu_alloc *a, void *p)
{
    if (!p)
        return;
    if (a && a->free)
        a->free(a->user, p);
    else
        free(p);
}

char *mu_strndup(const mu_alloc *a, const char *s, size_t n)
{
    char *d = (char *)mu_malloc(a, n + 1);
    if (d) {
        memcpy(d, s, n);
        d[n] = '\0';
    }
    return d;
}

char *mu_strdup(const mu_alloc *a, const char *s)
{
    return s ? mu_strndup(a, s, strlen(s)) : NULL;
}

void mu_buf_init(mu_buf *b, const mu_alloc *a)
{
    b->p = NULL;
    b->len = b->cap = 0;
    b->a = a;
    b->err = 0;
}

int mu_buf_reserve(mu_buf *b, size_t extra)
{
    size_t need, ncap;
    mu_u8 *np;

    if (b->err)
        return -1;
    need = b->len + extra;
    if (need < b->len) {
        b->err = 1;
        return -1;
    }
    if (need <= b->cap)
        return 0;
    ncap = b->cap ? b->cap : 64;
    while (ncap < need) {
        if (ncap > ((size_t)-1) / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    np = (mu_u8 *)mu_malloc(b->a, ncap);
    if (!np) {
        b->err = 1;
        return -1;
    }
    if (b->len)
        memcpy(np, b->p, b->len);
    if (b->p) {
        /* buffers can hold secrets; wipe before releasing */
        mu_wipe(b->p, b->cap);
        mu_free(b->a, b->p);
    }
    b->p = np;
    b->cap = ncap;
    return 0;
}

void mu_buf_put(mu_buf *b, const void *data, size_t n)
{
    if (n == 0 || mu_buf_reserve(b, n) != 0)
        return;
    memcpy(b->p + b->len, data, n);
    b->len += n;
}

void mu_buf_putc(mu_buf *b, int c)
{
    mu_u8 ch = (mu_u8)c;
    mu_buf_put(b, &ch, 1);
}

void mu_buf_puts(mu_buf *b, const char *s)
{
    mu_buf_put(b, s, strlen(s));
}

void mu_buf_put_ulong(mu_buf *b, unsigned long v)
{
    char tmp[24];
    int i = 0;
    do {
        tmp[i++] = (char)('0' + (int)(v % 10));
        v /= 10;
    } while (v && i < (int)sizeof tmp);
    while (i > 0)
        mu_buf_putc(b, tmp[--i]);
}

void mu_buf_consume(mu_buf *b, size_t n)
{
    if (n >= b->len) {
        b->len = 0;
        return;
    }
    memmove(b->p, b->p + n, b->len - n);
    b->len -= n;
}

void mu_buf_reset(mu_buf *b)
{
    b->len = 0;
    b->err = 0;
}

void mu_buf_free(mu_buf *b)
{
    mu_free(b->a, b->p);
    b->p = NULL;
    b->len = b->cap = 0;
    b->err = 0;
}

void mu_buf_wipe_free(mu_buf *b)
{
    if (b->p)
        mu_wipe(b->p, b->cap);
    mu_buf_free(b);
}

static const char HEX[] = "0123456789abcdef";

void mu_buf_put_urlenc(mu_buf *b, const char *s)
{
    static const char keep[] = "-_.!~*'()";
    const unsigned char *p = (const unsigned char *)s;
    for (; *p; p++) {
        int c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || (c != 0 && strchr(keep, c))) {
            mu_buf_putc(b, c);
        } else {
            mu_buf_putc(b, '%');
            mu_buf_putc(b, "0123456789ABCDEF"[c >> 4]);
            mu_buf_putc(b, "0123456789ABCDEF"[c & 15]);
        }
    }
}

void mu_buf_put_base64(mu_buf *b, const mu_u8 *d, size_t n)
{
    static const char T[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i;
    for (i = 0; i + 2 < n; i += 3) {
        mu_u32 v = ((mu_u32)d[i] << 16) | ((mu_u32)d[i + 1] << 8) | d[i + 2];
        mu_buf_putc(b, T[(v >> 18) & 63]);
        mu_buf_putc(b, T[(v >> 12) & 63]);
        mu_buf_putc(b, T[(v >> 6) & 63]);
        mu_buf_putc(b, T[v & 63]);
    }
    if (n - i == 1) {
        mu_u32 v = (mu_u32)d[i] << 16;
        mu_buf_putc(b, T[(v >> 18) & 63]);
        mu_buf_putc(b, T[(v >> 12) & 63]);
        mu_buf_puts(b, "==");
    } else if (n - i == 2) {
        mu_u32 v = ((mu_u32)d[i] << 16) | ((mu_u32)d[i + 1] << 8);
        mu_buf_putc(b, T[(v >> 18) & 63]);
        mu_buf_putc(b, T[(v >> 12) & 63]);
        mu_buf_putc(b, T[(v >> 6) & 63]);
        mu_buf_putc(b, '=');
    }
}

static int b64val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

long mu_base64_decode(const char *s, size_t n, mu_u8 *out, size_t cap)
{
    mu_u32 acc = 0;
    size_t i, len = 0, pad = 0;
    int bits = 0;

    while (n && s[n - 1] == '=' && pad < 2) {
        n--;
        pad++;
    }
    if (n % 4 == 1 || (pad && (n + pad) % 4 != 0))
        return -1;
    for (i = 0; i < n; i++) {
        int v = b64val((unsigned char)s[i]);
        if (v < 0)
            return -1;
        acc = ((acc << 6) | (mu_u32)v) & 0xffffffUL;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (len >= cap)
                return -1;
            out[len++] = (mu_u8)((acc >> bits) & 255);
        }
    }
    return (long)len;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

long mu_hex_decode(const char *s, size_t n, mu_u8 *out, size_t cap)
{
    size_t i;
    if (n % 2 || n / 2 > cap)
        return -1;
    for (i = 0; i < n; i += 2) {
        int h = hexval((unsigned char)s[i]), l = hexval((unsigned char)s[i + 1]);
        if (h < 0 || l < 0)
            return -1;
        out[i / 2] = (mu_u8)(h * 16 + l);
    }
    return (long)(n / 2);
}

void mu_buf_put_hex(mu_buf *b, const mu_u8 *d, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        mu_buf_putc(b, HEX[d[i] >> 4]);
        mu_buf_putc(b, HEX[d[i] & 15]);
    }
}

void mu_buf_put_uuid(mu_buf *b, const mu_u8 rnd[16])
{
    mu_u8 u[16];
    memcpy(u, rnd, 16);
    u[6] = (mu_u8)((u[6] & 0x0f) | 0x40);
    u[8] = (mu_u8)((u[8] & 0x3f) | 0x80);
    mu_buf_put_hex(b, u, 4);
    mu_buf_putc(b, '-');
    mu_buf_put_hex(b, u + 4, 2);
    mu_buf_putc(b, '-');
    mu_buf_put_hex(b, u + 6, 2);
    mu_buf_putc(b, '-');
    mu_buf_put_hex(b, u + 8, 2);
    mu_buf_putc(b, '-');
    mu_buf_put_hex(b, u + 10, 6);
}

int mu_strncasecmp(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        int x = (unsigned char)a[i], y = (unsigned char)b[i];
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y)
            return x - y;
        if (x == 0)
            return 0;
    }
    return 0;
}
