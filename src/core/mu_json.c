/* Allocation-free JSON reader. C89. See include/muse/muse_json.h. */
#include <string.h>
#include "muse/muse_json.h"

#define MAX_DEPTH 64

static const char *ws(const char *p, const char *e)
{
    while (p < e && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
        p++;
    return p;
}

static int hex4(const char *p, unsigned long *out)
{
    unsigned long v = 0;
    int i;
    for (i = 0; i < 4; i++) {
        int c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (unsigned long)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (unsigned long)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (unsigned long)(c - 'A' + 10);
        else return -1;
    }
    *out = v;
    return 0;
}

/* p points at '"'. Returns pointer past the closing quote or NULL. */
static const char *skip_string(const char *p, const char *e)
{
    unsigned long u;
    p++;
    while (p < e) {
        unsigned char c = (unsigned char)*p;
        if (c == '"')
            return p + 1;
        if (c < 0x20)
            return NULL;
        if (c == '\\') {
            if (++p >= e)
                return NULL;
            switch (*p) {
            case '"': case '\\': case '/': case 'b': case 'f':
            case 'n': case 'r': case 't':
                p++;
                break;
            case 'u':
                if (e - p < 5 || hex4(p + 1, &u) != 0)
                    return NULL;
                p += 5;
                break;
            default:
                return NULL;
            }
        } else {
            p++;
        }
    }
    return NULL;
}

static const char *skip_number(const char *p, const char *e)
{
    const char *s;
    if (p < e && *p == '-')
        p++;
    if (p >= e)
        return NULL;
    if (*p == '0') {
        p++;
    } else if (*p >= '1' && *p <= '9') {
        while (p < e && *p >= '0' && *p <= '9')
            p++;
    } else {
        return NULL;
    }
    if (p < e && *p == '.') {
        s = ++p;
        while (p < e && *p >= '0' && *p <= '9')
            p++;
        if (p == s)
            return NULL;
    }
    if (p < e && (*p == 'e' || *p == 'E')) {
        p++;
        if (p < e && (*p == '+' || *p == '-'))
            p++;
        s = p;
        while (p < e && *p >= '0' && *p <= '9')
            p++;
        if (p == s)
            return NULL;
    }
    return p;
}

static const char *skip_value(const char *p, const char *e, int depth,
                              int *type);

static const char *skip_container(const char *p, const char *e, int depth,
                                  int is_obj)
{
    char close = is_obj ? '}' : ']';
    int t;
    if (depth > MAX_DEPTH)
        return NULL;
    p = ws(p + 1, e);
    if (p < e && *p == close)
        return p + 1;
    for (;;) {
        if (is_obj) {
            if (p >= e || *p != '"')
                return NULL;
            p = skip_string(p, e);
            if (!p)
                return NULL;
            p = ws(p, e);
            if (p >= e || *p != ':')
                return NULL;
            p = ws(p + 1, e);
        }
        p = skip_value(p, e, depth + 1, &t);
        if (!p)
            return NULL;
        p = ws(p, e);
        if (p >= e)
            return NULL;
        if (*p == close)
            return p + 1;
        if (*p != ',')
            return NULL;
        p = ws(p + 1, e);
    }
}

static int lit(const char *p, const char *e, const char *w)
{
    size_t n = strlen(w);
    return (size_t)(e - p) >= n && memcmp(p, w, n) == 0;
}

static const char *skip_value(const char *p, const char *e, int depth,
                              int *type)
{
    if (p >= e)
        return NULL;
    switch (*p) {
    case '{': *type = MUSE_JSON_OBJECT; return skip_container(p, e, depth, 1);
    case '[': *type = MUSE_JSON_ARRAY; return skip_container(p, e, depth, 0);
    case '"': *type = MUSE_JSON_STRING; return skip_string(p, e);
    case 't': *type = MUSE_JSON_TRUE; return lit(p, e, "true") ? p + 4 : NULL;
    case 'f': *type = MUSE_JSON_FALSE; return lit(p, e, "false") ? p + 5 : NULL;
    case 'n': *type = MUSE_JSON_NULL; return lit(p, e, "null") ? p + 4 : NULL;
    default: *type = MUSE_JSON_NUMBER; return skip_number(p, e);
    }
}

int muse_json_parse(const char *json, size_t n, muse_json_val *out)
{
    const char *e = json + n, *p = ws(json, e), *q;
    int t = MUSE_JSON_INVALID;
    q = skip_value(p, e, 0, &t);
    out->type = MUSE_JSON_INVALID;
    out->p = NULL;
    out->n = 0;
    if (!q || ws(q, e) != e)
        return -1;
    out->type = t;
    out->p = p;
    out->n = (size_t)(q - p);
    return 0;
}

int muse_json_iter(const muse_json_val *c, size_t *it, muse_json_val *key,
                   muse_json_val *elem)
{
    const char *e, *p, *q;
    int is_obj, t;

    if (c->type != MUSE_JSON_OBJECT && c->type != MUSE_JSON_ARRAY)
        return -1;
    is_obj = c->type == MUSE_JSON_OBJECT;
    e = c->p + c->n;
    p = c->p + (*it == 0 ? 1 : *it);
    p = ws(p, e);
    if (p < e && *p == ',')
        p = ws(p + 1, e);
    if (p >= e)
        return -1;
    if (*p == (is_obj ? '}' : ']'))
        return 0;
    if (is_obj) {
        q = skip_string(p, e);
        if (!q)
            return -1;
        if (key) {
            key->type = MUSE_JSON_STRING;
            key->p = p;
            key->n = (size_t)(q - p);
        }
        p = ws(q, e);
        if (p >= e || *p != ':')
            return -1;
        p = ws(p + 1, e);
    }
    q = skip_value(p, e, 1, &t);
    if (!q)
        return -1;
    elem->type = t;
    elem->p = p;
    elem->n = (size_t)(q - p);
    *it = (size_t)(q - c->p);
    return 1;
}

/* Compare an object key (string value with quotes) with seg[0..n). */
static int key_eq(const muse_json_val *k, const char *seg, size_t n)
{
    char tmp[128];
    long l;
    /* fast path: no escapes */
    if (k->n == n + 2 && memcmp(k->p + 1, seg, n) == 0)
        return 1;
    if (n >= sizeof tmp || !memchr(k->p, '\\', k->n))
        return 0;
    l = muse_json_str(k, tmp, sizeof tmp);
    return l == (long)n && memcmp(tmp, seg, n) == 0;
}

int muse_json_get_in(const muse_json_val *root, const char *path,
                     muse_json_val *out)
{
    muse_json_val cur = *root, k, v;
    const char *seg = path;

    while (seg && *seg) {
        const char *dot = strchr(seg, '.');
        size_t n = dot ? (size_t)(dot - seg) : strlen(seg);
        size_t it = 0;
        int r, found = 0;

        if (cur.type == MUSE_JSON_OBJECT) {
            while ((r = muse_json_iter(&cur, &it, &k, &v)) == 1) {
                if (key_eq(&k, seg, n)) {
                    found = 1;
                    break;
                }
            }
        } else if (cur.type == MUSE_JSON_ARRAY) {
            unsigned long idx = 0, i = 0;
            size_t j;
            if (n == 0)
                return -1;
            for (j = 0; j < n; j++) {
                if (seg[j] < '0' || seg[j] > '9')
                    return -1;
                idx = idx * 10 + (unsigned long)(seg[j] - '0');
            }
            while ((r = muse_json_iter(&cur, &it, NULL, &v)) == 1) {
                if (i++ == idx) {
                    found = 1;
                    break;
                }
            }
        }
        if (!found)
            return -1;
        cur = v;
        seg = dot ? dot + 1 : NULL;
    }
    *out = cur;
    return 0;
}

int muse_json_get(const char *json, size_t n, const char *path,
                  muse_json_val *out)
{
    muse_json_val root;
    if (muse_json_parse(json, n, &root) != 0)
        return -1;
    return muse_json_get_in(&root, path, out);
}

static size_t put_utf8(char *o, unsigned long cp)
{
    if (cp < 0x80) {
        o[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        o[0] = (char)(0xc0 | (cp >> 6));
        o[1] = (char)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (cp < 0x10000) {
        o[0] = (char)(0xe0 | (cp >> 12));
        o[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
        o[2] = (char)(0x80 | (cp & 0x3f));
        return 3;
    }
    o[0] = (char)(0xf0 | (cp >> 18));
    o[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
    o[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
    o[3] = (char)(0x80 | (cp & 0x3f));
    return 4;
}

long muse_json_str(const muse_json_val *v, char *buf, size_t cap)
{
    const char *p, *e;
    size_t len = 0;
    char tmp[4];

    if (v->type != MUSE_JSON_STRING || v->n < 2)
        return -1;
    p = v->p + 1;
    e = v->p + v->n - 1;
    while (p < e) {
        size_t k, w;
        if (*p != '\\') {
            tmp[0] = *p++;
            w = 1;
        } else {
            unsigned long cp, lo;
            p++;
            if (p >= e)
                return -1;
            switch (*p) {
            case 'b': tmp[0] = '\b'; w = 1; p++; break;
            case 'f': tmp[0] = '\f'; w = 1; p++; break;
            case 'n': tmp[0] = '\n'; w = 1; p++; break;
            case 'r': tmp[0] = '\r'; w = 1; p++; break;
            case 't': tmp[0] = '\t'; w = 1; p++; break;
            case 'u':
                if (e - p < 5 || hex4(p + 1, &cp) != 0)
                    return -1;
                p += 5;
                if (cp >= 0xd800 && cp <= 0xdbff && e - p >= 6 && p[0] == '\\' &&
                    p[1] == 'u' && hex4(p + 2, &lo) == 0 && lo >= 0xdc00 &&
                    lo <= 0xdfff) {
                    cp = 0x10000UL + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                    p += 6;
                } else if (cp >= 0xd800 && cp <= 0xdfff) {
                    cp = 0xfffd; /* lone surrogate */
                }
                w = put_utf8(tmp, cp);
                break;
            default:
                tmp[0] = *p++;
                w = 1;
                break;
            }
        }
        for (k = 0; k < w; k++) {
            if (buf && len + 1 < cap)
                buf[len] = tmp[k];
            len++;
        }
    }
    if (buf && cap > 0)
        buf[len < cap ? len : cap - 1] = '\0';
    return (long)len;
}

int muse_json_ulong(const muse_json_val *v, unsigned long *out)
{
    const char *p, *e;
    unsigned long r = 0;
    if (v->type != MUSE_JSON_NUMBER)
        return -1;
    p = v->p;
    e = v->p + v->n;
    if (p < e && *p == '-') {
        *out = 0;
        return 0;
    }
    while (p < e && *p >= '0' && *p <= '9') {
        unsigned long d = (unsigned long)(*p - '0');
        if (r > (~0UL - d) / 10)
            r = ~0UL;
        else
            r = r * 10 + d;
        p++;
    }
    *out = r;
    return 0;
}

size_t muse_json_escape(const char *s, size_t n, char *buf, size_t cap)
{
    static const char HX[] = "0123456789abcdef";
    size_t len = 0, i;
    char tmp[6];

#define EMIT(c) do { if (buf && len + 1 < cap) buf[len] = (c); len++; } while (0)
    EMIT('"');
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        size_t w = 0, k;
        switch (c) {
        case '"': tmp[0] = '\\'; tmp[1] = '"'; w = 2; break;
        case '\\': tmp[0] = '\\'; tmp[1] = '\\'; w = 2; break;
        case '\n': tmp[0] = '\\'; tmp[1] = 'n'; w = 2; break;
        case '\r': tmp[0] = '\\'; tmp[1] = 'r'; w = 2; break;
        case '\t': tmp[0] = '\\'; tmp[1] = 't'; w = 2; break;
        default:
            if (c < 0x20) {
                tmp[0] = '\\'; tmp[1] = 'u'; tmp[2] = '0'; tmp[3] = '0';
                tmp[4] = HX[c >> 4]; tmp[5] = HX[c & 15];
                w = 6;
            } else {
                tmp[0] = (char)c;
                w = 1;
            }
        }
        for (k = 0; k < w; k++)
            EMIT(tmp[k]);
    }
    EMIT('"');
#undef EMIT
    if (buf && cap > 0)
        buf[len < cap ? len : cap - 1] = '\0';
    return len;
}
