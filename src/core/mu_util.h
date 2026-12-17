/* mu_util.h - allocator, growable buffer, encoders (internal, C89). */
#ifndef MU_UTIL_H
#define MU_UTIL_H

#include "mu_int.h"

typedef struct {
    void *user;
    void *(*alloc)(void *user, size_t n);
    void (*free)(void *user, void *p);
} mu_alloc;

void *mu_malloc(const mu_alloc *a, size_t n);
void mu_free(const mu_alloc *a, void *p);
char *mu_strdup(const mu_alloc *a, const char *s);
char *mu_strndup(const mu_alloc *a, const char *s, size_t n);

/* 64-bit value as two 32-bit halves (no long long in C89). */
typedef struct {
    mu_u32 lo, hi;
} mu_u64;

/* Growable byte buffer. Any failed append sets err; later appends no-op. */
typedef struct {
    mu_u8 *p;
    size_t len, cap;
    const mu_alloc *a;
    int err;
} mu_buf;

void mu_buf_init(mu_buf *b, const mu_alloc *a);
int mu_buf_reserve(mu_buf *b, size_t extra);
void mu_buf_put(mu_buf *b, const void *data, size_t n);
void mu_buf_putc(mu_buf *b, int c);
void mu_buf_puts(mu_buf *b, const char *s);
void mu_buf_put_ulong(mu_buf *b, unsigned long v);
/* Remove the first n bytes. */
void mu_buf_consume(mu_buf *b, size_t n);
void mu_buf_reset(mu_buf *b);
void mu_buf_free(mu_buf *b);
/* Wipe the contents before freeing (credentials, plaintext). */
void mu_buf_wipe_free(mu_buf *b);

/* encodeURIComponent semantics. */
void mu_buf_put_urlenc(mu_buf *b, const char *s);
/* Standard base64 with padding. */
void mu_buf_put_base64(mu_buf *b, const mu_u8 *data, size_t n);
/* Decode standard base64 (padding optional, no white space) into out.
 * Returns the decoded length, or -1 if invalid or longer than cap. */
long mu_base64_decode(const char *s, size_t n, mu_u8 *out, size_t cap);
/* Decode hex (either case); n must be even. Returns length or -1. */
long mu_hex_decode(const char *s, size_t n, mu_u8 *out, size_t cap);
/* Lowercase hex. */
void mu_buf_put_hex(mu_buf *b, const mu_u8 *data, size_t n);
/* RFC 4122 v4 UUID from 16 random bytes. */
void mu_buf_put_uuid(mu_buf *b, const mu_u8 rnd[16]);

/* ASCII case-insensitive compare of n bytes; 0 when equal. */
int mu_strncasecmp(const char *a, const char *b, size_t n);

#endif
