/* muse_wasm.c - browser backend for libmuse (Emscripten + libcurl.js).
 * The browser side lives in library_muse.js. C89. */
#include <stdlib.h>
#include <string.h>

#include "muse_wasm.h"

/* ---- imports from library_muse.js ---- */
extern int muse_js_random(unsigned char *buf, size_t n);
extern unsigned long muse_js_now_ms(void);
extern unsigned long muse_js_unix_time(void);
extern void muse_js_log(int level, const char *msg);
extern int muse_js_sock_new(muse_wasm_socket *s, int mode, char *err,
                            size_t err_cap);
extern void muse_js_sock_free(int id);
/* pull: suspends until open or failed (Asyncify) */
extern int muse_js_sock_connect_wait(int id, const char *host, unsigned port,
                                     int tls);
/* push: starts connecting, returns at once */
extern int muse_js_sock_open(int id, const char *host, unsigned port, int tls);
extern long muse_js_sock_send(int id, const unsigned char *buf, size_t n);
/* pull: buffered bytes (>0), 0 if none, negative at EOF/failure */
extern long muse_js_sock_take(int id, unsigned char *buf, size_t cap);
/* pull: suspends until data, EOF or timeout (Asyncify) */
extern int muse_js_sock_wait(int id, long timeout_ms);
extern void muse_js_sock_close(int id);

struct muse_wasm_socket {
    int id;
    int mode;
    muse_client *c;
    char err[192];
};

/* ---- platform ---- */

static int g_max_level = -1;

static int w_random(void *user, unsigned char *buf, size_t n)
{
    (void)user;
    return muse_js_random(buf, n) == 0 ? 0 : -1;
}

static unsigned long w_now(void *user)
{
    (void)user;
    return muse_js_now_ms();
}

static void w_log(void *user, int level, const char *msg)
{
    (void)user;
    if (level <= g_max_level)
        muse_js_log(level, msg);
}

void muse_wasm_platform(muse_platform *p, int max_level)
{
    memset(p, 0, sizeof *p);
    g_max_level = max_level;
    p->random = w_random;
    p->now_ms = w_now;
    p->log = w_log;
}

unsigned long muse_wasm_unix_time(void *user)
{
    (void)user;
    return muse_js_unix_time();
}

/* ---- sockets ---- */

int muse_wasm_socket_new(int mode, muse_wasm_socket **out)
{
    muse_wasm_socket *s;
    if (!out || (mode != MUSE_WASM_PULL && mode != MUSE_WASM_PUSH))
        return MUSE_EARG;
    *out = NULL;
    s = (muse_wasm_socket *)malloc(sizeof *s);
    if (!s)
        return MUSE_ENOMEM;
    memset(s, 0, sizeof *s);
    s->mode = mode;
    s->id = muse_js_sock_new(s, mode, s->err, sizeof s->err);
    if (s->id <= 0) {
        free(s);
        return MUSE_ENOMEM;
    }
    *out = s;
    return MUSE_OK;
}

void muse_wasm_socket_free(muse_wasm_socket *s)
{
    if (!s)
        return;
    muse_js_sock_close(s->id);
    muse_js_sock_free(s->id);
    free(s);
}

void muse_wasm_socket_bind(muse_wasm_socket *s, muse_client *c)
{
    if (s)
        s->c = c;
}

const char *muse_wasm_socket_error(muse_wasm_socket *s)
{
    return s ? s->err : "";
}

static int t_connect(void *user, const char *host, unsigned port, int tls,
                     const char *url)
{
    muse_wasm_socket *s = (muse_wasm_socket *)user;
    (void)url;
    s->err[0] = '\0';
    if (s->mode == MUSE_WASM_PULL)
        return muse_js_sock_connect_wait(s->id, host, port, tls) == 0 ? 0 : -1;
    return muse_js_sock_open(s->id, host, port, tls) == 0 ? 0 : -1;
}

static long t_send(void *user, const unsigned char *buf, size_t n)
{
    muse_wasm_socket *s = (muse_wasm_socket *)user;
    return muse_js_sock_send(s->id, buf, n);
}

static long t_recv(void *user, unsigned char *buf, size_t cap, long timeout_ms)
{
    muse_wasm_socket *s = (muse_wasm_socket *)user;
    long r = muse_js_sock_take(s->id, buf, cap);
    if (r != 0 || timeout_ms == 0)
        return r;
    if (muse_js_sock_wait(s->id, timeout_ms) <= 0)
        return 0;
    return muse_js_sock_take(s->id, buf, cap);
}

static void t_close(void *user)
{
    muse_wasm_socket *s = (muse_wasm_socket *)user;
    muse_js_sock_close(s->id);
}

void muse_wasm_socket_transport(muse_wasm_socket *s, muse_transport *tr)
{
    memset(tr, 0, sizeof *tr);
    tr->kind = MUSE_TRANSPORT_STREAM;
    tr->user = s;
    tr->connect = t_connect;
    tr->send = t_send;
    tr->recv = s && s->mode == MUSE_WASM_PULL ? t_recv : NULL;
    tr->close = t_close;
}

/* ---- push-mode events ---- */

void muse_wasm_on_data(muse_wasm_socket *s, const unsigned char *p, size_t n)
{
    if (s && s->c)
        (void)muse_feed(s->c, p, n);
}

void muse_wasm_on_eof(muse_wasm_socket *s)
{
    if (s && s->c)
        (void)muse_feed_eof(s->c);
}

void muse_wasm_on_tick(muse_wasm_socket *s)
{
    if (s && s->c)
        (void)muse_tick(s->c);
}
