/* muse_wasm.h - optional browser backend for libmuse (Emscripten).
 *
 * Provides a muse_platform (crypto.getRandomValues, performance.now,
 * console log), a wall clock for muse_auth_config.unix_time (Date.now) and
 * STREAM transports over libcurl.js (https://github.com/ading2210/libcurl.js):
 * TLS runs inside libcurl.js's WASM (Mozilla CA bundle, host name checked)
 * and the TCP connection is carried by a Wisp proxy, so the browser's CORS
 * rules do not apply and the proxy only sees ciphertext. Plain TCP (ws://,
 * http://, for local test mocks) goes over a raw Wisp stream.
 *
 * Browsers are event driven, so sockets come in two modes:
 *   MUSE_WASM_PULL  connect() and recv() suspend the WASM stack (Asyncify)
 *                   until the browser delivers. For muse_auth (the built-in
 *                   HTTP/1.1 client) and muse_poll(). Enter such call chains
 *                   through an async export (ccall(..., {async: true})), one
 *                   at a time.
 *   MUSE_WASM_PUSH  connect() returns at once and sends are queued until the
 *                   socket is open; recv is NULL. Received bytes go to
 *                   muse_feed() of the bound client, EOF or failure to
 *                   muse_feed_eof(), and muse_tick() runs every 100 ms while
 *                   the socket is open. No Asyncify needed.
 *
 * C89, no Emscripten headers. Link with --js-library library_muse.js and
 * -sASYNCIFY, and hand the loaded libcurl.js object (after load_wasm() and
 * set_websocket()) to the module factory as the "libcurl" property.
 *
 * This is NOT part of the portable core.
 */
#ifndef MUSE_WASM_H
#define MUSE_WASM_H

#include "muse/muse.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Log levels up to and including max_level go to the console (or to the
 * module's onLog(level, text) if set); max_level < 0 disables logging. */
void muse_wasm_platform(muse_platform *p, int max_level);
/* Seconds since 1970-01-01 UTC, for muse_auth_config.unix_time. */
unsigned long muse_wasm_unix_time(void *user);

#define MUSE_WASM_PULL 0
#define MUSE_WASM_PUSH 1

typedef struct muse_wasm_socket muse_wasm_socket;

/* Returns 0 or a negative error. Each socket holds one connection at a
 * time. */
int muse_wasm_socket_new(int mode, muse_wasm_socket **out);
void muse_wasm_socket_free(muse_wasm_socket *s);
/* Fill a STREAM transport that uses s. */
void muse_wasm_socket_transport(muse_wasm_socket *s, muse_transport *tr);
/* Push mode: the client that gets the data, EOF and timer ticks. Bind it
 * before muse_connect(); NULL unbinds. */
void muse_wasm_socket_bind(muse_wasm_socket *s, muse_client *c);
/* Human-readable reason of the last failure ("" if none). */
const char *muse_wasm_socket_error(muse_wasm_socket *s);

/* Called by library_muse.js for push sockets; not for direct use. */
void muse_wasm_on_data(muse_wasm_socket *s, const unsigned char *p, size_t n);
void muse_wasm_on_eof(muse_wasm_socket *s);
void muse_wasm_on_tick(muse_wasm_socket *s);

#ifdef __cplusplus
}
#endif

#endif
