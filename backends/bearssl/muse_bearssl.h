/* muse_bearssl.h - optional BearSSL backend for libmuse.
 *
 * A TLS layer, not a whole platform: it turns a plain byte-stream
 * muse_transport that you provide (TCP or anything reliable) into a TLS
 * STREAM transport for the core, using BearSSL 0.6 (third_party/bearssl).
 * TLS 1.2 only (BearSSL has no TLS 1.3); the server chain and host name are
 * checked against the trust anchors you add. Revocation is not checked, as
 * in the other backends.
 *
 * No malloc and no file, socket or OS calls: the caller provides
 *   - the memory (muse_bearssl_tls_size() bytes, kept until _tls_free);
 *   - the lower transport;
 *   - random bytes, and optionally a millisecond clock and the wall time
 *     (the same functions as the host's muse_platform);
 *   - the trust anchors, as PEM text or as BearSSL anchor arrays (for
 *     example from "brssl ta").
 *
 * C89. The vendored BearSSL itself needs a C99 compiler (stdint.h, inline);
 * see the Makefile target "bearssl". This is NOT part of the portable core.
 */
#ifndef MUSE_BEARSSL_H
#define MUSE_BEARSSL_H

#include "muse/muse.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct muse_bearssl_config {
    /* Plain STREAM transport. Its connect() is always called with tls=0
     * and url=NULL. For ws:// and http:// (tls=0 from the core) the TLS
     * layer is bypassed and calls go straight to it. */
    muse_transport lower;
    /* Host hooks, called with host_user. random is required. */
    void *host_user;
    int (*random)(void *user, unsigned char *buf, size_t n);
    /* Optional monotonic milliseconds: makes connect_timeout_ms a total
     * handshake limit (without it, each read during the handshake may
     * take that long). */
    unsigned long (*now_ms)(void *user);
    /* Optional wall clock, seconds since 1970-01-01 UTC, for certificate
     * validity. Without it BearSSL's own OS clock is used where it has
     * one (time() on Unix, GetSystemTimeAsFileTime on Windows); with
     * neither, every certificate is refused ("time unknown"). */
    unsigned long (*unix_time)(void *user);
    long connect_timeout_ms; /* <= 0 means 10000 */
} muse_bearssl_config;

void muse_bearssl_config_init(muse_bearssl_config *cfg);

typedef struct muse_bearssl_tls muse_bearssl_tls;

/* Use for static storage with the right alignment, e.g.
 *   static muse_bearssl_align mem[60000 / sizeof(muse_bearssl_align)]; */
typedef union muse_bearssl_align {
    double d;
    long l;
    void *p;
    void (*f)(void);
} muse_bearssl_align;

/* Bytes of memory needed for room for max_anchors trust anchors (1 KiB of
 * name and key data is reserved per anchor; the pool is shared, so a root
 * bundle averages out). About 37 KiB plus 1.1 KiB per anchor. */
size_t muse_bearssl_tls_size(unsigned max_anchors);

/* mem must be aligned for any object (malloc, or an array of
 * muse_bearssl_align) and at least muse_bearssl_tls_size(max_anchors)
 * bytes. The config is copied. Returns MUSE_OK, MUSE_EARG or
 * MUSE_ETOOBIG (len too small). */
int muse_bearssl_tls_init(void *mem, size_t len, unsigned max_anchors,
                          const muse_bearssl_config *cfg,
                          muse_bearssl_tls **out);

/* Add every CERTIFICATE in a PEM text as a trust anchor (CA flag from the
 * certificate's basicConstraints; a non-CA certificate pins that server
 * key). Other PEM objects are skipped. *added (may be NULL) gets the
 * number added, also on failure. Returns MUSE_OK, MUSE_EPROTO (bad PEM or
 * certificate), MUSE_ETOOBIG (out of room; the anchors added before are
 * kept) or MUSE_ESTATE (while connected). */
int muse_bearssl_tls_add_pem(muse_bearssl_tls *t, const char *pem,
                             size_t len, unsigned *added);

/* Add n anchors from an array of br_x509_trust_anchor (declared as void
 * so this header does not need bearssl.h). Only the structures are
 * copied: the names and keys they point to must stay valid. */
int muse_bearssl_tls_add_anchors(muse_bearssl_tls *t, const void *anchors,
                                 size_t n);
unsigned muse_bearssl_tls_anchor_count(const muse_bearssl_tls *t);

/* Fill a STREAM transport that uses t. One connection at a time. */
void muse_bearssl_tls_transport(muse_bearssl_tls *t, muse_transport *tr);
/* Human-readable reason of the last failure ("" if none). Certificate
 * failures start with "certificate". */
const char *muse_bearssl_tls_error(const muse_bearssl_tls *t);
/* BearSSL error code of the last TLS failure (BR_ERR_*, 0 if none). */
int muse_bearssl_tls_br_error(const muse_bearssl_tls *t);
/* Close any connection and wipe the context. The memory stays yours. */
void muse_bearssl_tls_free(muse_bearssl_tls *t);

#ifdef __cplusplus
}
#endif

#endif
