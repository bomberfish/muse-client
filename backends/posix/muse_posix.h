/* muse_posix.h - optional POSIX reference backend for libmuse.
 *
 * Provides a muse_platform (/dev/urandom, CLOCK_MONOTONIC, stderr log) and
 * a STREAM transport over BSD sockets + mbedTLS 4.x (TLS 1.2/1.3, server
 * certificate and hostname verified against a CA bundle).
 *
 * This is NOT part of the portable core: it needs POSIX.1-2001 and C99
 * (the mbedTLS 4 headers use inline functions). Embedders on other
 * platforms write their own transport against include/muse/muse.h.
 */
#ifndef MUSE_POSIX_H
#define MUSE_POSIX_H

#include "muse/muse.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Log levels up to and including max_level are written to stderr;
 * max_level < 0 disables logging. */
void muse_posix_platform(muse_platform *p, int max_level);

typedef struct muse_posix_tls muse_posix_tls;

/* ca_file: PEM bundle. NULL tries $MUSE_CA_FILE, then common system
 * locations (/etc/ssl/cert.pem, /etc/ssl/certs/ca-certificates.crt, ...).
 * connect_timeout_ms <= 0 means 10000. Returns 0 or a negative error. */
int muse_posix_tls_new(const char *ca_file, long connect_timeout_ms,
                       muse_posix_tls **out);
void muse_posix_tls_free(muse_posix_tls *t);
/* Fill a STREAM transport that uses t. */
void muse_posix_tls_transport(muse_posix_tls *t, muse_transport *tr);
/* Human-readable reason of the last failure ("" if none). */
const char *muse_posix_tls_error(const muse_posix_tls *t);

#ifdef __cplusplus
}
#endif

#endif
