/* muse_win32.h - optional Win32 backend for libmuse.
 *
 * Provides a muse_platform (BCryptGenRandom with a CryptGenRandom
 * fallback, QueryPerformanceCounter with a GetTickCount fallback, stderr
 * log) and a STREAM transport over Winsock2 + Schannel (TLS 1.2/1.3,
 * server certificate chain and host name verified with CryptoAPI).
 *
 * Same interface as backends/posix/muse_posix.h. C89; builds with MSVC
 * and mingw-w64. Link with ws2_32, secur32, crypt32 and advapi32.
 * Needs Windows 7 or later (TLS 1.2 in Schannel); TLS 1.3 is used where
 * Schannel offers it (Windows 11, Server 2022). Revocation is not checked,
 * as in the POSIX backend.
 *
 * This is NOT part of the portable core.
 */
#ifndef MUSE_WIN32_H
#define MUSE_WIN32_H

#include "muse/muse.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Log levels up to and including max_level are written to stderr;
 * max_level < 0 disables logging. */
void muse_win32_platform(muse_platform *p, int max_level);

typedef struct muse_win32_tls muse_win32_tls;

/* ca_file: PEM bundle; if given (or $MUSE_CA_FILE is set), the server
 * chain must end in one of its certificates and the Windows root store is
 * not consulted. NULL without $MUSE_CA_FILE uses the Windows root store.
 * connect_timeout_ms <= 0 means 10000. Returns 0 or a negative error.
 * Each object holds one connection at a time. */
int muse_win32_tls_new(const char *ca_file, long connect_timeout_ms,
                       muse_win32_tls **out);
void muse_win32_tls_free(muse_win32_tls *t);
/* Fill a STREAM transport that uses t. */
void muse_win32_tls_transport(muse_win32_tls *t, muse_transport *tr);
/* Human-readable reason of the last failure ("" if none). */
const char *muse_win32_tls_error(const muse_win32_tls *t);

#ifdef __cplusplus
}
#endif

#endif
