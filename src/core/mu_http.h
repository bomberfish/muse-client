/* mu_http.h - HTTP/1.1 client helpers for the auth layer (internal, C89). */
#ifndef MU_HTTP_H
#define MU_HTTP_H

#include "muse/muse_auth.h"
#include "mu_util.h"

struct muse_http_response {
    int status;
    mu_buf body;
    size_t max;
};

/* Parse http[s]://host[:port][/path][?query]. target points into url (the
 * path, or "" for the root). Rejects userinfo and fragments.
 * Returns 0 or -1. */
int mu_http_url_parse(const char *url, int *tls, char *host, size_t host_cap,
                      unsigned *port, const char **target);

/* Find a header in an HTTP response head (case-insensitive name). */
int mu_http_find_header(const char *head, size_t n, const char *name,
                        const char **v, size_t *vn);

/* Decode a chunked body. Returns 1 when complete (out receives the data if
 * not NULL), 0 when more input is needed, -1 on malformed input. */
int mu_http_dechunk(const mu_u8 *p, size_t n, mu_buf *out);

void mu_http_response_init(muse_http_response *rs, const mu_alloc *a,
                           size_t max);
void mu_http_response_free(muse_http_response *rs);

#endif
