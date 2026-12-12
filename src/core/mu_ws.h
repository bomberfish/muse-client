/* mu_ws.h - RFC 6455 WebSocket client framing, no I/O (internal, C89). */
#ifndef MU_WS_H
#define MU_WS_H

#include "mu_util.h"

#define MU_WS_CONT   0x0
#define MU_WS_TEXT   0x1
#define MU_WS_BINARY 0x2
#define MU_WS_CLOSE  0x8
#define MU_WS_PING   0x9
#define MU_WS_PONG   0xA

/* Parsed ws[s]://host[:port]/path URL. Strings point into storage. */
typedef struct {
    int tls;
    unsigned port;
    char host[256];
    char path[512]; /* path without query, at least "/" */
} mu_url;

/* Returns 0 or -1. Rejects userinfo, queries and fragments. */
int mu_url_parse(const char *url, mu_url *out);

/* key_b64: 24-char base64 of 16 random bytes. target is path?query.
 * origin and user_agent may be NULL. */
void mu_ws_build_upgrade(mu_buf *out, const mu_url *u, const char *target,
                         const char *key_b64, const char *user_agent,
                         const char *origin);

/* Look for the end of the HTTP response head ("\r\n\r\n").
 * Returns the head length including the terminator, or 0 if incomplete. */
size_t mu_ws_head_len(const mu_u8 *p, size_t n);

/* Validate a 101 upgrade response head. *status receives the HTTP status
 * (0 when unparseable). Returns 0 on success, -1 otherwise. */
int mu_ws_check_upgrade(const char *head, size_t n, const char *key_b64,
                        int *status);

/* Append a masked client frame. */
void mu_ws_put_frame(mu_buf *out, int opcode, int fin, const mu_u8 *data,
                     size_t n, const mu_u8 mask[4]);

typedef struct {
    int fin, opcode;
    size_t header_len, payload_len;
} mu_ws_frame;

/* Parse a server frame header. Returns 1 when the whole frame
 * (header + payload) is available, 0 when more data is needed, -1 on a
 * protocol error (masked server frame, reserved bits, bad control frame,
 * payload larger than max). */
int mu_ws_parse(const mu_u8 *p, size_t n, size_t max, mu_ws_frame *f);

#endif
