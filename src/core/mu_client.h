/* mu_client.h - client internals shared by mu_client.c, mu_chat.c and
 * mu_voice.c. */
#ifndef MU_CLIENT_H
#define MU_CLIENT_H

#include "muse/muse.h"
#include "muse/muse_json.h"
#include "mu_noise.h"
#include "mu_proto.h"
#include "mu_ws.h"

#define MU_WS_MAX     65535UL /* Noise message limit = WebSocket message cap */
#define MU_SCRATCH    65536UL
#define MU_MAX_HEAD   16384UL /* HTTP upgrade response head */
#define MU_PING_TIMEOUT_MS 10000L

/* WebSocket close codes used by the reference client. */
#define MU_CLOSE_NORMAL     4001
#define MU_CLOSE_HEARTBEAT  4002
#define MU_CLOSE_HANDSHAKE  4003
#define MU_CLOSE_DECRYPT    4004
#define MU_CLOSE_ENCRYPT    4005

typedef struct mu_stream {
    struct mu_stream *next;
    struct muse_client *c;
    long id;
    int service, mode, open_body;
    int done, got_response, status, err_body, ack_seen, remote_done;
    int has_deadline;
    unsigned long t0;
    long timeout_ms;
    /* one-shot internal timer (mu_stream_wake); NULL when not armed */
    void (*wake)(struct mu_stream *s);
    unsigned long wake_t0;
    long wake_ms;
    muse_stream_handlers h;
    void *user;
    void *aux; /* internal helper context, freed with the stream */
    mu_buf body, line;
    size_t scan; /* NDJSON: bytes of line already searched for '\n' */
    unsigned long reset_code;  /* from a server Reset */
    char reset_reason[128];    /* from a server Reset, NUL-terminated */
} mu_stream;

struct muse_client {
    muse_config cfg; /* strings below are owned copies */
    char *s_gateway, *s_app_id, *s_app_version, *s_ua, *s_origin, *s_lang;
    mu_alloc alloc;

    muse_state_fn state_fn;
    void *state_user;
    int state, last_err, vm_kind, close_code, upgrade_status;

    mu_url url;
    int transport_open, ws_up, close_sent, closing;
    char ws_key[32];
    mu_buf in;   /* STREAM: unparsed bytes from the transport */
    mu_buf frag; /* fragmented WebSocket message */
    mu_buf wbuf; /* outgoing WebSocket frame */
    mu_buf pt;   /* outgoing plaintext ServiceRequest */
    mu_buf nbuf; /* outgoing NoiseTransportFrame chunk */
    int frag_active, frag_op;
    mu_u8 *rx;   /* MU_SCRATCH: transport reads */
    mu_u8 *cbuf; /* MU_SCRATCH + 16: crypto scratch */

    mu_noise_hs hs;
    mu_u8 cnonce[32], h1[32];
    char *notary; /* kept until the handshake ends (confidential VMs) */
    mu_cipher tx, rxc;
    mu_reasm reasm;

    mu_stream *streams;
    long next_id;
    int in_cb;  /* > 0 while an embedder callback runs */
    int depth;  /* > 0 while the library is processing; defers reaping */
    unsigned long gen; /* bumped whenever the connection is torn down */

    unsigned long t_connect, t_hb, t_ping;
    long ping_stream;

    /* chat */
    long chat_sub;
    muse_chat_cursor cursor;
    char node_id[40];
};

/* Run a callback with the reentrancy counter held. */
#define MU_CB(c, call) do { (c)->in_cb++; call; (c)->in_cb--; } while (0)

void mu_log(muse_client *c, int level, const char *msg);
void mu_log_num(muse_client *c, int level, const char *msg, long num);
int mu_random(muse_client *c, mu_u8 *buf, size_t n);
/* Append s as a JSON string literal. */
void mu_buf_put_json_str(mu_buf *b, const char *s);
/* Is v a JSON string equal to s (after unescaping, up to 63 bytes)? */
int mu_json_eq(const struct muse_json_val *v, const char *s);
/* Reap finished streams when no callback is running. */
void mu_reap(muse_client *c);
/* Tear down the connection with err; close_code 0 sends no close frame. */
void mu_conn_fail(muse_client *c, int err, int close_code);

/* Start a request (muse_request) and also return the stream object, so
 * internal helpers can attach aux and point user at the stream. */
long mu_start(muse_client *c, const char *verb, const char *path,
              const mu_u8 *body, size_t body_len, const muse_request_opts *o,
              const muse_stream_handlers *h, void *user, mu_stream **out);
/* Reset the stream towards the server (if connected) and finish it. */
void mu_stream_abort(muse_client *c, mu_stream *s, int err);
/* Open stream by id, or NULL. */
mu_stream *mu_find_stream(muse_client *c, long id);
/* (Re)arm the inactivity deadline of s: ms from now (needs a clock). */
void mu_stream_deadline(muse_client *c, mu_stream *s, long ms);
/* Call fn(s) once from the timer code, ms from now, unless s is done by
 * then. Returns 0, or -1 without a clock (the timer would never fire). */
int mu_stream_wake(muse_client *c, mu_stream *s, long ms,
                   void (*fn)(mu_stream *s));



#endif
