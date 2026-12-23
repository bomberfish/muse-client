/*
 * muse.h - portable C89 client library for the Muse (Hatch) agent.
 *
 * Layers
 *   core       protocol + state machine; no I/O, no OS headers
 *   transport  embedder callbacks: connect / send / recv / close
 *   platform   embedder callbacks: random bytes, clock, allocator, log
 *
 * Threading: none. The library is single threaded and never blocks except
 * inside the embedder's own recv() callback. Drive it with muse_poll(), or
 * push received bytes with muse_feed() if your I/O is event driven.
 * Callbacks run inside muse_poll()/muse_feed()/muse_tick(). From inside a
 * callback you may start requests, write to or cancel streams and call
 * muse_disconnect(); you must not call muse_client_free().
 *
 * Credentials: the library never stores credentials. It asks the embedder
 * for them (muse_credentials_fn) at every connect, uses them to build the
 * WebSocket URL, and wipes its copy as soon as the upgrade request has been
 * handed to the transport (the notary token, needed again for confidential
 * VMs, is wiped when the Noise handshake ends). Credentials are never
 * logged.
 *
 * Unless stated otherwise functions return MUSE_OK (0) or a negative
 * MUSE_E* code. Strings are NUL-terminated UTF-8. Lengths are bytes.
 */
#ifndef MUSE_H
#define MUSE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MUSE_VERSION_MAJOR 0
#define MUSE_VERSION_MINOR 1
#define MUSE_VERSION_STRING "0.1.0"

/* ---- errors ------------------------------------------------------------ */
#define MUSE_OK            0
#define MUSE_ENOMEM       -1  /* allocator returned NULL */
#define MUSE_EARG         -2  /* bad argument */
#define MUSE_ESTATE       -3  /* call not valid in current state */
#define MUSE_EIO          -4  /* transport callback failed */
#define MUSE_EPROTO       -5  /* malformed data from the server */
#define MUSE_ECRYPTO      -6  /* handshake / decryption failure */
#define MUSE_EAUTH        -7  /* gateway rejected credentials (HTTP 401/403) */
#define MUSE_ETIMEOUT     -8
#define MUSE_ECLOSED      -9  /* connection closed (see muse_close_code) */
#define MUSE_EUNSUPPORTED -10 /* e.g. confidential VM without RV key */
#define MUSE_ETOOBIG      -11 /* exceeds a configured size limit */
#define MUSE_EREMOTE      -12 /* server returned an application error */
#define MUSE_ERANDOM      -13 /* random callback failed */
#define MUSE_ETRUST       -14 /* attestation callback rejected the VM */
#define MUSE_ECANCELLED   -15 /* stream cancelled locally */

const char *muse_strerror(int err);

/* ---- embedder interfaces ---------------------------------------------- */

/* Transport kinds. */
#define MUSE_TRANSPORT_STREAM    0 /* reliable byte stream (TLS socket);
                                      the library speaks HTTP + WebSocket */
#define MUSE_TRANSPORT_WEBSOCKET 1 /* embedder speaks WebSocket; send/recv
                                      carry whole binary messages */

/* Largest WebSocket message the protocol uses (Noise message limit).
 * WEBSOCKET transports are always given a recv buffer at least this big. */
#define MUSE_MAX_WS_MESSAGE 65535

typedef struct muse_transport {
    int kind; /* MUSE_TRANSPORT_* */
    void *user;
    /* Open the connection to host:port; tls is 1 for wss, 0 for ws.
     *   STREAM:    url is NULL; open a byte stream (TLS if tls is 1).
     *   WEBSOCKET: url is the full wss:// URL including credentials in the
     *              query string: never log it.
     * Return 0 on success, negative on failure. */
    int (*connect)(void *user, const char *host, unsigned port, int tls,
                   const char *url);
    /* Write all n bytes (STREAM) or one binary message (WEBSOCKET).
     * Return n on success, negative on failure. */
    long (*send)(void *user, const unsigned char *buf, size_t n);
    /* Read. STREAM: up to cap bytes. WEBSOCKET: exactly one binary message.
     * Wait at most timeout_ms (0 = do not wait, negative = no limit).
     * Return >0 bytes, 0 on timeout, negative on error or EOF.
     * May be NULL if the embedder pushes data with muse_feed(). */
    long (*recv)(void *user, unsigned char *buf, size_t cap, long timeout_ms);
    void (*close)(void *user);
} muse_transport;

#define MUSE_LOG_ERROR 0
#define MUSE_LOG_WARN  1
#define MUSE_LOG_INFO  2
#define MUSE_LOG_DEBUG 3

typedef struct muse_platform {
    void *user;
    /* Fill buf with n cryptographically secure random bytes. Required.
     * Return 0 on success. */
    int (*random)(void *user, unsigned char *buf, size_t n);
    /* Monotonic milliseconds; wrapping at 2^32 is fine. Optional: without
     * it, heartbeats and timeouts are disabled. */
    unsigned long (*now_ms)(void *user);
    /* Optional allocator; both NULL means malloc/free. */
    void *(*alloc)(void *user, size_t n);
    void (*free)(void *user, void *p);
    /* Optional log sink. Messages never contain credentials or content. */
    void (*log)(void *user, int level, const char *msg);
} muse_platform;

/* Credentials for one connection attempt. The pointers only need to stay
 * valid until the release callback is called (or, without one, until
 * muse_connect() returns). */
typedef struct muse_credentials {
    const char *vm_id;         /* VM name / id, max 255 chars */
    const char *gateway_token; /* VM gateway auth token ("auth_token") */
    const char *notary_token;  /* optional, may be NULL */
} muse_credentials;

typedef int (*muse_credentials_fn)(void *user, muse_credentials *out);
typedef void (*muse_credentials_release_fn)(void *user, muse_credentials *c);

#define MUSE_VM_UNKNOWN      -1
#define MUSE_VM_STANDARD     0
#define MUSE_VM_CONFIDENTIAL 1

/* Optional attestation check, called after Noise message 2.
 * Return 0 to accept the VM, nonzero to abort the handshake. If not set,
 * standard VMs are accepted without verification (see README: trust
 * model) and confidential VMs are refused, because their handshake would
 * disclose key material to an unverified peer. */
typedef int (*muse_attest_fn)(void *user, int vm_kind,
                              const unsigned char *attestation, size_t n,
                              const unsigned char server_static_key[32],
                              const unsigned char handshake_hash[32],
                              const unsigned char client_nonce[32]);

/* Confidential VMs only: provide the 32-byte RV key. Return 0 on success.
 * Without it, confidential VMs fail with MUSE_EUNSUPPORTED. The library
 * wipes its copy right after use. */
typedef int (*muse_rv_key_fn)(void *user, unsigned char key[32]);

/* ---- configuration ----------------------------------------------------- */

typedef struct muse_config {
    muse_transport transport;
    muse_platform platform;
    muse_credentials_fn get_credentials;
    muse_credentials_release_fn release_credentials; /* optional */
    void *credentials_user;
    muse_attest_fn attest;   /* optional */
    void *attest_user;
    muse_rv_key_fn rv_key;   /* optional */
    void *rv_key_user;

    /* Gateway WebSocket endpoint without query.
     * NULL means "wss://hatch.metaaivm.com/v1/noise".
     * ws:// is accepted for testing against local mocks. */
    const char *gateway_url;
    const char *app_id;      /* NULL means "endo-macos" */
    const char *app_version; /* optional */
    const char *user_agent;  /* NULL means "muse-client/<version>" */
    const char *origin;      /* optional Origin header (STREAM only) */
    const char *accept_language; /* NULL means "en-US" */

    /* Limits (0 = default). Lower them on small machines; the defaults
     * follow the reference client. */
    size_t max_message;      /* reassembled Noise message, default 16 MiB */
    size_t max_body;         /* buffered body (BUFFER mode and error
                                bodies), default 8 MiB */
    size_t max_record;       /* NDJSON record, default 4 MiB */
    long handshake_timeout_ms; /* default 10000 */
    long heartbeat_ms;       /* default 10000; negative disables */
    long request_timeout_ms; /* default 60000 */
} muse_config;

/* Fill cfg with defaults (all zero / NULL). */
void muse_config_init(muse_config *cfg);

/* ---- client ------------------------------------------------------------ */

typedef struct muse_client muse_client;

#define MUSE_STATE_IDLE        0
#define MUSE_STATE_CONNECTING  1 /* transport + WebSocket upgrade */
#define MUSE_STATE_HANDSHAKE   2 /* Noise XX */
#define MUSE_STATE_READY       3
#define MUSE_STATE_CLOSED      4

typedef void (*muse_state_fn)(void *user, int state, int err);

/* The config is copied (including strings); cfg may be freed afterwards. */
int muse_client_new(const muse_config *cfg, muse_client **out);
/* Disconnects first: open streams get on_done(MUSE_ECLOSED) during the
 * call. */
void muse_client_free(muse_client *c);

void muse_set_state_callback(muse_client *c, muse_state_fn fn, void *user);
int muse_state(const muse_client *c);
/* Error that moved the client to CLOSED, or MUSE_OK. */
int muse_last_error(const muse_client *c);
/* VM kind reported by the server during the handshake (MUSE_VM_*). */
int muse_vm_kind(const muse_client *c);
/* WebSocket close code received from the server (e.g. 4002), or 0. */
int muse_close_code(const muse_client *c);
/* HTTP status of a failed WebSocket upgrade, or 0. */
int muse_upgrade_status(const muse_client *c);

/* Start connecting. Returns after transport->connect() and sending the
 * upgrade request (or Noise message 1); progress happens in
 * muse_poll()/muse_feed(). Allowed in IDLE and CLOSED, not from inside a
 * callback. */
int muse_connect(muse_client *c);
/* Convenience: muse_connect() then poll until READY or failure. */
int muse_connect_wait(muse_client *c, long timeout_ms);
/* Close the connection. All open streams finish with MUSE_ECLOSED. */
void muse_disconnect(muse_client *c);

/* Wait up to timeout_ms (negative: until data or the next timer) for data
 * via transport->recv(), process it, and run timers. The wait is shortened
 * to the next timer when a clock is available. Returns MUSE_OK, or a
 * negative error if the connection failed. Not callable from callbacks. */
int muse_poll(muse_client *c, long timeout_ms);
/* Push-mode alternative to muse_poll(): hand over received bytes
 * (STREAM) or one message (WEBSOCKET). */
int muse_feed(muse_client *c, const unsigned char *data, size_t n);
/* Push mode: the transport reached EOF or failed on its own. The client
 * fails with MUSE_EIO, as muse_poll() does when recv() reports it; open
 * streams get on_done(MUSE_ECLOSED). Returns the error that closed the
 * connection (MUSE_ECLOSED after a clean close). Not callable from
 * callbacks. */
int muse_feed_eof(muse_client *c);
/* Run timers only (heartbeat, timeouts). muse_poll() calls this. */
int muse_tick(muse_client *c);

/* ---- generic requests --------------------------------------------------- */

/* Response handling modes. */
#define MUSE_MODE_RAW    0 /* body chunks as they arrive */
#define MUSE_MODE_BUFFER 1 /* whole body once, at the end (max_body) */
#define MUSE_MODE_NDJSON 2 /* one callback per JSON line; the first line is
                              flagged as the subscription ack */

typedef struct muse_header {
    const char *key;
    const char *value;
} muse_header;

typedef struct muse_stream_handlers {
    /* Response head. Header strings are valid only during the call. */
    void (*on_response)(void *user, long stream, int status,
                        const muse_header *headers, size_t n_headers);
    /* RAW: every chunk. BUFFER, and any mode when status >= 300: the whole
     * body once, before on_done. */
    void (*on_body)(void *user, long stream, const unsigned char *data,
                    size_t n);
    /* NDJSON: one JSON object per line (without the newline,
     * NUL-terminated; blank lines and later non-JSON lines are skipped).
     * is_ack is 1 for the first record (the subscription ack), 2 when the
     * first record is already an event ({"type":"event",...}) and so acts
     * as an implicit ack, 0 for all later records. */
    void (*on_record)(void *user, long stream, const char *json, size_t n,
                      int is_ack);
    /* Stream finished. err is MUSE_OK, MUSE_EREMOTE (reset by server or
     * HTTP status >= 300), MUSE_ECLOSED, MUSE_ETIMEOUT, MUSE_ETOOBIG,
     * MUSE_ECANCELLED... Called exactly once per started stream. */
    void (*on_done)(void *user, long stream, int err);
} muse_stream_handlers;

#define MUSE_SERVICE_DAEMON 0

typedef struct muse_request_opts {
    int service;         /* MUSE_SERVICE_*, default daemon */
    int mode;            /* MUSE_MODE_* */
    int open_body;       /* 1: body stays open; continue with
                            muse_stream_write() (streaming upload) */
    long timeout_ms;     /* inactivity timeout. 0: config default;
                            negative: none. For NDJSON it only covers the
                            wait for the response head */
    const muse_header *headers; /* extra headers; x-request-id and x-app-id
                                   replace the default ones */
    size_t n_headers;
    const char *content_type;   /* NULL: "application/json" unless the
                                   verb is GET (as the reference client
                                   does); "" for none */
} muse_request_opts;

/* Start a request. path may include a query string. body may be NULL.
 * h may be NULL (fire and forget). Requires READY.
 * Returns the stream id (> 0) or a negative error. */
long muse_request(muse_client *c, const char *verb, const char *path,
                  const unsigned char *body, size_t body_len,
                  const muse_request_opts *opts,
                  const muse_stream_handlers *h, void *user);
/* Append to an open request body. end=1 closes it. */
int muse_stream_write(muse_client *c, long stream, const unsigned char *data,
                      size_t n, int end);
/* Cancel a stream (sends Reset CANCELLED); on_done gets MUSE_ECANCELLED. */
int muse_stream_cancel(muse_client *c, long stream);

/* Unary JSON request. fn is called exactly once with the response body
 * (NUL-terminated, valid during the call); for the {"ok":true,"result":X}
 * and {"type":"res","status":"ok","payload":X} envelopes only X is
 * passed. err is MUSE_EREMOTE for HTTP status >= 300 or an
 * {"ok":false,...} / {"error":...} body (passed whole, for diagnostics),
 * or a transport error (body NULL). json_body may be NULL. */
typedef void (*muse_body_fn)(void *user, int err, int status,
                             const char *body, size_t n);
long muse_call_json(muse_client *c, const char *verb, const char *path,
                    const char *json_body, muse_body_fn fn, void *user);

/* ---- chat ---------------------------------------------------------------- */

/* Subscription cursors (after_stream_seq, after_chat_event_seq). */
typedef struct muse_chat_cursor {
    unsigned long stream_seq;
    unsigned long chat_event_seq;
} muse_chat_cursor;

typedef struct muse_chat_handlers {
    /* delta.message_start for a message in the main lane. */
    void (*on_message_start)(void *user, const char *message_id,
                             const char *reply_to_message_id);
    /* delta.text_append: a piece of assistant text (NUL-terminated). */
    void (*on_text)(void *user, const char *message_id, const char *text,
                    size_t n);
    /* delta.message_done. status: "completed" | "failed" | "interrupted". */
    void (*on_message_done)(void *user, const char *message_id,
                            const char *reply_to_message_id,
                            const char *status);
    /* Every event record, including the above (raw JSON line). Optional. */
    void (*on_event)(void *user, const char *event, const char *json,
                     size_t n);
    /* Subscription acknowledged (ok) or rejected (err != MUSE_OK). */
    void (*on_subscribed)(void *user, int err);
    /* Subscription ended (err as in muse_stream_handlers.on_done). */
    void (*on_end)(void *user, int err);
} muse_chat_handlers;

/* Open the chat.subscribe event stream. Only events after the cursor are
 * replayed: pass {0, newest seq from muse_chat_history()} for "new events
 * only"; NULL means {0, 0}, which may replay the backlog. session_id
 * selects a thread; NULL for the main chat. One subscription per client.
 * Returns the stream id or a negative error. */
long muse_chat_subscribe(muse_client *c, const muse_chat_cursor *after,
                         const char *session_id,
                         const muse_chat_handlers *h, void *user);
/* Cursor reached by the subscription (for resubscribing after reconnect). */
void muse_chat_cursor_get(const muse_client *c, muse_chat_cursor *out);

/* Result of muse_chat_send(): the ack of /chat/stream. On error the ids
 * are NULL and detail may hold the server's error code/message. */
typedef void (*muse_chat_ack_fn)(void *user, int err, const char *message_id,
                                 const char *session_id, const char *detail);

typedef struct muse_chat_send_opts {
    const char *node_id;    /* client device id; NULL: random per client */
    const char *session_id; /* thread, or NULL for main chat */
    const char *timezone;   /* IANA name, optional */
    /* Voice (see muse_voice.h). dictation_used = 1 marks the text as
     * dictated (metadata.thread_is_dictation_used); output_modality
     * "voice" asks for a reply meant to be spoken. NULL: not sent. */
    int dictation_used;
    const char *output_modality;
} muse_chat_send_opts;

/* Send a user message (POST /chat/stream). The reply streams on the chat
 * subscription. opts and ack may be NULL; zero the opts struct before
 * filling it in.
 * Returns the stream id or a negative error. */
long muse_chat_send(muse_client *c, const char *text,
                    const muse_chat_send_opts *opts,
                    muse_chat_ack_fn ack, void *user);

/* GET /chat/history. fn gets {"chat_events":[...],"has_more":...}.
 * limit 0 means 40; before_seq 0 means newest. */
long muse_chat_history(muse_client *c, unsigned limit, unsigned long before_seq,
                       const char *session_id, muse_body_fn fn, void *user);

/* Cancel the current assistant turn (POST /chat/cancel). */
long muse_chat_cancel(muse_client *c, const char *session_id,
                      muse_body_fn fn, void *user);

#ifdef __cplusplus
}
#endif

#endif
