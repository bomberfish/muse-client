/*
 * muse_auth.h - native Meta login (email/phone one-time code or password)
 * and VM lookup for libmuse. C89, no I/O of its own.
 *
 * Flow (what the Muse macOS app does natively, minus the parts that need a
 * browser or platform authenticator; see docs/AUTH.md):
 *
 *   /hatch/consent [-> /hatch/consent_record]  cookie consent, datr
 *   /hatch/auth/start                          flow bearer token and the
 *                                              password encryption key
 *   /hatch/auth/send_otp                       code goes to email/phone
 *   /hatch/auth/confirm_otp                    -> login response, or, when
 *                                              the account needs a password:
 *   /hatch/auth/confirm_password               encrypted password ->
 *                                              login response; either may
 *       route to two-factor (SMS/TOTP/recovery codes), account selection
 *       or a web checkpoint before it yields tokens
 *   [https://api.meta.ai/proton/login]         FRL -> ABRA token exchange
 *   /hatch/fetch_vms                           VM URL + gateway tokens
 *
 * I/O goes through the embedder: either an HTTP callback (muse_http_fn) or
 * a STREAM muse_transport, over which the library speaks HTTP/1.1 itself.
 * Calls block inside those callbacks; there is no other waiting.
 *
 * Credentials: the library never stores tokens. Login and refresh hand
 * them to the caller in a muse_tokens struct; where they go is the
 * embedder's decision. Log messages contain endpoint paths and HTTP
 * statuses only: never headers, bodies, codes or tokens. The request
 * passed to muse_http_fn does contain secrets (Authorization, Cookie and
 * token-bearing bodies); embedders that log requests must redact them
 * (see muse_http_header_is_secret()).
 */
#ifndef MUSE_AUTH_H
#define MUSE_AUTH_H

#include <stddef.h>
#include "muse/muse.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- HTTP ---------------------------------------------------------------- */

typedef struct muse_http_request {
    const char *method;          /* "GET" or "POST" */
    const char *url;             /* absolute https:// URL */
    const muse_header *headers;  /* includes secrets: never log values */
    size_t n_headers;
    const char *body;            /* may be NULL */
    size_t body_len;
    long timeout_ms;
} muse_http_request;

/* Response sink owned by the library. */
typedef struct muse_http_response muse_http_response;

/* Append response body bytes. Returns 0, or negative when the body exceeds
 * the configured limit or memory runs out (the callback should then fail). */
int muse_http_response_append(muse_http_response *rs, const void *data,
                              size_t n);
void muse_http_response_set_status(muse_http_response *rs, int status);

/* Perform one request without following redirects or keeping cookies.
 * Set the status and append the (decoded) body. Return 0 when an HTTP
 * response was received (any status), negative on transport failure. */
typedef int (*muse_http_fn)(void *user, const muse_http_request *rq,
                            muse_http_response *rs);

/* 1 if the header carries a secret (Authorization, Cookie, ...). */
int muse_http_header_is_secret(const char *name);

/* ---- configuration ------------------------------------------------------- */

typedef struct muse_auth_config {
    /* random (required), alloc/free and log (optional) are used. */
    muse_platform platform;
    /* Either an HTTP callback ... */
    muse_http_fn http;
    void *http_user;
    /* ... or a STREAM transport for the built-in HTTP/1.1 client (used when
     * http is NULL). connect() is called with tls=1 for https URLs. */
    muse_transport transport;

    const char *api_base;   /* NULL: "https://hatch-api.meta.ai" */
    const char *proton_url; /* NULL: "https://api.meta.ai/proton/login" */
    const char *tts_url;    /* NULL: "https://api.meta.ai/proton/hatch/voice/
                               tts/stream" (muse_auth_tts) */
    const char *user_agent; /* NULL: "muse-client/<version>" */
    /* Stable per-installation UUID chosen and persisted by the embedder
     * (stands in for the app's device id). Required for login. */
    const char *device_id;
    size_t max_body;        /* response body limit, 0: 1 MiB */
    /* Wall clock: seconds since 1970-01-01 UTC, called with platform.user.
     * Only needed for password login (the encrypted password carries a
     * timestamp); without it password login fails with MUSE_EUNSUPPORTED. */
    unsigned long (*unix_time)(void *user);
} muse_auth_config;

void muse_auth_config_init(muse_auth_config *cfg);

typedef struct muse_auth muse_auth;

/* The config is copied (including strings). */
int muse_auth_new(const muse_auth_config *cfg, muse_auth **out);
void muse_auth_free(muse_auth *a);

/* ---- user interaction ------------------------------------------------------ */

#define MUSE_PROMPT_CONTACT  0 /* email address or phone number */
#define MUSE_PROMPT_OTP      1 /* one-time login code */
#define MUSE_PROMPT_2FA_CODE 2 /* two-factor code; hint: method label */
#define MUSE_PROMPT_PASSWORD 3 /* account password: read it without echo
                                  and never store or log it. The answer is
                                  used as typed (only a trailing newline is
                                  dropped). */

#define MUSE_CHOICE_COOKIES    0 /* [essential only, all]; NULL choose():
                                    essential only */
#define MUSE_CHOICE_2FA_METHOD 1
#define MUSE_CHOICE_ACCOUNT    2

#define MUSE_NOTICE_INFO       0 /* progress / retry hints */
#define MUSE_NOTICE_CHECKPOINT 1 /* text: URL to open in any browser */

typedef struct muse_auth_ui {
    void *user;
    /* Ask the user for text. hint may be NULL. Write a NUL-terminated
     * answer into buf. Return 0, or nonzero to cancel the login. The
     * library wipes buf after use. Required. */
    int (*prompt)(void *user, int kind, const char *hint, char *buf,
                  size_t cap);
    /* Pick one of n items; return its index, or negative to cancel.
     * Optional: without it the first item is taken. */
    int (*choose)(void *user, int kind, const char *const *items, size_t n);
    /* Show a message. Optional. */
    void (*notice)(void *user, int kind, const char *text);
} muse_auth_ui;

/* ---- tokens ----------------------------------------------------------------- */

typedef struct muse_tokens {
    char *access_token;  /* ABRA access token: bearer for hatch-api */
    char *user_id;       /* may be NULL */
    char *refresh_token; /* may be NULL */
} muse_tokens;

/* Wipe and free the strings; the struct itself is the caller's. */
void muse_tokens_free(muse_auth *a, muse_tokens *t);

/* ---- results ------------------------------------------------------------------ */

/* Why the last call failed (when it returned MUSE_EAUTH, MUSE_EREMOTE or
 * MUSE_EUNSUPPORTED). */
#define MUSE_AUTHERR_NONE             0
#define MUSE_AUTHERR_INVALID_CODE     1  /* wrong code (already retried) */
#define MUSE_AUTHERR_TOO_MANY         2  /* rate limited; wait */
#define MUSE_AUTHERR_SESSION_EXPIRED  3  /* login flow expired; restart */
#define MUSE_AUTHERR_CHECKPOINT       4  /* open muse_auth_checkpoint_url()
                                            in a browser, then log in again */
#define MUSE_AUTHERR_TWO_FACTOR       5  /* only unsupported 2FA methods */
#define MUSE_AUTHERR_SEND_FAILED      6  /* code could not be sent */
#define MUSE_AUTHERR_PASSWORD_ONLY    7  /* account needs a password, but
                                            the server did not continue
                                            into password login */
#define MUSE_AUTHERR_REGION           8
#define MUSE_AUTHERR_NO_ACCOUNT       9  /* sign up in the official app */
#define MUSE_AUTHERR_UNSUPPORTED_STEP 10 /* birthday, name, reactivation,
                                            account linking, ...: finish in
                                            the official app */
#define MUSE_AUTHERR_REJECTED         11 /* token rejected (401/403): log
                                            in again, drop stored tokens */
#define MUSE_AUTHERR_INVALID_REQUEST  12
#define MUSE_AUTHERR_NO_VM            13 /* account has no VM yet */
#define MUSE_AUTHERR_OTHER            14
#define MUSE_AUTHERR_INVALID_PASSWORD 15 /* wrong password (already retried) */
#define MUSE_AUTHERR_ENCRYPTION       16 /* no usable password encryption
                                            key, or the server could not
                                            decrypt the password */

int muse_auth_error(const muse_auth *a);
const char *muse_auth_error_name(int category);
/* Problem "type" / "detail" from the server's last error, or "". */
const char *muse_auth_problem_type(const muse_auth *a);
const char *muse_auth_problem_detail(const muse_auth *a);
/* HTTP status of the last failed call, or 0. */
int muse_auth_http_status(const muse_auth *a);
/* Checkpoint URL after MUSE_AUTHERR_CHECKPOINT, or "". */
const char *muse_auth_checkpoint_url(const muse_auth *a);

/* ---- operations --------------------------------------------------------------- */

/* Interactive login. On MUSE_OK *out holds new tokens (free them with
 * muse_tokens_free). Returns MUSE_EAUTH (see muse_auth_error),
 * MUSE_ECANCELLED (the UI cancelled), MUSE_EIO, MUSE_EPROTO,
 * MUSE_EREMOTE (server error, 5xx) or MUSE_EUNSUPPORTED. */
int muse_auth_login(muse_auth *a, const muse_auth_ui *ui, muse_tokens *out);

/* Exchange a refresh token for a new access token. *out receives the new
 * access token and the refresh token to keep (the new one, or a copy of
 * the old one when the server did not rotate it). MUSE_EAUTH with
 * MUSE_AUTHERR_REJECTED means the refresh token is dead. */
int muse_auth_refresh(muse_auth *a, const char *refresh_token,
                      muse_tokens *out);

/* Invalidate the session server side (POST /hatch/logout). */
int muse_auth_logout(muse_auth *a, const char *access_token);

/* ---- VMs ------------------------------------------------------------------------ */

typedef struct muse_vm {
    char *vm_id, *vm_name;  /* may be NULL */
    char *url;              /* vm_ws_url, else vm_url */
    char *auth_token;       /* gateway auth_token */
    char *notary_token;     /* /v1/noise entry of vm_notary_tokens, or NULL */
    char *vm_type;          /* hatchling_vm_type, may be NULL */
    int is_default;
} muse_vm;

typedef struct muse_vm_list {
    muse_vm *vms;
    size_t n;
} muse_vm_list;

/* GET /hatch/fetch_vms?notary_token=true with the ABRA access token.
 * MUSE_EAUTH + MUSE_AUTHERR_REJECTED: refresh and retry.
 * MUSE_EAUTH + MUSE_AUTHERR_NO_VM: no VM (set it up in the official app;
 * this library never leases or changes VMs). */
int muse_auth_fetch_vms(muse_auth *a, const char *access_token,
                        muse_vm_list *out);
void muse_vm_list_free(muse_auth *a, muse_vm_list *l);
/* The default VM, else the first; NULL when empty. */
const muse_vm *muse_vm_list_default(const muse_vm_list *l);

/* Derive the gateway endpoint (for muse_config.gateway_url) and the vm_id
 * query value for a VM, following the app's ingress rules:
 *   https://<uuid>.metaaivm.com/...  -> wss://hatch.metaaivm.com/v1/noise,
 *                                       vm_id=<uuid>
 *   https://host[:port]/path[/ws]    -> wss://host[:port]/path/v1/noise,
 *                                       vm_id = URL vm_id parameter, else
 *                                       vm_name, else vm_id
 * Only hosts under metaaivm.com, muse.ai and meta.ai are accepted, since
 * the gateway token is sent there. Returns 0, MUSE_EARG (unusable URL or
 * host not allowed) or MUSE_ETOOBIG (buffer too small). */
int muse_vm_gateway(const muse_vm *vm, char *url, size_t url_cap,
                    char *vm_id, size_t vm_id_cap);

/* ---- speech synthesis over HTTPS -------------------------------------------------- */

/* MP3 bytes, in order. */
typedef void (*muse_tts_audio_fn)(void *user, const unsigned char *mp3,
                                  size_t n);

/* Text to speech without the VM: POST tts_url with the ABRA access token,
 * {"voice_id","text","audio_format":"mp3"}, answered by Server-Sent Events
 * {"type":"tts.delta","audio":<base64>} ... {"type":"tts.done"}. This is
 * the fallback the app uses when the VM's voice.speak is unavailable.
 * voice_id NULL means the default voice (MUSE_VOICE_DEFAULT). The response
 * is buffered (up to 16 MiB of event text) and fn is called after it is
 * complete. Returns MUSE_OK, MUSE_EAUTH (+ MUSE_AUTHERR_REJECTED: refresh
 * the token), MUSE_EREMOTE, MUSE_EPROTO (no audio) or a transport error. */
int muse_auth_tts(muse_auth *a, const char *access_token, const char *voice_id,
                  const char *text, muse_tts_audio_fn fn, void *user);

/* ---- built-in HTTP/1.1 client ------------------------------------------------------ */

/* Perform rq over a STREAM transport (Connection: close, Content-Length or
 * chunked responses, no redirects). Usable as the body of a muse_http_fn.
 * Returns 0 or a negative MUSE_E* error. */
int muse_http_stream_request(const muse_transport *t, const muse_platform *p,
                             const muse_http_request *rq,
                             muse_http_response *rs);

#ifdef __cplusplus
}
#endif

#endif
