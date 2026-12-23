/*
 * muse_voyager.h - dictation over the Voyager speech recognition
 * WebSocket, for VMs that do not serve muse_dictation_start(). C89.
 *
 * The official clients use Voyager for every standard VM and the VM route
 * only for confidential ones. The audio leaves the VM's Noise channel: it
 * goes to Meta's shared speech service over plain TLS, authorized by the
 * account's access token. Do not use it for a confidential VM; the native
 * client refuses to.
 *
 * It is a separate connection with its own transport (STREAM only), driven
 * by muse_voyager_poll(). No Noise and no gateway credentials are involved.
 * The wire format is documented in docs/VOICE.md 3; it has not been
 * verified against the live service yet.
 */
#ifndef MUSE_VOYAGER_H
#define MUSE_VOYAGER_H

#include "muse/muse_voice.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Native client defaults. */
#define MUSE_VOYAGER_URL \
    "wss://shortwave.facebook.com/voyager/v1/asr/duplex"
#define MUSE_VOYAGER_MODEL "prod_hatch_macos"
#define MUSE_VOYAGER_MODE  "PUSH_TO_TALK"

typedef struct muse_voyager muse_voyager;

/* Zero the struct before filling it in. */
typedef struct muse_voyager_config {
    muse_platform platform;   /* random is required; without now_ms there
                                 are no timeouts */
    muse_transport transport; /* kind STREAM, not shared with a client */
    const char *access_token; /* muse_tokens.access_token. The library's
                                 copy is wiped once it has been sent. */
    const char *url;          /* NULL: MUSE_VOYAGER_URL; ws:// for tests */
    const char *model;        /* NULL: MUSE_VOYAGER_MODEL */
    const char *mode;         /* NULL: MUSE_VOYAGER_MODE */
    const char *user_agent;   /* NULL: "muse-client/<version>" */
} muse_voyager_config;

/* Connect and start a dictation turn. The handlers are those of
 * muse_dictation_start(): on_session gets the session id (request id ""),
 * on_partial the whole transcript so far, on_final the complete one, and
 * on_done is called exactly once (its status is the HTTP status of a
 * refused upgrade, else 0; MUSE_EAUTH for 401 and 403).
 * Returns MUSE_OK and *out, or an error (then no callback is made). */
int muse_voyager_open(const muse_voyager_config *cfg,
                      const muse_dictation_handlers *h, void *user,
                      muse_voyager **out);

/* Send n mono samples at MUSE_DICTATION_RATE. They are buffered until the
 * server has acknowledged the session. */
int muse_voyager_write(muse_voyager *v, const short *samples, size_t n);

/* End of audio. */
int muse_voyager_finish(muse_voyager *v);

/* Wait up to timeout_ms for data, process it and run the timeouts. Returns
 * MUSE_OK also when the turn has ended, however it ended: see on_done. */
int muse_voyager_poll(muse_voyager *v, long timeout_ms);

/* Close and free. on_done gets MUSE_ECANCELLED if the turn was still
 * running. Not callable from callbacks. NULL is allowed. */
void muse_voyager_free(muse_voyager *v);

#ifdef __cplusplus
}
#endif

#endif
