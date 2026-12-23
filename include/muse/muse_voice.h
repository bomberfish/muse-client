/*
 * muse_voice.h - "voice lite" for libmuse: server-side speech recognition
 * and speech synthesis over the existing Noise connection. C89.
 *
 * A voice turn is:
 *   1. muse_dictation_start / _write / _finish: stream PCM16 mono audio to
 *      the VM (POST /api/voice/dictation) and receive the transcript;
 *   2. muse_chat_send with dictation_used = 1 (and optionally
 *      output_modality = "voice"); the reply arrives on the chat
 *      subscription as usual;
 *   3. muse_voice_speak: turn the reply text into MP3 audio
 *      (POST /api/voice/speak).
 *
 * The library does no audio I/O and decodes no MP3; see muse_audio.h for
 * WAV parsing and sample-rate conversion, and docs/VOICE.md for the
 * protocol and its open questions (which VMs serve these routes).
 *
 * All callbacks run inside muse_poll()/muse_feed(), like every other
 * stream callback.
 */
#ifndef MUSE_VOICE_H
#define MUSE_VOICE_H

#include "muse/muse.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Sample rate the reference clients use for dictation. */
#define MUSE_DICTATION_RATE 24000UL

/* Voice used when the server reports none (reference default). */
#define MUSE_VOICE_DEFAULT "avocado_v2:MAI_01"

/* Largest speak response the reference client accepts. */
#define MUSE_SPEAK_MAX_BYTES (4UL * 1024 * 1024)

/* Final result of a voice request, called exactly once.
 *   err      MUSE_OK, or:
 *            MUSE_EREMOTE      the server failed the request (HTTP status
 *                              >= 300, an error record, or a reset);
 *            MUSE_EUNSUPPORTED the VM does not offer the feature (HTTP 404
 *                              or one of the reference "disabled" codes:
 *                              not_found, preview_audio_disabled,
 *                              tts_unavailable, voice_calling_not_enabled);
 *            MUSE_EPROTO       unexpected response (e.g. no transcript, or
 *                              a speak response that is not audio/mpeg);
 *            transport errors as for muse_stream_handlers.on_done.
 *   status   HTTP status of the response, 0 if none arrived.
 *   code     server error code, or NULL.
 *   message  server error message, or NULL. For an error body that is not
 *            a known JSON envelope, the start of the body itself. */
typedef void (*muse_voice_done_fn)(void *user, int err, int status,
                                   const char *code, const char *message);

/* ---- dictation (speech to text) ----------------------------------------- */

typedef struct muse_dictation_handlers {
    /* {"type":"session"}: server-side ids. Optional. */
    void (*on_session)(void *user, const char *session_id,
                       const char *request_id);
    /* Interim transcript (replaces the previous one). Optional. */
    void (*on_partial)(void *user, const char *text);
    /* Final transcript. The stream is then closed. */
    void (*on_final)(void *user, const char *text);
    /* Called exactly once. err is MUSE_OK only after on_final. */
    muse_voice_done_fn on_done;
} muse_dictation_handlers;

/* Open a dictation stream. sample_rate_hz 0 means MUSE_DICTATION_RATE;
 * the audio written must be mono at that rate. Requires READY.
 * Returns the stream id or a negative error. */
long muse_dictation_start(muse_client *c, unsigned long sample_rate_hz,
                          const muse_dictation_handlers *h, void *user);

/* x-app-id the native Mac client puts on its dictation requests. */
#define MUSE_DICTATION_NATIVE_APP_ID "1181158755084833"

/* Zero the struct before filling it in. The reference clients differ in
 * the request headers: the web client sends only the usual ones (the
 * default here), the native one adds the two below (docs/VOICE.md 2). */
typedef struct muse_dictation_opts {
    unsigned long sample_rate_hz; /* 0: MUSE_DICTATION_RATE */
    const char *app_id;  /* x-app-id for this request; NULL: the client's */
    const char *bearer;  /* "Authorization: Bearer <bearer>", inside the
                            Noise channel; the native client sends the VM
                            gateway token. NULL: no header. Not kept. */
} muse_dictation_opts;

/* As muse_dictation_start, with options. opts may be NULL. */
long muse_dictation_start_opts(muse_client *c, const muse_dictation_opts *opts,
                               const muse_dictation_handlers *h, void *user);

/* Send n mono samples (encoded as signed 16-bit little endian on the
 * wire). May be called from callbacks. After on_done it fails with
 * MUSE_EARG.
 * Audio written before the server has opened the stream (2xx response
 * head) is buffered and sent when it opens, as the web client does. If
 * there is no answer after 5 s, or once 11 s of audio are buffered, it is
 * sent anyway. Nothing is uploaded to a server that refused the turn. */
int muse_dictation_write(muse_client *c, long stream, const short *samples,
                         size_t n);

/* End of audio: sends the empty end-of-body chunk (after any buffered
 * audio). The transcript follows. Later writes fail with MUSE_ESTATE.
 * muse_stream_cancel() aborts the turn (on_done gets MUSE_ECANCELLED). */
int muse_dictation_finish(muse_client *c, long stream);

/* ---- speech synthesis ------------------------------------------------------ */

typedef struct muse_speak_handlers {
    /* MP3 bytes as they arrive (content type audio/mpeg). */
    void (*on_audio)(void *user, const unsigned char *mp3, size_t n);
    muse_voice_done_fn on_done;
} muse_speak_handlers;

/* Synthesize text (POST /api/voice/speak, format mp3). voice_id NULL means
 * MUSE_VOICE_DEFAULT. Responses larger than MUSE_SPEAK_MAX_BYTES fail with
 * MUSE_ETOOBIG. Returns the stream id or a negative error. */
long muse_voice_speak(muse_client *c, const char *voice_id, const char *text,
                      const muse_speak_handlers *h, void *user);

/* ---- voice selection -------------------------------------------------------- */

/* voice_id is always usable: the server's choice, or MUSE_VOICE_DEFAULT
 * when the lookup failed (err says why) or returned none. */
typedef void (*muse_voice_id_fn)(void *user, int err, const char *voice_id);

/* GET /api/voice/active-voice. Returns the stream id or a negative error. */
long muse_voice_active_voice(muse_client *c, muse_voice_id_fn fn, void *user);

#ifdef __cplusplus
}
#endif

#endif
