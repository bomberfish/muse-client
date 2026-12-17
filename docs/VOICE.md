# Voice: protocol findings and design (milestone 3)

This document records what was reverse engineered about voice and what the
library implements. Sources: the macOS app binary (IDA, on a copy) and the
web bundle that ships inside it. Offsets refer to those files; addresses
are arm64 virtual addresses. No credentials appear here.

Tags:
- **[C]** confirmed by code or verbatim strings
- **[I]** inferred from strong circumstantial evidence
- **[U]** unknown
- **[B]** blocked on a live test the user has to run

## 1. Overview

The app has three independent voice features:

| Feature | Transport | Speech recognition | Speech synthesis |
|---|---|---|---|
| Voice call (full duplex) | WebRTC (ICE, DTLS-SRTP, Opus 48 kHz, SCTP data channels) to a Meta edge running the Cosmos realtime model; signalling tunnelled over Noise as `voice.calls.join` | server | server |
| Dictation (push to talk) | Noise stream `voice.dictation` to the VM, **or** the Voyager websocket at `shortwave.facebook.com` | server | none |
| Speak / voice preview | Noise `voice.speak` (binary MP3), or HTTPS SSE `proton/hatch/voice/tts/stream` | none | server |

Speech recognition and synthesis always run on the server. The client never
runs an ASR or TTS model locally **[C]**. The client does run its own
voice-activity detection for the call UI (webrtc `rnn_vad` is linked
in), but turn-taking in a call is decided on the server **[C]**.

### What this library implements ("voice lite")

A half-duplex voice turn that uses only the Noise channel the library
already has:

1. Speech in: PCM16 mono 24 kHz is streamed to `voice.dictation`, and the
   transcript comes back as NDJSON.
2. The transcript is sent as an ordinary chat message (`/chat/stream`),
   flagged as dictated, with `output_modality:"voice"`.
3. The reply text arrives over the chat subscription as usual.
4. Speech out: the reply text is sent to `voice.speak`, and MP3 bytes come back.
   If that is unavailable, the CLI falls back to the HTTPS TTS endpoint
   with the session's access token.

The full WebRTC call is out of scope. It would need STUN, DTLS 1.2,
SRTP, SCTP, compact thrift and Opus. None of that is C89-portable without
large dependencies, and the server may depend on browser- or rsys-specific
behaviour (see §7).

## 2. Dictation over Noise: `voice.dictation` [C]

Evidence: web `dictationClient` chunk (web.html ~11330084), the method
table entry (~16356712), native `VMNoiseDictationBackend.swift`
(`sub_100DB52E8` builds the request, `sub_100B745B8` picks the route).

Request:
- A ServiceFrame stream to service `daemon`:
  `POST /api/voice/dictation?sample_rate_hz=24000`. The route is
  `noiseOnly`.
- Headers are the usual ones (`x-request-id`, `x-app-id`,
  `Accept-Language`). The web client sends no `Content-Type`.
- The native client adds:
  - `Accept: application/x-ndjson`
  - `x-app-id: 1181158755084833` (a numeric Meta app id)
  - `Authorization: Bearer <route.token>`

  The route type `VMNoiseDictationRoute` has exactly two fields,
  `gatewayURL` and `token`, so the bearer is the VM gateway token **[I]**.
  The web client sends none of these, so the Noise session alone
  authenticates the stream. This library follows the web client.
- The body stays open. Audio goes as BodyChunks of raw PCM s16le, mono,
  24 000 Hz:
  - The rate is `DICTATION_SAMPLE_RATE = 24e3` on the web; native has
    `0x5DC0` and the double `24000.0` next to the path.
  - Capture frames are 4096 samples. Float samples are converted as
    `x<0 ? x*32768 : x*32767`.
- End of audio is an **empty BodyChunk with `end_body:true`**
  (`encryptBodyChunk({data:new Uint8Array, endBody:true})`).

Response:
- HTTP 2xx, then an NDJSON body. Records:
  - `{"type":"session","session_id":…,"request_id":…}`
  - `{"type":"partial","text":…}`
  - `{"type":"final","text":…}`: the transcript. The web client stops
    and closes here.
  - `{"type":"error","message":…,"code":…}`
  - Unknown types are ignored.
- A status outside 2xx means "Dictation request failed (HTTP n)".
- The stream ending without a `final` means "ended without a transcript".
- A Reset means "Dictation stream reset: <reason>".

Limits used by the reference clients:

| Limit | Value |
|---|---|
| Time to open | 30 s |
| Line buffer | 1 MB |
| Web pre-buffer before the stream opens | 11 s of audio (`11*24e3*2` bytes) |
| Web wait for the final transcript | 10 s |

Native error strings for the same stream:
- "dictation reached the server's session limit"
- "the server finalized the turn early"
- "stream closed before a transcript arrived"
- "VM dictation did not finalize before the timeout"

The web client opens a *separate* Noise websocket per dictation turn and
closes it with 1000 "dictation closed". Native uses "the shared Noise
channel". This library uses its one connection, as native does.

### Which VMs serve it [B]

- **Web** (`A8r`, ~21756900): confidential VMs use `vm_noise`, and every
  other VM uses `voyager`.
- **Native:** the backend is the UserDefaults override
  `endo_dictation_backend`, else MobileConfig
  `hatch_desktop:dictation_backend`. Unknown or empty values log
  "using voyager_duplex", so Voyager is the default.
- **Native, confidential VMs:** the client refuses to fall back, with
  "[VMDictation] no live VM route; the turn stays off Voyager and fails".
  Audio from a confidential VM must stay on the VM.

So both official clients send standard VMs to Voyager. That reads as a
privacy routing choice, not proof that standard VMs lack the endpoint.
The daemon route is the same for both kinds. Only a live test can tell.
The library reports the exact HTTP status or error code, so the result is
unambiguous either way.

## 3. Voyager ASR websocket (the other dictation backend) [C]/[I]

This is not implemented here. It is documented as the fallback for §2.

- URL:
  - native: `wss://shortwave.facebook.com/voyager/v1/asr/duplex?sessionId=<UUID>`
  - web: `wss://shortwave.meta.ai/...`
- First text frame (web, verbatim keys):
  `{"mode":"DEFAULT","authorization":{"accessToken":<token>},"audioEncoding":"PCM_16KHZ","model":"prod"}`.
- Native differences:
  - model `prod_hatch_macos` (MobileConfig `hatch_desktop:voyager_dictation_model`)
  - encodings `pcm24kHz` / `oggOpus`
  - modes `PUSH_TO_TALK` / `DIARIZATION`
  - optional `zdrOverride`, `rewriteEnabled`, `appSurface`,
    `customInstructions`, `languageBias` **[I]** (the JSON spellings
    are only seen as log labels)
- Server acknowledgement: `{"sessionId":<same id>}`. After that the
  client sends binary PCM frames, then the text `{"endStream":{}}`.
- Results: `{"transcript":{"transcript","final","audioProcessedMs","tokens"}}`.
- Errors: `{"error":{"message","errorCode","errorType"}}`, including
  `rate_limit_exceeded` ("Voyager is at capacity").
- Token:
  - The web client gets it from its host via `/api/hatch/voice/voyager-token`,
    which returns `{token}`.
  - Native uses the ABRA access token when the
    `hatch_desktop:voyager_dictation_use_abra_auth` flag is on **[C]**.
  - A client logged in with `muse_auth` holds an ABRA token, so this
    fallback is reachable. Implementing it needs a second, plain
    (non-Noise) WebSocket session in the core. That is a moderate amount
    of work and is not done yet.

## 4. Speech synthesis over Noise: `voice.speak` [C]

Evidence: method table (~16328430), `GEr` (~20152000).

- Method:
  - `POST /api/voice/speak`, service `daemon`, `noiseOnly`.
  - `channel:"media"`: the web client sends it on an auxiliary Noise
    websocket to the same gateway. The router keeps one socket per channel
    name and opens it with the same connect function. Its only difference
    is a 256 MiB response budget instead of 64 MiB (`Sqt`).
  - `responseType:"binary"`, with these limits:
    - `maxResponseBytes`: 4 MiB
    - `requestTimeoutMs`: 20 s
    - `responseIdleTimeoutMs`: 30 s
- Body: `{"voice_id":<id>,"text":<text>,"format":"mp3","stream":true}`.
- Success requires `content-type: audio/mpeg` in the response head. The
  body is MP3 bytes in chunks.
- Error codes `not_found`, `preview_audio_disabled`, `tts_unavailable`
  and `voice_calling_not_enabled` mark the method as disabled for that
  gateway scope. The client then falls back to HTTPS TTS (§5).
- In the web client it is used only for voice previews that have a VM
  `clip` (`ZEr`); otherwise the client uses §5 directly. Whether standard
  VMs serve it for arbitrary text is therefore **[B]**, like dictation.
- This library sends it on its single connection **[I]**. The channel
  split is a client-side socket arrangement, and the request is
  identical.

Voice id:
- `voice.active_voice` (`GET /api/voice/active-voice`) returns `voice_id`
  or `voiceId`.
- The built-in default is `avocado_v2:MAI_01` (web `gw`, ~16233269),
  which can be overridden by the flag `hatch_web:hatch_voice_id`.

## 5. Speech synthesis over HTTPS [C]/[I]

Evidence: native `sub_100ED6104` (string
`https://api.meta.ai/proton/hatch/voice/tts/stream`); web `YEr`/`qEr`
(~20154446).

- `POST https://api.meta.ai/proton/hatch/voice/tts/stream`, with a 60 s
  timeout.
- Headers: `Authorization: Bearer <access token>`,
  `Content-Type: application/json`, `Accept: text/event-stream`,
  `x-request-id: <UUID>`.
  - The token is the ABRA access token **[I]**. It is the same `proton`
    host that issues it, and the same bearer the app uses for hatch-api.
- Body (native, snake_case): `{"voice_id","text","audio_format":"mp3"}`.
  The web client sends camelCase (`voiceId`, `audioFormat`) to its local
  proxy.
- Response: Server-Sent Events. Each event has a `data:` line:
  - `{"type":"tts.delta","audio":"<base64 MP3>"}`
  - `{"type":"tts.done"}`, or `[DONE]`, ends the stream
  - Events are separated by a blank line (`\n\n` or `\r\n\r\n`).
- Native errors: "TTS stream produced no audio",
  "TTS request failed: HTTP n", "Invalid TTS response".

## 6. How a voice turn appears in chat [C]

- The user's message is a normal `POST /chat/stream` with:
  - `metadata:{"thread_is_dictation_used":true}` (`WTn`, ~18257766)
    when the composer text came from dictation;
  - `output_modality:"voice"` (`ONn`, ~18344300) when voice output is
    wanted. During a call it also carries `call_id`; outside a call the
    settings toggle "force voice output modality" sends it alone.
- Assistant messages carry `channel_context.output_modality:"voice"`.
  `delta.message_done` may include `transcript` / `display_text`. The
  text still streams as `delta.text_append`, so the existing chat code
  reads it unchanged.
- A live-call user transcript appears as `delta.message_start` with
  `metadata.source:"runtime.user_live_transcript"`. The chat layer already
  skips it.
- These methods belong to the call runtime and are not used by voice lite:
  - `voice.user_speech_started` (`POST /api/voice/user-speech-started`,
    `{thread_id?}`)
  - `voice.calls.user_speech`, `voice.start_call`, `voice.end_call`
- The server treats these as inference-gated (409
  `inference_model_locked` when the model is locked): `voice.start_call`,
  `voice.calls.join`, `voice.dictation`, `voice.user_speech_started` and
  `voice.calls.user_speech`.

## 7. The full call, for reference

See RECON.md §8.
- Call order: `voice.calls.media_endpoint`, then a compact-thrift
  ULLC JOIN as `voice.calls.join`.
- The client fabricates an ice-lite server answer, sending the server's
  DTLS key and ICE passwords inside the JOIN.
- Then ICE, DTLS-SRTP (Opus PT 111, 48 kHz stereo) and the
  `genai_state_delivery` / `genai_session_info` data channels.
- Then `voice.start_call` … `voice.end_call`.

This is not attempted. See the portability note in §1.

## 8. Design in this library

Core (C89, no I/O): `include/muse/muse_voice.h`.

- `muse_dictation_start` / `_write` / `_finish`: a streaming upload on
  `muse_request` with an open body. Records are parsed into
  `on_session` / `on_partial` / `on_final`, and `on_done(err, code,
  message)` is called exactly once. After `final` the stream is closed
  locally, as the web client does.
- `muse_voice_speak`: a RAW-mode request. It checks that the content type
  is `audio/mpeg`, enforces the 4 MiB cap and passes MP3 chunks to
  `on_audio`. Server error codes come back verbatim; the four "disabled"
  codes become `MUSE_EUNSUPPORTED`, so the caller knows to fall back.
- `muse_voice_active_voice`: gets the voice id, with the default as
  fallback.
- `muse_chat_send_opts` gains `dictation_used` and `output_modality`.
- `muse_auth_tts` (in `muse_auth.h`): the HTTPS SSE fallback. It goes
  through the auth HTTP layer (a buffered response, then the SSE events
  are decoded).
- Audio helpers (`include/muse/muse_audio.h`):
  - a RIFF/WAVE parser (PCM 8/16/24/32-bit or 32-bit float, any rate,
    any channel count; `WAVE_FORMAT_EXTENSIBLE` with a PCM or float
    sub-format);
  - a WAV header writer;
  - a converter to mono s16le at any rate (downmix, then linear
    interpolation, all integer math).

### MP3 tradeoff

TTS comes back only as MP3. No PCM format was found in either client;
`format` is always `"mp3"`. Decoding MP3 in the core would mean vendoring
a decoder:
- minimp3 is public domain but C99 and not `-pedantic` C89 clean;
- a C89 port is a large job.

The library therefore hands out the MP3 bytes, and the CLI writes them to
a file or to stdout. Playback is the embedder's job (`afplay`, `mpg123 -`,
`ffplay`, or a platform decoder). This keeps the core dependency free and
portable, at the cost of no built-in playback.

### File-based CLI tradeoff

The core has no platform audio APIs. The CLI reads a WAV file, or raw
24 kHz s16le from stdin (so `sox`/`rec` can capture the microphone), and
writes MP3. Live microphone capture and playback therefore come from
external tools, not from the library.

### CLI (`examples/cli/muse-cli`)

- `dictate IN`: prints the transcript.
- `speak "text"`: writes an MP3.
- `voice IN`: runs one voice turn. It dictates, sends the transcript with
  `thread_is_dictation_used` and `output_modality:"voice"`, prints the
  reply, then speaks the reply to MP3.
- WAV files are paced to real time (`-f` disables pacing). Raw stdin is
  read as it arrives while the connection keeps being polled. Ctrl-C ends
  the recording: SIGINT is installed without `SA_RESTART`, so a blocking
  read is interrupted.
- Speech synthesis tries the VM first. On any failure (for example
  `MUSE_EUNSUPPORTED` for 404) it uses HTTPS TTS on a second TLS
  connection with the session's access token. On a rejected token it
  refreshes once and saves the new token to the session file.
  `MUSE_TTS=https speak` needs no VM connection at all.
- Every failure is reported with the exact HTTP status and error code,
  e.g. `VM speak failed: unsupported (HTTP 404) [not_found]`. This is the
  evidence needed for [B].

### Live test

```sh
say -o in.wav --data-format=LEI16@24000 "What is the capital of France?"
./examples/cli/muse-cli -v -o reply.mp3 voice in.wav && afplay reply.mp3
# microphone (Ctrl-C to stop talking):
rec -q -t raw -r 24000 -e signed -b 16 -c 1 - | ./examples/cli/muse-cli -v voice -
```
