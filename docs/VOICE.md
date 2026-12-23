# Voice: protocol findings and design (milestone 3)

This document records what was reverse engineered about voice and what the
library implements. Sources: the macOS app binary (IDA, on a copy) and the
web bundle that ships inside it. §9 cross-checks the Android APK and the
public muse.ai bundle (December 2026). Offsets refer to those files; addresses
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
  authenticates the stream. This library sends the web client's headers
  plus `Accept` by default; `muse_dictation_start_opts` can add the native
  `x-app-id` and bearer.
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
The library reports the exact HTTP status or error code.

### First live result: HTTP 500 (December 2026)

A voice turn with commit `debd010` on a real account failed at dictation
with HTTP 500, code `internal_error`, "streaming asr upstream closed the
session". Login and chat worked on the same connection. The VM kind was not
recorded.

What the response shows:
- The route exists and is enabled. A missing or disabled one would give 404
  or a code such as `voice_calling_not_enabled`.
- The daemon relays audio to a separate speech service (the "upstream"),
  and that service ended the session. The daemon does not recognise speech
  itself.
- The failure came as the HTTP *status*, not as an `error` record in a 200
  stream. So the daemon had not opened the stream to the client yet **[I]**.

Ranked explanations, none confirmed:
1. **The upstream is not usable from this VM.** No official client sends a
   standard VM's audio here (above, and §9), so a standard VM may have the
   route without a working upstream. This fits the evidence best.
2. **Audio and end-of-audio sent before the stream opened.** `debd010` sent
   audio immediately, and for a short utterance also the end of the body.
   The web client buffers until the stream opens. Fixed: see §8.
3. **Missing native headers.** If the daemon passes the bearer or app id on
   to the upstream, their absence would matter. Less likely, because the
   web client sends neither.
4. **A transient upstream failure.** One report cannot rule this out.

Unlikely, from the code: sample format and rate (s16le mono, matching the
query), and end-of-body signalling (an empty chunk with `end_body`, tested).
Frames were 4096 bytes instead of the reference's 8192; they now match.
Audio in the wrong format on raw stdin would be misrecognised, not refused.

The test that separates these is in §8, "Live test".

## 3. Voyager ASR websocket (the other dictation backend) [C]/[I]

Implemented in `include/muse/muse_voyager.h` as the fallback for §2, with
the native host and model, `PCM_24KHZ` and `PUSH_TO_TALK`. **[B]**: tested
against a mock only. The enum spellings come from the Android client (§9),
the frame's shape from the web client.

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
  - A client logged in with `muse_auth` holds an ABRA token, which is what
    this library sends. Whether the service accepts it without that flag
    is **[B]**.
- Whether `transcript` is cumulative or per segment after a `final` is
  **[U]**. The library accepts both: a text that starts with the finalized
  text replaces it, anything else is appended. A `final` that arrives
  after `endStream` ends the turn.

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
  - Audio is buffered until the 2xx response head, then sent. This is how
    the web client's pre-buffer is read here **[I]**. In case a server
    answers only after hearing audio, the buffer is also released after
    5 s, or at 11 s of audio. A refused turn receives no audio.
  - `muse_dictation_start_opts` adds the native client's headers (§2).
  - An error body that is not a known JSON envelope becomes `message`.
- `muse_voyager_open` / `_write` / `_finish` / `_poll` / `_free`: a Voyager
  session (§3) with the same handlers. It has its own STREAM transport. The
  audio goes to Meta's shared speech service instead of through the VM, so
  the caller decides; it must not be used for a confidential VM.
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

The Mac app and its web bundle only ever ask for MP3 (`format:"mp3"`).
The Android client also asks for `format:"pcm16"` (§9), so the claim made
here earlier, that no PCM format exists, was wrong. The library still asks
for MP3 because that is the only format seen from the clients this one
imitates, and PCM16 on `voice.speak` has not been tested. Switching later
would need two changes: a `format` option, and accepting a non-MP3
content type (whose value is unknown). The core could then hand out PCM
with no decoder. Decoding MP3 in the core would mean vendoring a decoder:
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
- Dictation asks the VM first. After a server error it repeats the
  recording once with the native headers; if that fails too, a standard
  VM's audio goes to Voyager. Repeats send up to 11 s ahead of real time.
  - `MUSE_DICTATION=vm|voyager` allows only one of them.
    Once Voyager is known to work for an account, `voyager` avoids the
    delay of the failing attempts.
  - `MUSE_DICTATION_HEADERS=web|native` fixes the headers and disables the
    header retry.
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

To settle the HTTP 500 of §2, whoever owns the account runs these with
their own saved session. Use one WAV of 3 to 5 s of clear speech, without
`-f`, and run each line two or three times:

```sh
make cli MBEDTLS=...        # current master
C="./examples/cli/muse-cli -v"
MUSE_DICTATION=vm MUSE_DICTATION_HEADERS=web    $C dictate in.wav 2>&1 | tee 1-web.txt
MUSE_DICTATION=vm MUSE_DICTATION_HEADERS=native $C dictate in.wav 2>&1 | tee 2-native.txt
MUSE_DICTATION=voyager                          $C dictate in.wav 2>&1 | tee 3-voyager.txt
./muse-cli-debd010 -v dictate in.wav 2>&1 | tee 0-old.txt   # built from debd010
```

Keep the whole output, in particular:
- the `* connected (standard|confidential VM)` line;
- `* dictation session ...` and `* hearing: ...`, if any;
- "dictation: no response head yet, sending audio anyway", if it appears;
- the `... dictation failed: ... (HTTP n) [code]: message` line.

The output contains no tokens, but it does contain the transcript and the
VM id.

| Result | Meaning |
|---|---|
| 0 fails, 1 works | explanation 2: audio was sent too early |
| 0 and 1 fail, 2 works | explanation 3: the VM needs the native headers |
| 0, 1 and 2 fail the same way, standard VM | explanation 1: use Voyager |
| results change between runs | explanation 4: transient |
| 3 works | the Voyager fallback is confirmed |
| 3 fails with 401/403 or an authorization error | the ABRA token is not accepted there |
| 3 fails with another error | the message names the wrong field; `MUSE_VOYAGER_MODE`, `MUSE_VOYAGER_MODEL` and `MUSE_VOYAGER_URL` can be varied without a rebuild |

`voice.calls.media_endpoint` (callprobe) concerns WebRTC calls. It says
nothing about either dictation path.

A whole turn, and the microphone:

```sh
say -o in.wav --data-format=LEI16@24000 "What is the capital of France?"
./examples/cli/muse-cli -v -o reply.mp3 voice in.wav && afplay reply.mp3
# microphone (Ctrl-C to stop talking):
rec -q -t raw -r 24000 -e signed -b 16 -c 1 - | ./examples/cli/muse-cli -v voice -
```

## 9. Cross-check: Android APK and muse.ai web (Dec 2026)

Both sources were read statically (RECON.md §10). Tags: **C** confirms,
**X** corrects, **E** extends. Everything below is *shared* (the VM or
backend protocol) unless it is marked *android*.

**Dictation**
- **C.** The web bundle keeps `voice.dictation` as POST
  `/api/voice/dictation?sample_rate_hz=…` (`noiseOnly`).
  - Android's `VmDictationClient` sends `sample_rate_hz`.
  - Its events are `{type, text, code, message}`, with code
    `session_cap`.
  - It distinguishes these outcomes: final, closed_without_final,
    open_timeout and malformed_stream.
  
  This matches §2 and the library's `on_done` codes.
- **E, consistent with [B].** Android's `DictationEngineSelector` picks
  the engine by VM type:
  - A **standard VM** uses Voyager, or on-device recognition when
    offline.
  - A **confidential VM** with the gateway up uses the **VM** engine.
    After a VM failure it falls back to Voyager for 300 s.

  The rule is the same as the Mac and web clients (§2). No client sends a
  standard VM's audio to `voice.dictation`, so the open [B] stays open.

**Speech synthesis**
- **C.** `voice.speak` is unchanged on the web: media channel, binary,
  4 MiB, 20 s request and 30 s idle timeouts.
  - Android's `VoiceSpeakRequestJson` is `{text, format, stream, voice_id,
    engine}`.
- **X.** `format` is `mp3 | pcm16`, and §8 has been corrected.
  - Android's designed voices send `{text, voice_id, format:"pcm16",
    engine:"designed"}`.
  - Android decodes MP3 as 24 kHz mono.
- **X / E.** HTTPS TTS (§5) is the same URL. Android's request differs
  from the Mac one:
  - body `{voice_id, text, audio_format:"pcm16"}`;
  - frames `{type, audio}` with `tts.delta`, `tts.done` and `[DONE]`;
  - a resend after 3 s, giving up at 20 s.

  So the endpoint serves PCM16 as well as MP3. This library asks for MP3,
  like the Mac app.

**Voyager (§3)**
- **C.** The host is `shortwave.facebook.com`. The *android* model is
  `prod_hatch_android`; the Mac uses `prod_hatch_macos`.
- **E.** Encodings `PCM_24KHZ / PCM_16KHZ / OGG_OPUS`, and modes
  `ENDPOINTING / PUSH_TO_TALK`.
- **E.** The handshake is `{mode, authorization{accessToken},
  audioEncoding, model, languageBias}`.
- **E.** Server messages:
  - `transcript{transcript, final, audioProcessedMs}`
  - `speechStart` / `speechEnd {turnId, audioProcessedMs}`
  - `speechComplete{transcript, turnId}`
  - `audioProgress`
  - `error`

  The client ends with `endStream`.

**Other voice paths and settings**
- **E.** More daemon paths (Android): `api/voice/{available-voices,
  catalog, catalog/filters, mic-status, playback-status, pipeline-profile(s),
  calls/preview-voice, calls/appearance, announcement, onboarding/reset}`.
  - `available-voices` returns `{voices, suggested, sample_line,
    onboarding_line, current{voice_id, voice_name}}`.
  - Catalog entries are `{id, name, gender, accent, tone, source,
    is_selected}`.
- **E.** Web additions: `voice.mic_status` (POST `/api/voice/mic-status`,
  body unknown) and `voice.avatar_video.prepare`.
- **C.** Chat metadata `thread_is_dictation_used` and `output_modality`
  (§6) also appear on Android.
  - So does `runtime.user_live_transcript`, which goes with the
    `voice_user_live_transcript` subscribe capability.
- **C / E.** Calls (§7) are confirmed: `voice.calls.join` over the
  gateway, then Meta rsys/WebRTC on Android.
  - Join params: `{payload_b64, rtc_session_id, thread_id, device,
    device_id, call_media_type, enable_media_to_cosmos, …}`.
  - Receipt: `{ok, call_media_type, audio_only_reason, …}`.
- **No new information:** the WebRTC and Opus parameters (stock strings
  only), the voice gate names (the web hashes its flags), and the
  `hatch_web:hatch_voice_id` override (not in the new web bundle).
