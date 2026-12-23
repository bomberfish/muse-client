# Milestone 1: Muse protocol recon

Target: Muse.app 15.1 for macOS (bundle id `com.meta.endo`, internal codenames Endo and Hatch).
Sources:
- the bundled web client `Contents/Resources/hatch/index.html` (minified JS, the main source);
- the `strings` output of the arm64 binary;
- IDA on a thin copy of that binary (used for the native-only paths).

Muse.app itself was not modified. No credentials appear in this document.

§10 cross-checks this report against two later sources, both read statically: the Android APK and the public muse.ai web bundle (December 2026).

§11 diffs Muse.app 17.2 against the 15.1 baseline. **Verdict: no interop break.** Classic XX is unchanged and is still the default. The new post-quantum profile is opt-in.

Tags:
- **[K]** known: read directly from code.
- **[V]** verified: implemented here and cross-checked.
- **[G]** guessed.
- **[B]** blocked or unknown.

Minified symbol names are given only as search anchors. They change with every build.

## 1. Architecture

```
client --TLS WebSocket--> wss://hatch.metaaivm.com/v1/noise?...   (shared ingress)
         Noise_XX_25519_AESGCM_SHA256 (end-to-end to the user's VM)
           NoiseTransportFrame (chunking)
             ServiceRequest{service, payload}
               ServiceFrame{stream_id, request|response|body_chunk|reset}
                 HTTP-like request: verb, path, headers, JSON body
                 -> VM "daemon" service: /chat/stream, /chat/subscribe, ...
```

Each user has a VM. The chat agent runs on that VM, and the app reaches it through a shared ingress over a Noise channel inside a TLS WebSocket. Everything chat-related happens inside that channel.

## 2. Gateway WebSocket [K]

URL format (`_pt`):

```
wss://hatch.metaaivm.com/v1/noise?vm_id=<vm>&auth_token=<vm-gateway-token>
    [&notary_token=<t>]&app_id=endo-macos[&app_version=<v>]&request_id=<uuid>
```

- The client accepts only `https`/`wss` Meta hosts.
- `vm_id` is at most 255 characters.
- Messages are binary only (`binaryType = arraybuffer`).
- The first three binary messages are the Noise handshake. After that, every WebSocket message is one encrypted Noise transport message.

WebSocket close codes:

| Code | Meaning |
|---|---|
| 4001 | client reconnect / normal close |
| 4002 | heartbeat timeout |
| 4003 | handshake failed |
| 4004 | decrypt error, frame too large or early-frame overflow |
| 4005 | encrypt error |
| 4006 | fatal (stop reconnecting) |
| 4007 | CVM readiness failed |
| 4008 | subscription lost or timed out |
| 4009 | request timeout |
| 4010 | subscription ended |
| 4011 | invalid subscription record |

## 3. Noise handshake [K, V]

**Pattern.** `Noise_XX_25519_AESGCM_SHA256`, empty prologue, client is the initiator.
- Nonce: 4 zero bytes followed by a big-endian 64-bit counter. HKDF uses HMAC-SHA-256.
- The client's static key is generated fresh for every connection, so the client has no long-term identity key. The auth token in the URL is what authenticates the user.
- Handshake timeout is 10 s. The largest handshake message is 65535 bytes.
- Low-order X25519 points and an all-zero DH output are rejected.
- **[V]** `src/core/mu_noise.c` matches an independent Node implementation byte for byte (`tests/gen_noise_vectors.mjs`, `tests/test_noise.c`).

**msg1** is `e_pub` followed by the plaintext payload.
- Primary (owner) connection: protobuf `{1: bytes client_nonce[32]}`.
- Shared-agent connection: `{2: int32 1}`, i.e. the two bytes `10 01`.

**msg2** carries a payload, which the client parses as an "RV challenge":
`{1 attestation bytes, 2 state int32 (1 unprovisioned, 2 provisioned), 3 vm_nonce[32], 4 vm_proof[32] (provisioned only), 5 chip_binding}`.
- If parsing fails, the VM is **standard** and the whole payload is a raw attestation blob.
- If parsing succeeds, the VM is **confidential** (a "CVM", AMD SEV-SNP).

**Attestation.** The web client hands the payload, the server static key, the handshake hash and the client nonce to a verifier.
- This is purely a client-side trust check. The server cannot tell whether the client verified anything.
- This library exposes it as an optional embedder callback (see the portability tradeoffs in the README).

**msg3** sends `s` and then the payload.
- Standard VM: the payload is **empty**.
- CVM: the payload is `{1: notary_token string, 2: rvKey[32] (unprovisioned) | 3: client_proof[32]}`, built as follows:
  - `K = HMAC(rvKey, "hatch.noise-auth.key.v1" || label)`
  - `vm_proof = HMAC(K_vm, "hatch.noise-auth.vm-proof.v1" || h_after_msg1 || client_nonce || vm_nonce)`; the client checks this value first.
  - `client_proof = HMAC(K_client, "hatch.noise-auth.client-proof.v1" || h_after_msg2 || vm_nonce || client_nonce)`
  - The two proofs concatenate the nonces in different orders (`LRt` vs `RRt`).
  - Labels are `vm-proof-key` and `client-proof-key`.

**Split.** The first key is for client→VM traffic, the second for VM→client. Transport messages use AES-GCM with empty associated data.

## 4. Framing inside the channel [K]

Each decrypted transport message is a single `ingress_rev_proxy.NoiseTransportFrame`:

```
NoiseTransportFrame { int64 chunk_id=1; uint32 chunk_index=2; uint32 total_chunks=3; bytes payload=4; }
```

- Each chunk holds at most 65489 bytes, and a message can have at most 256 chunks.
- `chunk_id` is a random int64 shared by all chunks of one message.
- On the receive side: at most 16 assemblies pending at once, with a 16 MiB budget per assembly. Duplicates and inconsistent totals are fatal.

Once reassembled:

```
hatch.noise.ServiceRequest  { ServiceType service=1; bytes payload=2; }   // client -> VM
hatch.noise.ServiceResponse { bytes payload=1; }                          // VM -> client
ServiceType: DAEMON=0 SENTINEL=1 VAULT=2 AUTHD=3 SSH_ACCESS=4 YOLK=5
hatch.noise.ServiceFrame { int64 stream_id=1; oneof kind {
    ApplicationRequest request=2; ApplicationResponse response=3;
    BodyChunk body_chunk=4; Reset reset=5; } }
ApplicationRequest  { string verb=1; string path=2; repeated Header headers=3; bytes body=4; bool end_body=5; }
ApplicationResponse { int32 status=1; repeated Header headers=2; bytes body=3; bool end_body=4; }
Header { string key=1; string value=2; }
BodyChunk { bytes data=1; bool end_body=2; }
Reset { Code code=1; string reason=2; }  // 1 CANCELLED 2 TIMEOUT 3 PROTOCOL_ERROR 4 REFUSED_STREAM 5 INTERNAL 6 UNAVAILABLE
```

- `stream_id` starts at 1 and increases by one per request on a connection.
- A response is an `ApplicationResponse` followed by zero or more `BodyChunk`s, and ends at `end_body`.

## 5. HTTP-like request mapping [K]

**Method table.** The client looks up methods by name. Each entry has a verb, a path, a service (`daemon` by default), and options: `streamMode`, timeouts and size limits.

**Encoding.**
- `{name}` path parameters are substituted (URL-encoded) and removed from the params.
- GET sends the remaining params as a query string. Arrays become repeated keys; objects are JSON-encoded.
- Other verbs send the params as a JSON body.

**Headers.**
- `Content-Type: application/json` on requests with a body.
- `x-request-id: <uuid>`
- `x-app-id: endo-macos`
- `Accept-Language: en-US`

**Compression.** Bodies of 1 KiB or more *may* be sent zstd-compressed (`Content-Encoding: zstd`), but only after a capability probe. This library never compresses.

**Unary responses.** A body of `{"ok":true,"result":X}` means X. Errors look like `{"ok":false,"error":{"code","message","retryable"}}` or `{"error":"..."}`.

## 6. Chat [K]

| method | verb | path | mode |
|---|---|---|---|
| chat.stream (send a message) | POST | /chat/stream | subscription; the ack is the result |
| chat.subscribe (live events) | POST | /chat/subscribe | subscription, 16 MiB records, 30 s |
| chat.history | GET | /chat/history | unary, 32 MiB max |
| chat.history_window | GET | /chat/history-window | unary |
| chat.cancel | POST | /chat/cancel | unary |
| connection.ping | POST | /api/ping | unary, `{"presence":"active"}` every ~10 s |
| client.register_capabilities | POST | /client/register-capabilities | unary |
| sessions.list / sessions.get | GET | /api/session/list[/{id}] | unary |

There is no `chat.send` route on the wire. That name appears only as a capability string.

**Sending a message** (`chat.stream` body):

```json
{"items":[{"type":"text","text":"hi"}],
 "node_id":"<client device id>",
 "session_id":"<only for threads>",
 "timezone":"Europe/London",
 "capabilities":["chat_cancel","delta_stream"]}
```

The ack is `{"message_id","reply_to_message_id","session_id"}`. The assistant's reply does **not** come back on this stream; it arrives on `chat.subscribe`.

**Subscription streams** (NDJSON):
- The first non-empty line is the ack, e.g. `{"ok":true,"result":{"subscribed":true,...}}` or `{"type":"res","status":"ok",...}`. If the first line is already an event, the client treats it as the ack and also delivers it as a record.
- Every later line looks like `{"type":"event","event":"<name>","seq":N,"ts_ms":T,"payload":{...}}`.

**`chat.subscribe`.**
- Params: `{"after_stream_seq":N,"after_chat_event_seq":M,"capabilities":[...]}`.
- Assistant output arrives as:
  - `delta.message_start`
  - `delta.text_append` (`payload.text`), repeated
  - `delta.message_done` with `status` of `completed`, `failed` or `interrupted`; this marks the end of the turn.
- Other events (the client may ignore them):
  - `delta.tool_start` and `delta.tool_done`
  - `delta.thinking_append` and `delta.status_narration`
  - `delta.placeholder`, `delta.compaction*` and `delta.marker`
  - `message.user` and `message.assistant`
  - `agent.status` and `task.status`

**`chat.history`.**
- Request: `?limit=40&transcript_mode=messages[&before_seq=][&session_id=]`
- Response: `{"chat_events":[{"seq","event_name","message_id","display_text","payload",...}],"has_more"}`

## 7. Auth and VM discovery [K, B]

The gateway needs three things: a `vm_id`, a **VM gateway auth token**, and optionally a **notary token**. These are short-lived and JWT-like, with expiry carried in `restrictions:["timeout:<s>"]`. The client obtains them in one of two ways:
- **Web:** POST `/api/hatch/token` `{vmAddress, vmName?, force_refresh?}` returns `{token, notary_token}`. This depends on the web session cookie at the Meta web origin.
- **Native:** Meta login yields an FRL token. POST `https://api.meta.ai/proton/login` exchanges it for an ABRA access token, and `hatch-api.meta.ai /hatch/fetch_leased_vm` then returns the VM endpoint, the gateway token and `vm_notary_tokens`. The native app keeps these in the Keychain; **this library does not read the Keychain**.

**Decision (revised).** An earlier version of this section said the library would not implement Meta login. That is superseded. The native one-time-code login (consent → start → send_otp → confirm_otp → [2FA / account selection] → tokens → proton/login → fetch_vms) is now in the core as `muse_auth`; see [AUTH.md](AUTH.md). The library still never stores credentials: tokens are returned to the embedder, and the gateway credentials still reach the client through the `get_credentials` callback. Password login was added later (AUTH.md §1.1). Passkeys and browser checkpoints are not implemented (AUTH.md §3). The VM lookup the app uses is `GET /hatch/fetch_vms?notary_token=true`, which never leases or changes a VM.

- **[B]** Confidential VMs also need the 32-byte `rvKey`, which is derived from the user's recovery secret or passkey. Unless the embedder supplies it, the library supports **standard VMs only**.
- **[G]** A standard VM accepts msg1 `{1: nonce}` with an empty msg3. That is what the code does, but it has not been tested live yet.

## 8. Voice [K, G, B]

**Full-duplex calls.**
- Media goes over WebRTC to a Meta edge (Cosmos realtime speech model). The audio is Opus at 48 kHz, payload type 111. The bitrate was not found.
- Signalling is a single compact-thrift JOIN, tunnelled as `voice.calls.join` (POST `/voice/calls/join`, `{payload_b64,...}`). Unusually, the client fabricates an ice-lite answer for the server side.
- Call order: `voice.calls.media_endpoint` → `voice.calls.join` → ICE/DTLS-SRTP → data channels `genai_state_delivery` and `genai_session_info` → `voice.start_call` … `voice.end_call`.
- Turn-taking (voice activity detection) is decided on the server.
- **[B, portability]** A native implementation would need STUN, DTLS 1.2, SRTP, SCTP, compact thrift and Opus. That is weeks of work, and the server may depend on browser- or rsys-specific behaviour.

**"Voice lite"** works entirely over the Noise channel:
- **Speech recognition:** `voice.dictation`, POST `/api/voice/dictation?sample_rate_hz=24000`. The request body streams PCM16 as BodyChunks, and the response is NDJSON (`partial` / `final` / `error` / `session`).
- **Text-to-speech:** `voice.speak`, POST `/api/voice/speak` `{voice_id,text,format:"mp3",stream:true}`, returns binary `audio/mpeg` of at most 4 MiB. Decoding MP3 would need a vendored public-domain decoder (minimp3), or a PCM format. The Android client shows that `format:"pcm16"` exists (§10.4, VOICE.md §9).
- **[B]** The web UI uses `voice.dictation` only for confidential VMs; standard VMs use Voyager, which needs a Meta token. A first live attempt got HTTP 500 "streaming asr upstream closed the session" (VOICE.md §2); the cause is not confirmed.
- Voyager speech recognition: `wss://shortwave.meta.ai/voyager/v1/asr/duplex`. The first JSON frame carries `audioEncoding:"PCM_16KHZ"` and a Meta access token; audio follows as binary PCM16 at 16 kHz. Implemented as a fallback (`muse_voyager.h`), not live-tested; native uses the ABRA token for it.
- HTTPS TTS fallback: `POST https://api.meta.ai/proton/hatch/voice/tts/stream` (ABRA bearer, SSE of base64 MP3 deltas).

**Milestone 3** implemented voice lite. The full findings, evidence tags and design are in [VOICE.md](VOICE.md).

## 9. Implications for the C library

**Crypto in the core.** X25519, AES-256-GCM, SHA-256 and HMAC, all in C89 (`src/core/`, verified with known-answer tests).

**Also in the core.**
- A minimal protobuf codec covering varint, length-delimited fields and int64 split into two 32-bit halves.
- A minimal JSON reader and writer.
- An NDJSON line splitter.

**Supplied by the embedder.**
- The transport: TLS plus WebSocket. A POSIX reference backend is planned that does the WebSocket framing itself; TLS is the hard dependency.
- Random bytes.
- A clock.
- Credentials.

**Portability tradeoff.** WSS requires TLS, and TLS cannot be avoided because the ingress is HTTPS-only. The core never touches TLS. The POSIX example will either shell out to a TLS tunnel (`openssl s_client` / `stunnel`) or link an optional TLS library behind the transport interface. Embedders on old platforms provide their own TLS (or a TLS-terminating proxy).

## 10. Cross-check: Android APK and the muse.ai web bundle (Dec 2026)

Both sources were read statically only: no logins, no API calls, and nothing was executed.
- **APK:** `com.facebook.aura` 20.0.0.26.143, read with unzip, jadx and `strings`. Field names come from kotlinx.serialization serializers, so they are reliable despite R8 obfuscation.
- **Web:** the public muse.ai bundle, build `0d81a07a`, built 2026-12-17. It covers 16 public pages and the 442 code chunks reachable from them. Source maps return 404, and logged-in routes return 401.

Working notes, with file and offset evidence, are outside the repository (`~/muse-re/notes_apk.md`, `~/muse-re/notes_web2.md`).

Tags:
- **C** confirms this report, **X** corrects it, **E** extends it.
- **shared**: the backend or the VM protocol, which every client must match.
- **android** / **web**: only that client's identity or platform plumbing.

**Verdict.** The APK speaks the same protocol as the Mac app:
- the same hosts and `/hatch/*` API;
- the same `/v1/noise` ingress and `hatch.noise-auth.*` labels;
- the same JSON-RPC methods and daemon paths.

Nothing in either source contradicts the wire format this library implements. Two items do change shipped behaviour or docs: the gateway `app_id` is per platform (keep `endo-macos`), and TTS can return PCM16 (VOICE.md §4).

### 10.1 Gateway and Noise

- **C, shared.** Both sources use the ingress `wss://hatch.metaaivm.com/v1/noise` with `vm_id` of at most 255 characters (§2).
  - Web query order: `vm_id, auth_token, [notary_token], app_id, app_version, request_id`.
  - Both have a debug-only `atod_token` parameter.
- **X, per platform.** `app_id` differs by client:
  - Mac: `endo-macos`.
  - Web: `hatch-web` (`NEXT_PUBLIC_ABRA_APP_ID`), with `app_version` the literal `"2"`.
  - Android: the numeric `4331325740476680`, with `app_version=20.0.0.26.143`.
  - So the server accepts per-platform ids. This library keeps `endo-macos`.
  - Android sends no `request_id` query parameter. It sends an `X-Gateway-Connect-Attempt-Id` header instead.
- **C, shared.** Android uses `Noise_XX_25519_AESGCM_SHA256` and the labels `hatch.noise-auth.{key,client-proof,vm-proof}` (§3), and its framer error names match the chunk rules in §4:
  - `oversize_reassembly`, `duplicate_chunk`, `total_chunks_mismatch`;
  - `chunk_index_out_of_range`, `max_pending_assemblies`.
- **E, shared.** Android also has a post-quantum hybrid profile, `Noise_NXhfs+skem1_448+MLKEM768_AESGCM_SHA512`. It is absent from the Mac 15.1 strings and the web bundle. Mac 17.2 ships a different hybrid profile (§11).
  - It is negotiated with the `X-Hatch-Noise-Profile` and `X-Hatch-Noise-Profile-Refusal` headers.
  - New labels: `hatch.noise-auth.hybrid.{key,attestation,proof}.v1`.
  - Rule strings: "device credentials need the pq1 profile" and "pq1 takes private auth or device credentials, not both".
  - XX remains valid for token-authenticated clients. **Risk:** a future server could refuse XX for some profiles. The refusal header is the thing to watch for.
- **E, shared.** zstd body compression is real (§5). Native error names include `noise.zstd_{encode,decode}_failed` and `noise.unsupported_content_encoding`.
  - Stream errors: `noise.{unknown_stream_id, stale_stream_id, stream_idle_timeout}`.
  - Header: `x-noise-connection-id`.
- **E, shared, CVM only.**
  - Android's private auth sends `{notaryEndorsement, rvKey[32], hostData, chipBindingPolicy}`, with `host_data = HMAC-SHA256(K_rv, "hatch:cvm-host-data:v1")`. The same label is in the Mac strings.
  - The web derives `Krv = HKDF-SHA256(recovery secret (32 B), salt empty, info "hatch:rv-luks:v1:<vm_id>")`. It is probably the msg3 `rvKey` **[G]**.
  - Web notary tokens that start with `delegation.` are endorsed with a per-VM signing key before dialling. The endorse algorithm is not in the public bundle **[B]**.
  - This library still refuses CVMs unless the embedder supplies `attest` and `rv_key`.
- **E, shared.** The notary-token expiry rule, from the web:
  - Split the token on `.` and base64url-decode segment 2 as JSON.
  - Read `restrictions[]` for `timeout:<secs>`, an absolute epoch in seconds.
  - Refresh 60 s before that time. With fewer than 3 segments, the expiry is unknown.
- **No new information:** close codes 4001–4011 (Android maps errors by string, not by code), the msg1/msg2/msg3 payload encodings, and the ServiceFrame layout. Neither public source shows these; on Android they are in native code.

### 10.2 Chat

- **C, shared.** The web method table has 432 entries and keeps every shape in §5–§6.
  - The delta reducer handles `message_start, text_append, message_done, tool_start, tool_done, placeholder, presentation`.
  - Android's delta kinds add `agent_start, agent_done, message_removed, thinking_append, tool_progress, block_done, marker, user_message`.
- **E, shared.** Android's `chat.subscribe` params are `{session_id, after_stream_seq, after_chat_event_seq, replay_limit:500, capabilities}`. Its capabilities are:
  - `delta_stream`, `status_narration`, `chat_cancel`;
  - `custom_reactions`, `custom_reactions_facebook_thumbs_up_v1`;
  - `voice_user_live_transcript`, `voice_realtime_event_opt_out`.
  
  This library keeps the Mac pair, `chat_cancel, delta_stream`.
- **E, shared.** Android's `chat.stream` body adds `in_reply_to` and `metadata.{mobile_app_session_id, client_send_timing}`, with a 4 MiB projected limit.
  - Its stream-0 plaintext envelope adds `connection_attempt_id` and `accept_language`.
- **E, shared.** 32 methods were added since the Mac snapshot, including:
  - `meetings.*`, `voice.mic_status`, `voice.avatar_video.prepare`;
  - `sharing.seal`, `wallet.*`, `appointments.*`, `experiences.*`, `muse_games.*`.

  The web build drops the explicit `maxResponseBytes` limits on `chat.subscribe`/`chat.history`. Android adds the error `vm_chat_subscribe_ack_timeout`.
- **No new information:** chat request and response bodies beyond the above; uploads (`fs.write` chunks still valid; Android also uses multipart `fs/upload`).

### 10.3 Auth and VM lookup

Details are in AUTH.md §1.3. In short:
- **C, shared:** the native request shapes and headers.
- **X, web:** the web never calls `hatch-api.meta.ai/hatch/auth/*`. It uses a same-origin BFF at `muse.ai/api/auth/native/<step>`, where a cookie session replaces the tokens.
- **E, shared:** more routes, and the full `fetch_vms` entry schema.

### 10.4 Voice

Details are in VOICE.md §9. In short:
- **X, shared:** `voice.speak` and HTTPS TTS accept `pcm16`, not only MP3.
- **E, shared:** Android picks the VM dictation engine only for confidential VMs, which is consistent with the open [B].
- **E, shared:** the Voyager message vocabulary, and about 20 more `api/voice/*` paths.

### 10.5 Other extensions (not used by this library)

- **E, shared.** Encrypted CVM push (Android):
  - The envelope is `{header, nonce, ciphertext}`, encrypted with AES-GCM.
  - The key comes from the CVM rv_key with label `hatch:push:v1`, and the AAD is `hatch:push:aad:v1`.
  - The header is `{vm_id, device_id, notification_id, key_epoch, issued_at_ms, expires_at_ms, type}`.
- **E, web.** Peer-invite short links:
  - The format is `/p/<id16>#<key22>`.
  - The sealed blob comes from `/api/hatch/peer-invite-short-link` and is AES-128-GCM with AAD `muse.invite.short.v1|<id>`. The result becomes a `/peer/accept` invite code.
- **E.** More hosts:
  - from Android: `api.muse.ai`, `graph.meta.ai/graphql`, `rupload.meta.ai`, and an OHTTP relay and config on `fastly-edge.com` (paired with `/hatch/v1/acs/issue_token`);
  - from the web: `voice.museai.com`, listed as a trusted embed origin.

### 10.6 Embedded secrets: locations only

No values were extracted, copied or used.

**Android:**
- `appid/AuraAppId.java` (`getAppClientToken()`): an app client token.
- `appid/AuraClientToken.java` and `appid/AuraAccessToken.java`: logged-out `AR|…` / `FRL|…` access-token strings.
- `resources.arsc`: Firebase resources (`google_api_key`, `google_crash_reporting_api_key`, `google_app_id`, `gcm_defaultSenderId`, `project_id`, `firebase_database_url`).
- No private keys were found in the Java code or the native libraries.

**Web:**
- No secrets were found in the code chunks. The scans looked for:
  - FB app tokens, `AIza…` keys, JWTs and Sentry DSNs;
  - Stripe and Mapbox keys;
  - literal `*token/*key/*secret` assignments.
- `CONNECT_API_KEY` in one chunk is a page-name constant, not a key.
- The legal pages `/privacy` and `/terms` carry per-response anti-CSRF tokens (`LSD`, `ajaxpipe_token`, `DTSGInitialData`). These are ephemeral session values, not client secrets.

**Use in this library:** none. The library uses none of these, just as it does not use the Mac Info.plist client tokens.

## 11. Muse.app 17.2 diff (Dec 2026)

Target: Muse.app 17.2 (build 1140777282), thin arm64 copy SHA-256 `96d0237c…e8a6`, read in IDA next to the 15.1 IDB (build 1131854369). The bundled web client `Contents/Resources/hatch/index.html` was diffed as well. Static analysis only; Muse.app was not modified.

### 11.1 Verdict

**No interop break. The client needs no change.**
- Classic `Noise_XX_25519_AESGCM_SHA256` is unchanged and is still what a connection uses unless a caller opts in to the new profile.
- The new post-quantum profile is opt-in. It is requested only with a `noise_profile` query parameter, which this library does not send.
- Everything else this library relies on is unchanged: the gateway URL, framing, auth endpoints, chat and voice paths, and the capabilities list.

### 11.2 Unchanged [K]

- **Noise core.** All 49 `facebook::tigon::noise::core::` functions present in both builds are byte-for-byte the same size, among them:
  - every `InitiatorHandshake::*` (InitializeSymmetric, WriteMessage1, ReadMessage2, WriteMessage3, MixKey, Split, Finalize);
  - every `Transport::*`;
  - `Encode/DecodeTransportFrame`, `EncodeServiceFrame`, `EncodeServiceRequestEnvelope`;
  - `Encode/DecodePrivateAuthMessage{1,2,3}`, `ComputePrivateAuthClientProof`, `VerifyPrivateAuthVmProof`;
  - `Aes256GcmSeal/Open`, `HkdfSha256`, `Sha256Concat`.
- **Crypto helpers.** `X25519Dh` and `HmacSha256` changed size, but only because they were refactored onto a shared mbedTLS helper. They keep the same length checks and the same all-zero DH rejection.
- **Handshake wrapper.** `NoiseHandshake::writeMessage1`, `readMessage2Detailed`, `writeMessage3` and `finalize` each gained one hybrid dispatch at the top (`if (hybrid) return NoiseHybridHandshake::…`). Below that, the classic body is identical to 15.1.
  - One new guard: "writeMessage1: device credentials need the pq1 profile". It only fires when device credentials are configured, which this library never does.
- **Framer and URL.** `NoiseFramer::decode` and `serializeFrame` are the same size. So is `noiseIngressURL` (1060 bytes, which builds `/v1/noise?…auth_token=…&notary_token=…`).
- **`app_id=endo-macos`** is unchanged. In 15.1 it was a C string in the Swift gateway-URL builder (the caller of `HCHTigonRoutedNoiseGatewayTransport.gatewayPreconnectHost(for:)`). In 17.2 the same builder makes it from Swift small-string immediates (`app_id=`, then `endo-mac` + `os`), so it no longer shows up in `strings`. Only the encoding changed, not the value.
- **Strings.** Present in both builds with the same counts:
  - Noise: the `hatch.noise-auth.{key,vm-proof,client-proof}.v1` labels, `hatch:cvm-host-data:v1` and `/v1/noise`;
  - auth: every `/hatch/auth/*`, `/hatch/fetch_vms`, `/hatch/consent*` and `/hatch/refresh_access_token`;
  - chat: `/chat/{stream,subscribe,cancel,history}`, `delta.*`, `chat_cancel` and `delta_stream`;
  - voice: `/api/voice/dictation`;
  - headers: `vm_notary_tokens` and all the `X-Hatch-*` headers.
- **Web client.** The protocol snippets are identical after normalising identifiers:
  - the XX pattern, labels, `vm-proof-key`/`client-proof-key` and `hatch:cvm-host-data:v1`;
  - the `vm_id` URL handling, `app_id`/`app_version`, `chat_cancel`/`delta_stream` and `binaryType = arraybuffer`;
  - the `delegation.` notary endorse step.
  - The web client has no `noise_profile`, no `X-Hatch-Noise-Profile` and no ML-KEM, so it still speaks classic XX only.
- **Attestation.** The `SevVerifier::verify`, `verify_with_chip_policy` and `verify_without_nonce` paths are unchanged. This check is client-side only, as in §3.

### 11.3 New: hybrid post-quantum Noise [K unless tagged]

- **Profiles.**
  - `Noise_NX1mlkem_MLKEM768+P521_AESGCM_SHA512` (`pq1`);
  - `Noise_NX1mlkem_MLKEM1024+P521_AESGCM_SHA512` (`pq1-1024`).
  - These are not the Android profile from §10.1.
  - ML-KEM is PQCP mlkem-native (`tigon_mlkem768/1024_*`). P-521, SHA-512 and HMAC-SHA512 come from mbedTLS.
- **Selection.**
  - The outer profile enum is: 0 = classic XX with no query parameter, 1 = `noise_profile=pq1`, 2 = `noise_profile=pq1-1024`. Any other value throws "unknown Noise handshake profile".
  - The parameter is added in `NoiseGatewayCarrier::upgradeUrl` (`kHybridProfileQueryParam`).
  - `NoiseGatewayCarrier::upgradeHeaders` removes any caller-supplied `X-Hatch-Noise-Profile` header (case-insensitive compare) along with `Authorization`, so the query parameter is the only way to signal the profile.
- **Who can use it.**
  - "pq1 takes private auth or device credentials, not both".
  - "pq1 cannot be combined with legacy initiator extra data". The shared-agent `{2: 1}` msg1 payload is that kind of legacy extra data.
  - With a hybrid profile, `NoiseGatewayCarrier::start` requires a config whose mode field is 2. In `writeMessage1`, mode 2 selects the private-auth (CVM) branch, so this is very likely the same `NoisePrivateAuthConfig` mode **[G]**.
  - In short, pq1 is a CVM / device-credential feature. A standard-VM token connection like this library's cannot use it.
- **Refusal.**
  - The server can answer the upgrade with `X-Hatch-Noise-Profile-Refusal` (`makeNoiseUpgradeResponse`). This surfaces as `noise.profile_refused` (`kNoiseDetailProfileRefused`).
  - `NoiseChannelManager::{failConnectionAcquisition, onCarrierFailureForGeneration, processHandshakeFailed}` treat that error as its own class, keyed on whether the profile was hybrid.
  - Whether the app then retries with classic XX was not fully traced **[B]**. It does not matter here, because this library never requests pq1.
- **Auth labels.** `hatch.noise-auth.hybrid.{key,attestation,proof}.v2`, plus `ComputeHybridAttestationCommitment`.
  - The new initiators are `Hybrid{Owner,PrivateAuth,DeviceAuth}Initiator`, `EncodeDeviceAuthMessage1` and `SessionChannel`.
  - The Rust verifier gained `verify_transcript_commitment[_with_chip_policy]`.
- **Message layout (partial).**
  - msg1: MixHash, then a 64-byte RNG seed, then `MlKem{768,1024}KeypairFromSeed`, then a 66-byte value that is written and MixHash'd (P-521, likely compressed **[G]**).
  - msg2: at most 65535 bytes, read with `ReadMessage2Tokens` + `DecryptAndHash`.
  - The rest of msg2/msg3 and the split were not recovered **[B]**.

### 11.4 Is classic XX still the default? Evidence

For (strong, static):
- **No profile setter.** None of the 14 `-[HCHNoiseGatewayCarrierBridge startWithURL:…]` selectors takes a profile. The one that reaches the controller's `start` `bzero`s the 0xA8-byte config and never writes the profile byte (`+0xA2`).
- **No other writer.**
  - A `STRB #0xA2` scan over the hatch, tigon and bridge code finds only the struct-copy helper.
  - A wider scan for STR/STP stores that reach `+0xA2` finds only unrelated stack stores.
  - `HCHGatewayDialConfig` (NSUserDefaults `hatch_gateway_dial_config`) has no profile field.
- **No API or flag.** There is no ObjC selector, Swift symbol or feature-flag string for a Noise profile (`noiseProfile`, `hybridProfile`, `pq1`, `postQuantum`).
- **No web support.** The bundled web client, which runs the main chat UI, has no hybrid code.

Against (not ruled out):
- **Indirect write.** The profile byte could be set through a whole-struct copy from a source not traced here. The `HCHNoiseGatewayDuplexStream …explicitPrivateAuth…` init paths, which are CVM only, were not decompiled.
- **Server policy.** Even if the app opts in for CVMs, nothing here shows the server *requiring* pq1. Only a live test can show the server's current policy.

### 11.5 Other 17.2 deltas (not used by this library)

- **HTTP zstd toggles removed.** `NoiseChannelManager::setHttpZstd{Enabled,Paths,UploadsEnabled}` and `isHttpZstdPath` are gone. The `noise.zstd_*` error strings remain. This library never offered zstd, so nothing changes for it.
- **New HTTP APIs:** `/api/wallet/*` (credential vault), `/api/migration/{export,import}` and `/api/recovery/storage`.
- **New flags:** `hatch_credential_vault:*`, `endo_auth_rollout_device:*`, `hatch_desktop:*`, `hatch_reset_replace_key` and `hatch_web:hatch_eu_pjs`. There is also a `sanctions_attestation` JSON field.
- **New CVM error codes in the web client:** `cvm_enrollment_required`, `cvm_key_required`, `cvm_key_rejected`, `cvm_key_storage_unavailable`, `cvm_chip_pin_unavailable`, `cvm_chip_verification_failed` and `cvm_fresh_key_unpinned`. They map to enrol or unlock UI. They would only matter if CVM support is added later.

### 11.6 What would need to change, and when

- **Now:** nothing.
- **If the server ever requires pq1** for a connection type this library uses, the symptom would be:
  - a refused upgrade carrying `X-Hatch-Noise-Profile-Refusal`, or a `noise.profile_refused` error;
  - or a failed XX handshake against a VM that used to work.
- **The fix in that case is large:**
  - C89 ML-KEM-768 (FIPS 203), P-521 ECDH, SHA-512, HMAC-SHA512 and HKDF-SHA512;
  - the `NX1mlkem` hybrid pattern;
  - the v2 auth labels;
  - recovering the msg2/msg3 layout that §11.3 leaves open.
  - Portability tradeoff: mlkem-native is portable C, but it is C99 and outside the vendoring allowance, so it would need either a C89 port or the user's approval.
