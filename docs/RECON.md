# Milestone 1: Muse protocol recon

Target: Muse.app 15.1 for macOS (bundle id `com.meta.endo`, internal codenames Endo and Hatch).
Sources:
- the bundled web client `Contents/Resources/hatch/index.html` (minified JS, the main source);
- the `strings` output of the arm64 binary;
- IDA on a thin copy of that binary (used for the native-only paths).

Muse.app itself was not modified. No credentials appear in this document.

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

**Decision (revised).** An earlier version of this section said the library would not implement Meta login. That is superseded. The native one-time-code login (consent → start → send_otp → confirm_otp → [2FA / account selection] → tokens → proton/login → fetch_vms) is now in the core as `muse_auth`; see [AUTH.md](AUTH.md). The library still never stores credentials: tokens are returned to the embedder, and the gateway credentials still reach the client through the `get_credentials` callback. Password login, passkeys and browser checkpoints are not implemented (AUTH.md §3). The VM lookup the app uses is `GET /hatch/fetch_vms?notary_token=true`, which never leases or changes a VM.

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
- **Text-to-speech:** `voice.speak`, POST `/api/voice/speak` `{voice_id,text,format:"mp3",stream:true}`, returns binary `audio/mpeg` of at most 4 MiB. Decoding MP3 would need a vendored public-domain decoder (minimp3), or a PCM format, if the server offers one **[G]**.
- **[B]** The web UI uses `voice.dictation` only for confidential VMs; standard VMs use Voyager, which needs a Meta token. Whether standard VMs serve dictation will only be known from a live test.
- Voyager speech recognition: `wss://shortwave.meta.ai/voyager/v1/asr/duplex`. The first JSON frame carries `audioEncoding:"PCM_16KHZ"` and a Meta access token; audio follows as binary PCM16 at 16 kHz. Not implemented; native uses the ABRA token for it.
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
