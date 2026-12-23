# muse-client

A small, portable C client library for Muse (Meta's agent app, internally
"Endo"/"Hatch"): chat, login and half-duplex voice. The protocol was reverse
engineered from the macOS app (see [docs/RECON.md](docs/RECON.md)).

- **Core library:** ISO C89 with `-pedantic`, no platform headers, no
  dependencies. It needs only `<string.h>`, `<stddef.h>`, `<limits.h>`
  and `<stdlib.h>` (the last only for the default `malloc`/`free`, which
  you can replace). All crypto is in-tree.
- **No I/O in the core.** Sockets, TLS, randomness and the clock come
  from callbacks that you, the embedder, provide.
- **Optional backends**, kept separate from the core (see
  [Backends](#backends)): POSIX (`backends/posix`: sockets + mbedTLS 4.x,
  C99) and Win32 (`backends/win32`: Winsock2 + Schannel, C89).
- **Native login** (`include/muse/muse_auth.h`): Meta's email/phone
  one-time-code login with a password fallback for accounts that need
  one, 2FA (SMS/TOTP/recovery codes), account selection,
  token refresh and VM lookup, with a built-in HTTP/1.1 client. Tokens
  are handed to you; the library never stores them. See
  [docs/AUTH.md](docs/AUTH.md).
- **Voice lite** (`include/muse/muse_voice.h`, `muse_audio.h`): server
  speech recognition (`voice.dictation`, or the Voyager service that the
  official apps use for standard VMs, `muse_voyager.h`), a chat turn flagged as
  dictated, and speech synthesis to MP3 (`voice.speak`, or the HTTPS TTS
  endpoint via `muse_auth_tts`). There is no audio I/O and no MP3
  decoder in the core; WAV parsing and resampling to 24 kHz mono are
  included. See [docs/VOICE.md](docs/VOICE.md).
- **CLI example** (`examples/cli/muse-cli`): log in, send a message and
  stream the reply, listen to the chat, dump history, dictate, speak, or
  run a whole voice turn from a WAV file or a microphone pipe.

Status: login and chat have passed a live test. Voice works end to end
against mock servers (`make check`, `tests/cli/voice_e2e.sh`), but not live
yet: the first live dictation failed with an HTTP 500 from the VM's speech
service. docs/VOICE.md §2 has the analysis and §8 the live test that is
still needed, also for the Voyager fallback and `voice.speak`.

## Build

```sh
make                 # libmuse.a (core only)
make check           # unit tests + end-to-end tests against a mock gateway
make cli MBEDTLS=/opt/homebrew/opt/mbedtls   # POSIX backend + muse-cli
make mock-gw         # tests/cli/mock_gw_server (mock gateway on a TCP port)
sh tests/cli/voice_e2e.sh   # muse-cli voice runs against the mocks (needs python3)
make win32 CC=x86_64-w64-mingw32-gcc AR=x86_64-w64-mingw32-ar \
     RANLIB=x86_64-w64-mingw32-ranlib   # Win32 backend + its test .exe
make win32-check     # mingw x86_64 + i686 builds, tests under Wine
make bearssl-check   # vendored BearSSL + backends/bearssl, offline and local TLS tests
```

You can override `CC`, `CFLAGS`, `AR` and `RANLIB`. The Makefile is
plain POSIX make. On macOS with GNU binutils first in `PATH`, use
`AR=/usr/bin/ar RANLIB=/usr/bin/ranlib`.

Tested configurations, all with `-Wall -Wextra -Werror`:

| compiler | flags | result |
|---|---|---|
| Apple clang (arm64) | `-std=c89 -pedantic -O2` | clean, all tests pass |
| GCC 16 (arm64) | `-std=c89 -pedantic -O2` | clean, all tests pass |
| clang + ASan/UBSan | `-std=c89 -O1 -fsanitize=address,undefined` | no findings |
| macOS `leaks` | test_client, test_auth, test_voice | 0 leaks |
| mingw-w64 GCC 16 (x86_64, i686) | `-std=c89 -pedantic -O2` | core + Win32 backend clean; tests pass under Wine |

## Using the CLI

```sh
./examples/cli/muse-cli login            # prompts for email/phone, then the code or password
./examples/cli/muse-cli vms              # list the account's VMs
./examples/cli/muse-cli send "hello"     # streams the reply to stdout
./examples/cli/muse-cli listen           # follow the chat
./examples/cli/muse-cli history 5        # raw JSON events
./examples/cli/muse-cli logout           # end the session, delete the file
./examples/cli/muse-cli dictate in.wav   # speech to text
./examples/cli/muse-cli -o hi.mp3 speak "hello"   # text to speech (MP3)
./examples/cli/muse-cli -o reply.mp3 voice in.wav # a whole voice turn
rec -q -t raw -r 24000 -e signed -b 16 -c 1 - | ./examples/cli/muse-cli voice -
```

Voice input is a WAV file (PCM 8/16/24/32-bit or float, any rate and
channel count; it is converted to mono 24 kHz) or `-` for stdin, which
takes WAV or raw signed 16-bit mono at 24 kHz. With a microphone pipe,
Ctrl-C (or the end of the input) ends the recording. WAV files are sent
at real-time pace, like a microphone; `-f` sends them as fast as
possible. The reply is written as MP3 to `-o FILE` (default `reply.mp3`;
`-` for stdout, e.g. `| mpg123 -`); play it with `afplay`, `mpg123` or
`ffplay`. Speech synthesis uses the VM first and falls back to the HTTPS
TTS endpoint with the session's access token (`MUSE_TTS=auto|vm|https`).
Speech recognition asks the VM first; if that fails, a standard VM's audio
goes to Voyager, Meta's shared speech service, with the session's access
token (`MUSE_DICTATION=auto|vm|voyager`; `vm` keeps the audio on the VM).
`MUSE_VOICE_ID` overrides the VM's active voice, and
`MUSE_OUTPUT_MODALITY` (default `voice`; empty to omit) is sent with the
voice turn's message.

`login` asks for your email or phone number, then for the code Meta sends
you. If your account needs a password, it asks for the password instead,
and then for a two-factor code if you have 2FA on. Neither codes nor
passwords are echoed. The password is encrypted the way the app does it
before it leaves the process, and it is never stored or logged. The session (refresh token, access token and
a random device id) is saved in a mode-0600 file. The path is `-t FILE`,
else `$MUSE_TOKEN_FILE`, else `~/.config/muse-cli/session`. Chat commands
use the account's default VM and refresh the access token once if it has
expired.

Without a session, the chat commands take gateway credentials from
`MUSE_VM_ID`, `MUSE_GATEWAY_TOKEN` and optionally `MUSE_NOTARY_TOKEN`.

`-v` prints connection progress to stderr; `-v -v` also prints event
names. The CLI never prints credentials. Ctrl-C during a reply sends
`chat.cancel`.

Other environment variables:
- `MUSE_GATEWAY_URL` (default `wss://hatch.metaaivm.com/v1/noise`, or
  derived from the VM);
- `MUSE_CA_FILE` (a PEM bundle; by default common system locations are
  tried);
- `MUSE_TIMEZONE` (an IANA name sent with messages);
- `MUSE_USER_AGENT` (for the login API).

Neither the library nor the CLI reads the macOS Keychain or the app's
stored tokens.

## Protocol summary

Full details, with confidence tags, are in [docs/RECON.md](docs/RECON.md).

```
TLS WebSocket   wss://hatch.metaaivm.com/v1/noise?vm_id=..&auth_token=..&app_id=..&request_id=..
 Noise_XX_25519_AESGCM_SHA256      client is initiator, fresh static key per connection
  NoiseTransportFrame              {chunk_id, index, total, payload}, <= 65489 B per chunk
   ServiceRequest/ServiceResponse  {service, ServiceFrame}
    ServiceFrame                   {stream_id, request | response | body_chunk | reset}
     HTTP-like request             verb, path, headers, body (JSON)
```

- The ingress authenticates the WebSocket upgrade using the query string
  and then relays opaque binary messages to the user's VM. Each binary
  WebSocket message carries exactly one Noise message (at most 65535
  bytes).
- Handshake payloads:
  - msg1 carries `{1: client_nonce[32]}`.
  - msg2 carries the VM's attestation. Standard VMs send raw bytes.
    Confidential VMs send an RV challenge protobuf with an attestation,
    a state, a vm_nonce and a vm_proof.
  - msg3 is empty for standard VMs. For confidential VMs it is
    `{notary_token, client_proof}`, where client_proof is an
    HMAC-SHA256 chain keyed from the RV key.
- Streams are multiplexed over the channel. Stream ids start at 1 and
  increase by one per request on a connection. Each request sends a request frame; the
  server answers with a response head and then body chunks.
- Chat endpoints (all on the daemon service, JSON):
  - `POST /chat/subscribe`: NDJSON stream. The first line is the ack
    (`{"subscribed":true}`); after that come
    `{"type":"event","event":"delta.text_append",...}` records.
  - `POST /chat/stream`: sends a user message. The ack is
    `{message_id, reply_to_message_id, session_id}`; the reply itself
    arrives on the subscription.
  - `GET /chat/history?limit=N&transcript_mode=messages[&before_seq=S][&session_id=..]&max_bytes=4194304`.
  - `POST /chat/cancel`.
- Heartbeat: `POST /api/ping {"presence":"active"}` every 10 s. If no
  reply arrives within 10 s, the client closes with WebSocket code 4002.

## Design

```
include/muse/muse.h        public API (documented in the header)
include/muse/muse_json.h   public allocation-free JSON reader
include/muse/muse_auth.h   native login, VM lookup, HTTPS TTS
include/muse/muse_voice.h  dictation, speak, active voice
include/muse/muse_voyager.h  dictation over the Voyager WebSocket
include/muse/muse_audio.h  WAV parse/write, mono 16-bit, resampler
src/core/                  the library (C89, no I/O)
  mu_sha256 mu_sha1 mu_aesgcm mu_x25519   crypto
  mu_nacl                  BLAKE2b, XSalsa20-Poly1305, sealed box
  mu_noise                 Noise XX initiator, CipherState
  mu_pb mu_proto           protobuf, chunking/reassembly, ServiceFrame
  mu_ws                    URL parsing, HTTP upgrade, RFC 6455 framing
  mu_client                connection state machine, streams, timers
  mu_chat                  JSON calls, chat helpers
  mu_voice mu_audio        voice lite; PCM helpers (integer only)
  mu_voyager               Voyager speech recognition session
  mu_auth mu_http          native login, refresh, VM lookup; HTTP/1.1
  mu_json mu_util          JSON, buffers, encoders
backends/posix/            optional: sockets + mbedTLS, urandom, clock
backends/win32/            optional: Winsock2 + Schannel, BCrypt, QPC
backends/bearssl/          optional: TLS 1.2 over your transport, no malloc
backends/wasm/             optional: browser (Emscripten + libcurl.js)
third_party/bearssl/       vendored BearSSL 0.6 (MIT), for backends/bearssl
examples/cli/              muse-cli
tests/                     vectors (Node crypto, protoc) + mock gateway
tests/cli/                 mock login/TTS server, mock gateway server,
                           voice end-to-end script
tests/win32/               Win32 backend tests (run under Wine)
tests/bearssl/             BearSSL backend tests (offline + local TLS)
```

**Event-driven core.** The client is a state machine:
IDLE → CONNECTING → HANDSHAKE → READY → CLOSED. You can drive it in two
ways:

- `muse_poll(c, timeout)` calls your `recv` callback and then runs
  timers;
- or you push data yourself with `muse_feed()` and call `muse_tick()`
  periodically. This suits event loops and cooperative systems.

Everything is single-threaded. Callbacks run on the calling thread. From
inside a callback you can start or cancel requests, but you cannot poll.

**Transport kinds.**
- `MUSE_TRANSPORT_STREAM`: you provide a reliable byte stream (usually
  TLS). The library writes the HTTP/1.1 upgrade and does WebSocket
  framing and masking, ping/pong, close and fragmentation itself.
- `MUSE_TRANSPORT_WEBSOCKET`: your platform already has a WebSocket
  (a browser, an OS API, an existing library). `send`/`recv` carry whole
  binary messages. Your `connect` callback receives the full URL, which
  contains credentials and must never be logged.

**Memory.** The library makes a handful of small allocations, plus a
64 KiB receive scratch buffer and a 64 KiB crypto scratch buffer per
client. Large messages are reassembled on the heap, bounded by
`max_message`, `max_body` and `max_record`. The defaults are 16 MiB,
8 MiB and 4 MiB, matching the reference client; lower them on small
machines. You can plug in your own allocator through `muse_platform`.

**Secrets.** Buffers that held keys, credentials or plaintext are wiped
before they are freed. The credential callback is called once per
`muse_connect()`. The library builds the upgrade URL from the
credentials, sends it, wipes it, and then calls your release callback.
The notary token is kept only until the handshake finishes, and only
for confidential VMs.

## Embedding

```c
#include "muse/muse.h"

static int my_creds(void *u, muse_credentials *c)
{
    c->vm_id = ...; c->gateway_token = ...; c->notary_token = NULL;
    return 0;
}

muse_config cfg;
muse_client *c;
muse_config_init(&cfg);
cfg.platform.random = my_csprng;      /* required */
cfg.platform.now_ms = my_clock;       /* recommended: timeouts, heartbeat */
cfg.transport.kind = MUSE_TRANSPORT_STREAM;
cfg.transport.connect = my_tls_connect;  /* host, port, tls */
cfg.transport.send = my_tls_send;
cfg.transport.recv = my_tls_recv;        /* or NULL and use muse_feed() */
cfg.transport.close = my_tls_close;
cfg.get_credentials = my_creds;
muse_client_new(&cfg, &c);
muse_connect_wait(c, 20000);
muse_chat_subscribe(c, &cursor, NULL, &handlers, user);
muse_chat_send(c, "hello", NULL, on_ack, user);
for (;;) muse_poll(c, 250);
```

See `examples/cli/muse-cli.c` for a complete program. The full API is
documented in `include/muse/muse.h`. Lower-level access is available:
`muse_request()` can send any verb and path in RAW, BUFFER or NDJSON
mode, `muse_stream_write()` streams an upload, and `muse_call_json()`
unwraps the `{ok,result}` envelope.

What you need to provide on a new platform:

1. **A CSPRNG.** This is mandatory and is the security of the whole
   session. On a machine without OS entropy, seed a CSPRNG from real
   entropy; never use `rand()`.
2. **TLS to the ingress**, or a platform WebSocket. The core contains
   no TLS, because doing TLS well is a large job and the right choice
   differs per platform. Options:
   - mbedTLS (the POSIX backend), BearSSL (`backends/bearssl`, over
     your own TCP) or wolfSSL on small systems;
   - the OS's own TLS stack (Schannel in the Win32 backend);
   - a TLS-terminating proxy on the local network.

   The ingress requires TLS 1.2 or later with modern ciphers. Old
   platforms usually need one of the libraries above, because their
   native TLS is too old.
3. A millisecond clock (optional, but needed for timeouts and the
   heartbeat). Wrap-around at 2^32 is handled.

## Backends

A backend fills in `muse_platform` (random, clock, log) and a
`muse_transport`. All backends share one interface:
`muse_<name>_platform(p, max_log_level)`, `muse_<name>_tls_new(ca_file,
connect_timeout_ms, &t)`, `_tls_transport(t, &tr)`, `_tls_error(t)` and
`_tls_free(t)`. A NULL CA file means `$MUSE_CA_FILE`, else the system
trust store.

| backend | status | TLS | random / clock | language |
|---|---|---|---|---|
| `backends/posix` | done; used by `muse-cli`, live-tested | mbedTLS 4.x, TLS 1.2/1.3 | `/dev/urandom`, `CLOCK_MONOTONIC` | C99 (mbedTLS headers) |
| `backends/win32` | done; tested under Wine against local TLS servers and the mock gateway, not yet on real Windows or the live service | Schannel: TLS 1.2, plus 1.3 through `SCH_CREDENTIALS` where the OS has it; chain and host name checked with CryptoAPI | `BCryptGenRandom` (CryptGenRandom fallback), `QueryPerformanceCounter` (GetTickCount64/GetTickCount fallback) | C89; mingw-w64 and MSVC |
| `backends/bearssl` | done; tested offline (in-process BearSSL server) and against local openssl/socat and the mock gateway, not yet against the live service | [BearSSL](https://bearssl.org/) 0.6 (vendored, MIT): TLS 1.2 only, ECDHE + AEAD suites; chain and host name checked against anchors you add | from the host (callbacks) | C89 backend; BearSSL itself needs C99 |
| `backends/wasm` | done; tested in headless Chrome against the mocks through a local Wisp proxy, TLS handshake with the real hosts checked, no live login yet | inside [libcurl.js](https://github.com/ading2210/libcurl.js/) (libcurl + mbedTLS in WASM, Mozilla CA bundle, host name checked); TCP via a Wisp proxy | `crypto.getRandomValues`, `performance.now`, `Date.now` | C89 + Emscripten JS library |

**Win32 notes.** Needs Windows 7 or later: Schannel has no TLS 1.2
before that. Link `ws2_32 secur32 crypt32 advapi32` (with MSVC, `#pragma
comment(lib)` does it). Revocation is not checked, the same as the POSIX
backend. With a CA file, the chain must end in one of its certificates
and the Windows root store is ignored. Everything else uses the system
store. `tests/win32/run.sh` builds the code with `-Werror` and runs it
under Wine in a throwaway prefix:
- the platform hooks;
- TLS 1.2 and 1.3 echo against `openssl s_server`;
- refusal of a certificate from a foreign CA and of a wrong host name;
- a full Noise + chat session against the mock gateway, over `ws://` and
  over `wss://` (socat terminates TLS).

**BearSSL.** `backends/bearssl` is a TLS layer, not a whole platform,
for systems without a usable TLS stack (embedded boards, old Unix, retro
targets). You give it a plain byte-stream `muse_transport` (TCP or any
reliable link), a random callback, and optionally a millisecond clock and
the wall time. It returns a TLS STREAM transport for the core. It does no
malloc, file, socket or OS calls. The caller hands it one block of memory
(`muse_bearssl_tls_size(max_anchors)`: about 50 KB for 8 anchors, most
of it BearSSL's 33 KB record buffer) and adds trust anchors as PEM text
(`muse_bearssl_tls_add_pem`) or as BearSSL anchor arrays, for example from
`brssl ta`. So its interface differs from the shared one above: there is
no CA file and no `_platform` function. The tradeoffs:
- TLS 1.2 only, because BearSSL has no TLS 1.3. The service's ingress
  accepts TLS 1.2 today; if it ever goes 1.3-only, this backend stops
  working.
- BearSSL 0.6 (2018) is the latest release. Upstream development has
  been slow since then.
- The vendored library needs C99 (`stdint.h`, `inline`), so it is built
  with its own Makefile and flags (`make bearssl`). The backend itself is
  C89 and maps `inline` for C89 compilers.
- Without a `unix_time` hook, certificate dates use BearSSL's own clock
  (`time()` or `GetSystemTimeAsFileTime`). Where neither exists, every
  certificate is refused.
- Revocation is not checked, as in the other backends.

`make bearssl-check` runs `tests/bearssl/test_bearssl` and
`tests/bearssl/run.sh`. They cover:
- PEM import: bundles, a missing final newline, bad and truncated input,
  running out of room;
- an in-process BearSSL server on a memory pipe with the upstream sample
  EC and RSA chains: the handshake, a 100 KB echo through 7-byte reads,
  close_notify, reconnect and a tampered record;
- refusal of a foreign CA, no anchors, a wrong host name, expired and
  not-yet-valid certificates, a static-RSA-only server, a failed random
  callback and a handshake timeout;
- Noise + chat through the mock gateway on the pipe;
- over real TCP: TLS 1.2 echo with `openssl s_server` (EC and RSA keys),
  refusal of a foreign CA, a wrong host name and a TLS 1.3-only server,
  and Noise + chat via socat and `mock_gw_server`.

**WASM.** `backends/wasm` runs the unchanged C89 core in the browser
(Emscripten). A plain browser cannot reach the service directly:
`hatch-api.meta.ai` sends CORS headers only for `https://muse.ai`, and
`api.meta.ai/proton/login` (the token exchange) sends none, so `fetch`
from any other origin is blocked. Only the gateway
(`hatch.metaaivm.com/v1/noise`, `Access-Control-Allow-Origin: *`) would
work with the browser's own WebSocket. The backend therefore brings its
own TLS: sockets are libcurl.js `TLSSocket`s, so TLS runs inside WASM
and the TCP stream goes through a [Wisp](https://github.com/MercuryWorkshop/wisp-protocol)
proxy that you run (for example `wisp-js-server`). CORS does not apply,
and the proxy only sees ciphertext, the destination and the timing.
`ws://` and `http://` URLs (local mocks) use a raw Wisp stream.

The browser is event driven, so sockets come in two modes (see
`backends/wasm/muse_wasm.h`). The interface differs from the TLS
backends above: there is no CA file, because the CA bundle is built into
libcurl.js.
- **Pull** sockets are for `muse_auth` and its built-in HTTP/1.1 client.
  `connect` and `recv` suspend the WASM stack with Asyncify until the
  browser delivers. Call such entry points with
  `ccall(..., {async: true})`, one at a time.
- **Push** sockets are for the gateway. Received bytes go to
  `muse_feed()`, EOF or failure to `muse_feed_eof()`, and a 100 ms timer
  calls `muse_tick()`. No call blocks.

Build with `make wasm` (`emcc` on `PATH`). This produces
`examples/wasm/muse_demo.{mjs,wasm}` (about 175 KB of WASM). The demo is
`examples/wasm/index.html`; it follows the CLI's main path:
1. login, including the password and two-factor steps;
2. VM lookup and gateway;
3. history, subscribe, send, and the streamed reply.

The user types the credentials into the page, and they go straight into
WASM memory. Tokens stay there: they are never handed to JavaScript,
stored or logged, and are wiped by "Forget session" or on page unload.
To run the demo:
1. Copy `libcurl.mjs` and `libcurl.wasm` from the npm package
   `libcurl.js` (LGPL-3.0, not vendored here) into `examples/wasm/vendor/`.
2. Serve the directory and the proxy on one port:
   `wisp-js-server -S examples/wasm`.
3. Open `http://127.0.0.1:5001/`.

`make wasm-check LIBCURL_JS=... WISP_JS=... PLAYWRIGHT_CORE=...` runs
`tests/wasm/run.sh`. It drives headless Chrome through a local Wisp proxy
against `mock_auth.py` (password mode) and `mock_gw_server`, and checks:
- the backend: the platform hooks, pull socket reuse, refused and wrong
  TLS connections, and a push-mode Noise handshake;
- the demo page end to end: the prompts, the password masked, the reply
  received, and no token or credential in the page or the console.

`MUSE_WASM_NET=1` adds read-only checks against the real hosts with
placeholder credentials: a TLS request to `hatch-api.meta.ai` and a TLS
WebSocket upgrade to the gateway. Tradeoffs:
- A Wisp proxy is needed, and it must be trusted not to block or log
  traffic. Restrict it with `hostname_whitelist` when you expose it.
- libcurl.js is LGPL-3.0 and wisp-js is AGPL-3.0; neither is in this
  repository.
- Asyncify adds about 50% to the code size (test module: 70 KB without,
  104 KB with). Only one pull-mode call can be in flight at a time.
- The libcurl.js CA bundle is fixed at its build time, so a private CA
  (for example a TLS test mock) cannot be added.

### Portability notes and tradeoffs

- **No 64-bit integer type.** Wire-level 64-bit values (protobuf
  varints, Noise nonces, chunk ids) are a two-word `{lo, hi}` struct,
  and all 32-bit arithmetic is masked. `long long` and `<stdint.h>` are
  not used. The code assumes `unsigned long` is at least 32 bits (as C89
  guarantees), `CHAR_BIT == 8`, and that `size_t` is at least 32 bits.
  The 16-bit `size_t` case is untested: messages can be up to 64 KiB,
  so 16-bit DOS-class targets would need far-pointer buffers.
- **AES** uses a byte S-box. This is fast and simple, but it is *not*
  hardened against cache-timing side channels. That is acceptable for a
  single-user client talking over a network; it would not be for a
  shared host running untrusted code. GHASH and X25519 are constant
  time.
- **Performance.** The X25519 implementation uses portable radix-2^8
  arithmetic, which is slow but needs no wide multiplies. It runs once
  per connection (four scalar multiplications), which is fine even on
  old CPUs.
- **Strings** are plain UTF-8 `char*`. JSON escaping and unescaping
  handle `\u` surrogate pairs. The library never needs locale or ctype
  functions.
- The POSIX backend is C99 because the mbedTLS 4 headers use `inline`.
  It is a reference, not part of the core.

## Credentials and trust model

- The library never persists credentials. `muse_auth` returns tokens to
  you, and the client asks your callback for gateway credentials on
  every connect. The CLI keeps its session in a 0600 file it chooses.
- **Login** follows the app's native one-time-code flow. When the server
  asks for a password, the password is sent in the app's encrypted
  `#PWD_BROWSER` form. That needs a wall clock: set
  `muse_auth_config.unix_time`. Passkeys, security keys and browser
  checkpoints are not portable; [docs/AUTH.md](docs/AUTH.md) lists the
  fallback for each.
- **Transport trust:** TLS authenticates the ingress (Meta).
- **End-to-end trust:** Noise authenticates the *channel*, but the VM's
  static key is not pinned by anything this library knows. For standard
  VMs the reference web client also accepts whatever key the VM presents
  (the attestation is informational there). So by default, trust in a
  standard VM rests on TLS to the ingress plus the bearer token. If you
  have a verifier, install an `attest` callback: it receives the
  attestation, the server static key, the handshake hash and the client
  nonce.
- **Confidential VMs** require both the `attest` callback and an
  `rv_key` callback; without them the connection is refused with
  `MUSE_EUNSUPPORTED`. This prevents leaking proofs derived from the RV
  key to an unverified peer. Only the *provisioned* state is
  implemented: it sends a client proof that is checked against a
  constant-time-verified vm_proof. The unprovisioned state, which sends
  the raw RV key, is refused, because the library cannot verify chip
  attestation.

## Tests

- `test_crypto`, `test_noise`, `test_proto`: SHA-256, HMAC, HKDF,
  AES-GCM, X25519 and the Noise XX handshake against vectors generated
  with Node's crypto module (`tests/gen_noise_vectors.mjs`); protobuf
  encodings against `protoc --encode` using the app's descriptor set.
- `test_json`, `test_ws`: the JSON reader; WebSocket framing and the
  upgrade check (including the RFC 6455 sample key and masking vectors).
- `test_client`: the full stack against `tests/mock_gw.c`, an
  in-process gateway with a Noise responder. Covered:
  - HTTP upgrade, fragmented and interleaved WS frames, 7-byte reads;
  - CVM proofs, request headers, envelopes, resets;
  - 200 KB bodies split into chunks;
  - NDJSON split mid-line, lane filtering, cursors;
  - heartbeat and heartbeat timeout, request timeout, tampered
    ciphertext, server close, reconnect.
- `test_crypto` also covers BLAKE2b, Poly1305 and sealed boxes against
  libsodium-generated vectors.
- `test_auth`: every login branch against a scripted server (2FA,
  account selection, checkpoint, retries, FRL exchange, errors), refresh,
  logout, VM parsing and gateway derivation. It also covers the HTTP/1.1
  client (chunked, Content-Length, close-delimited and malformed
  responses) and checks that no secret reaches the log. The password
  fallback is covered too: the captured envelope is decrypted with a
  fixture key, and the tests also check wrong-password retries, a
  password followed by 2FA, and missing or bad keys. It also covers the HTTPS
  TTS fallback: SSE framing (LF and CRLF), `tts.done` and `[DONE]`,
  base64 errors and a rejected token.
- `test_voice`: dictation against the mock gateway. It covers the PCM
  s16le upload in chunks, the empty end-of-body chunk, the NDJSON
  session, partial, final and error records, 404 and disabled codes
  mapped to `MUSE_EUNSUPPORTED`, audio held until the stream opens, the
  native headers, the HTTP 500 seen live, resets, the final-transcript deadline
  and cancellation. For speak it covers the `audio/mpeg` check, a JSON
  error in a 200 response and the 4 MiB cap. It also covers the active
  voice, the voice chat metadata, and the WAV parser, header writer,
  downmix and resampler.
- `test_voyager`: the Voyager session against an in-process WebSocket
  server: handshake, first frame, buffering, segments, errors, timeouts.
- `tests/cli/voice_e2e.sh`: `muse-cli` voice turns over real sockets
  against `mock_gw_server` and `mock_auth.py`, including the HTTPS TTS
  fallback and token refresh.
- `tests/win32/run.sh` (`make win32-check`): the Win32 backend under
  Wine (see [Backends](#backends)).
- `tests/bearssl/test_bearssl`, `tests/bearssl/run.sh` (`make
  bearssl-check`): the BearSSL backend (see [Backends](#backends)).
- `tests/wasm/run.sh` (`make wasm-check`): the WASM backend and the demo
  page in headless Chrome (see [Backends](#backends)).

## Licence / provenance

muse-client is released under the MIT licence; see [LICENCE](LICENCE).
Copyright (c) 2026 bomberfish.

This is an independent clean-room client written from observing the
app's behaviour and its shipped web bundle. No code from the app is
included.

**Bundled third-party code.** One component is bundled, and it keeps
its own licence and notices:

| component | where | licence | notice |
|---|---|---|---|
| BearSSL 0.6 (Thomas Pornin) | `third_party/bearssl/` (vendored, unmodified; used only by `backends/bearssl` and its tests) | MIT | `third_party/bearssl/LICENSE.txt`; source, hash and git tag in `third_party/bearssl/README.muse` |

BearSSL is Copyright (c) 2016 Thomas Pornin. The root `LICENCE` covers
only muse-client's own code, not `third_party/`.

The core library (`src/`, `include/`) uses no third-party code. Its
crypto (SHA-256/SHA-1, HMAC/HKDF, AES-GCM, X25519, BLAKE2b, Poly1305,
sealed boxes) is written in-tree. The test vectors in `tests/` are data
generated with Node's crypto module, libsodium and `protoc`, not copied
code. The BearSSL tests use the upstream sample certificates and keys
from `third_party/bearssl/samples/`, which are under BearSSL's licence.

**Optional dependencies, not bundled.** You install these yourself; they
are linked or loaded only by the backend that names them:

| component | used by | licence |
|---|---|---|
| mbedTLS 4.x | `backends/posix`, `muse-cli` (linked) | Apache-2.0 (the source files also offer GPL-2.0-or-later) |
| [libcurl.js](https://github.com/ading2210/libcurl.js/) | `backends/wasm`, copied by you into `examples/wasm/vendor/` | LGPL-3.0-or-later |
| [wisp-js](https://github.com/MercuryWorkshop/wisp-js) | the Wisp proxy you run for the WASM backend, and its tests | AGPL-3.0 |
| Windows system libraries (Winsock2, Schannel, CryptoAPI) | `backends/win32` | part of Windows |

If you ship a binary that includes one of these, follow that component's
licence as well as this one.
