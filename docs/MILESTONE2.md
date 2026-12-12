# Milestone 2: library + chat

## Delivered

- `libmuse.a`: the portable core, ISO C89. Public API in
  `include/muse/muse.h` and `include/muse/muse_json.h`.
- `backends/posix`: an optional reference backend. It provides TCP plus
  mbedTLS 4.2 TLS (certificate and hostname verified), `/dev/urandom`
  and `CLOCK_MONOTONIC`.
- `examples/cli/muse-cli`: `send "msg"` (streams the reply),
  `listen`, and `history N`.
- `README.md`: protocol summary, design, embedding, portability, and
  the trust model.

## What works

| area | status |
|---|---|
| Crypto: SHA-256/HMAC/HKDF, AES-256-GCM, X25519, SHA-1 | done; checked against Node crypto vectors |
| Noise_XX_25519_AESGCM_SHA256 initiator, transport, chunking/reassembly | done; vectors plus mock responder |
| Confidential-VM handshake, provisioned state (vm_proof / client_proof) | done against the mock; needs embedder `attest` + `rv_key` |
| WebSocket over a byte stream (upgrade, masking, fragmentation, ping/pong, close) | done; RFC 6455 vectors |
| Request multiplexing: RAW / BUFFER / NDJSON, upload streaming, reset, timeouts | done (mock) |
| Heartbeat (`/api/ping` every 10 s, close 4002 after a 10 s silence) | done (mock) |
| Chat: subscribe (cursor, lane and scope filter), send, history, cancel | done (mock) |
| TLS to the real ingress `hatch.metaaivm.com` | verified: the certificate validates, and the upgrade with a bogus VM returns HTTP 502 |
| **Live chat against a real VM** | **not yet run**: needs credentials (below) |

## Stubbed, not yet tested, or deliberately left out

- **Live test pending.** A real conversation needs `MUSE_VM_ID`,
  `MUSE_GATEWAY_TOKEN`, an optional `MUSE_NOTARY_TOKEN`, and to know
  whether the VM is standard or confidential.
- **Unprovisioned confidential VMs** (which would send the raw RV key)
  are refused by design.
- **Capabilities.** Only `chat_cancel` and `delta_stream` are
  advertised. The reference client also asks for rich content
  (widgets and so on) that a text client cannot render.
- **No token acquisition.** Meta login and `fetch_leased_vm` are out of
  scope, because they would mean handling account credentials.
- **No automatic reconnect inside the library.** The embedder calls
  `muse_connect()` again. The reference backoff is 5/30/60/120 s.

## Portability evidence

- Core: `-std=c89 -pedantic -Wall -Wextra -Werror` is clean on Apple
  clang and on GCC 16. It uses `<string.h>`, `<stddef.h>`,
  `<limits.h>` and `<stdlib.h>` (malloc/free only, and replaceable).
  No `long long`, no `stdint.h`, no floating point, and no OS headers.
- ASan + UBSan: no findings. `leaks`: 0 leaks.
- Core size: about 5.7 k lines of C including headers. The core has no
  external dependencies. The backend depends on mbedTLS 4 only and is
  C99 because of mbedTLS's headers.

## How to run the live test

```sh
make cli MBEDTLS=/opt/homebrew/opt/mbedtls AR=/usr/bin/ar RANLIB=/usr/bin/ranlib
export MUSE_VM_ID=... MUSE_GATEWAY_TOKEN=...   # MUSE_NOTARY_TOKEN optional
./examples/cli/muse-cli -v send "Hello from muse-client - one test message."
```

This connects, reads the newest history seq, subscribes from that
point, sends exactly one message, and streams the assistant's reply.
Credentials are never printed. Failures report the HTTP upgrade status,
the WebSocket close code, or the TLS reason.

## Next: Milestone 3 (voice lite over Noise)

1. `voice.dictation`: POST PCM16 at 24 kHz as body chunks and receive an
   NDJSON transcript.
2. Feed the transcript into `chat.stream`.
3. `voice.speak`: POST text and receive MP3, decoded with a vendored
   decoder (minimp3, CC0, is the candidate; its C89 fitness is still to
   be checked) behind the audio interface.

Full-duplex WebRTC voice stays a stretch goal: it needs ICE, DTLS-SRTP
and Opus.
