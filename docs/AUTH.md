# Auth report: native login, tokens and VM lookup

This document explains how muse-client logs in without the Muse app, and
which parts of the app's login it cannot do portably, with the fallback for
each. It is based on Muse.app 15.1 (disassembly, Swift metadata) and was
rechecked against the strings of **16.1 (build 1137910674)**. Confidence
tags follow RECON.md: [K] seen in code or schema, [G] inferred, [B] blocked
or unverified.

Implementation: `include/muse/muse_auth.h`, `src/core/mu_auth.c` (C89, no
I/O), and `src/core/mu_http.c` (a minimal HTTP/1.1 client over a STREAM
transport). Tests: `tests/test_auth.c` (scripted server covering every branch)
and `tests/cli/mock_auth.py` (a local server for driving `muse-cli` end to
end over real sockets).

## 1. What the app does [K]

All calls go to `https://hatch-api.meta.ai`.

- Bodies are JSON with snake_case keys.
- Headers: `Content-Type: application/json`, `Accept: application/json`,
  `X-API-Version: 1.0.0`, `User-Agent`.
- After `start`, requests also carry `Authorization: Bearer <flow token>`.
- `Cookie: datr=…` is sent once consent has returned a datr value.
- Neither a cookie jar nor redirects are used.

The steps:

| # | Request | Response / notes |
|---|---|---|
| 1 | `POST /hatch/consent {}` | `{needs_cookie_consent, datr}`. When consent is needed: `POST /hatch/consent_record {accept_only_essential, consent_to_everything}`. The app carries on if this step fails. |
| 2 | `POST /hatch/auth/start` | `{access_token, id_for_aymh, password_encryption, tos}`. The access_token is the bearer token for the rest of the flow. |
| 3 | `POST /hatch/auth/send_otp {contact_point, auth_state?, signs_up_on_web, supported_landing_presentations, supports_ntp_upsell_account_choice, supports_xapp_two_factor_ntp_upsell}` | `{auth_state, flow (login\|register), code_sent, password_login_available, has_muse_account, …}` |
| 4 | `POST /hatch/auth/confirm_otp {auth_state, otp_code, supports_*, supported_*_presentations}` | A LoginResponse: either tokens, or a route to another step (§2). |
| 4' | `POST /hatch/auth/confirm_password {auth_state, password, supports_account_selection, supports_muse_link_transparency, supports_reactivation}`, used instead of 4 when the account needs a password (§1.1) | A LoginResponse, the same as confirm_otp. |
| 5 | `POST https://api.meta.ai/proton/login {frl_access_token}` with `Bearer <FRL>`, 60 s timeout | `{access_token (ABRA), abra_user_id\|user_id, refresh_token?}`. Only needed when confirm_otp returned no `abra_access_token`. |
| 6 | `GET /hatch/fetch_vms?notary_token=true` with `Bearer <ABRA>` | `vm_list[]{vm_id, vm_name, vm_url, vm_ws_url, default, vm_auth_token, vm_notary_tokens{path: token}, hatchling_vm_type}` |

Steps 2–4 and the follow-up steps also carry an envelope: `waterfall_id`
and `device_id`, plus `caa_reg_entry_point` on send_otp and confirm_otp.
confirm_password carries only `waterfall_id` and `device_id` (the app's
endpoint table gives it envelope bits 3).

- **Refresh:** `POST /hatch/refresh_access_token {refresh_token}` (no
  bearer, no cookie) returns `{access_token, refresh_token?}`. A 401 or
  403 means the refresh token is dead.
- **Logout:** `POST /hatch/logout` with the ABRA bearer token.
- **Gateway URL from the VM** [K, IDA `noiseIngressURL` /
  `sharedIngressDialUrl`]:
  - Dedicated VM hosts (`https://<uuid>.metaaivm.com/...`) are dialled
    through the shared ingress `wss://hatch.metaaivm.com/v1/noise` with
    `vm_id=<uuid>`.
  - Any other host keeps its host and port. A trailing `/ws` is stripped
    from the path, then `/v1/noise` is appended.
  - The gateway token is `vm_auth_token`. The notary token is the
    `/v1/noise` entry of `vm_notary_tokens`.

### 1.1 Password login [K]

The decision to use a password belongs to the server, not the client.

**When the fallback happens.** For a password-only account, send_otp
answers HTTP 400 with the problem type `contactPointRequiresPasswordLogin`
("Enter your password to continue."). The problem body carries an
`auth_state` to continue with (the app's
`AuthError.passwordLoginContinuation`). The app then shows a password
field. The library does the same:

- It adopts that `auth_state`, sends `MUSE_PROMPT_PASSWORD` and posts
  confirm_password.
- An older shape is handled too: a 200 response with `code_sent: false`,
  `password_login_available: true` and an `auth_state` takes the same
  route.
- If there is no `auth_state` to continue with, the error stays
  `MUSE_AUTHERR_PASSWORD_ONLY`.

**The encrypted password** (`PasswordEncryptor.envelope`, version 5) is
built from the `password_encryption {key_id, public_key}` object in the
start response:

- `public_key` is trimmed, then read as hex if it is 64 characters long
  and as base64 otherwise. It must decode to 32 bytes (an X25519 key).
- `key_id` is 0–255.
- A missing or unusable key fails with `MUSE_AUTHERR_ENCRYPTION`
  (the app's `encryptionUnavailable`).

The value is built like this:

```
password = "#PWD_BROWSER:5:" ts ":" base64(payload)
ts       = Unix time in seconds, decimal
payload  = 0x01 || key_id || len16le(sealed) || sealed || tag(16) || ct
sealed   = crypto_box_seal(K, public_key)        80 bytes (libsodium)
ct, tag  = AES-256-GCM(key K, nonce 12 zero bytes, aad ts, password UTF-8)
K        = 32 random bytes, fresh per attempt
```

The zero GCM nonce is safe because K is never reused. The sealed box
(X25519 + XSalsa20-Poly1305, nonce = BLAKE2b-192(epk || pk)) is
implemented in-tree in `src/core/mu_nacl.c` and checked against libsodium
vectors. Because the envelope needs a wall-clock timestamp, the embedder
supplies `muse_auth_config.unix_time`. Without it, password login returns
`MUSE_EUNSUPPORTED`.

**Responses.** A success is an ordinary LoginResponse, so 2FA, account
selection, checkpoints and the FRL exchange all follow (§2). An
`invalidPassword` problem re-prompts up to 3 times, adopting the fresh
`auth_state` from the problem body each time. After that the error is
`MUSE_AUTHERR_INVALID_PASSWORD`, with the problem type and HTTP status
available. `encryptionUnavailable` maps to `MUSE_AUTHERR_ENCRYPTION`.

**What was verified.** The request shape was confirmed from the
disassembly of `HatchAuthAPI.confirmPassword` and
`PasswordEncryptor.envelope`, and nothing was probed on the live API.
Tests cover two things:

- `tests/test_auth.c` decrypts the captured envelope with a fixture key.
- `tests/cli/mock_auth.py password` decrypts it with an independent
  pure-Python implementation.

A live login by the user (password route) has since gone through, so the
server accepts the envelope.

### 1.2 Errors

Errors are ProblemDetails, `{type, title, detail, status, …}`. All 65
`type` → category mappings were extracted from the binary. The library maps
the ones a client can act on to `MUSE_AUTHERR_*`; see
`muse_auth_error_name()`.

### 1.3 Cross-check: Android APK and muse.ai web (Dec 2026)

Both sources were read statically (see RECON.md §10). Tags: C confirms,
X corrects, E extends. *shared* means every client meets it; *android* and
*web* mean only that client does.

- **C, shared.** Android's `HatchAuthClient` sends the same headers:
  `Accept: application/json`, `X-API-Version: 1.0.0`, and the flow bearer
  once it has one. Its Content-Type is
  `application/json; charset=utf-8`. Android also bridges `datr`.
- **C, shared.** The request bodies match §1 (Android serializers; the
  web's BFF bodies mirror them):
  - `confirm_password {auth_state, password, supports_account_selection,
    supports_muse_link_transparency}`;
  - `confirm_otp` adds `supports_reactivation`,
    `supports_inactive_account_labels` and
    `supported_disclosure_presentations`.

  Our extra `false` flags are optional.
- **C, shared.** The LoginResponse carries `abra_access_token,
  abra_user_id, frl_access_token, frl_account_id, refresh_token`, plus the
  routes in §2. The web also shows `auth_meta_session.{frl_access_token,
  frl_account_id}`.
- **C, shared.** The web uses the same `#PWD_BROWSER:5` envelope as §1.1:
  sealed box plus AES-GCM with a zero IV and AAD = timestamp, the layout
  `01|key_id|len16le|sealed|tag|ct`, and a 65535-byte cap on `sealed`.
- **X, android.** Android encrypts passwords with the Facebook app
  `#PWD_ENC`/`#PWD_FB4A` family instead, with the key fetched through a
  Graph call. It also attests login and VM lease with an Android Keystore
  key (`attestation_request {key_alias, challenge, request_id}`). Neither
  is portable, and neither is needed: the browser envelope works, as the
  live login showed.
- **X, web.** muse.ai never calls `hatch-api.meta.ai/hatch/auth/*`
  directly. It posts to a same-origin BFF,
  `muse.ai/api/auth/native/<hyphenated-step>`, which sends these headers:
  - `X-Hatch-CSRF-Token`
  - `X-Hatch-Waterfall-Id`
  - optional `X-Hatch-Activation-Source` and
    `X-Hatch-Caa-Reg-Entry-Point`

  Success is a redirect with a cookie session, so the page never holds
  tokens. Gateway credentials come from `POST /api/hatch/token`. Neither
  path is usable from another origin, which is why the WASM backend calls
  the native endpoints itself (README, Backends).
- **E, shared.** Routes the library does not use:
  - `login_options`, `confirm_passkey`, `two_factor/security_key_options`
  - `login_challenge/{start,confirm_code,confirm_password,confirm_passkey,
    resend_code,select_challenge,try_another_way}`
  - `password_recovery/*`, `register_completion(_linked)`
  - `sso_exchange`, `dbl_login`, `silent_auth/result`, `cancel_deletion`
  - `device_token/{mint,revoke}`

  The web also gives exact passkey bodies (`login-options` → 
  `passkey_request_options`, `confirm-passkey {passkey_response}`). They
  still need WebAuthn on origin `https://muse.ai` (§3).
- **E, shared.** ProblemDetails can also carry `display_detail`,
  `checkpoint_url` and `onboarding_failure_code`. A 403 `regionNotSupported`
  can come from send_otp.
- **E, shared.** The full `fetch_vms` entry (Android) is `{vm_id,
  vm_ws_url, vm_name, default, vm_type, vm_state, replace_attempt_id,
  vm_notary_tokens, replaced_vm_id, migration_state,
  migration_completed_at_ms}`, plus the per-VM `vm_auth_token`. Response
  errors: `error_title`, `error_summary`, `backend_error_code`.
- **E, android.** Identity:
  - app id `4331325740476680`;
  - UA `[FBAN/AuraForAndroid;…]`;
  - Tigon device headers (`X-FB-Device-ID`, `X-Meta-USDID`, …);
  - `x-request-id` on every call.

  None of these are needed for the native flow here.
- **No new information:** `/hatch/consent` (no Android caller; web only),
  `/proton/login`, the refresh and ABRA exchange, and `x-app-id`.

## 2. LoginResponse routes and what the library does

| Route (LoginResponse fields) | App | muse-client |
|---|---|---|
| Tokens (`abra_access_token` or `frl_access_token`, `refresh_token`) | stores them in the Keychain | returns them in `muse_tokens`; the embedder decides where they go |
| `two_factor_required`, `two_factor_methods[]` | method picker | SMS (calls `/two_factor/send_code` first), TOTP, recovery and admin codes: supported. Security key: filtered out. |
| `account_selection_required`, `accounts[]` | account picker | `choose()` callback, then `/hatch/auth/select_account` |
| `checkpoint_required`, `checkpoint_url` | in-app web view | reports the URL (`MUSE_NOTICE_CHECKPOINT`, `muse_auth_checkpoint_url()`); fails with `MUSE_AUTHERR_CHECKPOINT` |
| `reactivation_required` | "cancel deletion" screen | `MUSE_AUTHERR_UNSUPPORTED_STEP`. Not done automatically: it would change account state. |
| `requires_birthday` / `requires_name` / `requires_consent` / `ntp_upsell*` / `completion_handle` | registration and linking screens | `MUSE_AUTHERR_UNSUPPORTED_STEP` |
| `invalidCode` problem | re-prompt | re-prompts up to 3 times, adopting a fresh `auth_state` when the server sends one |
| `contactPointRequiresPasswordLogin` problem from send_otp | password field | `MUSE_PROMPT_PASSWORD`, then confirm_password (§1.1) |
| `invalidPassword` problem | re-prompt | re-prompts up to 3 times, adopting the new `auth_state`; then `MUSE_AUTHERR_INVALID_PASSWORD` |
| `flow: register` or `signs_up_on_web` from send_otp | sign-up | `MUSE_AUTHERR_NO_ACCOUNT` |

The library sends the `supports_*` capability flags as `false`, except
`supports_account_selection`, and sends empty disclosure-presentation
lists. This keeps the server from routing to screens a portable client
cannot show. `supported_landing_presentations` is `["standard"]`.

## 3. Parts a portable library cannot do, and the fallback for each

| Feature | Why it is not portable | Fallback |
|---|---|---|
| Passkey login (`/hatch/auth/login_options`, `confirm_passkey`) | needs WebAuthn and a platform authenticator | not offered; the one-time email/SMS code is used |
| Security-key 2FA | WebAuthn | filtered out; use SMS, TOTP or recovery codes. With only a key enrolled: `MUSE_AUTHERR_TWO_FACTOR`, so add another method in Meta Accounts Center. |
| Checkpoint | web page on `auth.meta.com` shown in a web view; the app's `hatch://frl_login` deep link is disabled in this build | the URL is handed to the embedder to open in any browser. Once the check is complete, run the login again. Polling `/hatch/checkpoint/status` is not implemented, because a re-login does the same job. |
| SSO from the Facebook, Instagram or Google apps (`sso_exchange`, `dbl_*`) | inter-app handoff and saved device logins | not offered; the one-time code works for the same accounts |
| Sign-up, age/birthday, name, ToS, account linking, reactivation | multi-screen web or native flows that change account state | `MUSE_AUTHERR_UNSUPPORTED_STEP` / `NO_ACCOUNT`: finish once in the official app, then log in here |
| 16.1 "login appearance" web view for muse.ai | a web view | the native OTP endpoints are still present in 16.1 and are used instead [K, strings] |
| Device id | the app uses its own installation id | the embedder supplies a persisted random UUID (`device_id`). `waterfall_id` is a fresh UUID per attempt. `caa_reg_entry_point` (analytics) is omitted. |
| User-Agent | the app's UA (`HatchMac/... [FBAN/...]`) was reconstructed from format strings and is unverified | configurable; defaults to `muse-client/<version>` |
| VM provisioning (`lease_vm`, `enable_vm`, CVM enable) | changes account state | never called; with no VM the result is `MUSE_AUTHERR_NO_VM`, so set the VM up in the official app |
| Confidential VMs | need the RV key (from the recovery secret or a passkey) and attestation verification | refused unless the embedder provides both `attest` and `rv_key` (see the README) |

No App Attest, DeviceCheck or other platform attestation was found on the
login path. The Info.plist client tokens are not used.

## 4. Credential handling

- The library never stores tokens. `muse_auth_login` and
  `muse_auth_refresh` return them; `muse_tokens_free` wipes them.
- Intermediate secrets are wiped from memory once the attempt ends:
  - the flow token, datr and auth_state;
  - typed codes and the request bodies that carried them;
  - the password, the AES key, the ephemeral key and the envelope. The
    password is read into a library buffer, encrypted at once, and that
    buffer is wiped before the request is sent. It never leaves the
    process in clear and is never logged or returned.
- `muse-cli` reads the password with terminal echo off and keeps it
  only in that library buffer.
- Log lines carry endpoint paths, HTTP statuses, problem types and route
  names only. The test suite checks the log against every secret it uses.
- `muse_http_header_is_secret()` lets embedders that log requests redact
  `Authorization` and `Cookie`.
- `muse_vm_gateway()` only accepts hosts under `metaaivm.com`, `muse.ai`
  and `meta.ai`, because the gateway token is sent to that host.
- `muse-cli` stores the refresh token, the access token and its random
  device id in one file:
  - the path is `-t FILE`, else `$MUSE_TOKEN_FILE`, else
    `~/.config/muse-cli/session`;
  - the file is written atomically with mode 0600 in a 0700 directory;
  - `muse-cli logout` ends the session on the server and deletes the
    file.

## 5. Status

| Piece | State |
|---|---|
| Request/response schemas, envelope, error types | [K] from the binary |
| State machine, all branches | tested against a scripted server (`tests/test_auth.c`), under ASan/UBSan and `leaks` |
| `muse-cli` login, vms, refresh-on-401, logout | tested end to end against `tests/cli/mock_auth.py` over real sockets |
| Password login (fallback, envelope, retries, 2FA chain) | tested offline: `tests/test_auth.c` and `mock_auth.py password`, envelope decrypted by both |
| Live login against Meta | done by the user with `muse-cli` (password route, then chat). An earlier attempt reached send_otp, which asked for a password; that is what led to §1.1. The one-time-code route has not been tried live. |
| Whether the server accepts our User-Agent and the minimal capability flags | accepted on the password route |
| Same flow from the browser (`backends/wasm` demo) | tested against `mock_auth.py password` in headless Chrome; not tried live |
