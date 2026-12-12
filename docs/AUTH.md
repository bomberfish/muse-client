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
| 5 | `POST https://api.meta.ai/proton/login {frl_access_token}` with `Bearer <FRL>`, 60 s timeout | `{access_token (ABRA), abra_user_id\|user_id, refresh_token?}`. Only needed when confirm_otp returned no `abra_access_token`. |
| 6 | `GET /hatch/fetch_vms?notary_token=true` with `Bearer <ABRA>` | `vm_list[]{vm_id, vm_name, vm_url, vm_ws_url, default, vm_auth_token, vm_notary_tokens{path: token}, hatchling_vm_type}` |

Steps 2–4 and the follow-up steps also carry an envelope: `waterfall_id`
and `device_id`, plus `caa_reg_entry_point` on send_otp and confirm_otp.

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

Errors are ProblemDetails, `{type, title, detail, status, …}`. All 65
`type` → category mappings were extracted from the binary. The library maps
the ones a client can act on to `MUSE_AUTHERR_*`; see
`muse_auth_error_name()`.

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
| Password login (`confirm_password`) | needs the `password_encryption` (#PWD_BROWSER) envelope, which has not been reverse engineered | not implemented; `MUSE_AUTHERR_PASSWORD_ONLY` |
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
  - typed codes and the request bodies that carried them.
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
| Live login against Meta | [B] pending; needs the account owner to type the email and code |
| Whether the server accepts our User-Agent and the minimal capability flags | [B] unverified until the live test |
