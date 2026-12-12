# muse-client: status (parked)

Parked at Hariz's request. Nothing is half-written: the working tree was
clean before this note and all tests passed at `77f54b7`.

## Done

- **Milestone 1, recon:** `docs/RECON.md`.
- **Milestone 2, library and chat:** the C89 core, the POSIX/mbedTLS
  backend and `muse-cli`. Report: `docs/MILESTONE2.md`.
  - Builds clean with `-std=c89 -pedantic -Wall -Wextra -Werror` under
    clang and gcc-16.
  - `make check` passes under ASan+UBSan and `leaks`.
  - Not yet tested live against the real gateway. That needs credentials
    (see Blocked).
- **Fresh-login research:** the reverse engineering is complete enough to
  implement. No auth code has been written yet.

## Auth-flow findings (from Muse.app 15.1, build 1131854369)

RE working notes live outside the repo in `~/muse-re`
(`auth_types.txt`, `auth_strrefs.txt`, `auth_req_dis.txt`,
`swift_fields.txt`).

**Grant type.** Native Meta login using an email or phone one-time code,
plain JSON over HTTPS:

- It is not OAuth, device flow or Apple/Google sign-in.
- Passkeys, password login and SSO from FB/IG apps exist as alternatives.
- No App Attest or DeviceCheck use was found.
- The Info.plist client tokens are not needed. Never put them in the repo.

**Base URL and common request rules.**

- Base: `https://hatch-api.meta.ai`.
- All auth calls are `POST` with a JSON body.
- Keys are snake_case in both directions.
- Headers:
  - `Content-Type: application/json`;
  - `X-API-Version: 1.0.0`;
  - `User-Agent`;
  - `Authorization: Bearer <start.access_token>` on everything after
    `start`;
  - `Cookie: datr=<datr>` when a datr value is known.
- No cookie jar and no redirects.
- Timeouts: 15 s for `start`, 3 s for `login_options`, 30 s for everything
  else.

**Envelope.** The request body is flattened together with these envelope
fields at the top level of the same JSON object:

| Field | Bit |
|---|---|
| `waterfall_id` | 1 |
| `device_id` | 2 |
| `caa_reg_entry_point` | 4 |

Which bits each endpoint sends:

- **3** (waterfall_id + device_id): `start`, `select_account`,
  `two_factor*` and most other endpoints.
- **7** (all three): `send_otp`, `confirm_otp`, `sso_exchange`,
  `register_completion*`.
- **1** (waterfall_id only): `save_account`, `dbl_provision`,
  `remove_saved_account`.
- **0** (none): the consent endpoints.

Portable substitutes for these values:

- `device_id`: a persisted UUID supplied by the embedder.
- `waterfall_id`: a fresh UUID per login attempt.
- `caa_reg_entry_point`: omitted.

**Login sequence.**

1. `POST /hatch/consent` → `{needs_cookie_consent, datr}`.
   - If consent is needed, `POST /hatch/consent_record
     {accept_only_essential, consent_to_everything}`.
   - The app continues without datr if this fails.
2. `POST /hatch/auth/start {id_for_aymh?}` →
   `{access_token, id_for_aymh, password_encryption, tos}`.
   - This `access_token` is the bearer token for the rest of the flow.
3. `POST /hatch/auth/send_otp` with:
   - `contact_point`, `region?`, `auth_state?`;
   - `signs_up_on_web`, `registration_source?`;
   - `supported_landing_presentations`;
   - `supports_ntp_upsell_account_choice`,
     `supports_xapp_two_factor_ntp_upsell`.

   Response: `{auth_state, flow, code_sent, password_login_available, ...}`.
4. `POST /hatch/auth/confirm_otp` with:
   - `auth_state`, `otp_code`;
   - `supports_account_selection`, `supports_muse_link_transparency`,
     `supports_reactivation`, `supports_inactive_account_labels`;
   - `supported_disclosure_presentations`,
     `supported_ntp_upsell_disclosure_presentations`.

   Response: a **LoginResponse**. It either carries tokens or routes to
   another step:
   - **Two-factor.** `two_factor_required`, `two_factor_state` and
     `two_factor_methods[{method_id, method_type, label, code_length}]`,
     where `method_type` is one of
     `SMS|TOTP|SECURITY_KEY|RECOVERY_CODES|ADMIN_CODES`. Continue with:
     - `/hatch/auth/two_factor/send_code {two_factor_state, method_id}`;
     - `/hatch/auth/two_factor {two_factor_state, method_id, code, ...}`.
   - **Account selection.** `account_selection_required`, `selection_state`
     and `accounts[{account_ref, profiles, account_status}]`. Continue with
     `/hatch/auth/select_account {selection_state, account_ref,
     supports_reactivation}`.
   - **Checkpoint.** `checkpoint_required`, `checkpoint_url` and
     `checkpoint_resume_token`. The app shows a web page (trusted hosts
     `auth.meta.com` / `*.od.auth.meta.com`). Status:
     `/hatch/checkpoint/status` →
     `{checkpoint_required, checkpoint_url, checkpoint_id, next_check_after_s}`.
   - **Reactivation.** `reactivation_required` and `reactivation_token`.
     Continue with `/hatch/auth/cancel_deletion {reactivation_token}`.
   - **Tokens.** `abra_access_token`, `abra_user_id`, `frl_access_token`,
     `frl_account_id`, `refresh_token`.

   Muse sends the `supports_*` flags. Our client sends them as false, with
   empty or minimal presentation lists, so the server does not route to
   screens we cannot show.
5. If `abra_access_token` is missing, exchange the FRL token:
   - Request: `POST https://api.meta.ai/proton/login` with
     `Authorization: Bearer <FRL>` and body `{"frl_access_token": ...}`
     (60 s timeout).
   - Response: `{access_token, abra_user_id|user_id, analytics_claim?,
     refresh_token?}`.
   - Refusal reasons appear in `detail`: not linked, invalid/expired, ToS
     not accepted, social profile unfinished.
6. **The VM is separate from login and is fetched afterwards** with the
   ABRA token as bearer:
   - `GET /hatch/fetch_vms?notary_token=true` (or `fetch_leased_vm`, or
     `POST /hatch/lease_vm`).
   - Response: `vm_list[]{vm_id, vm_name, vm_url, vm_ws_url, default,
     vm_auth_token, vm_notary_tokens, hatchling_vm_type, ...}`.
   - `vm_auth_token` is the gateway `auth_token`.
   - `vm_notary_tokens` is a map keyed by path. The native C++ URL builder
     (`noiseIngressURL`) takes the entry for `/v1/noise` as the
     `notary_token` query parameter. It also strips a trailing `/ws` from
     the VM URL and appends `/v1/noise`.
   - Shared ingress hosts: `hatch.metaaivm.com` (default), `vm.muse.ai`,
     `vm.meta.ai`. A `<uuid>.metaaivm.com` VM host adds `vm_id=<uuid>`.

**Refresh.**

- Request: `POST https://hatch-api.meta.ai/hatch/refresh_access_token
  {"refresh_token": ...}`, with `X-API-Version` and JSON headers but no
  cookies.
- 2xx → `{access_token, refresh_token?}`.
- 401/403 → rejected; clear the stored refresh token.
- Logout: `POST /hatch/logout` with the bearer token.

**Errors.**

- Errors arrive as ProblemDetails: `{type, title, detail, status, ...}`.
- All 65 `type` → category mappings were extracted from the binary.
- The ones a client must handle:
  - `invalidCode`, `tooManyAttempts`;
  - `session_invalid` / `authFlowExpired` / `csrfFailed` → session expired,
    so restart;
  - `invalidTwoFactorState`, `checkpointRequired`, `otpSendFailed`,
    `loginCodeSendFailed`;
  - `contactPointRequiresPasswordLogin`, `regionNotSupported`;
  - `twoFactorMethodUnsupported` / `securityKeyUnavailable`.

**User-Agent.** Unverified. Our best reconstruction is
`HatchMac/<ver> (Macintosh; Mac OS X <osver>) [FBAN/EndoForMacOS;FBAV/...;FBBV/...;...]`.
A second, Objective-C format string also exists, with `Intel Mac OS X` and
`FBSN/Mac OS X`. Treat the UA as configurable and have the embedder supply
it.

## What needs a browser or platform features, and the fallback for each

| Feature | Why it is not portable | Fallback |
|---|---|---|
| Passkey login, security-key 2FA | WebAuthn / platform authenticator | Refuse; use the email/SMS code or SMS/TOTP/recovery-code 2FA |
| Checkpoint | Web page on auth.meta.com; the `hatch://frl_login` callback is disabled in this build ("OAuth deeplink removed") | Print `checkpoint_url` for the user to open in any browser, poll `/hatch/checkpoint/status`, then restart the login |
| SSO from FB/IG/Google apps | Inter-app handoff | Refuse; use the one-time code |
| Age linking, web sign-up, card checkout | Web flows | Out of scope; send the user to the official app or web |
| Password login | Needs `password_encryption` (#PWD_BROWSER envelope), which has not been reverse engineered | Not implemented; the one-time code works instead |

## Next steps (in order)

1. Add `include/muse/muse_auth.h` and `src/core/mu_auth.c`. The core
   stays I/O-free and does:
   - consent → start → send_otp → confirm_otp →
     [2FA | select_account | checkpoint poll] → tokens →
     [proton/login] → fetch_vms;
   - refresh.

   Embedder callbacks:
   - an HTTPS request (method, URL, headers, body, timeout → status, body);
   - a token store (load / save / clear);
   - prompts: contact point, code, 2FA method and code, account choice.

   Auth headers and tokens must be redacted in all log output.
2. Add mock-server tests for every branch, and Makefile entries
   (`CORE_OBJS`, `TESTS`).
3. Add an HTTPS request helper to the POSIX backend, reusing the mbedTLS
   transport.
4. Add `muse-cli login`, with tokens kept in a file at a path the CLI
   chooses, mode 0600, or not stored at all. Chat then uses the stored
   tokens; the env variables stay as a fallback.
5. Live login. Hariz enters his own email and code interactively. Then
   send exactly one chat test message.
6. Write the auth report and update the README and RECON §7. RECON §7
   ("library does not implement Meta login") is superseded.
7. Milestone 3 (voice): `voice.dictation` PCM16 24 kHz → `voice.speak`
   MP3.

## Blocked / open

- **Live tests.** These need Hariz present to enter his own email and code.
  The library never reads the Keychain or the app's stored tokens.
- **VM kind.** Unknown whether the VM is standard or confidential (CVM). A
  CVM needs the embedder's `attest` and `rv_key` callbacks, otherwise the
  connection is refused by design.
- **Voice on standard VMs.** Unknown whether standard VMs serve
  `voice.dictation`.
