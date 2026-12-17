/* Tests for the login state machine, the HTTP/1.1 client and gateway
 * derivation, against a scripted mock server. C89. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "muse/muse_auth.h"
#include "muse/muse_json.h"
#include "../src/core/mu_http.h"
#include "../src/core/mu_crypto.h"

static int failures = 0;

#define T(name, cond) do { if (cond) printf("ok   %s\n", name); \
    else { printf("FAIL %s (line %d)\n", name, __LINE__); failures++; } } while (0)

/* Secrets used by the mock; none may ever reach the log. */
#define S_FLOW    "FLOWTOKEN123"
#define S_DATR    "DATRVALUE77"
#define S_ABRA    "ABRATOKEN456"
#define S_FRL     "FRLTOKEN789"
#define S_REFRESH "REFRESHTOK000"
#define S_GW      "GWTOKEN999"
#define S_NOTARY  "NOTARYTOK111"
#define S_CODE    "424242"
#define S_EMAIL   "someone@example.invalid"
/* fixture password (not anyone's real one); spaces must survive as typed */
#define S_PW      " Fixture pw#1 "

/* ---- scripted HTTP ------------------------------------------------------- */

typedef struct step {
    const char *method, *path; /* expected; path is matched as a prefix */
    int status;
    const char *body;
} step;

typedef struct mock {
    const step *steps;
    size_t n, pos;
    int mismatch;
    char last_body[16][1024];
    char last_auth[16][128];
    char last_cookie[16][128];
    char last_accept[16][64];
} mock;

static const char *path_of(const char *url)
{
    const char *p = strstr(url, "://");
    p = p ? strchr(p + 3, '/') : NULL;
    return p ? p : "/";
}

static int mock_http(void *user, const muse_http_request *rq,
                     muse_http_response *rs)
{
    mock *m = (mock *)user;
    const step *s;
    size_t i, k = m->pos;
    if (m->pos >= m->n) {
        printf("  unexpected request %s %s\n", rq->method, path_of(rq->url));
        m->mismatch = 1;
        return -1;
    }
    s = &m->steps[m->pos++];
    if (strcmp(rq->method, s->method) != 0 ||
        strncmp(path_of(rq->url), s->path, strlen(s->path)) != 0) {
        printf("  expected %s %s, got %s %s\n", s->method, s->path, rq->method,
               path_of(rq->url));
        m->mismatch = 1;
        return -1;
    }
    if (k < 16) {
        size_t n = rq->body_len < 1023 ? rq->body_len : 1023;
        memcpy(m->last_body[k], rq->body ? rq->body : "", rq->body ? n : 0);
        m->last_body[k][rq->body ? n : 0] = '\0';
        m->last_auth[k][0] = m->last_cookie[k][0] = '\0';
        m->last_accept[k][0] = '\0';
        for (i = 0; i < rq->n_headers; i++) {
            if (strcmp(rq->headers[i].key, "Authorization") == 0)
                strncat(m->last_auth[k], rq->headers[i].value, 127);
            if (strcmp(rq->headers[i].key, "Cookie") == 0)
                strncat(m->last_cookie[k], rq->headers[i].value, 127);
            if (strcmp(rq->headers[i].key, "Accept") == 0)
                strncat(m->last_accept[k], rq->headers[i].value, 63);
        }
    }
    muse_http_response_set_status(rs, s->status);
    return muse_http_response_append(rs, s->body, strlen(s->body)) == 0 ? 0
                                                                        : -1;
}

/* ---- UI and platform ------------------------------------------------------ */

typedef struct ui_state {
    const char *codes[4];
    int code_i;
    int choice;
    int prompts, chooses, notices;
    char last_hint[64];
    char checkpoint[256];
} ui_state;

static int ui_prompt(void *user, int kind, const char *hint, char *buf,
                     size_t cap)
{
    ui_state *u = (ui_state *)user;
    const char *v;
    u->prompts++;
    u->last_hint[0] = '\0';
    if (hint)
        strncat(u->last_hint, hint, sizeof u->last_hint - 1);
    if (kind == MUSE_PROMPT_CONTACT)
        v = "  " S_EMAIL "\n";
    else {
        v = u->codes[u->code_i];
        if (!v)
            return 1; /* cancel */
        u->code_i++;
    }
    if (strlen(v) >= cap)
        return 1;
    strcpy(buf, v);
    return 0;
}

static int ui_choose(void *user, int kind, const char *const *items, size_t n)
{
    ui_state *u = (ui_state *)user;
    (void)kind;
    (void)items;
    u->chooses++;
    return u->choice < (int)n ? u->choice : -1;
}

static void ui_notice(void *user, int kind, const char *text)
{
    ui_state *u = (ui_state *)user;
    u->notices++;
    if (kind == MUSE_NOTICE_CHECKPOINT) {
        u->checkpoint[0] = '\0';
        strncat(u->checkpoint, text, sizeof u->checkpoint - 1);
    }
}

static char logbuf[8192];

static void p_log(void *user, int level, const char *msg)
{
    (void)user;
    (void)level;
    if (strlen(logbuf) + strlen(msg) + 2 < sizeof logbuf) {
        strcat(logbuf, msg);
        strcat(logbuf, "\n");
    }
}

static int p_random(void *user, unsigned char *buf, size_t n)
{
    size_t i;
    (void)user;
    for (i = 0; i < n; i++)
        buf[i] = (unsigned char)(i * 37 + 11);
    return 0;
}

static int log_clean(void)
{
    static const char *const S[] = { S_FLOW, S_DATR, S_ABRA, S_FRL, S_REFRESH,
                                     S_GW, S_NOTARY, S_CODE, S_EMAIL,
                                     "Fixture pw", "PWD_BROWSER", NULL };
    size_t i;
    for (i = 0; S[i]; i++)
        if (strstr(logbuf, S[i])) {
            printf("  secret leaked into log: %s\n", S[i]);
            return 0;
        }
    return 1;
}

#define FIXED_TIME 1700000123UL

static unsigned long p_time(void *user)
{
    (void)user;
    return FIXED_TIME;
}

static int with_clock = 1;

static muse_auth *mk(mock *m, const step *steps, size_t n)
{
    muse_auth_config cfg;
    muse_auth *a = NULL;
    memset(m, 0, sizeof *m);
    m->steps = steps;
    m->n = n;
    muse_auth_config_init(&cfg);
    cfg.platform.random = p_random;
    cfg.platform.log = p_log;
    cfg.http = mock_http;
    cfg.http_user = m;
    cfg.device_id = "11111111-2222-4333-8444-555555555555";
    cfg.user_agent = "test-agent/1";
    cfg.unix_time = with_clock ? p_time : NULL;
    if (muse_auth_new(&cfg, &a) != MUSE_OK)
        return NULL;
    return a;
}

static void ui_init(ui_state *u, ui_state *init_from)
{
    memset(u, 0, sizeof *u);
    if (init_from)
        *u = *init_from;
}

static muse_auth_ui mkui(ui_state *u)
{
    muse_auth_ui ui;
    ui.user = u;
    ui.prompt = ui_prompt;
    ui.choose = ui_choose;
    ui.notice = ui_notice;
    return ui;
}

#define N(a) (sizeof (a) / sizeof (a)[0])

/* Common prefix of every login: consent, start, send_otp. */
#define CONSENT_OK { "POST", "/hatch/consent", 200, \
    "{\"needs_cookie_consent\":false,\"datr\":\"" S_DATR "\"}" }
#define START_OK { "POST", "/hatch/auth/start", 200, \
    "{\"access_token\":\"" S_FLOW "\",\"tos\":null}" }
#define SEND_OK { "POST", "/hatch/auth/send_otp", 200, \
    "{\"auth_state\":{\"s\":\"opaque1\"},\"flow\":\"login\",\"code_sent\":true}" }
#define SESSION_ABRA "{\"abra_access_token\":\"" S_ABRA "\"," \
    "\"abra_user_id\":\"42\",\"refresh_token\":\"" S_REFRESH "\"}"

/* ---- login tests ------------------------------------------------------------ */

static void test_login_direct(void)
{
    static const step S[] = {
        CONSENT_OK, START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 200, SESSION_ABRA }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    ui_init(&u, NULL);
    u.codes[0] = " 424 242 ";
    ui = mkui(&u);
    logbuf[0] = '\0';
    rc = muse_auth_login(a, &ui, &t);
    T("login: direct session", rc == MUSE_OK && m.pos == 4 && !m.mismatch);
    T("login: tokens", t.access_token && strcmp(t.access_token, S_ABRA) == 0 &&
                       t.refresh_token && strcmp(t.refresh_token, S_REFRESH) == 0 &&
                       t.user_id && strcmp(t.user_id, "42") == 0);
    T("login: consent has no envelope", strcmp(m.last_body[0], "{}") == 0 &&
                                         m.last_auth[0][0] == '\0');
    T("login: start envelope", strstr(m.last_body[1], "\"waterfall_id\":\"") &&
          strstr(m.last_body[1], "\"device_id\":\"11111111-2222-4333-8444-555555555555\"") &&
          strcmp(m.last_cookie[1], "datr=" S_DATR) == 0);
    T("login: send_otp body",
      strstr(m.last_body[2], "\"contact_point\":\"" S_EMAIL "\"") &&
      strstr(m.last_body[2], "\"signs_up_on_web\":false") &&
      strcmp(m.last_auth[2], "Bearer " S_FLOW) == 0);
    T("login: confirm body echoes state, code normalised",
      strstr(m.last_body[3], "\"auth_state\":{\"s\":\"opaque1\"}") &&
      strstr(m.last_body[3], "\"otp_code\":\"" S_CODE "\"") &&
      strstr(m.last_body[3], "\"supports_reactivation\":false"));
    T("login: log has no secrets", log_clean());
    muse_tokens_free(a, &t);
    T("login: tokens freed", !t.access_token && !t.refresh_token && !t.user_id);
    muse_auth_free(a);
}

static void test_login_retry_and_frl(void)
{
    static const step S[] = {
        CONSENT_OK, START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 400,
          "{\"type\":\"invalidCode\",\"detail\":\"wrong\","
          "\"auth_state\":{\"s\":\"opaque2\"}}" },
        { "POST", "/hatch/auth/confirm_otp", 200,
          "{\"frl_access_token\":\"" S_FRL "\",\"refresh_token\":\"" S_REFRESH "\"}" },
        { "POST", "/proton/login", 200,
          "{\"access_token\":\"" S_ABRA "\",\"user_id\":\"7\"}" }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    ui_init(&u, NULL);
    u.codes[0] = "111111";
    u.codes[1] = S_CODE;
    ui = mkui(&u);
    logbuf[0] = '\0';
    rc = muse_auth_login(a, &ui, &t);
    T("retry+frl: ok", rc == MUSE_OK && m.pos == 6 && !m.mismatch);
    T("retry+frl: new auth_state adopted",
      strstr(m.last_body[4], "{\"s\":\"opaque2\"}") != NULL);
    T("retry+frl: proton bearer FRL", strcmp(m.last_auth[5], "Bearer " S_FRL) == 0 &&
          strcmp(m.last_body[5], "{\"frl_access_token\":\"" S_FRL "\"}") == 0 &&
          m.last_cookie[5][0] == '\0');
    T("retry+frl: tokens", t.access_token && strcmp(t.access_token, S_ABRA) == 0 &&
          t.refresh_token && strcmp(t.refresh_token, S_REFRESH) == 0 &&
          t.user_id && strcmp(t.user_id, "7") == 0);
    T("retry+frl: log has no secrets", log_clean());
    muse_tokens_free(a, &t);
    muse_auth_free(a);
}

static void test_login_two_factor(void)
{
    static const step S[] = {
        CONSENT_OK, START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 200,
          "{\"two_factor_required\":true,\"two_factor_state\":\"tfs\","
          "\"two_factor_methods\":[{\"method_id\":\"k1\",\"method_type\":"
          "\"SECURITY_KEY\",\"label\":\"Key\"},{\"method_id\":\"m2\","
          "\"method_type\":\"SMS\",\"label\":\"SMS to +1 *** 12\"},"
          "{\"method_id\":\"m3\",\"method_type\":\"TOTP\",\"label\":\"App\"}]}" },
        { "POST", "/hatch/auth/two_factor/send_code", 200, "{}" },
        { "POST", "/hatch/auth/two_factor", 200, SESSION_ABRA }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    ui_init(&u, NULL);
    u.codes[0] = S_CODE;
    u.codes[1] = "999-999";
    u.choice = 0; /* first usable = SMS (security key filtered out) */
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("2fa: ok", rc == MUSE_OK && m.pos == 6 && !m.mismatch);
    T("2fa: send_code body", strstr(m.last_body[4], "\"method_id\":\"m2\"") &&
          strstr(m.last_body[4], "\"two_factor_state\":\"tfs\""));
    T("2fa: code body", strstr(m.last_body[5], "\"code\":\"999999\"") != NULL);
    T("2fa: hint is method label", strcmp(u.last_hint, "SMS to +1 *** 12") == 0);
    muse_tokens_free(a, &t);
    muse_auth_free(a);
}

static void test_login_two_factor_totp(void)
{
    static const step S[] = {
        CONSENT_OK, START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 200,
          "{\"two_factor_required\":true,\"two_factor_state\":\"tfs\","
          "\"two_factor_methods\":[{\"method_id\":\"m3\",\"method_type\":"
          "\"TOTP\",\"label\":\"App\"}]}" },
        { "POST", "/hatch/auth/two_factor", 200, SESSION_ABRA }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    ui_init(&u, NULL);
    u.codes[0] = S_CODE;
    u.codes[1] = "123456";
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("2fa totp: no send_code, no choose", rc == MUSE_OK && m.pos == 5 &&
          u.chooses == 0);
    muse_tokens_free(a, &t);
    muse_auth_free(a);
}

static void test_login_only_security_key(void)
{
    static const step S[] = {
        CONSENT_OK, START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 200,
          "{\"two_factor_required\":true,\"two_factor_state\":\"tfs\","
          "\"two_factor_methods\":[{\"method_id\":\"k1\",\"method_type\":"
          "\"SECURITY_KEY\"}]}" }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    ui_init(&u, NULL);
    u.codes[0] = S_CODE;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("2fa key only: unsupported", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_TWO_FACTOR && !t.access_token);
    muse_auth_free(a);
}

static void test_login_select_account(void)
{
    static const step S[] = {
        { "POST", "/hatch/consent", 200,
          "{\"needs_cookie_consent\":true,\"datr\":\"" S_DATR "\"}" },
        { "POST", "/hatch/consent_record", 200, "{\"success\":true}" },
        START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 200,
          "{\"account_selection_required\":true,\"selection_state\":\"sel\","
          "\"accounts\":[{\"account_ref\":\"r1\",\"profiles\":[{\"platform\":"
          "\"facebook\",\"display_name\":\"A\"}]},{\"account_ref\":\"r2\","
          "\"profiles\":[{\"platform\":\"instagram\",\"display_name\":\"B\"}],"
          "\"account_status\":\"inactive\"}]}" },
        { "POST", "/hatch/auth/select_account", 200, SESSION_ABRA }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    ui_init(&u, NULL);
    u.codes[0] = S_CODE;
    u.choice = 1;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("select: ok", rc == MUSE_OK && m.pos == 6 && !m.mismatch);
    T("select: consent all", strstr(m.last_body[1], "\"consent_to_everything\":true") &&
          strstr(m.last_body[1], "\"accept_only_essential\":false"));
    T("select: chosen ref", strstr(m.last_body[5], "\"account_ref\":\"r2\"") &&
          strstr(m.last_body[5], "\"selection_state\":\"sel\""));
    muse_tokens_free(a, &t);
    muse_auth_free(a);
}

static void test_login_checkpoint(void)
{
    static const step S[] = {
        CONSENT_OK, START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 200,
          "{\"checkpoint_required\":true,\"checkpoint_url\":"
          "\"https://auth.meta.com/checkpoint/x\"}" }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    ui_init(&u, NULL);
    u.codes[0] = S_CODE;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("checkpoint: reported", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_CHECKPOINT &&
          strcmp(muse_auth_checkpoint_url(a), "https://auth.meta.com/checkpoint/x") == 0 &&
          strcmp(u.checkpoint, "https://auth.meta.com/checkpoint/x") == 0);
    muse_auth_free(a);
}

/* ---- password login ------------------------------------------------------- */

/* Server key pair: sk[i] = 0x40 + i; public key (base64) below. */
#define PW_PK_B64 "eaYx7t4b+cmPEgMs3q3Q56B5OY/HhriMyEbsia+FpRo="
#define PW_PK_HEX "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a"
#define START_PW(pk) { "POST", "/hatch/auth/start", 200, \
    "{\"access_token\":\"" S_FLOW "\",\"password_encryption\":" \
    "{\"key_id\":7,\"public_key\":\"" pk "\"}}" }
#define SEND_NEEDS_PW { "POST", "/hatch/auth/send_otp", 400, \
    "{\"type\":\"contactPointRequiresPasswordLogin\",\"title\":\"Password\"," \
    "\"detail\":\"Enter your password to continue.\",\"status\":400," \
    "\"password_login_available\":true,\"auth_state\":\"PWSTATE1\"}" }
#define PW_WRONG(st) { "POST", "/hatch/auth/confirm_password", 400, \
    "{\"type\":\"invalidPassword\",\"detail\":\"wrong\",\"auth_state\":\"" st "\"}" }

/* Decrypt the #PWD_BROWSER envelope in a captured confirm_password body
 * the way the server would. Returns 1 when it holds want_pw. */
static int envelope_ok(const char *body, const char *want_pw)
{
    static const char pre[] = "#PWD_BROWSER:5:1700000123:";
    char env[1024];
    mu_u8 bin[700], sk[32], key[32], iv[12], pt[600];
    muse_json_val v;
    long n;
    size_t ct_len;
    mu_gcm g;
    int i;

    if (muse_json_get(body, strlen(body), "password", &v) != 0 ||
        muse_json_str(&v, env, sizeof env) <= 0)
        return 0;
    if (strncmp(env, pre, sizeof pre - 1) != 0)
        return 0;
    n = mu_base64_decode(env + sizeof pre - 1, strlen(env) - (sizeof pre - 1),
                         bin, sizeof bin);
    if (n < 4 + 80 + 16 || bin[0] != 1 || bin[1] != 7 || bin[2] != 80 ||
        bin[3] != 0)
        return 0;
    for (i = 0; i < 32; i++)
        sk[i] = (mu_u8)(0x40 + i);
    {
        mu_u8 pk[32];
        mu_x25519_base(pk, sk);
        if (mu_box_seal_open(key, bin + 4, 80, pk, sk) != 0)
            return 0;
    }
    ct_len = (size_t)n - 100;
    memset(iv, 0, sizeof iv);
    mu_gcm_init(&g, key);
    if (mu_gcm_decrypt(&g, iv, (const mu_u8 *)"1700000123", 10, bin + 100,
                       ct_len, bin + 84, pt) != 0)
        return 0;
    return ct_len == strlen(want_pw) && memcmp(pt, want_pw, ct_len) == 0;
}

static void test_login_password(void)
{
    static const step S[] = {
        CONSENT_OK, START_PW(PW_PK_B64), SEND_NEEDS_PW,
        { "POST", "/hatch/auth/confirm_password", 200, SESSION_ABRA }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    ui_init(&u, NULL);
    u.codes[0] = S_PW "\n";
    ui = mkui(&u);
    logbuf[0] = '\0';
    rc = muse_auth_login(a, &ui, &t);
    T("password: falls back from send_otp and logs in",
      rc == MUSE_OK && m.pos == 4 && !m.mismatch && u.prompts == 2);
    T("password: tokens", t.access_token && strcmp(t.access_token, S_ABRA) == 0 &&
          t.refresh_token && strcmp(t.refresh_token, S_REFRESH) == 0);
    T("password: body shape",
      strstr(m.last_body[3], "\"auth_state\":\"PWSTATE1\"") &&
      strstr(m.last_body[3], "\"supports_account_selection\":true") &&
      strstr(m.last_body[3], "\"supports_muse_link_transparency\":false") &&
      strstr(m.last_body[3], "\"supports_reactivation\":false") &&
      strstr(m.last_body[3], "\"waterfall_id\":\"") &&
      strstr(m.last_body[3], "\"device_id\":\"") &&
      strcmp(m.last_auth[3], "Bearer " S_FLOW) == 0);
    T("password: never sent in clear", !strstr(m.last_body[3], "Fixture pw"));
    T("password: envelope decrypts to the typed password",
      envelope_ok(m.last_body[3], S_PW));
    T("password: log has no secrets", log_clean());
    muse_tokens_free(a, &t);
    muse_auth_free(a);
}

static void test_login_password_retry_2fa(void)
{
    static const step S[] = {
        CONSENT_OK, START_PW(PW_PK_HEX), SEND_NEEDS_PW,
        PW_WRONG("PWSTATE2"),
        { "POST", "/hatch/auth/confirm_password", 200,
          "{\"two_factor_required\":true,\"two_factor_state\":\"tfs\","
          "\"two_factor_methods\":[{\"method_id\":\"m3\",\"method_type\":"
          "\"TOTP\",\"label\":\"App\"}]}" },
        { "POST", "/hatch/auth/two_factor", 200,
          "{\"frl_access_token\":\"" S_FRL "\"}" },
        { "POST", "/proton/login", 200,
          "{\"access_token\":\"" S_ABRA "\",\"user_id\":\"7\"}" }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    ui_init(&u, NULL);
    u.codes[0] = "not it";
    u.codes[1] = S_PW;
    u.codes[2] = S_CODE;
    ui = mkui(&u);
    logbuf[0] = '\0';
    rc = muse_auth_login(a, &ui, &t);
    T("password retry+2fa: ok", rc == MUSE_OK && m.pos == 7 && !m.mismatch);
    T("password retry+2fa: hex key accepted, first try encrypted",
      envelope_ok(m.last_body[3], "not it"));
    T("password retry+2fa: new auth_state adopted",
      strstr(m.last_body[4], "\"auth_state\":\"PWSTATE2\"") &&
      envelope_ok(m.last_body[4], S_PW));
    T("password retry+2fa: 2fa code sent",
      strstr(m.last_body[5], "\"code\":\"" S_CODE "\"") != NULL);
    T("password retry+2fa: tokens", t.access_token &&
          strcmp(t.access_token, S_ABRA) == 0);
    T("password retry+2fa: log has no secrets", log_clean());
    muse_tokens_free(a, &t);
    muse_auth_free(a);
}

static void test_login_password_failures(void)
{
    static const step S1[] = {
        CONSENT_OK, START_PW(PW_PK_B64), SEND_NEEDS_PW,
        PW_WRONG("s2"), PW_WRONG("s3"), PW_WRONG("s4")
    };
    static const step S2[] = { /* start without password_encryption */
        CONSENT_OK, START_OK, SEND_NEEDS_PW
    };
    static const step S3[] = { /* code_sent false, password available */
        CONSENT_OK, START_PW(PW_PK_B64),
        { "POST", "/hatch/auth/send_otp", 200,
          "{\"auth_state\":\"PWS\",\"flow\":\"login\",\"code_sent\":false,"
          "\"password_login_available\":true}" },
        { "POST", "/hatch/auth/confirm_password", 400,
          "{\"type\":\"encryptionUnavailable\"}" }
    };
    static const step S4[] = { /* password required, no state to continue */
        CONSENT_OK, START_PW(PW_PK_B64),
        { "POST", "/hatch/auth/send_otp", 400,
          "{\"type\":\"contactPointRequiresPasswordLogin\"}" }
    };
    static const step S5[] = { /* bad key length */
        CONSENT_OK, START_PW("AAAA"), SEND_NEEDS_PW
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a;
    int rc;

    a = mk(&m, S1, N(S1));
    ui_init(&u, NULL);
    u.codes[0] = u.codes[1] = u.codes[2] = "wrong";
    ui = mkui(&u);
    logbuf[0] = '\0';
    rc = muse_auth_login(a, &ui, &t);
    T("password: 3 wrong surfaces invalid password", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_INVALID_PASSWORD &&
          strcmp(muse_auth_problem_type(a), "invalidPassword") == 0 &&
          muse_auth_http_status(a) == 400 && m.pos == 6 && !t.access_token &&
          strstr(m.last_body[5], "\"auth_state\":\"s3\""));
    T("password: wrong-password log clean", log_clean());
    muse_auth_free(a);

    a = mk(&m, S2, N(S2));
    ui_init(&u, NULL);
    u.codes[0] = S_PW;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("password: no key -> encryption error, no prompt", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_ENCRYPTION && u.prompts == 1);
    muse_auth_free(a);

    a = mk(&m, S3, N(S3));
    ui_init(&u, NULL);
    u.codes[0] = S_PW;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("password: code_sent=false route, server encryption error",
      rc == MUSE_EAUTH && muse_auth_error(a) == MUSE_AUTHERR_ENCRYPTION &&
      m.pos == 4 && strstr(m.last_body[3], "\"auth_state\":\"PWS\""));
    muse_auth_free(a);

    a = mk(&m, S4, N(S4));
    ui_init(&u, NULL);
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("password: no auth_state keeps password-only error", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_PASSWORD_ONLY &&
          muse_auth_http_status(a) == 400 && u.prompts == 1);
    muse_auth_free(a);

    a = mk(&m, S5, N(S5));
    ui_init(&u, NULL);
    u.codes[0] = S_PW;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("password: malformed key rejected", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_ENCRYPTION && u.prompts == 1);
    muse_auth_free(a);

    with_clock = 0;
    a = mk(&m, S1, N(S1));
    with_clock = 1;
    ui_init(&u, NULL);
    u.codes[0] = S_PW;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("password: no clock -> unsupported", rc == MUSE_EUNSUPPORTED &&
          u.prompts == 1);
    muse_auth_free(a);

    a = mk(&m, S1, N(S1));
    ui_init(&u, NULL);
    ui = mkui(&u); /* no password: the prompt cancels */
    rc = muse_auth_login(a, &ui, &t);
    T("password: cancel", rc == MUSE_ECANCELLED && m.pos == 3);
    muse_auth_free(a);
}

static void test_login_failures(void)
{
    static const step S1[] = {
        CONSENT_OK, START_OK,
        { "POST", "/hatch/auth/send_otp", 200,
          "{\"auth_state\":\"x\",\"flow\":\"register\",\"code_sent\":true}" }
    };
    static const step S2[] = {
        CONSENT_OK, START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 400, "{\"type\":\"invalidCode\"}" },
        { "POST", "/hatch/auth/confirm_otp", 400, "{\"type\":\"invalidCode\"}" },
        { "POST", "/hatch/auth/confirm_otp", 400, "{\"type\":\"invalidCode\"}" }
    };
    static const step S3[] = {
        { "POST", "/hatch/consent", 500, "oops" },
        START_OK,
        { "POST", "/hatch/auth/send_otp", 429,
          "{\"type\":\"https://x/tooManyAttempts\",\"title\":\"slow down\"}" }
    };
    static const step S4[] = {
        CONSENT_OK, START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 200,
          "{\"requires_birthday\":true,\"completion_handle\":\"h\"}" }
    };
    static const step S5[] = {
        CONSENT_OK, START_OK, SEND_OK,
        { "POST", "/hatch/auth/confirm_otp", 503, "" }
    };
    mock m;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    muse_auth *a;
    int rc;

    a = mk(&m, S1, N(S1));
    ui_init(&u, NULL);
    u.codes[0] = S_CODE;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("fail: no account", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_NO_ACCOUNT && u.prompts == 1);
    muse_auth_free(a);

    a = mk(&m, S2, N(S2));
    ui_init(&u, NULL);
    u.codes[0] = u.codes[1] = u.codes[2] = "000000";
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("fail: 3 wrong codes", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_INVALID_CODE && m.pos == 6 &&
          u.notices >= 3);
    muse_auth_free(a);

    a = mk(&m, S3, N(S3));
    ui_init(&u, NULL);
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("fail: consent 5xx tolerated, then rate limit", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_TOO_MANY &&
          strcmp(muse_auth_problem_type(a), "tooManyAttempts") == 0 &&
          strcmp(muse_auth_problem_detail(a), "slow down") == 0 &&
          muse_auth_http_status(a) == 429 && m.last_cookie[2][0] == '\0');
    muse_auth_free(a);

    a = mk(&m, S4, N(S4));
    ui_init(&u, NULL);
    u.codes[0] = S_CODE;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("fail: unsupported step", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_UNSUPPORTED_STEP);
    muse_auth_free(a);

    a = mk(&m, S5, N(S5));
    ui_init(&u, NULL);
    u.codes[0] = S_CODE;
    ui = mkui(&u);
    rc = muse_auth_login(a, &ui, &t);
    T("fail: server error", rc == MUSE_EREMOTE);
    muse_auth_free(a);

    a = mk(&m, S2, N(S2));
    ui_init(&u, NULL);
    ui = mkui(&u); /* no codes: user cancels at the OTP prompt */
    rc = muse_auth_login(a, &ui, &t);
    T("fail: cancelled", rc == MUSE_ECANCELLED && m.pos == 3);
    muse_auth_free(a);
}

/* ---- refresh / logout / VMs ------------------------------------------------ */

static void test_refresh(void)
{
    static const step S[] = {
        { "POST", "/hatch/refresh_access_token", 200,
          "{\"access_token\":\"NEWACCESS\"}" },
        { "POST", "/hatch/refresh_access_token", 401,
          "{\"type\":\"session_invalid\"}" },
        { "POST", "/hatch/logout", 200, "" }
    };
    mock m;
    muse_tokens t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    logbuf[0] = '\0';
    rc = muse_auth_refresh(a, S_REFRESH, &t);
    T("refresh: ok, refresh token kept", rc == MUSE_OK &&
          strcmp(t.access_token, "NEWACCESS") == 0 &&
          strcmp(t.refresh_token, S_REFRESH) == 0 &&
          strcmp(m.last_body[0], "{\"refresh_token\":\"" S_REFRESH "\"}") == 0 &&
          m.last_auth[0][0] == '\0');
    muse_tokens_free(a, &t);
    rc = muse_auth_refresh(a, S_REFRESH, &t);
    T("refresh: rejected", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_REJECTED && !t.access_token);
    rc = muse_auth_logout(a, S_ABRA);
    T("logout: empty body ok", rc == MUSE_OK &&
          strcmp(m.last_auth[2], "Bearer " S_ABRA) == 0);
    T("refresh: log has no secrets", log_clean());
    muse_auth_free(a);
}

typedef struct {
    unsigned char b[64];
    size_t n;
    int calls;
} tts_sink;

static void tts_audio(void *user, const unsigned char *p, size_t n)
{
    tts_sink *t = (tts_sink *)user;
    t->calls++;
    if (t->n + n <= sizeof t->b) {
        memcpy(t->b + t->n, p, n);
        t->n += n;
    }
}

static void test_tts(void)
{
    /* "ID3" + "abc" in two deltas, CRLF framing, junk and comments
     * between, and a trailing delta after tts.done that must be ignored */
    static const step S[] = {
        { "POST", "/proton/hatch/voice/tts/stream", 200,
          ": comment\n\n"
          "event: message\ndata: {\"type\":\"tts.delta\",\"audio\":\"SUQz\"}\n\n"
          "data: not json\n\n"
          "data: {\"type\":\"tts.delta\",\"audio\":\"YWJj\"}\r\n\r\n"
          "data: {\"type\":\"tts.done\"}\n\n"
          "data: {\"type\":\"tts.delta\",\"audio\":\"eHh4\"}\n\n" },
        { "POST", "/proton/hatch/voice/tts/stream", 200,
          "data: {\"type\":\"tts.delta\",\"audio\":\"eHk=\"}\n\ndata: [DONE]" },
        { "POST", "/proton/hatch/voice/tts/stream", 200,
          "data: {\"type\":\"tts.done\"}\n\n" },
        { "POST", "/proton/hatch/voice/tts/stream", 401,
          "{\"type\":\"session_invalid\"}" },
        { "POST", "/proton/hatch/voice/tts/stream", 200,
          "data: {\"type\":\"tts.delta\",\"audio\":\"!!!!\"}\n\n" }
    };
    mock m;
    tts_sink t;
    muse_auth *a = mk(&m, S, N(S));
    int rc;

    logbuf[0] = '\0';
    memset(&t, 0, sizeof t);
    rc = muse_auth_tts(a, S_ABRA, NULL, "Hi \"x\"", tts_audio, &t);
    T("tts: decoded audio", rc == MUSE_OK && t.n == 6 &&
          memcmp(t.b, "ID3abc", 6) == 0 && t.calls == 2);
    T("tts: request", strcmp(m.last_auth[0], "Bearer " S_ABRA) == 0 &&
          strcmp(m.last_accept[0], "text/event-stream") == 0 &&
          strcmp(m.last_body[0], "{\"voice_id\":\"avocado_v2:MAI_01\","
                 "\"text\":\"Hi \\\"x\\\"\",\"audio_format\":\"mp3\"}") == 0);
    memset(&t, 0, sizeof t);
    rc = muse_auth_tts(a, S_ABRA, "v:9", "y", tts_audio, &t);
    T("tts: [DONE] terminator, last event unterminated",
          rc == MUSE_OK && t.n == 2 && memcmp(t.b, "xy", 2) == 0 &&
          strstr(m.last_body[1], "\"v:9\"") != NULL);
    rc = muse_auth_tts(a, S_ABRA, NULL, "y", tts_audio, &t);
    T("tts: no audio", rc == MUSE_EPROTO);
    rc = muse_auth_tts(a, S_ABRA, NULL, "y", tts_audio, &t);
    T("tts: rejected token", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_REJECTED &&
          muse_auth_http_status(a) == 401);
    rc = muse_auth_tts(a, S_ABRA, NULL, "y", tts_audio, &t);
    T("tts: bad base64", rc == MUSE_EPROTO);
    T("tts: args", muse_auth_tts(a, NULL, NULL, "y", NULL, NULL) == MUSE_EARG &&
          muse_auth_tts(a, S_ABRA, NULL, "", NULL, NULL) == MUSE_EARG &&
          muse_auth_tts(a, S_ABRA, "", "y", NULL, NULL) == MUSE_EARG);
    T("tts: all requests consumed", m.pos == N(S) && !m.mismatch);
    T("tts: log has no secrets", log_clean());
    muse_auth_free(a);
}

static void test_fetch_vms(void)
{
    static const step S[] = {
        { "GET", "/hatch/fetch_vms?notary_token=true", 200,
          "{\"vm_list\":[{\"vm_id\":\"v1\",\"vm_url\":\"https://x.muse.ai\"},"
          "{\"vm_id\":\"0123abcd-0000-4000-8000-00000000beef\",\"vm_name\":"
          "\"n2\",\"vm_ws_url\":\"wss://0123abcd-0000-4000-8000-00000000beef"
          ".metaaivm.com/ws\",\"vm_auth_token\":\"" S_GW "\",\"default\":true,"
          "\"vm_notary_tokens\":{\"/other\":\"no\",\"/v1/noise\":\"" S_NOTARY
          "\"},\"hatchling_vm_type\":\"standard\"}]}" },
        { "GET", "/hatch/fetch_vms", 401, "{}" },
        { "GET", "/hatch/fetch_vms", 200, "{\"vm_list\":[]}" }
    };
    mock m;
    muse_vm_list l;
    const muse_vm *v;
    muse_auth *a = mk(&m, S, N(S));
    char url[256], id[64];
    int rc;

    logbuf[0] = '\0';
    rc = muse_auth_fetch_vms(a, S_ABRA, &l);
    v = muse_vm_list_default(&l);
    T("vms: parsed, entry without token skipped", rc == MUSE_OK && l.n == 1 &&
          v && v->is_default && strcmp(v->auth_token, S_GW) == 0 &&
          v->notary_token && strcmp(v->notary_token, S_NOTARY) == 0 &&
          strcmp(v->vm_type, "standard") == 0 &&
          strcmp(m.last_auth[0], "Bearer " S_ABRA) == 0);
    rc = v ? muse_vm_gateway(v, url, sizeof url, id, sizeof id) : -1;
    T("vms: gateway via shared ingress", rc == MUSE_OK &&
          strcmp(url, "wss://hatch.metaaivm.com/v1/noise") == 0 &&
          strcmp(id, "0123abcd-0000-4000-8000-00000000beef") == 0);
    muse_vm_list_free(a, &l);
    rc = muse_auth_fetch_vms(a, S_ABRA, &l);
    T("vms: 401 rejected", rc == MUSE_EAUTH &&
          muse_auth_error(a) == MUSE_AUTHERR_REJECTED && l.n == 0);
    rc = muse_auth_fetch_vms(a, S_ABRA, &l);
    T("vms: empty", rc == MUSE_EAUTH && muse_auth_error(a) == MUSE_AUTHERR_NO_VM);
    T("vms: log has no secrets", log_clean());
    muse_auth_free(a);
}

static void test_gateway(void)
{
    static const struct {
        const char *url, *name, *id;
        int rc;
        const char *out, *vm;
    } C[] = {
        { "https://vm.muse.ai/ws", "nm", "id", 0, "wss://vm.muse.ai/v1/noise", "nm" },
        { "https://VM.Meta.AI./a/b/ws/?vm_id=q%2Dx", NULL, "id", 0,
          "wss://vm.meta.ai/a/b/v1/noise", "q-x" },
        { "wss://hatch.metaaivm.com:8443/", NULL, "id", 0,
          "wss://hatch.metaaivm.com:8443/v1/noise", "id" },
        { "https://0123456789abcdef0123456789abcdef.metaaivm.com", NULL, NULL, 0,
          "wss://hatch.metaaivm.com/v1/noise", "0123456789abcdef0123456789abcdef" },
        { "https://NOTAUUID.metaaivm.com/x", NULL, "id", 0,
          "wss://notauuid.metaaivm.com/x/v1/noise", "id" },
        { "https://evil.example.com/ws", "nm", "id", MUSE_EARG, "", "" },
        { "https://metaaivm.com.evil.com/", "nm", "id", MUSE_EARG, "", "" },
        { "http://vm.muse.ai/ws", "nm", "id", MUSE_EARG, "", "" },
        { "https://u@vm.muse.ai/ws", "nm", "id", MUSE_EARG, "", "" },
        { "https://vm.muse.ai/ws", NULL, NULL, MUSE_EARG, "", "" }
    };
    size_t i;
    int ok = 1;
    char url[128], id[64];
    for (i = 0; i < N(C); i++) {
        muse_vm v;
        int rc;
        memset(&v, 0, sizeof v);
        v.url = (char *)C[i].url;
        v.vm_name = (char *)C[i].name;
        v.vm_id = (char *)C[i].id;
        rc = muse_vm_gateway(&v, url, sizeof url, id, sizeof id);
        if (rc != C[i].rc || (rc == 0 && (strcmp(url, C[i].out) != 0 ||
                                          strcmp(id, C[i].vm) != 0))) {
            printf("  case %u: rc %d url %s id %s\n", (unsigned)i, rc,
                   rc == 0 ? url : "-", rc == 0 ? id : "-");
            ok = 0;
        }
    }
    T("gateway derivation", ok);
    {
        muse_vm v;
        memset(&v, 0, sizeof v);
        v.url = (char *)"https://vm.muse.ai/ws";
        v.vm_id = (char *)"id";
        T("gateway: small buffer", muse_vm_gateway(&v, url, 10, id, sizeof id) ==
                                       MUSE_ETOOBIG);
    }
}

/* ---- HTTP/1.1 over a fake STREAM transport -------------------------------- */

typedef struct fake_tx {
    const char *resp;
    size_t pos, piece;
    char sent[2048];
    size_t sent_len;
    char host[64];
    unsigned port;
    int tls, connects, closes;
} fake_tx;

static int f_connect(void *user, const char *host, unsigned port, int tls,
                     const char *url)
{
    fake_tx *f = (fake_tx *)user;
    (void)url;
    f->connects++;
    f->host[0] = '\0';
    strncat(f->host, host, sizeof f->host - 1);
    f->port = port;
    f->tls = tls;
    return 0;
}

static long f_send(void *user, const unsigned char *buf, size_t n)
{
    fake_tx *f = (fake_tx *)user;
    if (f->sent_len + n < sizeof f->sent) {
        memcpy(f->sent + f->sent_len, buf, n);
        f->sent_len += n;
        f->sent[f->sent_len] = '\0';
    }
    return (long)n;
}

static long f_recv(void *user, unsigned char *buf, size_t cap, long tmo)
{
    fake_tx *f = (fake_tx *)user;
    size_t left = strlen(f->resp) - f->pos, n = f->piece;
    (void)tmo;
    if (!left)
        return -1;
    if (n > left)
        n = left;
    if (n > cap)
        n = cap;
    memcpy(buf, f->resp + f->pos, n);
    f->pos += n;
    return (long)n;
}

static void f_close(void *user)
{
    ((fake_tx *)user)->closes++;
}

static int run_stream(fake_tx *f, const char *resp, size_t piece,
                      muse_http_response *rs, const char *url)
{
    muse_transport t;
    muse_platform p;
    muse_http_request rq;
    muse_header h[2];
    memset(f, 0, sizeof *f);
    f->resp = resp;
    f->piece = piece;
    memset(&t, 0, sizeof t);
    t.kind = MUSE_TRANSPORT_STREAM;
    t.user = f;
    t.connect = f_connect;
    t.send = f_send;
    t.recv = f_recv;
    t.close = f_close;
    memset(&p, 0, sizeof p);
    h[0].key = "Authorization";
    h[0].value = "Bearer x";
    h[1].key = "Content-Length"; /* reserved: replaced by the library */
    h[1].value = "999";
    rq.method = "POST";
    rq.url = url;
    rq.headers = h;
    rq.n_headers = 2;
    rq.body = "{}";
    rq.body_len = 2;
    rq.timeout_ms = 1000;
    mu_http_response_init(rs, NULL, 4096);
    return muse_http_stream_request(&t, &p, &rq, rs);
}

static void test_http_stream(void)
{
    fake_tx f;
    muse_http_response rs;
    int rc;

    rc = run_stream(&f, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n"
                        "Content-Length: 5\r\nX: y\r\n\r\nhelloEXTRA", 3, &rs,
                    "https://h.example:8443/p?q=1");
    T("http: content-length", rc == 0 && rs.status == 200 && rs.body.len == 5 &&
          memcmp(rs.body.p, "hello", 5) == 0);
    T("http: request line and headers",
      strncmp(f.sent, "POST /p?q=1 HTTP/1.1\r\nHost: h.example:8443\r\n", 44) == 0 &&
      strstr(f.sent, "Authorization: Bearer x\r\n") &&
      strstr(f.sent, "Content-Length: 2\r\n") && !strstr(f.sent, "999") &&
      strstr(f.sent, "Connection: close\r\n\r\n{}") &&
      strcmp(f.host, "h.example") == 0 && f.port == 8443 && f.tls == 1 &&
      f.closes == 1);
    mu_http_response_free(&rs);

    rc = run_stream(&f, "HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked"
                        "\r\n\r\n4;x=1\r\nabcd\r\n2\r\nef\r\n0\r\nT: 1\r\n\r\n",
                    1, &rs, "http://h");
    T("http: chunked", rc == 0 && rs.status == 401 && rs.body.len == 6 &&
          memcmp(rs.body.p, "abcdef", 6) == 0 && f.port == 80 && f.tls == 0 &&
          strncmp(f.sent, "POST / HTTP/1.1\r\nHost: h\r\n", 26) == 0);
    mu_http_response_free(&rs);

    rc = run_stream(&f, "HTTP/1.0 200 OK\r\n\r\nuntil close", 64, &rs,
                    "https://h/");
    T("http: close-delimited", rc == 0 && rs.body.len == 11);
    mu_http_response_free(&rs);

    rc = run_stream(&f, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", 64,
                    &rs, "https://h/");
    T("http: truncated body", rc == MUSE_EIO);
    mu_http_response_free(&rs);

    rc = run_stream(&f, "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n", 64,
                    &rs, "https://h/");
    T("http: body over limit", rc == MUSE_ETOOBIG);
    mu_http_response_free(&rs);

    rc = run_stream(&f, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "zz\r\n", 64, &rs, "https://h/");
    T("http: bad chunk", rc == MUSE_EPROTO);
    mu_http_response_free(&rs);

    rc = run_stream(&f, "garbage\r\n\r\n", 64, &rs, "https://h/");
    T("http: bad status line", rc == MUSE_EPROTO);
    mu_http_response_free(&rs);

    rc = run_stream(&f, "", 64, &rs, "ftp://h/");
    T("http: bad scheme", rc == MUSE_EARG && f.connects == 0);
    rc = run_stream(&f, "", 64, &rs, "https://a@h/");
    T("http: userinfo rejected", rc == MUSE_EARG);
    mu_http_response_free(&rs);

    T("header secrecy", muse_http_header_is_secret("AUTHORIZATION") &&
                         muse_http_header_is_secret("cookie") &&
                         !muse_http_header_is_secret("Accept"));
}

/* The full login over the built-in HTTP client. */
typedef struct seq_tx {
    const char *const *resps;
    size_t i, pos;
} seq_tx;

static int s_connect(void *user, const char *host, unsigned port, int tls,
                     const char *url)
{
    seq_tx *s = (seq_tx *)user;
    (void)host; (void)port; (void)tls; (void)url;
    s->pos = 0;
    return s->resps[s->i] ? 0 : -1;
}

static long s_send(void *user, const unsigned char *buf, size_t n)
{
    (void)user;
    (void)buf;
    return (long)n;
}

static long s_recv(void *user, unsigned char *buf, size_t cap, long tmo)
{
    seq_tx *s = (seq_tx *)user;
    const char *r = s->resps[s->i];
    size_t left = strlen(r) - s->pos;
    (void)tmo;
    if (!left)
        return -1;
    if (left > cap)
        left = cap;
    memcpy(buf, r + s->pos, left);
    s->pos += left;
    return (long)left;
}

static void s_close(void *user)
{
    ((seq_tx *)user)->i++;
}

static void test_login_over_stream(void)
{
    static const char *const R[] = {
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        "HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\n{\"access_token\":\"abc\"}",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "13\r\n{\"auth_state\":\"s1\"}\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 27\r\n\r\n"
        "{\"abra_access_token\":\"tok\"}",
        NULL
    };
    seq_tx s;
    muse_auth_config cfg;
    muse_auth *a = NULL;
    ui_state u;
    muse_auth_ui ui;
    muse_tokens t;
    int rc;

    memset(&s, 0, sizeof s);
    s.resps = R;
    muse_auth_config_init(&cfg);
    cfg.platform.random = p_random;
    cfg.transport.kind = MUSE_TRANSPORT_STREAM;
    cfg.transport.user = &s;
    cfg.transport.connect = s_connect;
    cfg.transport.send = s_send;
    cfg.transport.recv = s_recv;
    cfg.transport.close = s_close;
    cfg.device_id = "dev";
    rc = muse_auth_new(&cfg, &a);
    ui_init(&u, NULL);
    u.codes[0] = S_CODE;
    ui = mkui(&u);
    if (rc == MUSE_OK)
        rc = muse_auth_login(a, &ui, &t);
    T("login over stream transport", rc == MUSE_OK && s.i == 4 &&
          t.access_token && strcmp(t.access_token, "tok") == 0 &&
          !t.refresh_token);
    muse_tokens_free(a, &t);
    muse_auth_free(a);
}

static void test_args(void)
{
    muse_auth_config cfg;
    muse_auth *a = NULL;
    muse_auth_config_init(&cfg);
    T("new: needs random + io", muse_auth_new(&cfg, &a) == MUSE_EARG && !a);
    cfg.platform.random = p_random;
    T("new: needs io", muse_auth_new(&cfg, &a) == MUSE_EARG);
    cfg.http = mock_http;
    T("new: ok", muse_auth_new(&cfg, &a) == MUSE_OK && a);
    {
        ui_state u;
        muse_auth_ui ui;
        muse_tokens t;
        ui_init(&u, NULL);
        ui = mkui(&u);
        T("login: needs device id", muse_auth_login(a, &ui, &t) == MUSE_EARG);
    }
    muse_auth_free(a);
    T("error names", strcmp(muse_auth_error_name(MUSE_AUTHERR_NO_VM),
                            "no VM: set it up in the official app") == 0);
}

int main(void)
{
    test_args();
    test_login_direct();
    test_login_retry_and_frl();
    test_login_two_factor();
    test_login_two_factor_totp();
    test_login_only_security_key();
    test_login_select_account();
    test_login_checkpoint();
    test_login_failures();
    test_login_password();
    test_login_password_retry_2fa();
    test_login_password_failures();
    test_refresh();
    test_tts();
    test_fetch_vms();
    test_gateway();
    test_http_stream();
    test_login_over_stream();
    if (failures) {
        printf("%d FAILED\n", failures);
        return 1;
    }
    printf("all auth tests passed\n");
    return 0;
}
