/* Native Meta login (one-time code or password), token refresh and VM
 * lookup. C89. See include/muse/muse_auth.h and docs/AUTH.md. */
#include <string.h>
#include "muse/muse_auth.h"
#include "muse/muse_json.h"
#include "muse/muse_voice.h"
#include "mu_crypto.h"
#include "mu_http.h"
#include "mu_int.h"

#define DEFAULT_API    "https://hatch-api.meta.ai"
#define DEFAULT_PROTON "https://api.meta.ai/proton/login"
#define DEFAULT_TTS    "https://api.meta.ai/proton/hatch/voice/tts/stream"
#define DEFAULT_UA     "muse-client/" MUSE_VERSION_STRING
#define API_VERSION    "1.0.0"
#define DEFAULT_MAX    (1024UL * 1024UL)

#define TMO_START  15000L
#define TMO_AUTH   30000L
#define TMO_PROTON 60000L
#define TMO_TTS    60000L
#define TTS_MAX    (16UL * 1024UL * 1024UL) /* SSE text (base64 MP3) */

#define CODE_ATTEMPTS 3
#define MAX_STEPS     8
#define INPUT_CAP     512

/* Envelope bits (HatchAuthEndpoint.Envelope). */
#define ENV_WATERFALL 1
#define ENV_DEVICE    2

struct muse_auth {
    muse_auth_config cfg;
    mu_alloc al;
    char *api, *proton, *tts, *ua, *device;

    int err, status;
    char ptype[96], pdetail[512], checkpoint[2048];

    /* one login attempt; wiped at the end */
    char waterfall[40];
    char *flow_token, *datr;
    int have_pw_key;
    unsigned pw_key_id;
    mu_u8 pw_key[32];
};

/* ---- helpers ------------------------------------------------------------- */

static void app(char *tmp, size_t cap, size_t *n, const char *s)
{
    size_t k = strlen(s);
    if (k > cap - 1 - *n)
        k = cap - 1 - *n;
    memcpy(tmp + *n, s, k);
    *n += k;
}

static void alog(muse_auth *a, int level, const char *msg, const char *arg,
                 long num)
{
    char tmp[200];
    size_t n = 0;
    if (!a->cfg.platform.log)
        return;
    app(tmp, sizeof tmp, &n, msg);
    if (arg) {
        app(tmp, sizeof tmp, &n, " ");
        app(tmp, sizeof tmp, &n, arg);
    }
    if (num >= 0) {
        char d[24];
        size_t i = 0;
        unsigned long u = (unsigned long)num;
        do {
            d[i++] = (char)('0' + (int)(u % 10));
            u /= 10;
        } while (u);
        app(tmp, sizeof tmp, &n, " ");
        while (i && n < sizeof tmp - 1)
            tmp[n++] = d[--i];
    }
    tmp[n] = '\0';
    a->cfg.platform.log(a->cfg.platform.user, level, tmp);
}

static void sfree(muse_auth *a, char **p)
{
    if (*p) {
        mu_wipe(*p, strlen(*p));
        mu_free(&a->al, *p);
        *p = NULL;
    }
}

static void set_str(char *dst, size_t cap, const char *s, size_t n)
{
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, s, n);
    dst[n] = '\0';
}

static void clear_err(muse_auth *a)
{
    a->err = MUSE_AUTHERR_NONE;
    a->status = 0;
    a->ptype[0] = a->pdetail[0] = a->checkpoint[0] = '\0';
}

static int fail(muse_auth *a, int cat)
{
    a->err = cat;
    return MUSE_EAUTH;
}

/* Copy a JSON string (or the raw text of a number) at key. NULL if absent,
 * null, empty or out of memory. */
static char *dup_val(muse_auth *a, const muse_json_val *root, const char *key)
{
    muse_json_val v;
    char *s;
    long n;
    if (muse_json_get_in(root, key, &v) != 0)
        return NULL;
    if (v.type == MUSE_JSON_NUMBER)
        return mu_strndup(&a->al, v.p, v.n);
    if (v.type != MUSE_JSON_STRING)
        return NULL;
    n = muse_json_str(&v, NULL, 0);
    if (n <= 0)
        return NULL;
    s = (char *)mu_malloc(&a->al, (size_t)n + 1);
    if (s)
        muse_json_str(&v, s, (size_t)n + 1);
    return s;
}

/* Copy the raw JSON text of a value (to echo opaque state back). */
static char *dup_raw(muse_auth *a, const muse_json_val *root, const char *key)
{
    muse_json_val v;
    if (muse_json_get_in(root, key, &v) != 0 || v.type == MUSE_JSON_NULL)
        return NULL;
    return mu_strndup(&a->al, v.p, v.n);
}

static int get_bool(const muse_json_val *root, const char *key, int dflt)
{
    muse_json_val v;
    if (muse_json_get_in(root, key, &v) != 0)
        return dflt;
    if (v.type == MUSE_JSON_TRUE)
        return 1;
    if (v.type == MUSE_JSON_FALSE)
        return 0;
    return dflt;
}

static int str_is(const muse_json_val *root, const char *key, const char *s)
{
    char tmp[64];
    muse_json_val v;
    long n;
    if (muse_json_get_in(root, key, &v) != 0 || v.type != MUSE_JSON_STRING)
        return 0;
    n = muse_json_str(&v, tmp, sizeof tmp);
    return n >= 0 && (size_t)n < sizeof tmp && strcmp(tmp, s) == 0;
}

static int has_val(const muse_json_val *root, const char *key)
{
    muse_json_val v;
    return muse_json_get_in(root, key, &v) == 0 && v.type != MUSE_JSON_NULL;
}

/* ---- JSON bodies ----------------------------------------------------------- */

static void jkey(mu_buf *b, const char *k)
{
    if (b->len > 1)
        mu_buf_putc(b, ',');
    mu_buf_putc(b, '"');
    mu_buf_puts(b, k);
    mu_buf_puts(b, "\":");
}

static void jstr(mu_buf *b, const char *k, const char *v)
{
    size_t n = strlen(v), need = muse_json_escape(v, n, NULL, 0);
    jkey(b, k);
    if (mu_buf_reserve(b, need + 1) != 0)
        return;
    muse_json_escape(v, n, (char *)b->p + b->len, need + 1);
    b->len += need;
}

static void jraw(mu_buf *b, const char *k, const char *raw)
{
    jkey(b, k);
    mu_buf_puts(b, raw);
}

static void envelope(muse_auth *a, mu_buf *b, int bits)
{
    if (bits & ENV_WATERFALL)
        jstr(b, "waterfall_id", a->waterfall);
    if ((bits & ENV_DEVICE) && a->device)
        jstr(b, "device_id", a->device);
    /* caa_reg_entry_point (bit 4) is an analytics tag; omitted */
}

/* ---- transport --------------------------------------------------------------- */

static void log_call(muse_auth *a, const char *method, const char *url, int st)
{
    char path[96];
    const char *p = strstr(url, "://");
    size_t n;
    p = p ? strchr(p + 3, '/') : NULL;
    if (!p)
        p = "/";
    n = strcspn(p, "?#");
    set_str(path, sizeof path, p, n);
    (void)method;
    alog(a, MUSE_LOG_INFO, "auth:", path, st);
}

/* Per-call overrides for do_http_ex(). */
typedef struct {
    const char *accept;  /* NULL: application/json */
    const char *xkey, *xval; /* one extra header, optional */
    size_t max_body;     /* 0: configured limit */
} http_ex;

static int do_http_ex(muse_auth *a, const char *method, const char *url,
                      const char *bearer, int api_headers, int cookies,
                      const mu_buf *body, long timeout,
                      muse_http_response *rs, const http_ex *ex);

static int do_http(muse_auth *a, const char *method, const char *url,
                   const char *bearer, int api_headers, int cookies,
                   const mu_buf *body, long timeout, muse_http_response *rs)
{
    return do_http_ex(a, method, url, bearer, api_headers, cookies, body,
                      timeout, rs, NULL);
}

static int do_http_ex(muse_auth *a, const char *method, const char *url,
                      const char *bearer, int api_headers, int cookies,
                      const mu_buf *body, long timeout,
                      muse_http_response *rs, const http_ex *ex)
{
    muse_header h[9];
    muse_http_request rq;
    mu_buf auth, cookie;
    size_t n = 0;
    int rc;

    mu_buf_init(&auth, &a->al);
    mu_buf_init(&cookie, &a->al);
    if (body) {
        h[n].key = "Content-Type";
        h[n++].value = "application/json";
    }
    h[n].key = "Accept";
    h[n++].value = ex && ex->accept ? ex->accept : "application/json";
    if (ex && ex->xkey) {
        h[n].key = ex->xkey;
        h[n++].value = ex->xval;
    }
    if (api_headers) {
        h[n].key = "X-API-Version";
        h[n++].value = API_VERSION;
    }
    h[n].key = "User-Agent";
    h[n++].value = a->ua;
    if (bearer) {
        mu_buf_puts(&auth, "Bearer ");
        mu_buf_puts(&auth, bearer);
        mu_buf_putc(&auth, 0);
        if (auth.err) {
            rc = MUSE_ENOMEM;
            goto out;
        }
        h[n].key = "Authorization";
        h[n++].value = (const char *)auth.p;
    }
    if (cookies && a->datr) {
        mu_buf_puts(&cookie, "datr=");
        mu_buf_puts(&cookie, a->datr);
        mu_buf_putc(&cookie, 0);
        if (cookie.err) {
            rc = MUSE_ENOMEM;
            goto out;
        }
        h[n].key = "Cookie";
        h[n++].value = (const char *)cookie.p;
    }
    rq.method = method;
    rq.url = url;
    rq.headers = h;
    rq.n_headers = n;
    rq.body = body ? (const char *)body->p : NULL;
    rq.body_len = body ? body->len : 0;
    rq.timeout_ms = timeout;

    mu_http_response_free(rs);
    mu_http_response_init(rs, &a->al, ex && ex->max_body ? ex->max_body
                                                         : a->cfg.max_body);
    if (a->cfg.http)
        rc = a->cfg.http(a->cfg.http_user, &rq, rs) == 0 ? MUSE_OK : MUSE_EIO;
    else
        rc = muse_http_stream_request(&a->cfg.transport, &a->cfg.platform, &rq,
                                      rs);
    if (rc == MUSE_OK && (rs->status < 100 || rs->status > 599))
        rc = MUSE_EPROTO;
    if (rc == MUSE_OK) {
        mu_buf_putc(&rs->body, 0); /* NUL-terminate for convenience */
        if (rs->body.err)
            rc = MUSE_ENOMEM;
        else
            rs->body.len--;
    }
    log_call(a, method, url, rc == MUSE_OK ? rs->status : -1);
out:
    mu_buf_wipe_free(&auth);
    mu_buf_wipe_free(&cookie);
    return rc;
}

/* ---- problems ----------------------------------------------------------------- */

static const struct {
    const char *type;
    int cat;
} PROBLEMS[] = {
    { "invalidCode", MUSE_AUTHERR_INVALID_CODE },
    { "tooManyAttempts", MUSE_AUTHERR_TOO_MANY },
    { "session_invalid", MUSE_AUTHERR_SESSION_EXPIRED },
    { "authFlowExpired", MUSE_AUTHERR_SESSION_EXPIRED },
    { "csrfFailed", MUSE_AUTHERR_SESSION_EXPIRED },
    { "invalidTwoFactorState", MUSE_AUTHERR_SESSION_EXPIRED },
    { "invalidSelection", MUSE_AUTHERR_SESSION_EXPIRED },
    { "checkpointRequired", MUSE_AUTHERR_CHECKPOINT },
    { "twoFactorMethodUnsupported", MUSE_AUTHERR_TWO_FACTOR },
    { "additionalVerificationRequired", MUSE_AUTHERR_TWO_FACTOR },
    { "securityKeyUnavailable", MUSE_AUTHERR_TWO_FACTOR },
    { "otpSendFailed", MUSE_AUTHERR_SEND_FAILED },
    { "loginCodeSendFailed", MUSE_AUTHERR_SEND_FAILED },
    { "twoFactorSendFailed", MUSE_AUTHERR_SEND_FAILED },
    { "methodDoesNotSupportSend", MUSE_AUTHERR_SEND_FAILED },
    { "contactPointRequiresPasswordLogin", MUSE_AUTHERR_PASSWORD_ONLY },
    { "invalidPassword", MUSE_AUTHERR_INVALID_PASSWORD },
    { "passwordRequired", MUSE_AUTHERR_INVALID_PASSWORD },
    { "encryptionUnavailable", MUSE_AUTHERR_ENCRYPTION },
    { "regionNotSupported", MUSE_AUTHERR_REGION },
    { "invalidRequest", MUSE_AUTHERR_INVALID_REQUEST },
    { "missingContactPoint", MUSE_AUTHERR_INVALID_REQUEST },
    { "registrationDisabled", MUSE_AUTHERR_NO_ACCOUNT },
    { "accountSelectionRequired", MUSE_AUTHERR_UNSUPPORTED_STEP },
    { "tosContentVersionMismatch", MUSE_AUTHERR_UNSUPPORTED_STEP },
    { "pendingConfirmation", MUSE_AUTHERR_OTHER },
    { NULL, 0 }
};

static int problem_category(const char *type)
{
    size_t i;
    for (i = 0; PROBLEMS[i].type; i++)
        if (strcmp(PROBLEMS[i].type, type) == 0)
            return PROBLEMS[i].cat;
    return MUSE_AUTHERR_OTHER;
}

/* Record a non-2xx response. Returns the MUSE_E* code for it. */
static int problem(muse_auth *a, const muse_http_response *rs, int reject_401)
{
    muse_json_val root, v;
    const char *body = (const char *)rs->body.p;
    a->status = rs->status;
    a->ptype[0] = a->pdetail[0] = '\0';
    if (body && muse_json_parse(body, rs->body.len, &root) == 0 &&
        root.type == MUSE_JSON_OBJECT) {
        if (muse_json_get_in(&root, "type", &v) == 0 &&
            v.type == MUSE_JSON_STRING) {
            char t[96];
            const char *s;
            muse_json_str(&v, t, sizeof t);
            /* allow URI-style types: take the last segment */
            s = strrchr(t, '/');
            s = s ? s + 1 : t;
            set_str(a->ptype, sizeof a->ptype, s, strlen(s));
        }
        if ((muse_json_get_in(&root, "detail", &v) == 0 ||
             muse_json_get_in(&root, "title", &v) == 0) &&
            v.type == MUSE_JSON_STRING)
            muse_json_str(&v, a->pdetail, sizeof a->pdetail);
        if (muse_json_get_in(&root, "checkpoint_url", &v) == 0 &&
            v.type == MUSE_JSON_STRING)
            muse_json_str(&v, a->checkpoint, sizeof a->checkpoint);
    }
    alog(a, MUSE_LOG_WARN, "auth: problem", a->ptype[0] ? a->ptype : "(none)",
         rs->status);
    if (rs->status >= 500)
        return MUSE_EREMOTE;
    if (reject_401 && (rs->status == 401 || rs->status == 403))
        return fail(a, MUSE_AUTHERR_REJECTED);
    if (a->ptype[0])
        return fail(a, problem_category(a->ptype));
    if (rs->status == 429)
        return fail(a, MUSE_AUTHERR_TOO_MANY);
    if (rs->status == 401 || rs->status == 403)
        return fail(a, MUSE_AUTHERR_SESSION_EXPIRED);
    return fail(a, MUSE_AUTHERR_OTHER);
}

static int parse_ok(muse_auth *a, const muse_http_response *rs,
                    muse_json_val *root)
{
    if (muse_json_parse((const char *)rs->body.p, rs->body.len, root) != 0 ||
        root->type != MUSE_JSON_OBJECT) {
        alog(a, MUSE_LOG_WARN, "auth: unexpected response body", NULL, -1);
        return MUSE_EPROTO;
    }
    return MUSE_OK;
}

/* POST {api}{path} with a JSON body. 2xx -> root parsed. */
static int api_post(muse_auth *a, const char *path, mu_buf *body,
                    const char *bearer, long timeout, muse_http_response *rs,
                    muse_json_val *root)
{
    mu_buf url;
    int rc;
    mu_buf_putc(body, '}');
    mu_buf_init(&url, &a->al);
    mu_buf_puts(&url, a->api);
    mu_buf_puts(&url, path);
    mu_buf_putc(&url, 0);
    if (url.err || body->err) {
        mu_buf_free(&url);
        return MUSE_ENOMEM;
    }
    rc = do_http(a, "POST", (const char *)url.p, bearer, 1, 1, body, timeout,
                 rs);
    mu_buf_free(&url);
    if (rc != MUSE_OK)
        return rc;
    if (rs->status < 200 || rs->status >= 300)
        return problem(a, rs, 0);
    return parse_ok(a, rs, root);
}

static void body_start(mu_buf *b, muse_auth *a)
{
    mu_buf_init(b, &a->al);
    mu_buf_putc(b, '{');
}

/* ---- public: setup ------------------------------------------------------- */

void muse_auth_config_init(muse_auth_config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
}

int muse_auth_new(const muse_auth_config *cfg, muse_auth **out)
{
    mu_alloc al;
    muse_auth *a;

    if (!out)
        return MUSE_EARG;
    *out = NULL;
    if (!cfg || !cfg->platform.random ||
        (!cfg->http && (cfg->transport.kind != MUSE_TRANSPORT_STREAM ||
                        !cfg->transport.connect || !cfg->transport.send ||
                        !cfg->transport.recv)))
        return MUSE_EARG;
    al.user = cfg->platform.user;
    al.alloc = cfg->platform.alloc && cfg->platform.free ? cfg->platform.alloc
                                                          : NULL;
    al.free = cfg->platform.alloc && cfg->platform.free ? cfg->platform.free
                                                         : NULL;
    a = (muse_auth *)mu_malloc(&al, sizeof *a);
    if (!a)
        return MUSE_ENOMEM;
    memset(a, 0, sizeof *a);
    a->cfg = *cfg;
    a->al = al;
    if (!a->cfg.max_body)
        a->cfg.max_body = DEFAULT_MAX;
    a->api = mu_strdup(&al, cfg->api_base ? cfg->api_base : DEFAULT_API);
    a->proton = mu_strdup(&al, cfg->proton_url ? cfg->proton_url
                                               : DEFAULT_PROTON);
    a->tts = mu_strdup(&al, cfg->tts_url ? cfg->tts_url : DEFAULT_TTS);
    a->ua = mu_strdup(&al, cfg->user_agent ? cfg->user_agent : DEFAULT_UA);
    a->device = cfg->device_id ? mu_strdup(&al, cfg->device_id) : NULL;
    a->cfg.api_base = a->cfg.proton_url = a->cfg.user_agent = NULL;
    a->cfg.tts_url = NULL;
    a->cfg.device_id = NULL;
    if (!a->api || !a->proton || !a->tts || !a->ua ||
        (cfg->device_id && !a->device)) {
        muse_auth_free(a);
        return MUSE_ENOMEM;
    }
    /* strip a trailing slash so paths can be appended */
    if (a->api[0] && a->api[strlen(a->api) - 1] == '/')
        a->api[strlen(a->api) - 1] = '\0';
    *out = a;
    return MUSE_OK;
}

static void end_attempt(muse_auth *a)
{
    sfree(a, &a->flow_token);
    sfree(a, &a->datr);
    mu_wipe(a->waterfall, sizeof a->waterfall);
    mu_wipe(a->pw_key, sizeof a->pw_key);
    a->have_pw_key = 0;
    a->pw_key_id = 0;
}

void muse_auth_free(muse_auth *a)
{
    mu_alloc al;
    if (!a)
        return;
    end_attempt(a);
    sfree(a, &a->api);
    sfree(a, &a->proton);
    sfree(a, &a->tts);
    sfree(a, &a->ua);
    sfree(a, &a->device);
    al = a->al;
    mu_wipe(a, sizeof *a);
    mu_free(&al, a);
}

void muse_tokens_free(muse_auth *a, muse_tokens *t)
{
    if (!a || !t)
        return;
    sfree(a, &t->access_token);
    sfree(a, &t->user_id);
    sfree(a, &t->refresh_token);
}

int muse_auth_error(const muse_auth *a) { return a ? a->err : 0; }
const char *muse_auth_problem_type(const muse_auth *a)
{
    return a ? a->ptype : "";
}
const char *muse_auth_problem_detail(const muse_auth *a)
{
    return a ? a->pdetail : "";
}
int muse_auth_http_status(const muse_auth *a) { return a ? a->status : 0; }
const char *muse_auth_checkpoint_url(const muse_auth *a)
{
    return a ? a->checkpoint : "";
}

const char *muse_auth_error_name(int c)
{
    switch (c) {
    case MUSE_AUTHERR_NONE:             return "none";
    case MUSE_AUTHERR_INVALID_CODE:     return "invalid code";
    case MUSE_AUTHERR_TOO_MANY:         return "too many attempts, wait and retry";
    case MUSE_AUTHERR_SESSION_EXPIRED:  return "login session expired, start again";
    case MUSE_AUTHERR_CHECKPOINT:       return "security checkpoint: open the URL in a browser, then log in again";
    case MUSE_AUTHERR_TWO_FACTOR:       return "no supported two-factor method";
    case MUSE_AUTHERR_SEND_FAILED:      return "could not send the code";
    case MUSE_AUTHERR_PASSWORD_ONLY:    return "this account needs a password, but the server offered no password step";
    case MUSE_AUTHERR_INVALID_PASSWORD: return "wrong password";
    case MUSE_AUTHERR_ENCRYPTION:       return "password encryption unavailable, start again";
    case MUSE_AUTHERR_REGION:           return "not available in this region";
    case MUSE_AUTHERR_NO_ACCOUNT:       return "no Muse account: sign up in the official app";
    case MUSE_AUTHERR_UNSUPPORTED_STEP: return "login needs a step only the official app supports";
    case MUSE_AUTHERR_REJECTED:         return "token rejected, log in again";
    case MUSE_AUTHERR_INVALID_REQUEST:  return "request rejected as invalid";
    case MUSE_AUTHERR_NO_VM:            return "no VM: set it up in the official app";
    default:                            return "login failed";
    }
}

/* ---- login steps ------------------------------------------------------------ */

static void notice(const muse_auth_ui *ui, int kind, const char *text)
{
    if (ui->notice)
        ui->notice(ui->user, kind, text);
}

/* Ask for input; trims surrounding white space. strip_sep also removes
 * inner spaces and dashes (codes are often typed as "123 456"). */
static int ask(const muse_auth_ui *ui, int kind, const char *hint, char *buf,
               size_t cap, int strip_sep)
{
    size_t i, j = 0, n;
    memset(buf, 0, cap);
    if (ui->prompt(ui->user, kind, hint, buf, cap) != 0)
        return MUSE_ECANCELLED;
    buf[cap - 1] = '\0';
    n = strlen(buf);
    for (i = 0; i < n; i++) {
        char ch = buf[i];
        if (ch == '\r' || ch == '\n')
            break;
        if (strip_sep && (ch == ' ' || ch == '\t' || ch == '-'))
            continue;
        buf[j++] = ch;
    }
    while (j && (buf[j - 1] == ' ' || buf[j - 1] == '\t'))
        j--;
    for (i = 0; i < j && (buf[i] == ' ' || buf[i] == '\t'); i++)
        ;
    memmove(buf, buf + i, j - i);
    memset(buf + (j - i), 0, cap - (j - i));
    return buf[0] ? MUSE_OK : MUSE_ECANCELLED;
}

static int choose(const muse_auth_ui *ui, int kind, const char *const *items,
                  size_t n)
{
    int r;
    if (!ui->choose || n == 1)
        return 0;
    r = ui->choose(ui->user, kind, items, n);
    if (r < 0)
        return MUSE_ECANCELLED;
    return (size_t)r < n ? r : MUSE_ECANCELLED;
}

static int step_consent(muse_auth *a, const muse_auth_ui *ui,
                        muse_http_response *rs)
{
    static const char *const ITEMS[] = { "Only allow essential cookies",
                                         "Allow all cookies" };
    muse_json_val root;
    mu_buf b;
    int rc, all;

    body_start(&b, a);
    rc = api_post(a, "/hatch/consent", &b, NULL, TMO_AUTH, rs, &root);
    mu_buf_free(&b);
    if (rc != MUSE_OK) {
        /* the app continues without datr when this fails */
        clear_err(a);
        alog(a, MUSE_LOG_INFO, "auth: cookie consent status unavailable", NULL,
             -1);
        return rc == MUSE_ENOMEM ? rc : MUSE_OK;
    }
    a->datr = dup_val(a, &root, "datr");
    if (!get_bool(&root, "needs_cookie_consent", 0))
        return MUSE_OK;
    all = ui->choose ? choose(ui, MUSE_CHOICE_COOKIES, ITEMS, 2) : 0;
    if (all < 0)
        return all;
    body_start(&b, a);
    jraw(&b, "accept_only_essential", all ? "false" : "true");
    jraw(&b, "consent_to_everything", all ? "true" : "false");
    rc = api_post(a, "/hatch/consent_record", &b, NULL, TMO_AUTH, rs, &root);
    mu_buf_free(&b);
    return rc;
}

/* password_encryption {key_id, public_key} from the start response
 * (AuthPasswordEncryptionKey). The key is 64 hex digits or base64 of 32
 * bytes; key_id must fit in a byte. Anything else leaves no key, and a
 * later password step fails with MUSE_AUTHERR_ENCRYPTION. */
static void read_pw_key(muse_auth *a, const muse_json_val *root)
{
    muse_json_val pe, v;
    unsigned long id;
    char tmp[128];
    long n;
    size_t s, e;

    a->have_pw_key = 0;
    if (muse_json_get_in(root, "password_encryption", &pe) != 0 ||
        pe.type != MUSE_JSON_OBJECT)
        return;
    if (muse_json_get_in(&pe, "key_id", &v) != 0 ||
        muse_json_ulong(&v, &id) != 0 || id > 255)
        return;
    if (muse_json_get_in(&pe, "public_key", &v) != 0 ||
        v.type != MUSE_JSON_STRING)
        return;
    n = muse_json_str(&v, tmp, sizeof tmp);
    if (n <= 0 || (size_t)n >= sizeof tmp)
        return;
    for (s = 0; s < (size_t)n && (tmp[s] == ' ' || tmp[s] == '\t' ||
                                  tmp[s] == '\r' || tmp[s] == '\n'); s++)
        ;
    for (e = (size_t)n; e > s && (tmp[e - 1] == ' ' || tmp[e - 1] == '\t' ||
                                  tmp[e - 1] == '\r' || tmp[e - 1] == '\n'); e--)
        ;
    if (e - s == 64)
        n = mu_hex_decode(tmp + s, 64, a->pw_key, sizeof a->pw_key);
    else
        n = mu_base64_decode(tmp + s, e - s, a->pw_key, sizeof a->pw_key);
    if (n != 32) {
        mu_wipe(a->pw_key, sizeof a->pw_key);
        alog(a, MUSE_LOG_WARN, "auth: unusable password encryption key", NULL,
             -1);
        return;
    }
    a->pw_key_id = (unsigned)id;
    a->have_pw_key = 1;
}

static int step_start(muse_auth *a, muse_http_response *rs)
{
    muse_json_val root;
    mu_buf b;
    int rc;

    body_start(&b, a);
    envelope(a, &b, ENV_WATERFALL | ENV_DEVICE);
    rc = api_post(a, "/hatch/auth/start", &b, NULL, TMO_START, rs, &root);
    mu_buf_free(&b);
    if (rc != MUSE_OK)
        return rc;
    a->flow_token = dup_val(a, &root, "access_token");
    if (!a->flow_token) {
        alog(a, MUSE_LOG_WARN, "auth: start returned no token", NULL, -1);
        return MUSE_EPROTO;
    }
    read_pw_key(a, &root);
    return MUSE_OK;
}

static void adopt_state(muse_auth *a, const muse_http_response *rs,
                        const char *key, char **state);

/* step_send_otp result: continue with confirm_password instead. */
#define ROUTE_PASSWORD 1

/* send_otp; *auth_state receives the raw JSON value to echo back. Returns
 * MUSE_OK (code sent), ROUTE_PASSWORD or an error. */
static int step_send_otp(muse_auth *a, const char *contact,
                         const char *prev_state, muse_http_response *rs,
                         char **auth_state)
{
    muse_json_val root;
    mu_buf b;
    int rc;

    body_start(&b, a);
    jstr(&b, "contact_point", contact);
    if (prev_state)
        jraw(&b, "auth_state", prev_state);
    jraw(&b, "signs_up_on_web", "false");
    jraw(&b, "supported_landing_presentations", "[\"standard\"]");
    jraw(&b, "supports_ntp_upsell_account_choice", "false");
    jraw(&b, "supports_xapp_two_factor_ntp_upsell", "false");
    envelope(a, &b, ENV_WATERFALL | ENV_DEVICE);
    rc = api_post(a, "/hatch/auth/send_otp", &b, a->flow_token, TMO_AUTH, rs,
                  &root);
    mu_buf_wipe_free(&b);
    if (rc == MUSE_EAUTH && a->err == MUSE_AUTHERR_PASSWORD_ONLY) {
        /* AuthError.passwordLoginContinuation: the problem carries the
         * auth_state to continue with at confirm_password */
        adopt_state(a, rs, "auth_state", auth_state);
        adopt_state(a, rs, "authState", auth_state);
        if (!*auth_state) {
            alog(a, MUSE_LOG_WARN,
                 "auth: password required but no auth_state to continue", NULL,
                 -1);
            return rc;
        }
        clear_err(a);
        return ROUTE_PASSWORD;
    }
    if (rc != MUSE_OK)
        return rc;
    if (get_bool(&root, "signs_up_on_web", 0) || str_is(&root, "flow", "register")) {
        alog(a, MUSE_LOG_WARN, "auth: no account for this contact point", NULL,
             -1);
        return fail(a, MUSE_AUTHERR_NO_ACCOUNT);
    }
    if (!get_bool(&root, "code_sent", 1)) {
        if (get_bool(&root, "password_login_available", 0)) {
            *auth_state = dup_raw(a, &root, "auth_state");
            if (*auth_state)
                return ROUTE_PASSWORD;
            return fail(a, MUSE_AUTHERR_PASSWORD_ONLY);
        }
        return fail(a, MUSE_AUTHERR_SEND_FAILED);
    }
    *auth_state = dup_raw(a, &root, "auth_state");
    if (!*auth_state) {
        alog(a, MUSE_LOG_WARN, "auth: send_otp returned no auth_state", NULL,
             -1);
        return MUSE_EPROTO;
    }
    return MUSE_OK;
}

/* After a failed code: adopt a new auth_state from the problem body. */
static void adopt_state(muse_auth *a, const muse_http_response *rs,
                        const char *key, char **state)
{
    muse_json_val root;
    char *s;
    if (muse_json_parse((const char *)rs->body.p, rs->body.len, &root) != 0)
        return;
    s = dup_raw(a, &root, key);
    if (s) {
        sfree(a, state);
        *state = s;
    }
}

static int step_confirm_otp(muse_auth *a, const muse_auth_ui *ui,
                            char **auth_state, muse_http_response *rs)
{
    char code[INPUT_CAP];
    int tries, rc = MUSE_EAUTH;

    for (tries = 0; tries < CODE_ATTEMPTS; tries++) {
        muse_json_val root;
        mu_buf b;
        rc = ask(ui, MUSE_PROMPT_OTP, NULL, code, sizeof code, 1);
        if (rc != MUSE_OK)
            break;
        body_start(&b, a);
        jraw(&b, "auth_state", *auth_state);
        jstr(&b, "otp_code", code);
        mu_wipe(code, sizeof code);
        jraw(&b, "supports_account_selection", "true");
        jraw(&b, "supports_muse_link_transparency", "false");
        jraw(&b, "supports_reactivation", "false");
        jraw(&b, "supports_inactive_account_labels", "false");
        jraw(&b, "supported_disclosure_presentations", "[]");
        jraw(&b, "supported_ntp_upsell_disclosure_presentations", "[]");
        envelope(a, &b, ENV_WATERFALL | ENV_DEVICE);
        rc = api_post(a, "/hatch/auth/confirm_otp", &b, a->flow_token,
                      TMO_AUTH, rs, &root);
        mu_buf_wipe_free(&b);
        if (rc != MUSE_EAUTH || a->err != MUSE_AUTHERR_INVALID_CODE)
            break;
        adopt_state(a, rs, "auth_state", auth_state);
        if (tries + 1 < CODE_ATTEMPTS)
            notice(ui, MUSE_NOTICE_INFO, "That code didn't work. Try again.");
    }
    mu_wipe(code, sizeof code);
    return rc;
}

/* ---- password ------------------------------------------------------------ */

#define PWD_VERSION      "5" /* PasswordEncryptor.passwordEncryptionVersion */
#define PWD_ENV_VERSION  1   /* PasswordEncryptor.envelopeVersion */

/* PasswordEncryptor.envelope:
 *   "#PWD_BROWSER:5:<unix seconds>:" base64(
 *       0x01 || key_id || len16le(sealed) || sealed || gcm_tag || gcm_ct)
 * sealed = crypto_box_seal(aes_key, server_pk) and gcm = AES-256-GCM
 * (aes_key, 12 zero bytes nonce, aad = the timestamp string, password). */
static int password_envelope(muse_auth *a, const char *pw, size_t pwlen,
                             mu_buf *out)
{
    mu_u8 rnd[64], iv[12], tag[16];
    mu_u8 *bin;
    mu_gcm g;
    mu_buf ts;
    size_t blen = 4 + 32 + MU_SEAL_OVERHEAD + 16 + pwlen;
    int rc = MUSE_OK;

    if (pwlen > 4096)
        return MUSE_EARG;
    mu_buf_init(&ts, &a->al);
    mu_buf_put_ulong(&ts, a->cfg.unix_time(a->cfg.platform.user));
    mu_buf_putc(&ts, 0);
    bin = (mu_u8 *)mu_malloc(&a->al, blen);
    if (ts.err || !bin) {
        rc = MUSE_ENOMEM;
        goto out;
    }
    /* rnd[0..31]: AES key, rnd[32..63]: ephemeral X25519 secret */
    if (a->cfg.platform.random(a->cfg.platform.user, rnd, sizeof rnd) != 0) {
        rc = MUSE_ERANDOM;
        goto out;
    }
    bin[0] = PWD_ENV_VERSION;
    bin[1] = (mu_u8)a->pw_key_id;
    bin[2] = (mu_u8)((32 + MU_SEAL_OVERHEAD) & 255);
    bin[3] = (mu_u8)((32 + MU_SEAL_OVERHEAD) >> 8);
    if (mu_box_seal(bin + 4, rnd, 32, a->pw_key, rnd + 32) != 0) {
        alog(a, MUSE_LOG_WARN, "auth: degenerate password encryption key",
             NULL, -1);
        rc = fail(a, MUSE_AUTHERR_ENCRYPTION);
        goto out;
    }
    memset(iv, 0, sizeof iv);
    mu_gcm_init(&g, rnd);
    mu_gcm_encrypt(&g, iv, ts.p, ts.len - 1, (const mu_u8 *)pw, pwlen,
                   bin + 4 + 32 + MU_SEAL_OVERHEAD + 16, tag);
    memcpy(bin + 4 + 32 + MU_SEAL_OVERHEAD, tag, 16);

    mu_buf_puts(out, "#PWD_BROWSER:" PWD_VERSION ":");
    mu_buf_puts(out, (const char *)ts.p);
    mu_buf_putc(out, ':');
    mu_buf_put_base64(out, bin, blen);
    mu_buf_putc(out, 0);
    if (out->err)
        rc = MUSE_ENOMEM;
out:
    mu_wipe(rnd, sizeof rnd);
    mu_wipe(&g, sizeof g);
    mu_wipe(tag, sizeof tag);
    if (bin) {
        mu_wipe(bin, blen);
        mu_free(&a->al, bin);
    }
    mu_buf_free(&ts);
    return rc;
}

/* Read the password as typed: only a line ending is cut off. */
static int ask_password(const muse_auth_ui *ui, char *buf, size_t cap)
{
    memset(buf, 0, cap);
    if (ui->prompt(ui->user, MUSE_PROMPT_PASSWORD, NULL, buf, cap) != 0) {
        mu_wipe(buf, cap);
        return MUSE_ECANCELLED;
    }
    buf[cap - 1] = '\0';
    buf[strcspn(buf, "\r\n")] = '\0';
    return buf[0] ? MUSE_OK : MUSE_ECANCELLED;
}

static int step_confirm_password(muse_auth *a, const muse_auth_ui *ui,
                                 char **auth_state, muse_http_response *rs)
{
    char pw[INPUT_CAP];
    int tries, rc = MUSE_EAUTH;

    if (!a->cfg.unix_time) {
        alog(a, MUSE_LOG_WARN, "auth: password login needs unix_time", NULL,
             -1);
        return MUSE_EUNSUPPORTED;
    }
    if (!a->have_pw_key) {
        alog(a, MUSE_LOG_WARN, "auth: start returned no password key", NULL,
             -1);
        return fail(a, MUSE_AUTHERR_ENCRYPTION);
    }
    for (tries = 0; tries < CODE_ATTEMPTS; tries++) {
        muse_json_val root;
        mu_buf b, env;
        rc = ask_password(ui, pw, sizeof pw);
        if (rc != MUSE_OK)
            break;
        mu_buf_init(&env, &a->al);
        rc = password_envelope(a, pw, strlen(pw), &env);
        mu_wipe(pw, sizeof pw);
        if (rc != MUSE_OK) {
            mu_buf_wipe_free(&env);
            break;
        }
        body_start(&b, a);
        jraw(&b, "auth_state", *auth_state);
        jstr(&b, "password", (const char *)env.p);
        mu_buf_wipe_free(&env);
        jraw(&b, "supports_account_selection", "true");
        jraw(&b, "supports_muse_link_transparency", "false");
        jraw(&b, "supports_reactivation", "false");
        envelope(a, &b, ENV_WATERFALL | ENV_DEVICE);
        rc = api_post(a, "/hatch/auth/confirm_password", &b, a->flow_token,
                      TMO_AUTH, rs, &root);
        mu_buf_wipe_free(&b);
        if (rc != MUSE_EAUTH || a->err != MUSE_AUTHERR_INVALID_PASSWORD)
            break;
        adopt_state(a, rs, "auth_state", auth_state);
        adopt_state(a, rs, "authState", auth_state);
        if (tries + 1 < CODE_ATTEMPTS)
            notice(ui, MUSE_NOTICE_INFO, "That password didn't work. Try again.");
    }
    mu_wipe(pw, sizeof pw);
    return rc;
}

static int is_unsupported_2fa(const muse_json_val *m)
{
    return str_is(m, "method_type", "SECURITY_KEY") ||
           str_is(m, "method_type", "securityKey") ||
           str_is(m, "method_type", "security_key");
}

static int is_sms(const muse_json_val *m)
{
    return str_is(m, "method_type", "SMS") || str_is(m, "method_type", "sms");
}

#define MAX_CHOICES 16

static int step_two_factor(muse_auth *a, const muse_auth_ui *ui,
                           const muse_json_val *root, muse_http_response *rs)
{
    muse_json_val methods, key, m;
    char *labels[MAX_CHOICES];
    char *ids[MAX_CHOICES];
    int sms[MAX_CHOICES];
    char *state = NULL, code[INPUT_CAP];
    size_t n = 0, it = 0, i;
    int rc = MUSE_OK, pick, tries;

    memset(labels, 0, sizeof labels);
    memset(ids, 0, sizeof ids);
    state = dup_raw(a, root, "two_factor_state");
    if (!state || muse_json_get_in(root, "two_factor_methods", &methods) != 0 ||
        methods.type != MUSE_JSON_ARRAY) {
        sfree(a, &state);
        return MUSE_EPROTO;
    }
    while (n < MAX_CHOICES && muse_json_iter(&methods, &it, &key, &m) == 1) {
        if (m.type != MUSE_JSON_OBJECT || is_unsupported_2fa(&m))
            continue;
        ids[n] = dup_raw(a, &m, "method_id");
        if (!ids[n])
            continue;
        labels[n] = dup_val(a, &m, "label");
        if (!labels[n])
            labels[n] = dup_val(a, &m, "method_type");
        if (!labels[n])
            labels[n] = mu_strdup(&a->al, "code");
        sms[n] = is_sms(&m);
        if (!labels[n]) {
            rc = MUSE_ENOMEM;
            goto out;
        }
        n++;
    }
    alog(a, MUSE_LOG_INFO, "auth: two-factor methods usable", NULL, (long)n);
    if (n == 0) {
        rc = fail(a, MUSE_AUTHERR_TWO_FACTOR);
        goto out;
    }
    pick = choose(ui, MUSE_CHOICE_2FA_METHOD, (const char *const *)labels, n);
    if (pick < 0) {
        rc = pick;
        goto out;
    }
    if (sms[pick]) {
        muse_json_val r2;
        mu_buf b;
        body_start(&b, a);
        jraw(&b, "two_factor_state", state);
        jraw(&b, "method_id", ids[pick]);
        envelope(a, &b, ENV_WATERFALL | ENV_DEVICE);
        rc = api_post(a, "/hatch/auth/two_factor/send_code", &b, a->flow_token,
                      TMO_AUTH, rs, &r2);
        mu_buf_wipe_free(&b);
        if (rc != MUSE_OK)
            goto out;
    }
    for (tries = 0; tries < CODE_ATTEMPTS; tries++) {
        muse_json_val r2;
        mu_buf b;
        rc = ask(ui, MUSE_PROMPT_2FA_CODE, labels[pick], code, sizeof code, 1);
        if (rc != MUSE_OK)
            break;
        body_start(&b, a);
        jraw(&b, "two_factor_state", state);
        jraw(&b, "method_id", ids[pick]);
        jstr(&b, "code", code);
        mu_wipe(code, sizeof code);
        jraw(&b, "supports_reactivation", "false");
        jraw(&b, "supported_disclosure_presentations", "[]");
        jraw(&b, "supported_ntp_upsell_disclosure_presentations", "[]");
        envelope(a, &b, ENV_WATERFALL | ENV_DEVICE);
        rc = api_post(a, "/hatch/auth/two_factor", &b, a->flow_token, TMO_AUTH,
                      rs, &r2);
        mu_buf_wipe_free(&b);
        if (rc != MUSE_EAUTH || a->err != MUSE_AUTHERR_INVALID_CODE)
            break;
        adopt_state(a, rs, "two_factor_state", &state);
        if (tries + 1 < CODE_ATTEMPTS)
            notice(ui, MUSE_NOTICE_INFO, "That code didn't work. Try again.");
    }
out:
    mu_wipe(code, sizeof code);
    for (i = 0; i < MAX_CHOICES; i++) {
        sfree(a, &labels[i]);
        sfree(a, &ids[i]);
    }
    sfree(a, &state);
    return rc;
}

/* "Name (platform)" from the first profile of an account. */
static char *account_label(muse_auth *a, const muse_json_val *acct)
{
    muse_json_val profs, p;
    char *name = NULL, *plat = NULL, *res;
    mu_buf b;

    if (muse_json_get_in(acct, "profiles.0", &p) == 0) {
        name = dup_val(a, &p, "display_name");
        plat = dup_val(a, &p, "platform");
    } else if (muse_json_get_in(acct, "profiles", &profs) != 0) {
        name = dup_val(a, acct, "display_name");
    }
    mu_buf_init(&b, &a->al);
    mu_buf_puts(&b, name ? name : "account");
    if (plat) {
        mu_buf_puts(&b, " (");
        mu_buf_puts(&b, plat);
        mu_buf_putc(&b, ')');
    }
    if (has_val(acct, "account_status") && !str_is(acct, "account_status", "active") &&
        !str_is(acct, "account_status", "ACTIVE"))
        mu_buf_puts(&b, " [inactive]");
    mu_buf_putc(&b, 0);
    sfree(a, &name);
    sfree(a, &plat);
    res = b.err ? NULL : mu_strdup(&a->al, (const char *)b.p);
    mu_buf_wipe_free(&b);
    return res;
}

static int step_select_account(muse_auth *a, const muse_auth_ui *ui,
                               const muse_json_val *root,
                               muse_http_response *rs)
{
    muse_json_val accts, key, acct, r2;
    char *labels[MAX_CHOICES], *refs[MAX_CHOICES], *state;
    size_t n = 0, it = 0, i;
    int rc = MUSE_OK, pick;
    mu_buf b;

    memset(labels, 0, sizeof labels);
    memset(refs, 0, sizeof refs);
    state = dup_raw(a, root, "selection_state");
    if (!state || muse_json_get_in(root, "accounts", &accts) != 0 ||
        accts.type != MUSE_JSON_ARRAY) {
        sfree(a, &state);
        return MUSE_EPROTO;
    }
    while (n < MAX_CHOICES && muse_json_iter(&accts, &it, &key, &acct) == 1) {
        if (acct.type != MUSE_JSON_OBJECT)
            continue;
        refs[n] = dup_raw(a, &acct, "account_ref");
        if (!refs[n])
            continue;
        labels[n] = account_label(a, &acct);
        if (!labels[n]) {
            rc = MUSE_ENOMEM;
            goto out;
        }
        n++;
    }
    if (n == 0) {
        rc = MUSE_EPROTO;
        goto out;
    }
    pick = choose(ui, MUSE_CHOICE_ACCOUNT, (const char *const *)labels, n);
    if (pick < 0) {
        rc = pick;
        goto out;
    }
    body_start(&b, a);
    jraw(&b, "selection_state", state);
    jraw(&b, "account_ref", refs[pick]);
    jraw(&b, "supports_reactivation", "false");
    envelope(a, &b, ENV_WATERFALL | ENV_DEVICE);
    rc = api_post(a, "/hatch/auth/select_account", &b, a->flow_token, TMO_AUTH,
                  rs, &r2);
    mu_buf_wipe_free(&b);
out:
    for (i = 0; i < MAX_CHOICES; i++) {
        sfree(a, &labels[i]);
        sfree(a, &refs[i]);
    }
    sfree(a, &state);
    return rc;
}

/* FRL -> ABRA exchange at proton/login. */
static int proton_exchange(muse_auth *a, const char *frl,
                           muse_http_response *rs, muse_tokens *out)
{
    muse_json_val root;
    mu_buf b;
    int rc;

    body_start(&b, a);
    jstr(&b, "frl_access_token", frl);
    mu_buf_putc(&b, '}');
    rc = b.err ? MUSE_ENOMEM
               : do_http(a, "POST", a->proton, frl, 0, 0, &b, TMO_PROTON, rs);
    mu_buf_wipe_free(&b);
    if (rc != MUSE_OK)
        return rc;
    if (rs->status < 200 || rs->status >= 300)
        return problem(a, rs, 1);
    if ((rc = parse_ok(a, rs, &root)) != MUSE_OK)
        return rc;
    out->access_token = dup_val(a, &root, "access_token");
    if (!out->access_token)
        return MUSE_EPROTO;
    out->user_id = dup_val(a, &root, "abra_user_id");
    if (!out->user_id)
        out->user_id = dup_val(a, &root, "user_id");
    if (!out->refresh_token)
        out->refresh_token = dup_val(a, &root, "refresh_token");
    return MUSE_OK;
}

static int step_tokens(muse_auth *a, const muse_json_val *root,
                       muse_http_response *rs, muse_tokens *out)
{
    char *frl;
    int rc;

    out->refresh_token = dup_val(a, root, "refresh_token");
    out->access_token = dup_val(a, root, "abra_access_token");
    if (out->access_token) {
        out->user_id = dup_val(a, root, "abra_user_id");
        return MUSE_OK;
    }
    frl = dup_val(a, root, "frl_access_token");
    if (!frl)
        return MUSE_EPROTO;
    alog(a, MUSE_LOG_INFO, "auth: exchanging FRL token", NULL, -1);
    rc = proton_exchange(a, frl, rs, out);
    sfree(a, &frl);
    return rc;
}

static const char *const UNSUPPORTED_KEYS[] = {
    "requires_birthday", "requires_name", "requires_consent", "ntp_upsell",
    "ntp_upsell_choice", "reactivation_required", "contact_point",
    "completion_handle", NULL
};

static int login_loop(muse_auth *a, const muse_auth_ui *ui,
                      muse_http_response *rs, muse_tokens *out)
{
    int steps, rc;
    size_t i;

    for (steps = 0; steps < MAX_STEPS; steps++) {
        muse_json_val root;
        if ((rc = parse_ok(a, rs, &root)) != MUSE_OK)
            return rc;
        if (get_bool(&root, "two_factor_required", 0)) {
            alog(a, MUSE_LOG_INFO, "auth: route two_factor", NULL, -1);
            rc = step_two_factor(a, ui, &root, rs);
        } else if (get_bool(&root, "account_selection_required", 0)) {
            alog(a, MUSE_LOG_INFO, "auth: route account_selection", NULL, -1);
            rc = step_select_account(a, ui, &root, rs);
        } else if (get_bool(&root, "checkpoint_required", 0)) {
            muse_json_val v;
            alog(a, MUSE_LOG_INFO, "auth: route checkpoint", NULL, -1);
            if (muse_json_get_in(&root, "checkpoint_url", &v) == 0 &&
                v.type == MUSE_JSON_STRING)
                muse_json_str(&v, a->checkpoint, sizeof a->checkpoint);
            if (a->checkpoint[0])
                notice(ui, MUSE_NOTICE_CHECKPOINT, a->checkpoint);
            return fail(a, MUSE_AUTHERR_CHECKPOINT);
        } else if (get_bool(&root, "reactivation_required", 0)) {
            alog(a, MUSE_LOG_WARN, "auth: route reactivation (unsupported)",
                 NULL, -1);
            return fail(a, MUSE_AUTHERR_UNSUPPORTED_STEP);
        } else if (has_val(&root, "abra_access_token") ||
                   has_val(&root, "frl_access_token")) {
            alog(a, MUSE_LOG_INFO, "auth: route session", NULL, -1);
            return step_tokens(a, &root, rs, out);
        } else {
            for (i = 0; UNSUPPORTED_KEYS[i]; i++) {
                muse_json_val v;
                if (muse_json_get_in(&root, UNSUPPORTED_KEYS[i], &v) == 0 &&
                    v.type != MUSE_JSON_NULL && v.type != MUSE_JSON_FALSE) {
                    alog(a, MUSE_LOG_WARN, "auth: unsupported step",
                         UNSUPPORTED_KEYS[i], -1);
                    return fail(a, MUSE_AUTHERR_UNSUPPORTED_STEP);
                }
            }
            alog(a, MUSE_LOG_WARN, "auth: unrecognized login response", NULL,
                 -1);
            return MUSE_EPROTO;
        }
        if (rc != MUSE_OK)
            return rc;
    }
    return MUSE_EPROTO;
}

static int new_waterfall(muse_auth *a)
{
    mu_u8 r[16];
    mu_buf b;
    if (a->cfg.platform.random(a->cfg.platform.user, r, sizeof r) != 0)
        return MUSE_ERANDOM;
    mu_buf_init(&b, &a->al);
    mu_buf_put_uuid(&b, r);
    mu_buf_putc(&b, 0);
    if (b.err) {
        mu_buf_free(&b);
        return MUSE_ENOMEM;
    }
    set_str(a->waterfall, sizeof a->waterfall, (const char *)b.p, b.len - 1);
    mu_buf_free(&b);
    return MUSE_OK;
}

int muse_auth_login(muse_auth *a, const muse_auth_ui *ui, muse_tokens *out)
{
    muse_http_response rs;
    char contact[INPUT_CAP];
    char *auth_state = NULL;
    int rc;

    if (!a || !ui || !ui->prompt || !out)
        return MUSE_EARG;
    memset(out, 0, sizeof *out);
    if (!a->device)
        return MUSE_EARG;
    clear_err(a);
    end_attempt(a);
    mu_http_response_init(&rs, &a->al, a->cfg.max_body);
    memset(contact, 0, sizeof contact);
    if ((rc = new_waterfall(a)) != MUSE_OK)
        goto out;
    if ((rc = step_consent(a, ui, &rs)) != MUSE_OK)
        goto out;
    if ((rc = step_start(a, &rs)) != MUSE_OK)
        goto out;
    if ((rc = ask(ui, MUSE_PROMPT_CONTACT, NULL, contact, sizeof contact, 0)) !=
        MUSE_OK)
        goto out;
    rc = step_send_otp(a, contact, NULL, &rs, &auth_state);
    mu_wipe(contact, sizeof contact);
    if (rc == ROUTE_PASSWORD) {
        alog(a, MUSE_LOG_INFO, "auth: route password", NULL, -1);
        notice(ui, MUSE_NOTICE_INFO, "This account signs in with a password.");
        rc = step_confirm_password(a, ui, &auth_state, &rs);
    } else if (rc == MUSE_OK) {
        notice(ui, MUSE_NOTICE_INFO, "A login code was sent.");
        rc = step_confirm_otp(a, ui, &auth_state, &rs);
    }
    if (rc != MUSE_OK)
        goto out;
    rc = login_loop(a, ui, &rs, out);
out:
    if (rc != MUSE_OK)
        muse_tokens_free(a, out);
    else
        clear_err(a);
    mu_wipe(contact, sizeof contact);
    sfree(a, &auth_state);
    mu_http_response_free(&rs);
    end_attempt(a);
    return rc;
}

/* ---- refresh / logout -------------------------------------------------------- */

int muse_auth_refresh(muse_auth *a, const char *refresh_token,
                      muse_tokens *out)
{
    muse_http_response rs;
    muse_json_val root;
    mu_buf b, url;
    int rc;

    if (!a || !refresh_token || !refresh_token[0] || !out)
        return MUSE_EARG;
    memset(out, 0, sizeof *out);
    clear_err(a);
    mu_http_response_init(&rs, &a->al, a->cfg.max_body);
    body_start(&b, a);
    jstr(&b, "refresh_token", refresh_token);
    mu_buf_putc(&b, '}');
    mu_buf_init(&url, &a->al);
    mu_buf_puts(&url, a->api);
    mu_buf_puts(&url, "/hatch/refresh_access_token");
    mu_buf_putc(&url, 0);
    rc = b.err || url.err ? MUSE_ENOMEM
                          : do_http(a, "POST", (const char *)url.p, NULL, 1, 0,
                                    &b, TMO_AUTH, &rs);
    mu_buf_wipe_free(&b);
    mu_buf_free(&url);
    if (rc == MUSE_OK && (rs.status < 200 || rs.status >= 300))
        rc = problem(a, &rs, 1);
    if (rc == MUSE_OK && (rc = parse_ok(a, &rs, &root)) == MUSE_OK) {
        out->access_token = dup_val(a, &root, "access_token");
        out->refresh_token = dup_val(a, &root, "refresh_token");
        if (!out->refresh_token)
            out->refresh_token = mu_strdup(&a->al, refresh_token);
        if (!out->access_token || !out->refresh_token)
            rc = out->access_token ? MUSE_ENOMEM : MUSE_EPROTO;
    }
    if (rc != MUSE_OK)
        muse_tokens_free(a, out);
    mu_http_response_free(&rs);
    return rc;
}

int muse_auth_logout(muse_auth *a, const char *access_token)
{
    muse_http_response rs;
    muse_json_val root;
    mu_buf b;
    int rc;

    if (!a || !access_token || !access_token[0])
        return MUSE_EARG;
    clear_err(a);
    mu_http_response_init(&rs, &a->al, a->cfg.max_body);
    body_start(&b, a);
    rc = api_post(a, "/hatch/logout", &b, access_token, TMO_AUTH, &rs, &root);
    mu_buf_free(&b);
    if (rc == MUSE_EPROTO && rs.status >= 200 && rs.status < 300)
        rc = MUSE_OK; /* empty body is fine */
    mu_http_response_free(&rs);
    return rc;
}

/* ---- VMs ----------------------------------------------------------------------- */

static void vm_free(muse_auth *a, muse_vm *v)
{
    sfree(a, &v->vm_id);
    sfree(a, &v->vm_name);
    sfree(a, &v->url);
    sfree(a, &v->auth_token);
    sfree(a, &v->notary_token);
    sfree(a, &v->vm_type);
}

void muse_vm_list_free(muse_auth *a, muse_vm_list *l)
{
    size_t i;
    if (!a || !l)
        return;
    for (i = 0; i < l->n; i++)
        vm_free(a, &l->vms[i]);
    if (l->vms)
        mu_free(&a->al, l->vms);
    l->vms = NULL;
    l->n = 0;
}

const muse_vm *muse_vm_list_default(const muse_vm_list *l)
{
    size_t i;
    if (!l || !l->n)
        return NULL;
    for (i = 0; i < l->n; i++)
        if (l->vms[i].is_default)
            return &l->vms[i];
    return &l->vms[0];
}

static int parse_vm(muse_auth *a, const muse_json_val *e, muse_vm *v)
{
    muse_json_val nt, k, tv;
    memset(v, 0, sizeof *v);
    v->vm_id = dup_val(a, e, "vm_id");
    v->vm_name = dup_val(a, e, "vm_name");
    v->url = dup_val(a, e, "vm_ws_url");
    if (!v->url)
        v->url = dup_val(a, e, "vm_url");
    v->auth_token = dup_val(a, e, "vm_auth_token");
    v->vm_type = dup_val(a, e, "hatchling_vm_type");
    v->is_default = get_bool(e, "default", 0);
    if (muse_json_get_in(e, "vm_notary_tokens", &nt) == 0 &&
        nt.type == MUSE_JSON_OBJECT) {
        size_t it = 0;
        while (muse_json_iter(&nt, &it, &k, &tv) == 1) {
            char key[32];
            long n = muse_json_str(&k, key, sizeof key);
            if (n > 0 && (size_t)n < sizeof key && strcmp(key, "/v1/noise") == 0 &&
                tv.type == MUSE_JSON_STRING) {
                long m = muse_json_str(&tv, NULL, 0);
                if (m > 0) {
                    v->notary_token = (char *)mu_malloc(&a->al, (size_t)m + 1);
                    if (v->notary_token)
                        muse_json_str(&tv, v->notary_token, (size_t)m + 1);
                }
                break;
            }
        }
    }
    if (!v->url || !v->auth_token || (!v->vm_id && !v->vm_name)) {
        vm_free(a, v);
        return -1;
    }
    return 0;
}

int muse_auth_fetch_vms(muse_auth *a, const char *access_token,
                        muse_vm_list *out)
{
    muse_http_response rs;
    muse_json_val root, list, k, e;
    mu_buf url;
    size_t it = 0, cnt = 0;
    int rc;

    if (!a || !access_token || !access_token[0] || !out)
        return MUSE_EARG;
    out->vms = NULL;
    out->n = 0;
    clear_err(a);
    mu_http_response_init(&rs, &a->al, a->cfg.max_body);
    mu_buf_init(&url, &a->al);
    mu_buf_puts(&url, a->api);
    mu_buf_puts(&url, "/hatch/fetch_vms?notary_token=true");
    mu_buf_putc(&url, 0);
    rc = url.err ? MUSE_ENOMEM
                 : do_http(a, "GET", (const char *)url.p, access_token, 1, 0,
                           NULL, TMO_AUTH, &rs);
    mu_buf_free(&url);
    if (rc == MUSE_OK && (rs.status < 200 || rs.status >= 300))
        rc = problem(a, &rs, 1);
    if (rc == MUSE_OK)
        rc = parse_ok(a, &rs, &root);
    if (rc != MUSE_OK)
        goto out;
    if (muse_json_get_in(&root, "vm_list", &list) != 0 ||
        list.type != MUSE_JSON_ARRAY) {
        rc = fail(a, MUSE_AUTHERR_NO_VM);
        goto out;
    }
    while (muse_json_iter(&list, &it, &k, &e) == 1)
        cnt++;
    if (cnt == 0) {
        rc = fail(a, MUSE_AUTHERR_NO_VM);
        goto out;
    }
    out->vms = (muse_vm *)mu_malloc(&a->al, cnt * sizeof *out->vms);
    if (!out->vms) {
        rc = MUSE_ENOMEM;
        goto out;
    }
    it = 0;
    while (out->n < cnt && muse_json_iter(&list, &it, &k, &e) == 1)
        if (e.type == MUSE_JSON_OBJECT && parse_vm(a, &e, &out->vms[out->n]) == 0)
            out->n++;
    alog(a, MUSE_LOG_INFO, "auth: usable VMs", NULL, (long)out->n);
    if (out->n == 0)
        rc = fail(a, MUSE_AUTHERR_NO_VM);
out:
    if (rc != MUSE_OK)
        muse_vm_list_free(a, out);
    mu_http_response_free(&rs);
    return rc;
}

/* ---- gateway derivation ---------------------------------------------------------- */

static int lc(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

static int ends_with_domain(const char *h, size_t n, const char *dom)
{
    size_t d = strlen(dom);
    if (n == d)
        return memcmp(h, dom, d) == 0;
    return n > d && h[n - d - 1] == '.' && memcmp(h + n - d, dom, d) == 0;
}

static int is_hex(int c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

/* <uuid>.metaaivm.com label: 36-char dashed or 32-char plain lowercase hex. */
static int uuid_label(const char *s, size_t n)
{
    size_t i;
    if (n == 32) {
        for (i = 0; i < n; i++)
            if (!is_hex(s[i]))
                return 0;
        return 1;
    }
    if (n != 36)
        return 0;
    for (i = 0; i < n; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-')
                return 0;
        } else if (!is_hex(s[i])) {
            return 0;
        }
    }
    return 1;
}

static int pct_val(const char *p)
{
    int h = p[0] ? (p[0] >= '0' && p[0] <= '9' ? p[0] - '0'
                    : lc(p[0]) >= 'a' && lc(p[0]) <= 'f' ? lc(p[0]) - 'a' + 10
                    : -1) : -1;
    int l = h >= 0 && p[1] ? (p[1] >= '0' && p[1] <= '9' ? p[1] - '0'
                    : lc(p[1]) >= 'a' && lc(p[1]) <= 'f' ? lc(p[1]) - 'a' + 10
                    : -1) : -1;
    return h < 0 || l < 0 ? -1 : h * 16 + l;
}

/* Copy the decoded value of query parameter `name`. Returns length or -1. */
static long query_param(const char *q, const char *name, char *out, size_t cap)
{
    size_t nl = strlen(name);
    while (q && *q) {
        const char *e = q + strcspn(q, "&");
        if ((size_t)(e - q) > nl && memcmp(q, name, nl) == 0 && q[nl] == '=') {
            const char *p = q + nl + 1;
            size_t n = 0;
            while (p < e) {
                int c = (unsigned char)*p;
                if (c == '%' && e - p >= 3 && pct_val(p + 1) >= 0) {
                    c = pct_val(p + 1);
                    p += 3;
                } else {
                    if (c == '+')
                        c = ' ';
                    p++;
                }
                if (n + 1 >= cap)
                    return -1;
                out[n++] = (char)c;
            }
            out[n] = '\0';
            return (long)n;
        }
        q = *e ? e + 1 : e;
    }
    return -1;
}

static int put(char *dst, size_t cap, size_t *len, const char *s, size_t n)
{
    if (*len + n >= cap)
        return -1;
    memcpy(dst + *len, s, n);
    *len += n;
    dst[*len] = '\0';
    return 0;
}

int muse_vm_gateway(const muse_vm *vm, char *url, size_t url_cap, char *vm_id,
                    size_t vm_id_cap)
{
    const char *u, *p, *h, *he, *path, *pe, *q;
    char host[256], port[8];
    size_t hn = 0, len = 0, pn, i;
    const char *idv;

    if (!vm || !vm->url || !url || !vm_id || !url_cap || !vm_id_cap)
        return MUSE_EARG;
    u = vm->url;
    if (mu_strncasecmp(u, "https://", 8) == 0)
        p = u + 8;
    else if (mu_strncasecmp(u, "wss://", 6) == 0)
        p = u + 6;
    else
        return MUSE_EARG;
    h = p;
    while (*p && *p != '/' && *p != ':' && *p != '?' && *p != '#') {
        if (*p == '@' || *p == '\\' || *p == ' ')
            return MUSE_EARG;
        p++;
    }
    he = p;
    if (he == h || (size_t)(he - h) >= sizeof host)
        return MUSE_EARG;
    for (i = 0; h + i < he; i++)
        host[i] = (char)lc((unsigned char)h[i]);
    hn = i;
    if (hn && host[hn - 1] == '.')
        hn--;
    host[hn] = '\0';
    port[0] = '\0';
    if (*p == ':') {
        size_t k = 0;
        p++;
        while (*p >= '0' && *p <= '9' && k < sizeof port - 1)
            port[k++] = *p++;
        port[k] = '\0';
        if (!k || (*p && *p != '/' && *p != '?' && *p != '#'))
            return MUSE_EARG;
    }
    if (!ends_with_domain(host, hn, "metaaivm.com") &&
        !ends_with_domain(host, hn, "muse.ai") &&
        !ends_with_domain(host, hn, "meta.ai"))
        return MUSE_EARG;
    path = p;
    pe = path + strcspn(path, "?#");
    q = *pe == '?' ? pe + 1 : NULL;
    url[0] = vm_id[0] = '\0';

    /* dedicated <uuid>.metaaivm.com host: dial the shared ingress */
    if (hn > 13 && ends_with_domain(host, hn, "metaaivm.com") &&
        uuid_label(host, hn - 13)) {
        if (put(url, url_cap, &len, "wss://hatch.metaaivm.com/v1/noise", 33))
            return MUSE_ETOOBIG;
        if (hn - 13 >= vm_id_cap)
            return MUSE_ETOOBIG;
        memcpy(vm_id, host, hn - 13);
        vm_id[hn - 13] = '\0';
        return MUSE_OK;
    }

    pn = (size_t)(pe - path);
    while (pn && path[pn - 1] == '/')
        pn--;
    if (pn >= 3 && memcmp(path + pn - 3, "/ws", 3) == 0)
        pn -= 3;
    while (pn && path[pn - 1] == '/')
        pn--;
    if (put(url, url_cap, &len, "wss://", 6) ||
        put(url, url_cap, &len, host, hn) ||
        (port[0] && (put(url, url_cap, &len, ":", 1) ||
                     put(url, url_cap, &len, port, strlen(port)))) ||
        put(url, url_cap, &len, path, pn) ||
        put(url, url_cap, &len, "/v1/noise", 9))
        return MUSE_ETOOBIG;
    if (q) {
        char tmp[256];
        long n = query_param(q, "vm_id", tmp, sizeof tmp);
        if (n > 0) {
            if ((size_t)n >= vm_id_cap)
                return MUSE_ETOOBIG;
            memcpy(vm_id, tmp, (size_t)n + 1);
            return MUSE_OK;
        }
    }
    idv = vm->vm_name && vm->vm_name[0] ? vm->vm_name : vm->vm_id;
    if (!idv || !idv[0])
        return MUSE_EARG;
    if (strlen(idv) >= vm_id_cap)
        return MUSE_ETOOBIG;
    memcpy(vm_id, idv, strlen(idv) + 1);
    return MUSE_OK;
}

/* ---- speech synthesis over HTTPS ---------------------------------------------- */

/* Handle one SSE event (lines up to a blank line). Returns 1 at the end
 * of the stream, 0 to continue, negative on error. */
static int tts_event(muse_auth *a, const char *ev, size_t n,
                     muse_tts_audio_fn fn, void *user, mu_u8 **dec,
                     size_t *dec_cap, size_t *total)
{
    const char *line = ev, *end = ev + n, *data = NULL;
    size_t dn = 0;
    muse_json_val root, v;
    long k;

    /* reference qEr(): first line starting with "data:" */
    while (line < end) {
        const char *nl = line;
        size_t ln;
        while (nl < end && *nl != '\n')
            nl++;
        ln = (size_t)(nl - line);
        if (ln && line[ln - 1] == '\r')
            ln--;
        if (ln >= 5 && memcmp(line, "data:", 5) == 0) {
            data = line + 5;
            dn = ln - 5;
            while (dn && (*data == ' ' || *data == '\t')) {
                data++;
                dn--;
            }
            break;
        }
        line = nl + 1;
    }
    if (!data)
        return 0;
    if (dn == 6 && memcmp(data, "[DONE]", 6) == 0)
        return 1;
    if (muse_json_parse(data, dn, &root) != 0 ||
        muse_json_get_in(&root, "type", &v) != 0 ||
        v.type != MUSE_JSON_STRING)
        return 0; /* the reference logs and skips unparseable frames */
    if (v.n == 10 && memcmp(v.p, "\"tts.done\"", 10) == 0)
        return 1;
    if (!(v.n == 11 && memcmp(v.p, "\"tts.delta\"", 11) == 0) ||
        muse_json_get_in(&root, "audio", &v) != 0 ||
        v.type != MUSE_JSON_STRING || v.n <= 2)
        return 0;
    /* base64 has no escapes; decode the raw span between the quotes */
    if (v.n / 4 * 3 + 3 > *dec_cap) {
        size_t cap = v.n / 4 * 3 + 3;
        mu_u8 *p = (mu_u8 *)mu_malloc(&a->al, cap);
        if (!p)
            return MUSE_ENOMEM;
        if (*dec)
            mu_free(&a->al, *dec);
        *dec = p;
        *dec_cap = cap;
    }
    k = mu_base64_decode(v.p + 1, v.n - 2, *dec, *dec_cap);
    if (k < 0)
        return MUSE_EPROTO;
    *total += (size_t)k;
    if (k > 0 && fn)
        fn(user, *dec, (size_t)k);
    return 0;
}

int muse_auth_tts(muse_auth *a, const char *access_token, const char *voice_id,
                  const char *text, muse_tts_audio_fn fn, void *user)
{
    muse_http_response rs;
    http_ex ex;
    mu_buf b, rid;
    mu_u8 r[16], *dec = NULL;
    size_t dec_cap = 0, total = 0, i, start = 0;
    const char *p;
    int rc, ended = 0;

    if (!a || !access_token || !access_token[0] || !text || !text[0] ||
        (voice_id && !voice_id[0]))
        return MUSE_EARG;
    clear_err(a);
    if (a->cfg.platform.random(a->cfg.platform.user, r, sizeof r) != 0)
        return MUSE_ERANDOM;
    mu_http_response_init(&rs, &a->al, a->cfg.max_body);
    mu_buf_init(&rid, &a->al);
    mu_buf_put_uuid(&rid, r);
    mu_buf_putc(&rid, 0);
    body_start(&b, a);
    jstr(&b, "voice_id", voice_id ? voice_id : MUSE_VOICE_DEFAULT);
    jstr(&b, "text", text);
    jstr(&b, "audio_format", "mp3");
    mu_buf_putc(&b, '}');
    memset(&ex, 0, sizeof ex);
    ex.accept = "text/event-stream";
    ex.xkey = "x-request-id";
    ex.xval = (const char *)rid.p;
    ex.max_body = TTS_MAX;
    rc = b.err || rid.err ? MUSE_ENOMEM
                          : do_http_ex(a, "POST", a->tts, access_token, 0, 0,
                                       &b, TMO_TTS, &rs, &ex);
    mu_buf_wipe_free(&b);
    mu_buf_free(&rid);
    if (rc == MUSE_OK && (rs.status < 200 || rs.status >= 300))
        rc = problem(a, &rs, 1);
    if (rc != MUSE_OK)
        goto out;
    /* events are separated by a blank line (\n\n or \r\n\r\n) */
    p = (const char *)rs.body.p;
    for (i = 0; i <= rs.body.len && !ended; i++) {
        int sep = 0;
        if (i == rs.body.len)
            sep = 1;
        else if (p[i] == '\n' && i + 1 < rs.body.len && p[i + 1] == '\n')
            sep = 2;
        else if (p[i] == '\n' && i + 2 < rs.body.len && p[i + 1] == '\r' &&
                 p[i + 2] == '\n')
            sep = 3;
        if (!sep)
            continue;
        if (i > start) {
            int er = tts_event(a, p + start, i - start, fn, user, &dec,
                               &dec_cap, &total);
            if (er < 0) {
                rc = er;
                goto out;
            }
            ended = er;
        }
        start = i + (size_t)sep;
        i = start - 1;
    }
    if (total == 0) {
        alog(a, MUSE_LOG_WARN, "tts: stream produced no audio", NULL, -1);
        rc = MUSE_EPROTO;
    }
out:
    if (dec)
        mu_free(&a->al, dec);
    mu_http_response_free(&rs);
    return rc;
}
