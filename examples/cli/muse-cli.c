/* muse-cli - minimal command-line Muse chat client (POSIX example).
 *
 *   muse-cli [-v] [-t FILE] login            log in (email/phone + code or
 *                                            password)
 *   muse-cli [-v] [-t FILE] logout           end the session, delete FILE
 *   muse-cli [-v] [-t FILE] vms              list the account's VMs
 *   muse-cli [-v] [-t FILE] send "message"   send one message, stream reply
 *   muse-cli [-v] [-t FILE] listen           print assistant messages
 *   muse-cli [-v] [-t FILE] history [N]      print the last N chat events
 *
 * Session file (FILE): -t, else $MUSE_TOKEN_FILE, else
 * $HOME/.config/muse-cli/session. It holds the refresh and access tokens
 * and a random device id, mode 0600. Nothing else is written anywhere and
 * tokens are never printed.
 *
 * Without a session, credentials come from the environment:
 *   MUSE_VM_ID, MUSE_GATEWAY_TOKEN, optional MUSE_NOTARY_TOKEN.
 * Optional: MUSE_GATEWAY_URL, MUSE_CA_FILE, MUSE_TIMEZONE, MUSE_USER_AGENT.
 * For tests against a local mock: MUSE_API_BASE, MUSE_PROTON_URL.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "muse/muse.h"
#include "muse/muse_auth.h"
#include "muse/muse_json.h"
#include "muse_posix.h"

#define REPLY_TIMEOUT_MS 180000L

typedef struct {
    muse_client *c;
    int verbose, mode; /* 0 send, 1 listen, 2 history */
    const char *text;
    unsigned history_n;

    /* progress */
    int got_history, history_err, subscribed, sent, acked, done, fail;
    unsigned long newest_seq;
    char user_msg[128];   /* accepted user message id */
    char session[128];
    char cur_msg[128];    /* assistant message being printed */
    int printed;
} app;

static volatile sig_atomic_t interrupted = 0;

static void on_sigint(int sig)
{
    (void)sig;
    interrupted = 1;
}

/* Gateway credentials for the client: from the session's VM or the env. */
typedef struct {
    const char *vm_id, *gateway_token, *notary_token;
} creds;

static int get_creds(void *user, muse_credentials *cr)
{
    const creds *c = (const creds *)user;
    cr->vm_id = c->vm_id;
    cr->gateway_token = c->gateway_token;
    cr->notary_token = c->notary_token;
    return cr->vm_id && cr->gateway_token ? 0 : -1;
}

/* ---- session file -------------------------------------------------------
 * Lines "key=value": device_id, refresh_token, access_token. */

#define TOKEN_MAX 8192

typedef struct {
    char path[1024];
    char device_id[40];
    char *refresh, *access;
} session;

static void wipe_free(char **p)
{
    if (*p) {
        volatile char *v = *p;
        while (*v)
            *v++ = 0;
        free(*p);
        *p = NULL;
    }
}

static void session_clear(session *s)
{
    wipe_free(&s->refresh);
    wipe_free(&s->access);
}

static int session_path(session *s, const char *opt)
{
    const char *p = opt ? opt : getenv("MUSE_TOKEN_FILE");
    const char *home = getenv("HOME");
    int n;
    if (p && p[0])
        n = snprintf(s->path, sizeof s->path, "%s", p);
    else if (home && home[0])
        n = snprintf(s->path, sizeof s->path, "%s/.config/muse-cli/session",
                     home);
    else
        return -1;
    return n > 0 && (size_t)n < sizeof s->path ? 0 : -1;
}

/* 0 loaded, 1 no file, -1 error. */
static int session_load(session *s)
{
    char *line;
    FILE *f;
    struct stat st;

    f = fopen(s->path, "r");
    if (!f)
        return errno == ENOENT ? 1 : -1;
    if (fstat(fileno(f), &st) == 0 && (st.st_mode & 077))
        fprintf(stderr, "warning: %s is accessible by other users "
                        "(chmod 600 it)\n", s->path);
    line = (char *)malloc(TOKEN_MAX + 64);
    if (!line) {
        fclose(f);
        return -1;
    }
    while (fgets(line, TOKEN_MAX + 64, f)) {
        char *v = strchr(line, '=');
        line[strcspn(line, "\r\n")] = '\0';
        if (!v)
            continue;
        *v++ = '\0';
        if (strcmp(line, "device_id") == 0)
            snprintf(s->device_id, sizeof s->device_id, "%s", v);
        else if (strcmp(line, "refresh_token") == 0 && v[0])
            s->refresh = strdup(v);
        else if (strcmp(line, "access_token") == 0 && v[0])
            s->access = strdup(v);
    }
    memset(line, 0, TOKEN_MAX + 64);
    free(line);
    fclose(f);
    return 0;
}

static int mkdir_parent(const char *path)
{
    char d[1024];
    char *p;
    snprintf(d, sizeof d, "%s", path);
    p = strrchr(d, '/');
    if (!p || p == d)
        return 0;
    *p = '\0';
    for (p = d + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(d, 0700) != 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    return mkdir(d, 0700) != 0 && errno != EEXIST ? -1 : 0;
}

static int clean_val(const char *v)
{
    return !v || (!strchr(v, '\n') && !strchr(v, '\r') && strlen(v) < TOKEN_MAX);
}

/* Write atomically with mode 0600. */
static int session_save(const session *s)
{
    char tmp[1100];
    FILE *f;
    int fd, ok;

    if (!clean_val(s->refresh) || !clean_val(s->access))
        return -1;
    if (mkdir_parent(s->path) != 0)
        return -1;
    snprintf(tmp, sizeof tmp, "%s.tmp", s->path);
    (void)unlink(tmp);
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return -1;
    f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    fprintf(f, "device_id=%s\n", s->device_id);
    if (s->refresh)
        fprintf(f, "refresh_token=%s\n", s->refresh);
    if (s->access)
        fprintf(f, "access_token=%s\n", s->access);
    ok = fflush(f) == 0 && fsync(fd) == 0;
    ok = fclose(f) == 0 && ok;
    if (!ok || rename(tmp, s->path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int new_device_id(const muse_platform *p, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    unsigned char r[16];
    size_t i, k = 0;
    if (cap < 37 || p->random(p->user, r, sizeof r) != 0)
        return -1;
    r[6] = (unsigned char)((r[6] & 0x0f) | 0x40);
    r[8] = (unsigned char)((r[8] & 0x3f) | 0x80);
    for (i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            out[k++] = '-';
        out[k++] = hex[r[i] >> 4];
        out[k++] = hex[r[i] & 15];
    }
    out[k] = '\0';
    return 0;
}

/* ---- login UI (terminal) ---------------------------------------------- */

static int read_line(const char *label, char *buf, size_t cap, int noecho)
{
    struct termios old, raw;
    int tty = noecho && isatty(STDIN_FILENO) &&
              tcgetattr(STDIN_FILENO, &old) == 0;
    char *r;

    fprintf(stderr, "%s", label);
    fflush(stderr);
    if (tty) {
        raw = old;
        raw.c_lflag &= (tcflag_t)~ECHO;
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
    }
    r = fgets(buf, (int)cap, stdin);
    if (tty) {
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
        fputc('\n', stderr);
    }
    if (!r)
        return -1;
    buf[strcspn(buf, "\r\n")] = '\0';
    return 0;
}

static int ui_prompt(void *user, int kind, const char *hint, char *buf,
                     size_t cap)
{
    char label[256];
    (void)user;
    switch (kind) {
    case MUSE_PROMPT_CONTACT:
        snprintf(label, sizeof label, "Email or phone number: ");
        return read_line(label, buf, cap, 0);
    case MUSE_PROMPT_OTP:
        snprintf(label, sizeof label, "Login code (input hidden): ");
        return read_line(label, buf, cap, 1);
    case MUSE_PROMPT_PASSWORD:
        /* straight into the library's buffer, which it wipes after use */
        snprintf(label, sizeof label, "Password (input hidden): ");
        return read_line(label, buf, cap, 1);
    default:
        snprintf(label, sizeof label, "Two-factor code%s%s%s (input hidden): ",
                 hint ? " (" : "", hint ? hint : "", hint ? ")" : "");
        return read_line(label, buf, cap, 1);
    }
}

static int ui_choose(void *user, int kind, const char *const *items, size_t n)
{
    char line[32];
    size_t i;
    (void)user;
    fprintf(stderr, "%s\n", kind == MUSE_CHOICE_COOKIES
                                ? "Cookie consent:"
                                : kind == MUSE_CHOICE_2FA_METHOD
                                      ? "Choose a two-factor method:"
                                      : "Choose an account:");
    for (i = 0; i < n; i++)
        fprintf(stderr, "  %u) %s\n", (unsigned)(i + 1), items[i]);
    for (;;) {
        long v;
        if (read_line("> ", line, sizeof line, 0) != 0)
            return -1;
        v = strtol(line, NULL, 10);
        if (v >= 1 && (size_t)v <= n)
            return (int)(v - 1);
        fprintf(stderr, "enter 1-%u\n", (unsigned)n);
    }
}

static void ui_notice(void *user, int kind, const char *text)
{
    (void)user;
    if (kind == MUSE_NOTICE_CHECKPOINT)
        fprintf(stderr, "Meta needs a security check. Open this in a browser,"
                        " finish it, then run login again:\n  %s\n", text);
    else
        fprintf(stderr, "%s\n", text);
}

static void auth_report(muse_auth *au, const char *what, int rc)
{
    fprintf(stderr, "%s failed: %s", what, muse_strerror(rc));
    if (rc == MUSE_EAUTH || rc == MUSE_EREMOTE) {
        if (rc == MUSE_EAUTH)
            fprintf(stderr, " - %s",
                    muse_auth_error_name(muse_auth_error(au)));
        if (muse_auth_http_status(au))
            fprintf(stderr, " (HTTP %d", muse_auth_http_status(au));
        if (muse_auth_problem_type(au)[0])
            fprintf(stderr, ", %s", muse_auth_problem_type(au));
        if (muse_auth_http_status(au))
            fputc(')', stderr);
        if (muse_auth_problem_detail(au)[0])
            fprintf(stderr, ": %s", muse_auth_problem_detail(au));
    }
    fputc('\n', stderr);
}

static unsigned long unix_now(void *user)
{
    time_t t = time(NULL);
    (void)user;
    return t > 0 ? (unsigned long)t : 0UL; /* POSIX: seconds since epoch */
}

static muse_auth *auth_open(const muse_platform *pf, muse_posix_tls *tls,
                            const session *s)
{
    muse_auth_config ac;
    muse_auth *au = NULL;
    muse_auth_config_init(&ac);
    ac.platform = *pf;
    muse_posix_tls_transport(tls, &ac.transport);
    ac.user_agent = getenv("MUSE_USER_AGENT");
    /* testing against a local mock only */
    ac.api_base = getenv("MUSE_API_BASE");
    ac.proton_url = getenv("MUSE_PROTON_URL");
    ac.device_id = s->device_id[0] ? s->device_id : NULL;
    ac.unix_time = unix_now;
    if (muse_auth_new(&ac, &au) != MUSE_OK)
        return NULL;
    return au;
}

static void adopt_tokens(session *s, muse_tokens *t)
{
    session_clear(s);
    s->access = t->access_token ? strdup(t->access_token) : NULL;
    s->refresh = t->refresh_token ? strdup(t->refresh_token) : NULL;
}

/* Fetch VMs; on a rejected access token refresh once and retry. */
static int fetch_vms(muse_auth *au, session *s, muse_vm_list *l)
{
    muse_tokens t;
    int rc = MUSE_EAUTH;

    if (s->access) {
        rc = muse_auth_fetch_vms(au, s->access, l);
        if (rc != MUSE_EAUTH || muse_auth_error(au) != MUSE_AUTHERR_REJECTED)
            return rc;
    }
    if (!s->refresh)
        return rc;
    fprintf(stderr, "* refreshing access token\n");
    rc = muse_auth_refresh(au, s->refresh, &t);
    if (rc != MUSE_OK) {
        auth_report(au, "refresh", rc);
        if (rc == MUSE_EAUTH)
            fprintf(stderr, "session expired: run 'muse-cli login'\n");
        return rc;
    }
    adopt_tokens(s, &t);
    muse_tokens_free(au, &t);
    if (session_save(s) != 0)
        fprintf(stderr, "warning: could not update %s\n", s->path);
    return muse_auth_fetch_vms(au, s->access, l);
}

static const char *vm_kind_name(const muse_vm *v)
{
    return v->vm_type ? v->vm_type : "unknown type";
}

static void print_vms(const muse_vm_list *l)
{
    size_t i;
    for (i = 0; i < l->n; i++) {
        const muse_vm *v = &l->vms[i];
        char url[512], id[256];
        int g = muse_vm_gateway(v, url, sizeof url, id, sizeof id);
        fprintf(stderr, "  %s%s  [%s]%s%s\n", v->vm_name ? v->vm_name :
                v->vm_id ? v->vm_id : "?", v->is_default ? " (default)" : "",
                vm_kind_name(v), v->notary_token ? " notary" : "",
                g == MUSE_OK ? "" : "  (gateway URL not usable)");
    }
}

static int cmd_login(const muse_platform *pf, muse_posix_tls *tls,
                     session *s)
{
    muse_auth_ui ui;
    muse_tokens t;
    muse_vm_list l;
    muse_auth *au;
    int rc;

    if (!s->device_id[0] && new_device_id(pf, s->device_id,
                                          sizeof s->device_id) != 0)
        return MUSE_ERANDOM;
    au = auth_open(pf, tls, s);
    if (!au)
        return MUSE_ENOMEM;
    ui.user = NULL;
    ui.prompt = ui_prompt;
    ui.choose = ui_choose;
    ui.notice = ui_notice;
    rc = muse_auth_login(au, &ui, &t);
    if (rc != MUSE_OK) {
        if (rc == MUSE_EIO && muse_posix_tls_error(tls)[0])
            fprintf(stderr, "[%s]\n", muse_posix_tls_error(tls));
        auth_report(au, "login", rc);
        muse_auth_free(au);
        return rc;
    }
    adopt_tokens(s, &t);
    muse_tokens_free(au, &t);
    if (session_save(s) != 0) {
        fprintf(stderr, "could not write %s\n", s->path);
        muse_auth_free(au);
        return MUSE_EIO;
    }
    fprintf(stderr, "Logged in. Session saved to %s%s\n", s->path,
            s->refresh ? "" : " (no refresh token: log in again when it"
                              " expires)");
    rc = muse_auth_fetch_vms(au, s->access, &l);
    if (rc == MUSE_OK) {
        fprintf(stderr, "VMs:\n");
        print_vms(&l);
        muse_vm_list_free(au, &l);
    } else {
        auth_report(au, "VM lookup", rc);
        rc = MUSE_OK; /* login itself succeeded */
    }
    muse_auth_free(au);
    return rc;
}

static int cmd_vms(const muse_platform *pf, muse_posix_tls *tls, session *s)
{
    muse_vm_list l;
    muse_auth *au = auth_open(pf, tls, s);
    int rc;
    if (!au)
        return MUSE_ENOMEM;
    rc = fetch_vms(au, s, &l);
    if (rc == MUSE_OK) {
        print_vms(&l);
        muse_vm_list_free(au, &l);
    } else {
        auth_report(au, "VM lookup", rc);
    }
    muse_auth_free(au);
    return rc;
}

static int cmd_logout(const muse_platform *pf, muse_posix_tls *tls,
                      session *s)
{
    muse_auth *au = auth_open(pf, tls, s);
    int rc = MUSE_OK;
    if (!au)
        return MUSE_ENOMEM;
    if (s->access) {
        rc = muse_auth_logout(au, s->access);
        if (rc != MUSE_OK)
            auth_report(au, "server logout", rc);
    }
    muse_auth_free(au);
    if (unlink(s->path) != 0 && errno != ENOENT) {
        fprintf(stderr, "could not delete %s\n", s->path);
        return MUSE_EIO;
    }
    fprintf(stderr, "Session file removed.\n");
    return rc;
}

static void on_state(void *user, int state, int err)
{
    app *a = (app *)user;
    static const char *const names[] = { "idle", "connecting", "handshake",
                                         "ready", "closed" };
    if (a->verbose && state >= 0 && state <= 4)
        fprintf(stderr, "* state: %s%s%s\n", names[state],
                err ? " - " : "", err ? muse_strerror(err) : "");
}

/* ---- history ---- */

static void on_history(void *user, int err, int status, const char *body,
                       size_t n)
{
    app *a = (app *)user;
    muse_json_val root, evs, key, ev, seq;
    size_t it = 0;
    unsigned long s;

    a->got_history = 1;
    if (err != MUSE_OK) {
        fprintf(stderr, "history failed: %s (HTTP %d)\n", muse_strerror(err),
                status);
        a->history_err = err;
        return;
    }
    if (muse_json_parse(body, n, &root) != 0 ||
        muse_json_get_in(&root, "chat_events", &evs) != 0 ||
        evs.type != MUSE_JSON_ARRAY) {
        fprintf(stderr, "history: unexpected response\n");
        a->history_err = MUSE_EPROTO;
        return;
    }
    while (muse_json_iter(&evs, &it, &key, &ev) == 1) {
        if (muse_json_get_in(&ev, "seq", &seq) == 0 &&
            muse_json_ulong(&seq, &s) == 0 && s > a->newest_seq)
            a->newest_seq = s;
        if (a->mode == 2) {
            fwrite(ev.p, 1, ev.n, stdout);
            fputc('\n', stdout);
        }
    }
}

/* ---- chat ---- */

static void on_ack(void *user, int err, const char *mid, const char *sid,
                   const char *detail)
{
    app *a = (app *)user;
    a->acked = 1;
    if (err != MUSE_OK) {
        fprintf(stderr, "send rejected: %s%s%s\n", muse_strerror(err),
                detail ? " - " : "", detail ? detail : "");
        a->fail = 1;
        return;
    }
    if (mid)
        snprintf(a->user_msg, sizeof a->user_msg, "%s", mid);
    if (sid)
        snprintf(a->session, sizeof a->session, "%s", sid);
    if (a->verbose)
        fprintf(stderr, "* message accepted\n");
}

static int is_reply(const app *a, const char *reply_to)
{
    if (a->mode == 1)
        return 1;
    if (!a->sent)
        return 0;
    /* before the ack arrives we cannot match ids; accept the first reply */
    return !a->user_msg[0] || !reply_to || strcmp(reply_to, a->user_msg) == 0;
}

static void on_start(void *user, const char *mid, const char *reply_to)
{
    app *a = (app *)user;
    if (!is_reply(a, reply_to))
        return;
    snprintf(a->cur_msg, sizeof a->cur_msg, "%s", mid);
    if (a->mode == 1)
        fputs("assistant: ", stdout);
}

static void on_text(void *user, const char *mid, const char *text, size_t n)
{
    app *a = (app *)user;
    if (!a->cur_msg[0] || strcmp(mid, a->cur_msg) != 0)
        return;
    fwrite(text, 1, n, stdout);
    fflush(stdout);
    a->printed = 1;
}

static void on_mdone(void *user, const char *mid, const char *reply_to,
                     const char *status)
{
    app *a = (app *)user;
    (void)reply_to;
    if (!a->cur_msg[0] || strcmp(mid, a->cur_msg) != 0)
        return;
    a->cur_msg[0] = '\0';
    if (a->printed)
        fputc('\n', stdout);
    a->printed = 0;
    if (strcmp(status, "completed") != 0)
        fprintf(stderr, "(reply %s)\n", status);
    if (a->mode == 0)
        a->done = 1;
}

static void on_event(void *user, const char *ev, const char *json, size_t n)
{
    app *a = (app *)user;
    (void)json;
    (void)n;
    if (a->verbose > 1)
        fprintf(stderr, "* event %s\n", ev);
}

static void on_subscribed(void *user, int err)
{
    app *a = (app *)user;
    if (err != MUSE_OK) {
        fprintf(stderr, "subscribe failed: %s\n", muse_strerror(err));
        a->fail = 1;
        return;
    }
    a->subscribed = 1;
    if (a->verbose)
        fprintf(stderr, "* subscribed\n");
}

static void on_end(void *user, int err)
{
    app *a = (app *)user;
    if (!a->done) {
        fprintf(stderr, "subscription ended: %s\n", muse_strerror(err));
        a->fail = 1;
    }
}

static void on_cancelled(void *user, int err, int status, const char *b,
                         size_t n)
{
    (void)user; (void)status; (void)b; (void)n;
    fprintf(stderr, "cancel: %s\n", err == MUSE_OK ? "ok" : muse_strerror(err));
}

/* Poll until *flag (or failure/interrupt) or the deadline. */
static int wait_for(app *a, const int *flag, long ms)
{
    long spent = 0;
    while (!*flag && !a->fail && !interrupted) {
        int rc = muse_poll(a->c, 200);
        if (rc != MUSE_OK) {
            fprintf(stderr, "connection lost: %s\n", muse_strerror(rc));
            return rc;
        }
        spent += 200; /* upper bound is fine for a CLI */
        if (ms >= 0 && spent >= ms) {
            fprintf(stderr, "timed out\n");
            return MUSE_ETIMEOUT;
        }
    }
    return *flag ? MUSE_OK : interrupted ? MUSE_ECANCELLED : MUSE_EREMOTE;
}

static int usage(void)
{
    fprintf(stderr,
            "usage: muse-cli [-v] [-t FILE] login | logout | vms\n"
            "       muse-cli [-v] [-t FILE] send \"message\"\n"
            "       muse-cli [-v] [-t FILE] listen\n"
            "       muse-cli [-v] [-t FILE] history [N]\n"
            "session file: -t FILE, $MUSE_TOKEN_FILE or"
            " ~/.config/muse-cli/session\n"
            "without a session: MUSE_VM_ID, MUSE_GATEWAY_TOKEN"
            " [, MUSE_NOTARY_TOKEN]\n"
            "optional: MUSE_GATEWAY_URL, MUSE_CA_FILE, MUSE_TIMEZONE,"
            " MUSE_USER_AGENT\n");
    return 2;
}

int main(int argc, char **argv)
{
    app a;
    muse_config cfg;
    muse_platform pf;
    muse_posix_tls *tls;
    muse_chat_handlers h;
    muse_chat_cursor cur;
    muse_chat_send_opts so;
    session sess;
    creds cr;
    muse_vm_list vms;
    muse_auth *au = NULL;
    char gw_url[512], gw_vm[256];
    const char *tfile = NULL, *cmd;
    int i = 1, rc, never = 0, have;

    memset(&a, 0, sizeof a);
    memset(&sess, 0, sizeof sess);
    memset(&cr, 0, sizeof cr);
    vms.vms = NULL;
    vms.n = 0;
    for (; i < argc && argv[i][0] == '-'; i++) {
        if (strcmp(argv[i], "-v") == 0)
            a.verbose++;
        else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc)
            tfile = argv[++i];
        else
            return usage();
    }
    if (i >= argc)
        return usage();
    cmd = argv[i];
    if (strcmp(cmd, "send") == 0 && i + 1 < argc && argv[i + 1][0]) {
        a.mode = 0;
        a.text = argv[i + 1];
    } else if (strcmp(cmd, "listen") == 0) {
        a.mode = 1;
    } else if (strcmp(cmd, "history") == 0) {
        a.mode = 2;
        a.history_n = i + 1 < argc ? (unsigned)atoi(argv[i + 1]) : 10;
    } else if (strcmp(cmd, "login") != 0 && strcmp(cmd, "logout") != 0 &&
               strcmp(cmd, "vms") != 0) {
        return usage();
    }
    if (session_path(&sess, tfile) != 0) {
        fprintf(stderr, "no session file path (set HOME or use -t)\n");
        return 2;
    }
    have = session_load(&sess);
    if (have < 0) {
        fprintf(stderr, "cannot read %s\n", sess.path);
        return 1;
    }

    if (muse_posix_tls_new(NULL, 10000, &tls) != MUSE_OK) {
        fprintf(stderr, "TLS init failed (no CA bundle? set MUSE_CA_FILE)\n");
        session_clear(&sess);
        return 1;
    }
    muse_posix_platform(&pf, a.verbose ? MUSE_LOG_INFO : MUSE_LOG_WARN);

    if (strcmp(cmd, "login") == 0 || strcmp(cmd, "logout") == 0 ||
        strcmp(cmd, "vms") == 0) {
        if (strcmp(cmd, "login") == 0)
            rc = cmd_login(&pf, tls, &sess);
        else if (strcmp(cmd, "logout") == 0)
            rc = have == 0 ? cmd_logout(&pf, tls, &sess) : MUSE_OK;
        else if (have != 0 || (!sess.access && !sess.refresh)) {
            fprintf(stderr, "not logged in: run 'muse-cli login'\n");
            rc = MUSE_EARG;
        } else
            rc = cmd_vms(&pf, tls, &sess);
        session_clear(&sess);
        muse_posix_tls_free(tls);
        return rc == MUSE_OK ? 0 : 1;
    }

    muse_config_init(&cfg);
    cfg.platform = pf;
    cfg.gateway_url = getenv("MUSE_GATEWAY_URL");
    if (have == 0 && (sess.access || sess.refresh)) {
        const muse_vm *v;
        au = auth_open(&pf, tls, &sess);
        rc = au ? fetch_vms(au, &sess, &vms) : MUSE_ENOMEM;
        if (rc != MUSE_OK) {
            if (au)
                auth_report(au, "VM lookup", rc);
            goto out;
        }
        v = muse_vm_list_default(&vms);
        rc = muse_vm_gateway(v, gw_url, sizeof gw_url, gw_vm, sizeof gw_vm);
        if (rc != MUSE_OK) {
            fprintf(stderr, "VM URL not usable: %s\n", muse_strerror(rc));
            goto out;
        }
        if (a.verbose)
            fprintf(stderr, "* VM %s [%s]\n", gw_vm, vm_kind_name(v));
        cr.vm_id = gw_vm;
        cr.gateway_token = v->auth_token;
        cr.notary_token = v->notary_token;
        if (!cfg.gateway_url)
            cfg.gateway_url = gw_url;
    } else {
        cr.vm_id = getenv("MUSE_VM_ID");
        cr.gateway_token = getenv("MUSE_GATEWAY_TOKEN");
        cr.notary_token = getenv("MUSE_NOTARY_TOKEN");
        if (!cr.vm_id || !cr.gateway_token) {
            fprintf(stderr, "not logged in: run 'muse-cli login' (or set"
                            " MUSE_VM_ID and MUSE_GATEWAY_TOKEN)\n");
            rc = MUSE_EARG;
            goto out;
        }
    }
    session_clear(&sess);
    muse_posix_tls_transport(tls, &cfg.transport);
    cfg.get_credentials = get_creds;
    cfg.credentials_user = &cr;
    if (muse_client_new(&cfg, &a.c) != MUSE_OK) {
        fprintf(stderr, "bad configuration (check MUSE_GATEWAY_URL)\n");
        rc = MUSE_EARG;
        goto out;
    }
    muse_set_state_callback(a.c, on_state, &a);
    signal(SIGINT, on_sigint);

    rc = muse_connect_wait(a.c, 20000);
    if (rc != MUSE_OK) {
        fprintf(stderr, "connect failed: %s", muse_strerror(rc));
        if (muse_upgrade_status(a.c) && muse_upgrade_status(a.c) != 101)
            fprintf(stderr, " (HTTP %d)", muse_upgrade_status(a.c));
        if (muse_close_code(a.c))
            fprintf(stderr, " (close code %d)", muse_close_code(a.c));
        if (muse_posix_tls_error(tls)[0])
            fprintf(stderr, " [%s]", muse_posix_tls_error(tls));
        fputc('\n', stderr);
        goto out;
    }
    if (a.verbose)
        fprintf(stderr, "* connected (%s VM)\n",
                muse_vm_kind(a.c) == MUSE_VM_CONFIDENTIAL ? "confidential"
                                                          : "standard");

    /* newest seq, so the subscription only replays new events */
    rc = (int)muse_chat_history(a.c, a.mode == 2 ? a.history_n : 1, 0, NULL,
                                on_history, &a);
    if (rc < 0 || (rc = wait_for(&a, &a.got_history, 30000)) != MUSE_OK ||
        a.history_err) {
        rc = rc < 0 ? rc : a.history_err ? a.history_err : rc;
        goto out;
    }
    if (a.mode == 2)
        goto out;

    memset(&h, 0, sizeof h);
    h.on_message_start = on_start;
    h.on_text = on_text;
    h.on_message_done = on_mdone;
    h.on_event = on_event;
    h.on_subscribed = on_subscribed;
    h.on_end = on_end;
    cur.stream_seq = 0;
    cur.chat_event_seq = a.newest_seq;
    rc = (int)muse_chat_subscribe(a.c, &cur, NULL, &h, &a);
    if (rc < 0 || (rc = wait_for(&a, &a.subscribed, 30000)) != MUSE_OK)
        goto out;

    if (a.mode == 1) {
        rc = wait_for(&a, &never, -1);
        goto out;
    }
    memset(&so, 0, sizeof so);
    so.timezone = getenv("MUSE_TIMEZONE");
    rc = (int)muse_chat_send(a.c, a.text, &so, on_ack, &a);
    if (rc < 0) {
        fprintf(stderr, "send failed: %s\n", muse_strerror(rc));
        goto out;
    }
    a.sent = 1;
    rc = wait_for(&a, &a.done, REPLY_TIMEOUT_MS);
    if (interrupted && muse_state(a.c) == MUSE_STATE_READY) {
        /* Ctrl-C during a reply: stop the assistant turn as well */
        interrupted = 0;
        if (muse_chat_cancel(a.c, a.session[0] ? a.session : NULL,
                             on_cancelled, &a) > 0)
            (void)muse_poll(a.c, 2000);
    }

out:
    if (a.c)
        muse_client_free(a.c);
    if (au) {
        muse_vm_list_free(au, &vms);
        muse_auth_free(au);
    }
    session_clear(&sess);
    muse_posix_tls_free(tls);
    return rc == MUSE_OK ? 0 : 1;
}
