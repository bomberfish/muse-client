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
 * Voice (file based; the library does no audio I/O):
 *   muse-cli [-f] dictate IN       speech to text: print the transcript
 *   muse-cli [-o OUT] speak "text" text to speech: write MP3 to OUT
 *   muse-cli [-f] [-o OUT] voice IN
 *                                  one voice turn: dictate IN, send the
 *                                  transcript, print the reply and write
 *                                  it as MP3 to OUT
 * IN is a WAV file (PCM 8/16/24/32-bit or float, any rate and channel
 * count) or "-" for stdin: WAV, or raw signed 16-bit little-endian mono
 * at 24 kHz (e.g. from "rec -q -t raw -r 24000 -e signed -b 16 -c 1 -";
 * Ctrl-C ends the recording). Audio is sent at real-time pace unless -f
 * is given. OUT defaults to reply.mp3; "-" writes the MP3 to stdout (the
 * reply text then goes to stderr).
 * Voice environment: MUSE_TTS = auto (default: the VM, then HTTPS with the
 * session's access token), vm or https (speak then needs no VM);
 * MUSE_VOICE_ID (default: the VM's active voice); MUSE_OUTPUT_MODALITY
 * (default "voice"; empty to omit it from the voice turn's message).
 * MUSE_DICTATION = auto (default), vm or voyager: where speech is
 * recognised. auto asks the VM and, if that fails, a standard VM's audio
 * goes to Voyager, Meta's shared speech service, as in the official apps
 * (needs a session). A confidential VM's audio never leaves the VM.
 * MUSE_DICTATION_HEADERS = auto (default), web or native: headers of the
 * VM request; auto retries a server error once with the native ones.
 * MUSE_VOYAGER_URL, MUSE_VOYAGER_MODEL, MUSE_VOYAGER_MODE override
 * Voyager's defaults.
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
#include <poll.h>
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
#include "muse/muse_voice.h"
#include "muse/muse_voyager.h"
#include "muse/muse_audio.h"
#include "muse_posix.h"

#define REPLY_TIMEOUT_MS 180000L
#define VOICE_IN_MAX     (256UL * 1024 * 1024) /* WAV file size limit */
#define REPLY_TEXT_MAX   (64UL * 1024)         /* reply text to speak */
#define CHUNK_SAMPLES    4096                  /* as the reference */
#define REPLAY_LEAD_MS   11000.0 /* recorded audio sent ahead of real time
                                    on a retry: the reference pre-buffer */
#define DICTATE_WAIT_MS  60000.0 /* end of audio to result, overall; the
                                    library's own timeouts are shorter */

enum { M_SEND, M_LISTEN, M_HISTORY, M_DICTATE, M_SPEAK, M_VOICE };

typedef struct {
    muse_client *c;
    int verbose, mode; /* M_* */
    const char *text;
    unsigned history_n;
    FILE *txt;         /* reply text output */

    /* voice */
    const char *in_path, *out_path;
    int fast;
    int vdone, verr, vstatus;
    char vcode[64], vmsg[256];
    char *transcript;
    char *reply;
    size_t reply_n;
    unsigned char *mp3;
    size_t mp3_n, mp3_cap;
    int mp3_oom;
    char voice_id[256];
    int got_voice;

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
    ac.tts_url = getenv("MUSE_TTS_URL");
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
        if (a->mode == M_HISTORY) {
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
    if (a->mode == M_LISTEN)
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
    if (a->mode == M_LISTEN)
        fputs("assistant: ", a->txt);
}

static void on_text(void *user, const char *mid, const char *text, size_t n)
{
    app *a = (app *)user;
    if (!a->cur_msg[0] || strcmp(mid, a->cur_msg) != 0)
        return;
    fwrite(text, 1, n, a->txt);
    fflush(a->txt);
    a->printed = 1;
    if (a->mode == M_VOICE) {
        if (!a->reply)
            a->reply = (char *)calloc(1, REPLY_TEXT_MAX + 1);
        if (a->reply && n <= REPLY_TEXT_MAX - a->reply_n) {
            memcpy(a->reply + a->reply_n, text, n);
            a->reply_n += n;
        }
    }
}

static void on_mdone(void *user, const char *mid, const char *reply_to,
                     const char *status)
{
    app *a = (app *)user;
    (void)reply_to;
    if (!a->cur_msg[0] || strcmp(mid, a->cur_msg) != 0)
        return;
    a->cur_msg[0] = '\0';
    if (a->printed) {
        fputc('\n', a->txt);
        fflush(a->txt);
    }
    a->printed = 0;
    if (strcmp(status, "completed") != 0)
        fprintf(stderr, "(reply %s)\n", status);
    if (a->mode == M_SEND || a->mode == M_VOICE)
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

/* ---- voice ---- */

static double mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void vreset(app *a)
{
    a->vdone = 0;
    a->verr = MUSE_OK;
    a->vstatus = 0;
    a->vcode[0] = a->vmsg[0] = '\0';
}

static void vstore(app *a, int err, int status, const char *code,
                   const char *msg)
{
    a->vdone = 1;
    a->verr = err;
    a->vstatus = status;
    snprintf(a->vcode, sizeof a->vcode, "%s", code ? code : "");
    snprintf(a->vmsg, sizeof a->vmsg, "%s", msg ? msg : "");
}

/* "dictation failed: not supported (HTTP 404) [not_found]: no route" */
static void vreport(const app *a, const char *what)
{
    fprintf(stderr, "%s failed: %s", what, muse_strerror(a->verr));
    if (a->vstatus)
        fprintf(stderr, " (HTTP %d)", a->vstatus);
    if (a->vcode[0])
        fprintf(stderr, " [%s]", a->vcode);
    if (a->vmsg[0])
        fprintf(stderr, ": %s", a->vmsg);
    fputc('\n', stderr);
}

/* Audio input: a converted WAV in memory, or raw s16le on stdin. */
typedef struct {
    short *pcm;        /* WAV: mono 24 kHz samples */
    size_t n, pos;
    size_t cap;        /* raw: allocated samples (all are kept, so that a
                          failed attempt can be repeated) */
    int raw;           /* streaming raw stdin */
    unsigned char carry[2];
    size_t carry_n;
    int eof;
} audio_src;

static int read_all(FILE *f, unsigned char **out, size_t *n,
                    const unsigned char *head, size_t head_n)
{
    size_t cap = 1 << 16, len = head_n;
    unsigned char *b = (unsigned char *)malloc(cap);
    if (!b)
        return -1;
    memcpy(b, head, head_n);
    for (;;) {
        size_t k;
        if (len == cap) {
            unsigned char *nb;
            if (cap >= VOICE_IN_MAX) {
                free(b);
                fprintf(stderr, "audio input too large\n");
                return -1;
            }
            nb = (unsigned char *)realloc(b, cap * 2);
            if (!nb) {
                free(b);
                return -1;
            }
            b = nb;
            cap *= 2;
        }
        k = fread(b + len, 1, cap - len, f);
        len += k;
        if (k == 0) {
            if (ferror(f)) {
                free(b);
                return -1;
            }
            break;
        }
    }
    *out = b;
    *n = len;
    return 0;
}

/* WAV bytes -> mono 16-bit at MUSE_DICTATION_RATE. */
static int wav_to_src(const unsigned char *buf, size_t n, audio_src *src,
                      int verbose)
{
    muse_wav_info w;
    muse_resampler r;
    short *mono, *out;
    size_t got;
    int rc = muse_wav_parse(buf, n, &w);
    if (rc != 0) {
        fprintf(stderr, "%s\n", rc == -2 ? "unsupported WAV encoding (use"
                " PCM or float)" : "not a valid WAV file");
        return -1;
    }
    if (verbose)
        fprintf(stderr, "* WAV: %u ch, %lu Hz, %u-bit %s, %.1f s\n",
                w.channels, w.rate, w.bits,
                w.format == MUSE_WAV_FLOAT ? "float" : "PCM",
                (double)w.frames / (double)w.rate);
    if (w.frames == 0) {
        fprintf(stderr, "WAV file has no samples\n");
        return -1;
    }
    mono = (short *)malloc(w.frames * sizeof *mono);
    if (!mono)
        return -1;
    muse_pcm_to_mono16(buf + w.data_off, w.frames, &w, mono);
    if (w.rate == MUSE_DICTATION_RATE) {
        src->pcm = mono;
        src->n = w.frames;
        return 0;
    }
    if (muse_resampler_init(&r, w.rate, MUSE_DICTATION_RATE) != 0) {
        free(mono);
        return -1;
    }
    out = (short *)malloc(muse_resampler_max_out(&r, w.frames) * sizeof *out);
    if (!out) {
        free(mono);
        return -1;
    }
    got = muse_resampler_run(&r, mono, w.frames, out);
    free(mono);
    src->pcm = out;
    src->n = got;
    return 0;
}

static int src_open(const char *path, audio_src *src, int verbose)
{
    unsigned char *buf, head[4];
    size_t n, k = 0;
    int rc;
    memset(src, 0, sizeof *src);
    if (strcmp(path, "-") == 0) {
        while (k < 4) {
            ssize_t r = read(0, head + k, 4 - k);
            if (r <= 0)
                break;
            k += (size_t)r;
        }
        if (k == 4 && memcmp(head, "RIFF", 4) == 0) {
            if (read_all(stdin, &buf, &n, head, 4) != 0)
                return -1;
        } else {
            /* raw s16le: keep what was read */
            src->raw = 1;
            src->cap = 1 << 16;
            src->pcm = (short *)malloc(src->cap * sizeof *src->pcm);
            if (!src->pcm)
                return -1;
            src->n = k / 2;
            if (k >= 2)
                src->pcm[0] = (short)(head[0] | (head[1] << 8));
            if (k >= 4)
                src->pcm[1] = (short)(head[2] | (head[3] << 8));
            if (k & 1) {
                src->carry[0] = head[k - 1];
                src->carry_n = 1;
            }
            src->eof = k < 4;
            if (verbose)
                fprintf(stderr, "* raw s16le 24 kHz mono on stdin\n");
            return 0;
        }
    } else {
        FILE *f = fopen(path, "rb");
        if (!f) {
            fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
            return -1;
        }
        rc = read_all(f, &buf, &n, head, 0);
        fclose(f);
        if (rc != 0)
            return -1;
    }
    rc = wav_to_src(buf, n, src, verbose);
    free(buf);
    return rc;
}

/* Up to max samples; 0 at the end, -1 on a read error, -2 when the
 * connection failed. Raw stdin is read as it
 * arrives, while c keeps being polled (heartbeats, server records). */
static long src_read(audio_src *src, muse_client *c, short *out, size_t max)
{
    unsigned char b[2 * CHUNK_SAMPLES];
    size_t k = 0, i;
    if (src->pos < src->n) {
        k = src->n - src->pos < max ? src->n - src->pos : max;
        memcpy(out, src->pcm + src->pos, k * sizeof *out);
        src->pos += k;
        return (long)k;
    }
    if (!src->raw || src->eof)
        return 0;
    if (max > CHUNK_SAMPLES)
        max = CHUNK_SAMPLES;
    memcpy(b, src->carry, src->carry_n);
    k = src->carry_n;
    /* fill the chunk at the producer's pace (e.g. rec) */
    while (k < 2 * max && !interrupted) {
        struct pollfd p;
        ssize_t r;
        int pr;
        p.fd = 0;
        p.events = POLLIN;
        pr = poll(&p, 1, 50);
        if (pr < 0 && errno == EINTR)
            break;
        if (pr < 0)
            return -1;
        if (pr == 0) {
            if (muse_poll(c, 0) != MUSE_OK)
                return -2;
            continue;
        }
        r = read(0, b + k, 2 * max - k);
        if (r < 0 && errno == EINTR)
            break;
        if (r < 0)
            return -1;
        if (r == 0) {
            src->eof = 1;
            break;
        }
        k += (size_t)r;
    }
    if (src->n + k / 2 > src->cap) {
        short *np = src->cap * 2 * sizeof *np > VOICE_IN_MAX ? NULL
                    : (short *)realloc(src->pcm, src->cap * 2 * sizeof *np);
        if (!np) {
            errno = ENOMEM;
            return -1;
        }
        src->pcm = np;
        src->cap *= 2;
    }
    for (i = 0; i + 1 < k; i += 2) {
        int v = b[i] | (b[i + 1] << 8);
        out[i / 2] = (short)(v >= 32768 ? v - 65536 : v);
    }
    memcpy(src->pcm + src->n, out, k / 2 * sizeof *out);
    src->n += k / 2;
    src->pos = src->n;
    src->carry_n = k & 1;
    if (src->carry_n)
        src->carry[0] = b[k - 1];
    return (long)(k / 2);
}

static void d_session(void *u, const char *sid, const char *rid)
{
    app *a = (app *)u;
    (void)rid;
    if (a->verbose)
        fprintf(stderr, "* dictation session %s\n", sid);
}

static void d_partial(void *u, const char *t)
{
    app *a = (app *)u;
    if (a->verbose)
        fprintf(stderr, "* hearing: %s\n", t);
}

static void d_final(void *u, const char *t)
{
    app *a = (app *)u;
    free(a->transcript);
    a->transcript = strdup(t);
}

static void v_done(void *u, int err, int status, const char *code,
                   const char *msg)
{
    vstore((app *)u, err, status, code, msg);
}

/* One recognition attempt: the VM, or Voyager when v is set. */
typedef struct {
    app *a;
    muse_voyager *v;
    long id;
} dict_try;

/* Wait for events; the gateway connection is kept alive either way. */
static int try_poll(dict_try *d, long ms)
{
    int rc;
    if (d->v && (rc = muse_voyager_poll(d->v, ms)) != MUSE_OK)
        return rc;
    return muse_poll(d->a->c, d->v ? 0 : ms);
}

static int try_write(dict_try *d, const short *s, size_t n)
{
    return d->v ? muse_voyager_write(d->v, s, n)
                : muse_dictation_write(d->a->c, d->id, s, n);
}

static int try_finish(dict_try *d)
{
    return d->v ? muse_voyager_finish(d->v)
                : muse_dictation_finish(d->a->c, d->id);
}

/* Stream the input to d; the outcome is in a->vdone, a->verr etc. Returns
 * an error when the program cannot go on (input or gateway failure).
 * lead_ms: how far recorded audio may run ahead of real time. */
static int stream_audio(dict_try *d, audio_src *src, double lead_ms)
{
    app *a = d->a;
    short buf[CHUNK_SAMPLES];
    double t0 = mono_ms(), t1;
    unsigned long sent = 0;
    long n;
    int rc;

    while (!a->vdone && !interrupted) {
        n = src_read(src, a->c, buf, CHUNK_SAMPLES);
        if (n == -2) {
            fprintf(stderr, "connection lost\n");
            return MUSE_EIO;
        }
        if (n < 0) {
            fprintf(stderr, "reading audio failed: %s\n", strerror(errno));
            return MUSE_EIO;
        }
        if (n == 0) {
            if (src->raw && !src->eof)
                continue; /* poll interrupted without data */
            break;
        }
        /* real-time pace, like a microphone */
        for (;;) {
            double due = t0 - lead_ms + (double)(sent + (unsigned long)n) *
                              1000.0 / (double)MUSE_DICTATION_RATE;
            double now = mono_ms();
            long wait = a->fast || now >= due ? 0 : (long)(due - now) + 1;
            rc = try_poll(d, wait);
            if (rc != MUSE_OK) {
                fprintf(stderr, "connection lost: %s\n", muse_strerror(rc));
                return rc;
            }
            if (!wait || a->vdone)
                break;
        }
        if (a->vdone)
            break;
        rc = try_write(d, buf, (size_t)n);
        if (rc != MUSE_OK && !a->vdone) {
            fprintf(stderr, "sending audio failed: %s\n", muse_strerror(rc));
            return rc;
        }
        sent += (unsigned long)n;
    }
    if (interrupted) {
        interrupted = 0; /* Ctrl-C while recording: end of audio */
        src->eof = 1;    /* also for a repeated attempt */
        fputs("\n", stderr);
    }
    if (a->verbose)
        fprintf(stderr, "* %.1f s of audio read for this attempt\n",
                (double)sent / (double)MUSE_DICTATION_RATE);
    if (!a->vdone && (rc = try_finish(d)) != MUSE_OK && !a->vdone) {
        fprintf(stderr, "dictation failed: %s\n", muse_strerror(rc));
        return rc;
    }
    t1 = mono_ms() + DICTATE_WAIT_MS;
    while (!a->vdone) {
        if (interrupted)
            return MUSE_ECANCELLED;
        if (mono_ms() >= t1) {
            fprintf(stderr, "timed out\n");
            return MUSE_ETIMEOUT;
        }
        rc = try_poll(d, 200);
        if (rc != MUSE_OK) {
            fprintf(stderr, "connection lost: %s\n", muse_strerror(rc));
            return rc;
        }
    }
    return MUSE_OK;
}

static const muse_dictation_handlers DICT_HANDLERS = {
    d_session, d_partial, d_final, v_done
};

/* bearer: send the native client's headers with this gateway token. */
static int dictate_vm(app *a, audio_src *src, const char *bearer, double lead)
{
    muse_dictation_opts o;
    dict_try d;
    int rc;

    memset(&o, 0, sizeof o);
    if (bearer) {
        o.app_id = MUSE_DICTATION_NATIVE_APP_ID;
        o.bearer = bearer;
    }
    d.a = a;
    d.v = NULL;
    vreset(a);
    if (a->verbose)
        fprintf(stderr, "* dictation: VM, %s headers\n",
                bearer ? "native" : "web");
    d.id = muse_dictation_start_opts(a->c, &o, &DICT_HANDLERS, a);
    if (d.id < 0) {
        fprintf(stderr, "dictation failed: %s\n", muse_strerror((int)d.id));
        return (int)d.id;
    }
    rc = stream_audio(&d, src, lead);
    if (!a->vdone)
        muse_stream_cancel(a->c, d.id);
    return rc;
}

/* Voyager with the session's access token, on its own TLS connection. */
static int dictate_voyager(app *a, const muse_platform *pf, const session *s,
                           audio_src *src, double lead)
{
    muse_voyager_config vc;
    muse_posix_tls *t2;
    dict_try d;
    int rc;

    if (muse_posix_tls_new(NULL, 10000, &t2) != MUSE_OK)
        return MUSE_EIO;
    memset(&vc, 0, sizeof vc);
    vc.platform = *pf;
    muse_posix_tls_transport(t2, &vc.transport);
    vc.access_token = s->access;
    vc.url = getenv("MUSE_VOYAGER_URL");
    vc.model = getenv("MUSE_VOYAGER_MODEL");
    vc.mode = getenv("MUSE_VOYAGER_MODE");
    vc.user_agent = getenv("MUSE_USER_AGENT");
    d.a = a;
    d.id = 0;
    vreset(a);
    if (a->verbose)
        fprintf(stderr, "* dictation: Voyager\n");
    rc = muse_voyager_open(&vc, &DICT_HANDLERS, a, &d.v);
    if (rc != MUSE_OK) {
        fprintf(stderr, "Voyager connection failed: %s", muse_strerror(rc));
        if (muse_posix_tls_error(t2)[0])
            fprintf(stderr, " [%s]", muse_posix_tls_error(t2));
        fputc('\n', stderr);
    } else {
        rc = stream_audio(&d, src, lead);
        muse_voyager_free(d.v);
    }
    muse_posix_tls_free(t2);
    return rc;
}

/* A choice from the environment: its index in names, 0 if unset, -1 if
 * unknown. */
static int env_choice(const char *var, const char *const names[3])
{
    const char *v = getenv(var);
    int i;
    if (!v || !v[0])
        return 0;
    for (i = 0; i < 3; i++)
        if (strcmp(v, names[i]) == 0)
            return i;
    fprintf(stderr, "%s must be %s, %s or %s\n", var, names[0], names[1],
            names[2]);
    return -1;
}

/* Speech to text; a->transcript on success. */
static int run_dictation(app *a, const muse_platform *pf, const session *s,
                         const char *gw_token, audio_src *src)
{
    static const char *const WHERE[3] = { "auto", "vm", "voyager" };
    static const char *const HDRS[3] = { "auto", "web", "native" };
    int where = env_choice("MUSE_DICTATION", WHERE);
    int hdrs = env_choice("MUSE_DICTATION_HEADERS", HDRS);
    int standard = muse_vm_kind(a->c) == MUSE_VM_STANDARD;
    double lead = 0.0;
    int rc;

    if (where < 0 || hdrs < 0)
        return MUSE_EARG;
    if (where == 2 && !standard) {
        fprintf(stderr, "a confidential VM's audio is not sent to Voyager\n");
        return MUSE_EARG;
    }
    if (where == 2 && !s->access) {
        fprintf(stderr, "Voyager needs a session: run 'muse-cli login'\n");
        return MUSE_EAUTH;
    }
    if (src->raw)
        fprintf(stderr, "* listening (end the input or press Ctrl-C to"
                        " finish)\n");
    if (where != 2) {
        rc = dictate_vm(a, src, hdrs == 2 ? gw_token : NULL, lead);
        if (rc != MUSE_OK)
            return rc;
        if (a->verr != MUSE_OK)
            vreport(a, "VM dictation");
        if (hdrs == 0 && a->verr == MUSE_EREMOTE) {
            fprintf(stderr, "* trying again with the native client's"
                            " headers\n");
            src->pos = 0;
            lead = REPLAY_LEAD_MS;
            rc = dictate_vm(a, src, gw_token, lead);
            if (rc != MUSE_OK)
                return rc;
            if (a->verr != MUSE_OK)
                vreport(a, "VM dictation");
        }
        if (a->verr != MUSE_OK) {
            if (where == 1 || a->verr == MUSE_ECANCELLED ||
                muse_state(a->c) != MUSE_STATE_READY)
                return a->verr;
            if (!standard || !s->access) {
                fprintf(stderr, standard
                        ? "no Voyager fallback without a session: run"
                          " 'muse-cli login'\n"
                        : "no Voyager fallback for a confidential VM\n");
                return a->verr;
            }
            fprintf(stderr, "* falling back to Voyager\n");
        }
    }
    if (where == 2 || a->verr != MUSE_OK) {
        if (where != 2) {
            src->pos = 0;
            lead = REPLAY_LEAD_MS;
        }
        rc = dictate_voyager(a, pf, s, src, lead);
        if (rc != MUSE_OK)
            return rc;
        if (a->verr != MUSE_OK) {
            vreport(a, "Voyager dictation");
            return a->verr;
        }
    }
    if (!a->transcript || !a->transcript[0]) {
        fprintf(stderr, "dictation: no speech recognised\n");
        return MUSE_EPROTO;
    }
    return MUSE_OK;
}

static void on_mp3(void *u, const unsigned char *p, size_t n)
{
    app *a = (app *)u;
    if (a->mp3_oom)
        return;
    if (n > a->mp3_cap - a->mp3_n) {
        size_t cap = a->mp3_cap ? a->mp3_cap : 1 << 16;
        unsigned char *nb;
        while (cap - a->mp3_n < n)
            cap *= 2;
        nb = (unsigned char *)realloc(a->mp3, cap);
        if (!nb) {
            a->mp3_oom = 1;
            return;
        }
        a->mp3 = nb;
        a->mp3_cap = cap;
    }
    memcpy(a->mp3 + a->mp3_n, p, n);
    a->mp3_n += n;
}

static void on_voice(void *u, int err, const char *v)
{
    app *a = (app *)u;
    snprintf(a->voice_id, sizeof a->voice_id, "%s", v);
    a->got_voice = 1;
    if (a->verbose)
        fprintf(stderr, "* voice %s%s%s\n", v, err ? " (lookup failed: " : "",
                err ? muse_strerror(err) : "");
    if (a->verbose && err)
        fputs(")\n", stderr);
}

/* HTTPS TTS with the session's access token (refreshed once if needed).
 * Needs its own TLS connection: the gateway one stays open. */
static int tts_https(app *a, const muse_platform *pf, session *s,
                     const char *voice, const char *text)
{
    muse_posix_tls *t2;
    muse_auth *au;
    muse_tokens t;
    int rc = MUSE_EAUTH;

    if (!s->access && !s->refresh) {
        fprintf(stderr, "HTTPS TTS needs a session: run 'muse-cli login'\n");
        return MUSE_EAUTH;
    }
    if (muse_posix_tls_new(NULL, 10000, &t2) != MUSE_OK)
        return MUSE_EIO;
    au = auth_open(pf, t2, s);
    if (!au) {
        muse_posix_tls_free(t2);
        return MUSE_ENOMEM;
    }
    a->mp3_n = 0;
    a->mp3_oom = 0;
    if (s->access)
        rc = muse_auth_tts(au, s->access, voice, text, on_mp3, a);
    if (rc == MUSE_EAUTH && s->refresh &&
        (!s->access || muse_auth_error(au) == MUSE_AUTHERR_REJECTED)) {
        fprintf(stderr, "* refreshing access token\n");
        rc = muse_auth_refresh(au, s->refresh, &t);
        if (rc == MUSE_OK) {
            adopt_tokens(s, &t);
            muse_tokens_free(au, &t);
            if (session_save(s) != 0)
                fprintf(stderr, "warning: could not update %s\n", s->path);
            a->mp3_n = 0;
            rc = muse_auth_tts(au, s->access, voice, text, on_mp3, a);
        }
    }
    if (rc != MUSE_OK) {
        if (rc == MUSE_EIO && muse_posix_tls_error(t2)[0])
            fprintf(stderr, "[%s]\n", muse_posix_tls_error(t2));
        auth_report(au, "HTTPS TTS", rc);
    } else if (a->mp3_oom) {
        rc = MUSE_ENOMEM;
    }
    muse_auth_free(au);
    muse_posix_tls_free(t2);
    return rc;
}

static int write_mp3(const app *a)
{
    const char *path = a->out_path ? a->out_path : "reply.mp3";
    int to_stdout = strcmp(path, "-") == 0;
    FILE *f = to_stdout ? stdout : fopen(path, "wb");
    int ok;
    if (!f) {
        fprintf(stderr, "cannot write %s: %s\n", path, strerror(errno));
        return MUSE_EIO;
    }
    ok = fwrite(a->mp3, 1, a->mp3_n, f) == a->mp3_n;
    ok = (to_stdout ? fflush(f) : fclose(f)) == 0 && ok;
    if (!ok) {
        fprintf(stderr, "writing %s failed\n", path);
        return MUSE_EIO;
    }
    if (!to_stdout)
        fprintf(stderr, "* wrote %lu bytes of MP3 to %s\n",
                (unsigned long)a->mp3_n, path);
    return MUSE_OK;
}

/* Text to MP3: the VM's voice.speak, then (MUSE_TTS=auto) HTTPS TTS. */
static int run_speak(app *a, const muse_platform *pf, session *s,
                     const char *text)
{
    muse_speak_handlers sh;
    const char *mode = getenv("MUSE_TTS");
    const char *voice;
    int use_vm, use_https, rc = MUSE_EUNSUPPORTED;
    long id;

    if (!mode || !mode[0])
        mode = "auto";
    use_vm = strcmp(mode, "https") != 0;
    use_https = strcmp(mode, "vm") != 0;
    if (!use_vm && !use_https)
        return MUSE_EARG;

    voice = getenv("MUSE_VOICE_ID");
    if (voice && voice[0]) {
        snprintf(a->voice_id, sizeof a->voice_id, "%s", voice);
    } else if (!a->c) {
        snprintf(a->voice_id, sizeof a->voice_id, "%s", MUSE_VOICE_DEFAULT);
    } else {
        a->got_voice = 0;
        id = muse_voice_active_voice(a->c, on_voice, a);
        if (id < 0 || wait_for(a, &a->got_voice, 15000) != MUSE_OK) {
            if (interrupted || a->fail)
                return MUSE_ECANCELLED;
            snprintf(a->voice_id, sizeof a->voice_id, "%s",
                     MUSE_VOICE_DEFAULT);
        }
    }
    voice = a->voice_id;

    if (use_vm && a->c) {
        memset(&sh, 0, sizeof sh);
        sh.on_audio = on_mp3;
        sh.on_done = v_done;
        vreset(a);
        a->mp3_n = 0;
        a->mp3_oom = 0;
        id = muse_voice_speak(a->c, voice, text, &sh, a);
        if (id < 0) {
            fprintf(stderr, "speak failed: %s\n", muse_strerror((int)id));
            rc = (int)id;
        } else {
            rc = wait_for(a, &a->vdone, 60000);
            if (rc != MUSE_OK) {
                if (!a->vdone)
                    muse_stream_cancel(a->c, id);
                if (interrupted)
                    return MUSE_ECANCELLED;
            } else if ((rc = a->verr) != MUSE_OK) {
                vreport(a, "VM speak");
            } else if (a->mp3_oom) {
                rc = MUSE_ENOMEM;
            }
        }
    }
    if (rc != MUSE_OK && use_https) {
        if (use_vm)
            fprintf(stderr, "* falling back to HTTPS TTS\n");
        rc = tts_https(a, pf, s, voice, text);
    }
    return rc == MUSE_OK ? write_mp3(a) : rc;
}

static int usage(void)
{
    fprintf(stderr,
            "usage: muse-cli [-v] [-t FILE] login | logout | vms\n"
            "       muse-cli [-v] [-t FILE] send \"message\"\n"
            "       muse-cli [-v] [-t FILE] listen\n"
            "       muse-cli [-v] [-t FILE] history [N]\n"
            "       muse-cli [-v] [-t FILE] [-f] dictate IN.wav|-\n"
            "       muse-cli [-v] [-t FILE] [-o OUT.mp3|-] speak \"text\"\n"
            "       muse-cli [-v] [-t FILE] [-f] [-o OUT.mp3|-] voice"
            " IN.wav|-\n"
            "voice: IN is WAV, or raw s16le 24 kHz mono on stdin; -f sends"
            " audio faster than real time;\n"
            "       MUSE_DICTATION=auto|vm|voyager,"
            " MUSE_DICTATION_HEADERS=auto|web|native,\n"
            "       MUSE_TTS=auto|vm|https, MUSE_OUTPUT_MODALITY"
            " (default voice)\n"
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
    audio_src src;
    char gw_url[512], gw_vm[256];
    const char *tfile = NULL, *cmd;
    int i = 1, rc, never = 0, have;

    memset(&a, 0, sizeof a);
    memset(&sess, 0, sizeof sess);
    memset(&cr, 0, sizeof cr);
    memset(&src, 0, sizeof src);
    vms.vms = NULL;
    vms.n = 0;
    for (; i < argc && argv[i][0] == '-'; i++) {
        if (strcmp(argv[i], "-v") == 0)
            a.verbose++;
        else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc)
            tfile = argv[++i];
        else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc)
            a.out_path = argv[++i];
        else if (strcmp(argv[i], "-f") == 0)
            a.fast = 1;
        else
            return usage();
    }
    if (i >= argc)
        return usage();
    cmd = argv[i];
    a.txt = a.out_path && strcmp(a.out_path, "-") == 0 ? stderr : stdout;
    if (strcmp(cmd, "send") == 0 && i + 1 < argc && argv[i + 1][0]) {
        a.mode = M_SEND;
        a.text = argv[i + 1];
    } else if (strcmp(cmd, "speak") == 0 && i + 1 < argc && argv[i + 1][0]) {
        a.mode = M_SPEAK;
        a.text = argv[i + 1];
    } else if ((strcmp(cmd, "dictate") == 0 || strcmp(cmd, "voice") == 0) &&
               i + 1 < argc && argv[i + 1][0]) {
        a.mode = cmd[0] == 'd' ? M_DICTATE : M_VOICE;
        a.in_path = argv[i + 1];
    } else if (strcmp(cmd, "listen") == 0) {
        a.mode = M_LISTEN;
    } else if (strcmp(cmd, "history") == 0) {
        a.mode = M_HISTORY;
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
    /* read and convert the audio before connecting: fail early */
    if (a.in_path && src_open(a.in_path, &src, a.verbose) != 0) {
        session_clear(&sess);
        muse_posix_tls_free(tls);
        return 1;
    }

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

    if (a.mode == M_SPEAK && getenv("MUSE_TTS") &&
        strcmp(getenv("MUSE_TTS"), "https") == 0) {
        /* HTTPS TTS only: no gateway connection needed */
        rc = have == 0 ? run_speak(&a, &pf, &sess, a.text) : MUSE_EAUTH;
        if (have != 0)
            fprintf(stderr, "not logged in: run 'muse-cli login'\n");
        goto out;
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
    /* the voice commands keep the session for Voyager and HTTPS TTS */
    if (a.mode != M_SPEAK && a.mode != M_VOICE && a.mode != M_DICTATE)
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
    {
        /* no SA_RESTART: Ctrl-C must interrupt a blocking read */
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_sigint;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGINT, &sa, NULL);
    }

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

    if (a.mode == M_DICTATE || a.mode == M_VOICE) {
        rc = run_dictation(&a, &pf, &sess, cr.gateway_token, &src);
        if (rc != MUSE_OK)
            goto out;
        if (a.mode == M_DICTATE) {
            printf("%s\n", a.transcript);
            goto out;
        }
        fprintf(stderr, "you: %s\n", a.transcript);
        a.text = a.transcript;
    }
    if (a.mode == M_SPEAK) {
        rc = run_speak(&a, &pf, &sess, a.text);
        goto out;
    }

    /* newest seq, so the subscription only replays new events */
    rc = (int)muse_chat_history(a.c, a.mode == M_HISTORY ? a.history_n : 1, 0,
                                NULL, on_history, &a);
    if (rc < 0 || (rc = wait_for(&a, &a.got_history, 30000)) != MUSE_OK ||
        a.history_err) {
        rc = rc < 0 ? rc : a.history_err ? a.history_err : rc;
        goto out;
    }
    if (a.mode == M_HISTORY)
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

    if (a.mode == M_LISTEN) {
        rc = wait_for(&a, &never, -1);
        goto out;
    }
    memset(&so, 0, sizeof so);
    so.timezone = getenv("MUSE_TIMEZONE");
    if (a.mode == M_VOICE) {
        const char *om = getenv("MUSE_OUTPUT_MODALITY");
        so.dictation_used = 1;
        so.output_modality = om ? om : "voice";
    }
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
    if (rc == MUSE_OK && a.mode == M_VOICE) {
        if (!a.reply_n) {
            fprintf(stderr, "no reply text to speak\n");
            rc = MUSE_EPROTO;
        } else {
            rc = run_speak(&a, &pf, &sess, a.reply);
        }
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
    free(src.pcm);
    free(a.transcript);
    free(a.reply);
    free(a.mp3);
    return rc == MUSE_OK ? 0 : 1;
}
