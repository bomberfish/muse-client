/* muse-cli - minimal command-line Muse chat client (POSIX example).
 *
 *   muse-cli [-v] send "message"   send one message, stream the reply
 *   muse-cli [-v] listen           print assistant messages as they stream
 *   muse-cli [-v] history [N]      print the last N chat events (raw JSON)
 *
 * Credentials come from the environment and are never printed:
 *   MUSE_VM_ID, MUSE_GATEWAY_TOKEN, optional MUSE_NOTARY_TOKEN,
 *   optional MUSE_GATEWAY_URL, MUSE_CA_FILE, MUSE_TIMEZONE.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "muse/muse.h"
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

static int env_creds(void *user, muse_credentials *cr)
{
    (void)user;
    cr->vm_id = getenv("MUSE_VM_ID");
    cr->gateway_token = getenv("MUSE_GATEWAY_TOKEN");
    cr->notary_token = getenv("MUSE_NOTARY_TOKEN");
    return cr->vm_id && cr->gateway_token ? 0 : -1;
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
            "usage: muse-cli [-v] send \"message\"\n"
            "       muse-cli [-v] listen\n"
            "       muse-cli [-v] history [N]\n"
            "env: MUSE_VM_ID, MUSE_GATEWAY_TOKEN [, MUSE_NOTARY_TOKEN,"
            " MUSE_GATEWAY_URL, MUSE_CA_FILE, MUSE_TIMEZONE]\n");
    return 2;
}

int main(int argc, char **argv)
{
    app a;
    muse_config cfg;
    muse_posix_tls *tls;
    muse_chat_handlers h;
    muse_chat_cursor cur;
    muse_chat_send_opts so;
    int i = 1, rc, never = 0;

    memset(&a, 0, sizeof a);
    while (i < argc && strcmp(argv[i], "-v") == 0) {
        a.verbose++;
        i++;
    }
    if (i >= argc)
        return usage();
    if (strcmp(argv[i], "send") == 0 && i + 1 < argc && argv[i + 1][0]) {
        a.mode = 0;
        a.text = argv[i + 1];
    } else if (strcmp(argv[i], "listen") == 0) {
        a.mode = 1;
    } else if (strcmp(argv[i], "history") == 0) {
        a.mode = 2;
        a.history_n = i + 1 < argc ? (unsigned)atoi(argv[i + 1]) : 10;
    } else {
        return usage();
    }
    if (!getenv("MUSE_VM_ID") || !getenv("MUSE_GATEWAY_TOKEN")) {
        fprintf(stderr, "set MUSE_VM_ID and MUSE_GATEWAY_TOKEN\n");
        return 2;
    }

    if (muse_posix_tls_new(NULL, 10000, &tls) != MUSE_OK) {
        fprintf(stderr, "TLS init failed (no CA bundle? set MUSE_CA_FILE)\n");
        return 1;
    }
    muse_config_init(&cfg);
    muse_posix_platform(&cfg.platform, a.verbose ? MUSE_LOG_INFO : MUSE_LOG_WARN);
    muse_posix_tls_transport(tls, &cfg.transport);
    cfg.get_credentials = env_creds;
    cfg.gateway_url = getenv("MUSE_GATEWAY_URL");
    if (muse_client_new(&cfg, &a.c) != MUSE_OK) {
        fprintf(stderr, "bad configuration (check MUSE_GATEWAY_URL)\n");
        muse_posix_tls_free(tls);
        return 1;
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
    muse_client_free(a.c);
    muse_posix_tls_free(tls);
    return rc == MUSE_OK ? 0 : 1;
}
