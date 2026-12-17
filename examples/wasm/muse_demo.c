/* muse_demo.c - browser demo of libmuse (backends/wasm). C89.
 *
 * Exports a small API to demo.mjs: log in (built-in HTTP/1.1 client over a
 * pull socket, Asyncify), look up the VM, connect to the gateway (push
 * socket), subscribe to the chat and send messages. Tokens stay in this
 * module's memory: they are never handed to JavaScript, stored or logged,
 * and are wiped on logout / page unload.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "muse/muse.h"
#include "muse/muse_auth.h"
#include "muse/muse_json.h"
#include "muse_wasm.h"

/* ---- imports from library_demo.js ---- */
extern int demo_js_prompt(int kind, const char *hint, char *buf, size_t cap);
extern int demo_js_choose(int kind, const char *const *items, size_t n);
extern void demo_js_notice(int kind, const char *text);
extern void demo_js_event(const char *type, const char *a, const char *b);

static muse_platform pf;
static muse_wasm_socket *http_sock, *gw_sock;
static muse_auth *au;
static char *tok_access, *tok_refresh;
static char gw_url[512], gw_vm[256];
static char *gw_token, *gw_notary;
static muse_client *cl;
static unsigned long newest_seq;
static int subscribed;
static char cur_msg[128], last_user_msg[128];
static char msg[1024];

/* ---- helpers ---- */

static void cat(char *dst, size_t cap, const char *s)
{
    size_t n = strlen(dst), k = strlen(s);
    if (n + 1 >= cap)
        return;
    if (k > cap - n - 1)
        k = cap - n - 1;
    memcpy(dst + n, s, k);
    dst[n + k] = '\0';
}

static void cat_int(char *dst, size_t cap, long v)
{
    char t[24];
    sprintf(t, "%ld", v);
    cat(dst, cap, t);
}

static char *dup_str(const char *s)
{
    char *p;
    size_t n;
    if (!s)
        return NULL;
    n = strlen(s) + 1;
    p = (char *)malloc(n);
    if (p)
        memcpy(p, s, n);
    return p;
}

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

static void error_event(const char *what, int rc)
{
    msg[0] = '\0';
    cat(msg, sizeof msg, what);
    cat(msg, sizeof msg, " failed: ");
    cat(msg, sizeof msg, muse_strerror(rc));
    if (au && (rc == MUSE_EAUTH || rc == MUSE_EREMOTE)) {
        if (rc == MUSE_EAUTH) {
            cat(msg, sizeof msg, " - ");
            cat(msg, sizeof msg, muse_auth_error_name(muse_auth_error(au)));
        }
        if (muse_auth_http_status(au)) {
            cat(msg, sizeof msg, " (HTTP ");
            cat_int(msg, sizeof msg, muse_auth_http_status(au));
            if (muse_auth_problem_type(au)[0]) {
                cat(msg, sizeof msg, ", ");
                cat(msg, sizeof msg, muse_auth_problem_type(au));
            }
            cat(msg, sizeof msg, ")");
        }
        if (muse_auth_problem_detail(au)[0]) {
            cat(msg, sizeof msg, ": ");
            cat(msg, sizeof msg, muse_auth_problem_detail(au));
        }
    }
    if (rc == MUSE_EIO && muse_wasm_socket_error(http_sock)[0]) {
        cat(msg, sizeof msg, " [");
        cat(msg, sizeof msg, muse_wasm_socket_error(http_sock));
        cat(msg, sizeof msg, "]");
    }
    demo_js_event("error", msg, NULL);
}

/* ---- setup ---- */

int demo_init(int log_level)
{
    if (http_sock)
        return MUSE_OK;
    muse_wasm_platform(&pf, log_level);
    if (muse_wasm_socket_new(MUSE_WASM_PULL, &http_sock) != MUSE_OK ||
        muse_wasm_socket_new(MUSE_WASM_PUSH, &gw_sock) != MUSE_OK)
        return MUSE_ENOMEM;
    return MUSE_OK;
}

/* api_base / proton_url: "" for the real service (overrides are for local
 * mocks). device_id: stable per-browser UUID chosen by the page. */
static int open_auth(const char *api_base, const char *proton_url,
                     const char *device_id)
{
    muse_auth_config ac;
    if (au)
        muse_auth_free(au);
    au = NULL;
    muse_auth_config_init(&ac);
    ac.platform = pf;
    muse_wasm_socket_transport(http_sock, &ac.transport);
    ac.api_base = api_base && api_base[0] ? api_base : NULL;
    ac.proton_url = proton_url && proton_url[0] ? proton_url : NULL;
    ac.device_id = device_id && device_id[0] ? device_id : NULL;
    ac.unix_time = muse_wasm_unix_time;
    return muse_auth_new(&ac, &au);
}

/* ---- login ---- */

static int ui_prompt(void *user, int kind, const char *hint, char *buf,
                     size_t cap)
{
    (void)user;
    return demo_js_prompt(kind, hint, buf, cap);
}

static int ui_choose(void *user, int kind, const char *const *items, size_t n)
{
    (void)user;
    return demo_js_choose(kind, items, n);
}

static void ui_notice(void *user, int kind, const char *text)
{
    (void)user;
    demo_js_notice(kind, text);
}

static void adopt(muse_tokens *t)
{
    wipe_free(&tok_access);
    wipe_free(&tok_refresh);
    tok_access = dup_str(t->access_token);
    tok_refresh = dup_str(t->refresh_token);
    muse_tokens_free(au, t);
}

/* Async export (Asyncify): call with ccall(..., {async: true}). */
int demo_login(const char *api_base, const char *proton_url,
               const char *device_id)
{
    muse_auth_ui ui;
    muse_tokens t;
    int rc;

    if (!http_sock)
        return MUSE_ESTATE;
    rc = open_auth(api_base, proton_url, device_id);
    if (rc != MUSE_OK) {
        error_event("setup", rc);
        return rc;
    }
    memset(&ui, 0, sizeof ui);
    ui.prompt = ui_prompt;
    ui.choose = ui_choose;
    ui.notice = ui_notice;
    memset(&t, 0, sizeof t);
    rc = muse_auth_login(au, &ui, &t);
    if (rc != MUSE_OK) {
        error_event("login", rc);
        return rc;
    }
    adopt(&t);
    demo_js_event("logged_in", tok_refresh ? "refresh" : "", NULL);
    return MUSE_OK;
}

/* Async export. Looks up the default VM (refreshing the access token once
 * if it was rejected) and keeps its gateway credentials here. */
int demo_fetch_vms(void)
{
    muse_vm_list l;
    const muse_vm *v;
    muse_tokens t;
    int rc;

    if (!au || !tok_access)
        return MUSE_ESTATE;
    memset(&l, 0, sizeof l);
    rc = muse_auth_fetch_vms(au, tok_access, &l);
    if (rc == MUSE_EAUTH && muse_auth_error(au) == MUSE_AUTHERR_REJECTED &&
        tok_refresh) {
        demo_js_notice(MUSE_NOTICE_INFO, "refreshing access token");
        memset(&t, 0, sizeof t);
        rc = muse_auth_refresh(au, tok_refresh, &t);
        if (rc != MUSE_OK) {
            error_event("refresh", rc);
            return rc;
        }
        adopt(&t);
        rc = muse_auth_fetch_vms(au, tok_access, &l);
    }
    if (rc != MUSE_OK) {
        error_event("VM lookup", rc);
        return rc;
    }
    v = muse_vm_list_default(&l);
    rc = v ? muse_vm_gateway(v, gw_url, sizeof gw_url, gw_vm, sizeof gw_vm)
           : MUSE_EPROTO;
    if (rc == MUSE_OK) {
        wipe_free(&gw_token);
        wipe_free(&gw_notary);
        gw_token = dup_str(v->auth_token);
        gw_notary = dup_str(v->notary_token);
        if (!gw_token)
            rc = MUSE_EPROTO;
    }
    if (rc == MUSE_OK)
        demo_js_event("vm", v->vm_name ? v->vm_name : gw_vm,
                      v->vm_type ? v->vm_type : "unknown type");
    else
        error_event("VM gateway", rc);
    muse_vm_list_free(au, &l);
    return rc;
}

/* ---- chat ---- */

static int get_creds(void *user, muse_credentials *out)
{
    (void)user;
    if (!gw_token)
        return -1;
    out->vm_id = gw_vm;
    out->gateway_token = gw_token;
    out->notary_token = gw_notary;
    return 0;
}

static void on_start(void *user, const char *mid, const char *reply_to)
{
    (void)user;
    if (last_user_msg[0] && reply_to && strcmp(reply_to, last_user_msg) != 0)
        return;
    sprintf(cur_msg, "%.120s", mid);
    demo_js_event("reply_start", mid, NULL);
}

static void on_text(void *user, const char *mid, const char *text, size_t n)
{
    (void)user;
    (void)n;
    if (cur_msg[0] && strcmp(mid, cur_msg) == 0)
        demo_js_event("text", mid, text);
}

static void on_mdone(void *user, const char *mid, const char *reply_to,
                     const char *status)
{
    (void)user;
    (void)reply_to;
    if (cur_msg[0] && strcmp(mid, cur_msg) == 0) {
        cur_msg[0] = '\0';
        demo_js_event("reply_done", mid, status);
    }
}

static void on_subscribed(void *user, int err)
{
    (void)user;
    if (err != MUSE_OK) {
        error_event("subscribe", err);
        return;
    }
    subscribed = 1;
    demo_js_event("subscribed", NULL, NULL);
}

static void on_end(void *user, int err)
{
    (void)user;
    subscribed = 0;
    demo_js_event("unsubscribed", muse_strerror(err), NULL);
}

static void on_history(void *user, int err, int status, const char *body,
                       size_t n)
{
    muse_json_val root, evs, key, ev, seq;
    muse_chat_handlers h;
    muse_chat_cursor cur;
    size_t it = 0;
    unsigned long s;
    long id;

    (void)user;
    (void)status;
    if (err != MUSE_OK) {
        error_event("history", err);
        return;
    }
    if (muse_json_parse(body, n, &root) == 0 &&
        muse_json_get_in(&root, "chat_events", &evs) == 0 &&
        evs.type == MUSE_JSON_ARRAY) {
        while (muse_json_iter(&evs, &it, &key, &ev) == 1)
            if (muse_json_get_in(&ev, "seq", &seq) == 0 &&
                muse_json_ulong(&seq, &s) == 0 && s > newest_seq)
                newest_seq = s;
    }
    memset(&h, 0, sizeof h);
    h.on_message_start = on_start;
    h.on_text = on_text;
    h.on_message_done = on_mdone;
    h.on_subscribed = on_subscribed;
    h.on_end = on_end;
    cur.stream_seq = 0;
    cur.chat_event_seq = newest_seq;
    id = muse_chat_subscribe(cl, &cur, NULL, &h, NULL);
    if (id < 0)
        error_event("subscribe", (int)id);
}

static void on_state(void *user, int state, int err)
{
    (void)user;
    if (state == MUSE_STATE_READY) {
        long id;
        demo_js_event("ready", muse_vm_kind(cl) == MUSE_VM_CONFIDENTIAL
                                   ? "confidential" : "standard", NULL);
        /* newest seq first, so the subscription only replays new events */
        id = muse_chat_history(cl, 1, 0, NULL, on_history, NULL);
        if (id < 0)
            error_event("history", (int)id);
    } else if (state == MUSE_STATE_CLOSED) {
        msg[0] = '\0';
        cat(msg, sizeof msg, err == MUSE_OK ? "closed" : muse_strerror(err));
        if (muse_upgrade_status(cl) && muse_upgrade_status(cl) != 101) {
            cat(msg, sizeof msg, " (HTTP ");
            cat_int(msg, sizeof msg, muse_upgrade_status(cl));
            cat(msg, sizeof msg, ")");
        }
        if (muse_close_code(cl)) {
            cat(msg, sizeof msg, " (close code ");
            cat_int(msg, sizeof msg, muse_close_code(cl));
            cat(msg, sizeof msg, ")");
        }
        if (muse_wasm_socket_error(gw_sock)[0]) {
            cat(msg, sizeof msg, " [");
            cat(msg, sizeof msg, muse_wasm_socket_error(gw_sock));
            cat(msg, sizeof msg, "]");
        }
        subscribed = 0;
        demo_js_event("closed", msg, NULL);
    } else {
        demo_js_event("state", state == MUSE_STATE_CONNECTING ? "connecting"
                                                              : "handshake",
                      NULL);
    }
}

/* gateway_override: "" for the URL derived from the VM (testing only). */
int demo_connect(const char *gateway_override)
{
    muse_config cfg;
    int rc;

    if (!gw_sock || !gw_token)
        return MUSE_ESTATE;
    if (cl) {
        muse_wasm_socket_bind(gw_sock, NULL);
        muse_client_free(cl);
        cl = NULL;
    }
    muse_config_init(&cfg);
    cfg.platform = pf;
    muse_wasm_socket_transport(gw_sock, &cfg.transport);
    cfg.get_credentials = get_creds;
    cfg.gateway_url = gateway_override && gateway_override[0]
                          ? gateway_override : gw_url;
    rc = muse_client_new(&cfg, &cl);
    if (rc != MUSE_OK) {
        error_event("client setup", rc);
        return rc;
    }
    muse_set_state_callback(cl, on_state, NULL);
    muse_wasm_socket_bind(gw_sock, cl);
    newest_seq = 0;
    subscribed = 0;
    cur_msg[0] = last_user_msg[0] = '\0';
    rc = muse_connect(cl);
    if (rc != MUSE_OK)
        error_event("connect", rc);
    return rc;
}

static void on_ack(void *user, int err, const char *mid, const char *sid,
                   const char *detail)
{
    (void)user;
    (void)sid;
    if (err != MUSE_OK) {
        msg[0] = '\0';
        cat(msg, sizeof msg, "send rejected: ");
        cat(msg, sizeof msg, muse_strerror(err));
        if (detail) {
            cat(msg, sizeof msg, " - ");
            cat(msg, sizeof msg, detail);
        }
        demo_js_event("error", msg, NULL);
        return;
    }
    if (mid)
        sprintf(last_user_msg, "%.120s", mid);
    demo_js_event("ack", mid ? mid : "", NULL);
}

int demo_send(const char *text)
{
    long id;
    if (!cl || muse_state(cl) != MUSE_STATE_READY || !subscribed)
        return MUSE_ESTATE;
    last_user_msg[0] = '\0';
    id = muse_chat_send(cl, text, NULL, on_ack, NULL);
    if (id < 0)
        error_event("send", (int)id);
    return id < 0 ? (int)id : MUSE_OK;
}

void demo_disconnect(void)
{
    if (cl)
        muse_disconnect(cl);
}

/* Forget everything (tokens wiped); the server session stays valid. */
void demo_forget(void)
{
    if (cl) {
        muse_wasm_socket_bind(gw_sock, NULL);
        muse_client_free(cl);
        cl = NULL;
    }
    wipe_free(&tok_access);
    wipe_free(&tok_refresh);
    wipe_free(&gw_token);
    wipe_free(&gw_notary);
    memset(gw_url, 0, sizeof gw_url);
    memset(gw_vm, 0, sizeof gw_vm);
    if (au)
        muse_auth_free(au);
    au = NULL;
}
