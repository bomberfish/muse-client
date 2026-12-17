/* test_wasm.c - backend checks for backends/wasm, run in headless Chrome by
 * tests/wasm/run.sh. C89. Exports:
 *   t_platform()       random/clock/unix time sanity; 0 on success
 *   t_get(base)        GET <base>/hatch/fetch_vms with a dummy bearer over
 *                      a pull socket and the built-in HTTP/1.1 client
 *                      (async export). Returns the HTTP status, or a
 *                      negative MUSE_E* error when no response came back
 *   t_error()          socket error text of the last t_get */
#include <string.h>

#include "muse/muse.h"
#include "muse/muse_auth.h"
#include "muse_wasm.h"

static muse_platform pf;
static muse_wasm_socket *sock;

int t_platform(void)
{
    unsigned char a[64], b[64];
    unsigned long t0;
    size_t i, same = 0;

    muse_wasm_platform(&pf, 1);
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    if (pf.random(NULL, a, sizeof a) != 0 || pf.random(NULL, b, sizeof b) != 0)
        return 1;
    for (i = 0; i < sizeof a; i++)
        same += a[i] == b[i];
    if (same > 8)
        return 2;
    t0 = pf.now_ms(NULL);
    if (pf.now_ms(NULL) - t0 > 1000UL)
        return 3;
    if (muse_wasm_unix_time(NULL) < 1700000000UL) /* 2023-11 */
        return 4;
    return 0;
}

int t_get(const char *base)
{
    muse_auth_config ac;
    muse_auth *a = NULL;
    muse_vm_list l;
    int rc, st;

    if (!pf.random)
        muse_wasm_platform(&pf, 1);
    if (!sock && muse_wasm_socket_new(MUSE_WASM_PULL, &sock) != MUSE_OK)
        return MUSE_ENOMEM;
    muse_auth_config_init(&ac);
    ac.platform = pf;
    muse_wasm_socket_transport(sock, &ac.transport);
    ac.api_base = base;
    rc = muse_auth_new(&ac, &a);
    if (rc != MUSE_OK)
        return rc;
    memset(&l, 0, sizeof l);
    rc = muse_auth_fetch_vms(a, "dummy", &l);
    st = muse_auth_http_status(a);
    if (rc == MUSE_OK) {
        muse_vm_list_free(a, &l);
        st = 200;
    }
    muse_auth_free(a);
    return st ? st : rc;
}

const char *t_error(void)
{
    return muse_wasm_socket_error(sock);
}

/* ---- push mode: gateway upgrade with placeholder credentials ---- */

static muse_wasm_socket *gsock;
static muse_client *gc;
static int g_state, g_err;

static int g_creds(void *user, muse_credentials *out)
{
    (void)user;
    out->vm_id = "00000000-0000-4000-8000-000000000000";
    out->gateway_token = "placeholder";
    out->notary_token = NULL;
    return 0;
}

static void g_on_state(void *user, int st, int err)
{
    (void)user;
    g_state = st;
    g_err = err;
}

/* Start connecting to url; poll t_gw_result() until it is not -100. */
int t_gw(const char *url)
{
    muse_config cfg;
    int rc;

    if (!pf.random)
        muse_wasm_platform(&pf, 1);
    if (!gsock && muse_wasm_socket_new(MUSE_WASM_PUSH, &gsock) != MUSE_OK)
        return MUSE_ENOMEM;
    if (gc) {
        muse_wasm_socket_bind(gsock, NULL);
        muse_client_free(gc);
        gc = NULL;
    }
    muse_config_init(&cfg);
    cfg.platform = pf;
    muse_wasm_socket_transport(gsock, &cfg.transport);
    cfg.get_credentials = g_creds;
    cfg.gateway_url = url;
    rc = muse_client_new(&cfg, &gc);
    if (rc != MUSE_OK)
        return rc;
    muse_set_state_callback(gc, g_on_state, NULL);
    muse_wasm_socket_bind(gsock, gc);
    g_state = MUSE_STATE_IDLE;
    g_err = MUSE_OK;
    return muse_connect(gc);
}

/* -100 while connecting; MUSE_OK when READY; else the closing error. */
int t_gw_result(void)
{
    if (g_state == MUSE_STATE_READY)
        return MUSE_OK;
    if (g_state == MUSE_STATE_CLOSED)
        return g_err != MUSE_OK ? g_err : MUSE_ECLOSED;
    return -100;
}

int t_gw_upgrade_status(void)
{
    return gc ? muse_upgrade_status(gc) : 0;
}

const char *t_gw_error(void)
{
    return muse_wasm_socket_error(gsock);
}
