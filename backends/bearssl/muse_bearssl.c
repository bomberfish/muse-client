/* BearSSL backend: TLS 1.2 over a caller-provided byte transport, no
 * malloc. C89. See muse_bearssl.h. */
#include <string.h>

/* BearSSL 0.6 headers use C99 "static inline"; map it for C89 builds. */
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 199901L
#if defined(__GNUC__) || defined(__clang__)
#define inline __inline__
#elif defined(_MSC_VER)
#define inline __inline
#else
#define inline
#endif
#endif
#include "bearssl.h"

#include "muse_bearssl.h"

#define POOL_PER_ANCHOR 1024
#define MAX_ANCHORS     4096
#define DEFAULT_TIMEOUT 10000L

struct muse_bearssl_tls {
    muse_bearssl_config cfg;
    size_t mem_len;
    int open;      /* lower transport connected */
    int tls;       /* TLS on (0: plain pass-through) */
    int failed;    /* lower transport failed: no more TLS records */
    int br_err;
    char err[128];

    br_x509_trust_anchor *ta;
    unsigned n_ta, max_ta;
    unsigned char *pool;
    size_t pool_len, pool_used;

    /* PEM import state (only used while not connected) */
    br_pem_decoder_context pc;
    br_x509_decoder_context dc;
    int dn_overflow;

    br_ssl_client_context sc;
    br_x509_minimal_context xc;
    unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
};

static void wipe(void *p, size_t n)
{
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--)
        *v++ = 0;
}

/* ---- errors -------------------------------------------------------------- */

static void set_err(muse_bearssl_tls *t, const char *a, const char *b)
{
    size_t n = strlen(a), m = b ? strlen(b) : 0;
    if (n > sizeof t->err - 1)
        n = sizeof t->err - 1;
    memcpy(t->err, a, n);
    if (m > sizeof t->err - 1 - n)
        m = sizeof t->err - 1 - n;
    if (m)
        memcpy(t->err + n, b, m);
    t->err[n + m] = '\0';
}

static const struct { int code; const char *text; } BR_ERRS[] = {
    { BR_ERR_BAD_PARAM, "bad parameter" },
    { BR_ERR_BAD_STATE, "bad state" },
    { BR_ERR_UNSUPPORTED_VERSION, "server wants an unsupported TLS version" },
    { BR_ERR_BAD_VERSION, "bad TLS version" },
    { BR_ERR_BAD_LENGTH, "bad record length" },
    { BR_ERR_TOO_LARGE, "record too large" },
    { BR_ERR_BAD_MAC, "bad record MAC" },
    { BR_ERR_NO_RANDOM, "no random seed" },
    { BR_ERR_UNEXPECTED, "unexpected message" },
    { BR_ERR_BAD_HANDSHAKE, "bad handshake message" },
    { BR_ERR_BAD_CIPHER_SUITE, "no common cipher suite" },
    { BR_ERR_BAD_SNI, "bad server name" },
    { BR_ERR_LIMIT_EXCEEDED, "limit exceeded" },
    { BR_ERR_BAD_FINISHED, "bad Finished message" },
    { BR_ERR_INVALID_ALGORITHM, "invalid algorithm" },
    { BR_ERR_BAD_SIGNATURE, "bad handshake signature" },
    { BR_ERR_WRONG_KEY_USAGE, "server key usage mismatch" },
    { BR_ERR_IO, "I/O error" },
    { BR_ERR_X509_TRUNCATED, "truncated" },
    { BR_ERR_X509_EMPTY_CHAIN, "empty chain" },
    { BR_ERR_X509_UNSUPPORTED, "unsupported feature" },
    { BR_ERR_X509_LIMIT_EXCEEDED, "limit exceeded" },
    { BR_ERR_X509_WRONG_KEY_TYPE, "wrong key type" },
    { BR_ERR_X509_BAD_SIGNATURE, "bad signature" },
    { BR_ERR_X509_TIME_UNKNOWN, "time unknown" },
    { BR_ERR_X509_EXPIRED, "expired or not yet valid" },
    { BR_ERR_X509_DN_MISMATCH, "issuer name mismatch" },
    { BR_ERR_X509_BAD_SERVER_NAME, "host name mismatch" },
    { BR_ERR_X509_CRITICAL_EXTENSION, "unknown critical extension" },
    { BR_ERR_X509_NOT_CA, "issuer is not a CA" },
    { BR_ERR_X509_FORBIDDEN_KEY_USAGE, "key usage forbids TLS" },
    { BR_ERR_X509_WEAK_PUBLIC_KEY, "weak public key" },
    { BR_ERR_X509_NOT_TRUSTED, "not trusted (unknown CA)" }
};

static void put_num(char *buf, unsigned v)
{
    char tmp[12];
    int i = 0, j = 0;
    do {
        tmp[i++] = (char)('0' + v % 10);
        v /= 10;
    } while (v && i < (int)sizeof tmp);
    while (i)
        buf[j++] = tmp[--i];
    buf[j] = '\0';
}

static void set_br_err(muse_bearssl_tls *t, int e)
{
    char num[16];
    size_t i;

    t->br_err = e;
    if (e & BR_ERR_RECV_FATAL_ALERT) {
        put_num(num, (unsigned)(e & 0xFF));
        set_err(t, "tls: server sent fatal alert ", num);
        return;
    }
    if (e & BR_ERR_SEND_FATAL_ALERT) {
        put_num(num, (unsigned)(e & 0xFF));
        set_err(t, "tls: sent fatal alert ", num);
        return;
    }
    for (i = 0; i < sizeof BR_ERRS / sizeof BR_ERRS[0]; i++)
        if (BR_ERRS[i].code == e) {
            set_err(t, e >= BR_ERR_X509_OK && e < 64 ? "certificate: " : "tls: ",
                    BR_ERRS[i].text);
            return;
        }
    put_num(num, (unsigned)e);
    set_err(t, e >= BR_ERR_X509_OK && e < 64 ? "certificate: BearSSL error "
            : "tls: BearSSL error ", num);
}

/* ---- setup --------------------------------------------------------------- */

void muse_bearssl_config_init(muse_bearssl_config *cfg)
{
    memset(cfg, 0, sizeof *cfg);
    cfg->lower.kind = MUSE_TRANSPORT_STREAM;
}

static size_t head_size(void)
{
    /* keep the anchor array aligned like the struct itself */
    size_t a = sizeof(muse_bearssl_align), n = sizeof(muse_bearssl_tls);
    return (n + a - 1) / a * a;
}

size_t muse_bearssl_tls_size(unsigned max_anchors)
{
    if (max_anchors > MAX_ANCHORS)
        return 0;
    return head_size() + max_anchors * sizeof(br_x509_trust_anchor) +
           (size_t)max_anchors * POOL_PER_ANCHOR;
}

int muse_bearssl_tls_init(void *mem, size_t len, unsigned max_anchors,
                          const muse_bearssl_config *cfg,
                          muse_bearssl_tls **out)
{
    muse_bearssl_tls *t;
    size_t need = muse_bearssl_tls_size(max_anchors);

    if (out)
        *out = NULL;
    if (!mem || !cfg || !out || !cfg->random || !cfg->lower.connect ||
        !cfg->lower.send || !cfg->lower.recv ||
        cfg->lower.kind != MUSE_TRANSPORT_STREAM || need == 0)
        return MUSE_EARG;
    if (len < need)
        return MUSE_ETOOBIG;
    memset(mem, 0, need);
    t = (muse_bearssl_tls *)mem;
    t->cfg = *cfg;
    if (t->cfg.connect_timeout_ms <= 0)
        t->cfg.connect_timeout_ms = DEFAULT_TIMEOUT;
    t->mem_len = need;
    t->max_ta = max_anchors;
    t->ta = (br_x509_trust_anchor *)((unsigned char *)mem + head_size());
    t->pool = (unsigned char *)(t->ta + max_anchors);
    t->pool_len = (size_t)max_anchors * POOL_PER_ANCHOR;
    *out = t;
    return MUSE_OK;
}

void muse_bearssl_tls_free(muse_bearssl_tls *t)
{
    if (!t)
        return;
    if (t->open && t->cfg.lower.close)
        t->cfg.lower.close(t->cfg.lower.user);
    /* wipes the session keys and buffered plaintext */
    wipe(t, t->mem_len);
}

unsigned muse_bearssl_tls_anchor_count(const muse_bearssl_tls *t)
{
    return t ? t->n_ta : 0;
}

int muse_bearssl_tls_add_anchors(muse_bearssl_tls *t, const void *anchors,
                                 size_t n)
{
    if (!t || (!anchors && n))
        return MUSE_EARG;
    if (t->open)
        return MUSE_ESTATE;
    if (n > t->max_ta - t->n_ta)
        return MUSE_ETOOBIG;
    memcpy(t->ta + t->n_ta, anchors, n * sizeof(br_x509_trust_anchor));
    t->n_ta += (unsigned)n;
    return MUSE_OK;
}

/* ---- PEM import ---------------------------------------------------------- */

static void dn_append(void *u, const void *buf, size_t len)
{
    muse_bearssl_tls *t = (muse_bearssl_tls *)u;
    if (t->dn_overflow || len > t->pool_len - t->pool_used) {
        t->dn_overflow = 1;
        return;
    }
    memcpy(t->pool + t->pool_used, buf, len);
    t->pool_used += len;
}

static void der_push(void *u, const void *buf, size_t len)
{
    br_x509_decoder_push(&((muse_bearssl_tls *)u)->dc, buf, len);
}

static unsigned char *pool_copy(muse_bearssl_tls *t, const unsigned char *p,
                                size_t n)
{
    unsigned char *d;
    if (n > t->pool_len - t->pool_used)
        return NULL;
    d = t->pool + t->pool_used;
    memcpy(d, p, n);
    t->pool_used += n;
    return d;
}

/* Finish the certificate whose DN starts at pool[mark]. */
static int finish_anchor(muse_bearssl_tls *t, size_t mark)
{
    br_x509_trust_anchor *ta = &t->ta[t->n_ta];
    const br_x509_pkey *pk;
    size_t dn_len = t->pool_used - mark;

    if (t->dn_overflow)
        return MUSE_ETOOBIG;
    pk = br_x509_decoder_get_pkey(&t->dc);
    if (!pk || br_x509_decoder_last_error(&t->dc) != 0) {
        set_err(t, "certificate: cannot decode CA certificate", NULL);
        return MUSE_EPROTO;
    }
    memset(ta, 0, sizeof *ta);
    ta->dn.data = t->pool + mark;
    ta->dn.len = dn_len;
    ta->flags = br_x509_decoder_isCA(&t->dc) ? BR_X509_TA_CA : 0;
    ta->pkey.key_type = pk->key_type;
    if (pk->key_type == BR_KEYTYPE_RSA) {
        ta->pkey.key.rsa.n = pool_copy(t, pk->key.rsa.n, pk->key.rsa.nlen);
        ta->pkey.key.rsa.nlen = pk->key.rsa.nlen;
        ta->pkey.key.rsa.e = pool_copy(t, pk->key.rsa.e, pk->key.rsa.elen);
        ta->pkey.key.rsa.elen = pk->key.rsa.elen;
        if (!ta->pkey.key.rsa.n || !ta->pkey.key.rsa.e)
            return MUSE_ETOOBIG;
    } else if (pk->key_type == BR_KEYTYPE_EC) {
        ta->pkey.key.ec.curve = pk->key.ec.curve;
        ta->pkey.key.ec.q = pool_copy(t, pk->key.ec.q, pk->key.ec.qlen);
        ta->pkey.key.ec.qlen = pk->key.ec.qlen;
        if (!ta->pkey.key.ec.q)
            return MUSE_ETOOBIG;
    } else {
        set_err(t, "certificate: unsupported CA key type", NULL);
        return MUSE_EPROTO;
    }
    t->n_ta++;
    return MUSE_OK;
}

static int is_cert_name(const char *name)
{
    return strcmp(name, "CERTIFICATE") == 0 ||
           strcmp(name, "X509 CERTIFICATE") == 0 ||
           strcmp(name, "TRUSTED CERTIFICATE") == 0;
}

int muse_bearssl_tls_add_pem(muse_bearssl_tls *t, const char *pem,
                             size_t len, unsigned *added)
{
    const unsigned char *p = (const unsigned char *)pem;
    int inobj = 0, incert = 0, rc = MUSE_OK, tail = 1;
    size_t mark = 0;
    unsigned before;

    if (added)
        *added = 0;
    if (!t || (!pem && len))
        return MUSE_EARG;
    if (t->open)
        return MUSE_ESTATE;
    before = t->n_ta;
    br_pem_decoder_init(&t->pc);
    /* a final newline is pushed so a file without one still decodes */
    while (rc == MUSE_OK && (len > 0 || tail)) {
        size_t used;
        if (len == 0) {
            p = (const unsigned char *)"\n";
            len = 1;
            tail = 0;
        }
        used = br_pem_decoder_push(&t->pc, p, len);
        p += used;
        len -= used;
        switch (br_pem_decoder_event(&t->pc)) {
        case BR_PEM_BEGIN_OBJ:
            inobj = 1;
            incert = is_cert_name(br_pem_decoder_name(&t->pc));
            if (incert && t->n_ta >= t->max_ta) {
                rc = MUSE_ETOOBIG;
                break;
            }
            if (incert) {
                mark = t->pool_used;
                t->dn_overflow = 0;
                br_x509_decoder_init(&t->dc, dn_append, t);
                br_pem_decoder_setdest(&t->pc, der_push, t);
            } else {
                br_pem_decoder_setdest(&t->pc, NULL, NULL);
            }
            break;
        case BR_PEM_END_OBJ:
            if (incert) {
                rc = finish_anchor(t, mark);
                if (rc != MUSE_OK)
                    t->pool_used = mark;
            }
            inobj = incert = 0;
            break;
        case BR_PEM_ERROR:
            rc = MUSE_EPROTO;
            break;
        default:
            break;
        }
    }
    if (rc == MUSE_OK && inobj)
        rc = MUSE_EPROTO; /* truncated object */
    if (rc == MUSE_EPROTO && !t->err[0])
        set_err(t, "certificate: invalid PEM", NULL);
    if (rc == MUSE_ETOOBIG)
        set_err(t, "certificate: no room for more trust anchors", NULL);
    if (added)
        *added = t->n_ta - before;
    memset(&t->dc, 0, sizeof t->dc);
    return rc;
}

/* ---- engine pump --------------------------------------------------------- */

/* Run the engine until its state has one of the target bits. Returns 1
 * then, 0 on timeout (timeout_ms < 0: no limit), -1 when the connection
 * failed or closed (t->err says why). */
static int pump(muse_bearssl_tls *t, unsigned target, long timeout_ms)
{
    br_ssl_engine_context *e = &t->sc.eng;
    unsigned long start = t->cfg.now_ms ? t->cfg.now_ms(t->cfg.host_user) : 0;
    int idle = 0;

    if (t->failed)
        return -1;
    for (;;) {
        unsigned st = br_ssl_engine_current_state(e);
        unsigned char *buf;
        size_t len;
        long n;

        if (st & BR_SSL_CLOSED) {
            int err = br_ssl_engine_last_error(e);
            if (err != BR_ERR_OK)
                set_br_err(t, err);
            else
                set_err(t, "connection closed by the server", NULL);
            return -1;
        }
        if (st & BR_SSL_SENDREC) {
            buf = br_ssl_engine_sendrec_buf(e, &len);
            n = t->cfg.lower.send(t->cfg.lower.user, buf, len);
            if (n <= 0 || (size_t)n > len) {
                set_err(t, "send failed", NULL);
                t->failed = 1;
                return -1;
            }
            br_ssl_engine_sendrec_ack(e, (size_t)n);
            continue;
        }
        if (st & target)
            return 1;
        if (st & BR_SSL_RECVREC) {
            long wait = timeout_ms;
            if (timeout_ms > 0 && t->cfg.now_ms) {
                unsigned long el = t->cfg.now_ms(t->cfg.host_user) - start;
                wait = el >= (unsigned long)timeout_ms ? 0
                       : timeout_ms - (long)el;
            }
            buf = br_ssl_engine_recvrec_buf(e, &len);
            n = t->cfg.lower.recv(t->cfg.lower.user, buf, len, wait);
            if (n < 0 || (size_t)n > len) {
                set_err(t, "connection closed", NULL);
                t->failed = 1;
                return -1;
            }
            if (n == 0) {
                if (wait == 0 || !t->cfg.now_ms)
                    return 0;
                continue;
            }
            br_ssl_engine_recvrec_ack(e, (size_t)n);
            continue;
        }
        /* nothing to do but flush buffered application data */
        if (idle++ > 2) {
            set_err(t, "tls: engine stalled", NULL);
            return -1;
        }
        br_ssl_engine_flush(e, 0);
    }
}

/* ---- transport ----------------------------------------------------------- */

static void t_close(void *user)
{
    muse_bearssl_tls *t = (muse_bearssl_tls *)user;
    if (!t->open)
        return;
    if (t->tls && !t->failed) {
        br_ssl_engine_context *e = &t->sc.eng;
        /* send close_notify if possible; do not wait for the reply */
        br_ssl_engine_close(e);
        while (br_ssl_engine_current_state(e) & BR_SSL_SENDREC) {
            size_t len;
            unsigned char *buf = br_ssl_engine_sendrec_buf(e, &len);
            long n = t->cfg.lower.send(t->cfg.lower.user, buf, len);
            if (n <= 0 || (size_t)n > len)
                break;
            br_ssl_engine_sendrec_ack(e, (size_t)n);
        }
    }
    if (t->cfg.lower.close)
        t->cfg.lower.close(t->cfg.lower.user);
    t->open = 0;
    t->tls = 0;
    t->failed = 0;
}

/* Forward secrecy and AEAD only (the "full" profile also offers static
 * RSA, CBC and 3DES suites, which the service does not need). */
static const uint16_t SUITES[] = {
    BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
};

static unsigned long days_from_unix(unsigned long s)
{
    return s / 86400UL + 719528UL; /* 1970-01-01 in days since 0000-01-01 */
}

static int t_connect(void *user, const char *host, unsigned port, int tls,
                     const char *url)
{
    muse_bearssl_tls *t = (muse_bearssl_tls *)user;
    br_ssl_engine_context *e = &t->sc.eng;
    unsigned char seed[32];
    int rc;

    (void)url;
    if (t->open)
        t_close(t);
    t->err[0] = '\0';
    t->br_err = 0;
    if (!host || !*host) {
        set_err(t, "no host", NULL);
        return -1;
    }
    if (t->cfg.lower.connect(t->cfg.lower.user, host, port, 0, NULL) != 0) {
        set_err(t, "connect failed: ", host);
        return -1;
    }
    t->open = 1;
    t->tls = 0;
    if (!tls)
        return 0;

    br_ssl_client_init_full(&t->sc, &t->xc, t->ta, t->n_ta);
    br_ssl_engine_set_versions(e, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_suites(e, SUITES, sizeof SUITES / sizeof SUITES[0]);
    br_ssl_engine_set_buffer(e, t->iobuf, sizeof t->iobuf, 1);
    if (t->cfg.unix_time) {
        unsigned long now = t->cfg.unix_time(t->cfg.host_user);
        br_x509_minimal_set_time(&t->xc, days_from_unix(now),
                                 now % 86400UL);
    }
    if (t->cfg.random(t->cfg.host_user, seed, sizeof seed) != 0) {
        set_err(t, "random source failed", NULL);
        t_close(t);
        return -1;
    }
    br_ssl_engine_inject_entropy(e, seed, sizeof seed);
    wipe(seed, sizeof seed);
    if (!br_ssl_client_reset(&t->sc, host, 0)) {
        set_br_err(t, br_ssl_engine_last_error(e));
        t_close(t);
        return -1;
    }
    t->tls = 1;
    rc = pump(t, BR_SSL_SENDAPP | BR_SSL_RECVAPP, t->cfg.connect_timeout_ms);
    if (rc != 1) {
        if (rc == 0)
            set_err(t, "tls: handshake timed out", NULL);
        t->tls = 0; /* no close_notify after a failed handshake */
        t_close(t);
        return -1;
    }
    return 0;
}

static long t_send(void *user, const unsigned char *buf, size_t n)
{
    muse_bearssl_tls *t = (muse_bearssl_tls *)user;
    br_ssl_engine_context *e = &t->sc.eng;
    size_t done = 0;

    if (!t->open)
        return -1;
    if (!t->tls)
        return t->cfg.lower.send(t->cfg.lower.user, buf, n);
    while (done < n) {
        unsigned char *app;
        size_t len;
        int rc = pump(t, BR_SSL_SENDAPP, t->cfg.connect_timeout_ms);
        if (rc != 1) {
            if (rc == 0)
                set_err(t, "send timed out", NULL);
            return -1;
        }
        app = br_ssl_engine_sendapp_buf(e, &len);
        if (len > n - done)
            len = n - done;
        memcpy(app, buf + done, len);
        br_ssl_engine_sendapp_ack(e, len);
        done += len;
    }
    br_ssl_engine_flush(e, 0);
    /* push the records out now; returns once SENDREC is empty */
    if (pump(t, BR_SSL_SENDAPP, t->cfg.connect_timeout_ms) != 1)
        return -1;
    return (long)n;
}

static long t_recv(void *user, unsigned char *buf, size_t cap, long tmo)
{
    muse_bearssl_tls *t = (muse_bearssl_tls *)user;
    br_ssl_engine_context *e = &t->sc.eng;
    unsigned char *app;
    size_t len;
    int rc;

    if (!t->open)
        return -1;
    if (!t->tls)
        return t->cfg.lower.recv(t->cfg.lower.user, buf, cap, tmo);
    rc = pump(t, BR_SSL_RECVAPP, tmo);
    if (rc <= 0)
        return rc;
    app = br_ssl_engine_recvapp_buf(e, &len);
    if (len > cap)
        len = cap;
    memcpy(buf, app, len);
    br_ssl_engine_recvapp_ack(e, len);
    return (long)len;
}

void muse_bearssl_tls_transport(muse_bearssl_tls *t, muse_transport *tr)
{
    memset(tr, 0, sizeof *tr);
    tr->kind = MUSE_TRANSPORT_STREAM;
    tr->user = t;
    tr->connect = t_connect;
    tr->send = t_send;
    tr->recv = t_recv;
    tr->close = t_close;
}

const char *muse_bearssl_tls_error(const muse_bearssl_tls *t)
{
    return t ? t->err : "";
}

int muse_bearssl_tls_br_error(const muse_bearssl_tls *t)
{
    return t ? t->br_err : 0;
}
