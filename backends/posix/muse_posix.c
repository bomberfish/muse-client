/* POSIX reference backend: platform hooks and a TCP/TLS STREAM transport
 * using mbedTLS 4.x. C99 + POSIX.1-2001. See muse_posix.h. */
#define _POSIX_C_SOURCE 200112L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1 /* SO_NOSIGPIPE */
#endif

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h> /* MBEDTLS_ERR_NET_* codes only */
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include "muse_posix.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* ---- platform ------------------------------------------------------------ */

static int urandom_fd = -1;

static int p_random(void *user, unsigned char *buf, size_t n)
{
    (void)user;
    if (urandom_fd < 0) {
        urandom_fd = open("/dev/urandom", O_RDONLY);
        if (urandom_fd < 0)
            return -1;
    }
    while (n > 0) {
        ssize_t r = read(urandom_fd, buf, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        buf += r;
        n -= (size_t)r;
    }
    return 0;
}

static unsigned long mono_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (unsigned long)ts.tv_sec * 1000UL +
           (unsigned long)(ts.tv_nsec / 1000000L);
}

static unsigned long p_now(void *user)
{
    (void)user;
    return mono_ms();
}

static int log_max = MUSE_LOG_WARN;

static void p_log(void *user, int level, const char *msg)
{
    static const char *const names[] = { "error", "warn", "info", "debug" };
    (void)user;
    if (level > log_max || level < 0 || level > 3)
        return;
    fprintf(stderr, "[muse %s] %s\n", names[level], msg);
}

void muse_posix_platform(muse_platform *p, int max_level)
{
    memset(p, 0, sizeof *p);
    p->random = p_random;
    p->now_ms = p_now;
    log_max = max_level;
    if (max_level >= 0)
        p->log = p_log;
}

/* ---- transport ------------------------------------------------------------- */

struct muse_posix_tls {
    int fd, tls, ready;
    long connect_timeout_ms;
    unsigned long deadline; /* for the BIO receive callback */
    int has_deadline;
    char ca_file[512];
    char err[160];
    mbedtls_x509_crt ca;
    int ca_loaded;
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    int ssl_init;
};

static void set_err(muse_posix_tls *t, const char *what, int code)
{
    char buf[100];
    buf[0] = '\0';
    if (code)
        mbedtls_strerror(code, buf, sizeof buf);
    snprintf(t->err, sizeof t->err, "%s%s%s", what, buf[0] ? ": " : "", buf);
}

static long remaining(const muse_posix_tls *t)
{
    long left;
    if (!t->has_deadline)
        return -1;
    left = (long)(t->deadline - mono_ms());
    return left < 0 ? 0 : left;
}

static int wait_fd(int fd, short ev, long timeout_ms)
{
    struct pollfd pf;
    int r;
    pf.fd = fd;
    pf.events = ev;
    pf.revents = 0;
    do {
        r = poll(&pf, 1, timeout_ms < 0 ? -1 : (int)timeout_ms);
    } while (r < 0 && errno == EINTR);
    return r; /* 1 ready, 0 timeout, -1 error */
}

/* Write everything (blocking with poll; the socket is non-blocking). */
static int sock_write_all(int fd, const unsigned char *p, size_t n)
{
    while (n > 0) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (wait_fd(fd, POLLOUT, 30000) <= 0)
                    return -1;
                continue;
            }
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    muse_posix_tls *t = (muse_posix_tls *)ctx;
    for (;;) {
        ssize_t w = send(t->fd, buf, len, MSG_NOSIGNAL);
        if (w >= 0)
            return (int)w;
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (wait_fd(t->fd, POLLOUT, 30000) <= 0)
                return MBEDTLS_ERR_SSL_TIMEOUT;
            continue;
        }
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    muse_posix_tls *t = (muse_posix_tls *)ctx;
    for (;;) {
        ssize_t r = recv(t->fd, buf, len, 0);
        if (r > 0)
            return (int)r;
        if (r == 0)
            return MBEDTLS_ERR_NET_CONN_RESET;
        if (errno == EINTR)
            continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK)
            return MBEDTLS_ERR_NET_RECV_FAILED;
        r = wait_fd(t->fd, POLLIN, remaining(t));
        if (r == 0)
            return MBEDTLS_ERR_SSL_WANT_READ; /* timed out: try later */
        if (r < 0)
            return MBEDTLS_ERR_NET_RECV_FAILED;
    }
}

static int tcp_connect(muse_posix_tls *t, const char *host, unsigned port)
{
    struct addrinfo hints, *res = NULL, *ai;
    char ps[8];
    int fd = -1, rc;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(ps, sizeof ps, "%u", port);
    rc = getaddrinfo(host, ps, &hints, &res);
    if (rc != 0) {
        snprintf(t->err, sizeof t->err, "resolve %s: %s", host,
                 gai_strerror(rc));
        return -1;
    }
    for (ai = res; ai; ai = ai->ai_next) {
        int one = 1, soerr = 0;
        socklen_t sl = sizeof soerr;
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        (void)one;
#ifdef SO_NOSIGPIPE
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS &&
            wait_fd(fd, POLLOUT, t->connect_timeout_ms) == 1 &&
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 &&
            soerr == 0)
            rc = 0;
        if (rc == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        snprintf(t->err, sizeof t->err, "connect %s:%u failed", host, port);
        return -1;
    }
    t->fd = fd;
    return 0;
}

static void t_close(void *user)
{
    muse_posix_tls *t = (muse_posix_tls *)user;
    if (t->ssl_init) {
        if (t->ready)
            (void)mbedtls_ssl_close_notify(&t->ssl);
        mbedtls_ssl_free(&t->ssl);
        t->ssl_init = 0;
    }
    if (t->fd >= 0) {
        close(t->fd);
        t->fd = -1;
    }
    t->ready = 0;
}

static int t_connect(void *user, const char *host, unsigned port, int tls,
                     const char *url)
{
    muse_posix_tls *t = (muse_posix_tls *)user;
    int rc;
    (void)url; /* STREAM transport: url is always NULL */

    t_close(t);
    t->err[0] = '\0';
    if (tcp_connect(t, host, port) != 0)
        return -1;
    t->tls = tls;
    if (!tls) {
        t->ready = 1;
        return 0;
    }
    mbedtls_ssl_init(&t->ssl);
    t->ssl_init = 1;
    rc = mbedtls_ssl_setup(&t->ssl, &t->conf);
    if (rc == 0)
        rc = mbedtls_ssl_set_hostname(&t->ssl, host);
    if (rc != 0) {
        set_err(t, "tls setup", rc);
        t_close(t);
        return -1;
    }
    mbedtls_ssl_set_bio(&t->ssl, t, bio_send, bio_recv, NULL);
    t->has_deadline = 1;
    t->deadline = mono_ms() + (unsigned long)t->connect_timeout_ms;
    do {
        rc = mbedtls_ssl_handshake(&t->ssl);
    } while ((rc == MBEDTLS_ERR_SSL_WANT_READ ||
              rc == MBEDTLS_ERR_SSL_WANT_WRITE ||
              rc == MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS) && remaining(t) > 0);
    if (rc != 0) {
        uint32_t flags = mbedtls_ssl_get_verify_result(&t->ssl);
        if (flags && flags != (uint32_t)-1) {
            char vb[128];
            mbedtls_x509_crt_verify_info(vb, sizeof vb, "", flags);
            vb[strcspn(vb, "\n")] = '\0';
            snprintf(t->err, sizeof t->err, "certificate: %s", vb);
        } else {
            set_err(t, "tls handshake", rc);
        }
        t_close(t);
        return -1;
    }
    t->ready = 1;
    return 0;
}

static long t_send(void *user, const unsigned char *buf, size_t n)
{
    muse_posix_tls *t = (muse_posix_tls *)user;
    size_t off = 0;
    if (!t->ready)
        return -1;
    if (!t->tls)
        return sock_write_all(t->fd, buf, n) == 0 ? (long)n : -1;
    while (off < n) {
        int w = mbedtls_ssl_write(&t->ssl, buf + off, n - off);
        if (w == MBEDTLS_ERR_SSL_WANT_WRITE || w == MBEDTLS_ERR_SSL_WANT_READ)
            continue;
        if (w <= 0) {
            set_err(t, "tls write", w);
            return -1;
        }
        off += (size_t)w;
    }
    return (long)n;
}

static long t_recv(void *user, unsigned char *buf, size_t cap, long tmo)
{
    muse_posix_tls *t = (muse_posix_tls *)user;
    if (!t->ready)
        return -1;
    if (!t->tls) {
        ssize_t r;
        int w = wait_fd(t->fd, POLLIN, tmo);
        if (w == 0)
            return 0;
        if (w < 0)
            return -1;
        do {
            r = recv(t->fd, buf, cap, 0);
        } while (r < 0 && errno == EINTR);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return 0;
        return r > 0 ? (long)r : -1;
    }
    t->has_deadline = tmo >= 0;
    t->deadline = mono_ms() + (unsigned long)(tmo < 0 ? 0 : tmo);
    for (;;) {
        int r = mbedtls_ssl_read(&t->ssl, buf, cap);
        if (r > 0)
            return r;
        if (r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET ||
            r == MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS)
            continue;
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (remaining(t) == 0)
                return 0;
            continue;
        }
        if (r == 0 || r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
            set_err(t, "connection closed by peer", 0);
        else
            set_err(t, "tls read", r);
        return -1;
    }
}

static const char *const CA_PATHS[] = {
    "/etc/ssl/cert.pem",                     /* macOS, BSDs, Alpine */
    "/etc/ssl/certs/ca-certificates.crt",    /* Debian, Ubuntu */
    "/etc/pki/tls/certs/ca-bundle.crt",      /* Fedora, RHEL */
    "/etc/ssl/ca-bundle.pem",                /* openSUSE */
    "/opt/homebrew/etc/ca-certificates/cert.pem",
    "/usr/local/etc/openssl/cert.pem",
    NULL
};

int muse_posix_tls_new(const char *ca_file, long connect_timeout_ms,
                       muse_posix_tls **out)
{
    muse_posix_tls *t;
    int rc, i;
    const char *ca = ca_file;

    *out = NULL;
    if (psa_crypto_init() != PSA_SUCCESS)
        return MUSE_ERANDOM;
    t = (muse_posix_tls *)calloc(1, sizeof *t);
    if (!t)
        return MUSE_ENOMEM;
    t->fd = -1;
    t->connect_timeout_ms = connect_timeout_ms > 0 ? connect_timeout_ms : 10000;
    mbedtls_x509_crt_init(&t->ca);
    mbedtls_ssl_config_init(&t->conf);
    if (!ca)
        ca = getenv("MUSE_CA_FILE");
    rc = -1;
    if (ca) {
        rc = mbedtls_x509_crt_parse_file(&t->ca, ca);
    } else {
        for (i = 0; CA_PATHS[i] && rc < 0; i++)
            if (access(CA_PATHS[i], R_OK) == 0) {
                rc = mbedtls_x509_crt_parse_file(&t->ca, CA_PATHS[i]);
                ca = CA_PATHS[i];
            }
    }
    /* rc > 0 means some certificates in the bundle were skipped */
    if (rc < 0 || t->ca.version == 0) {
        muse_posix_tls_free(t);
        return MUSE_EARG;
    }
    snprintf(t->ca_file, sizeof t->ca_file, "%s", ca);
    t->ca_loaded = 1;
    rc = mbedtls_ssl_config_defaults(&t->conf, MBEDTLS_SSL_IS_CLIENT,
                                     MBEDTLS_SSL_TRANSPORT_STREAM,
                                     MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
        muse_posix_tls_free(t);
        return MUSE_EARG;
    }
    mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&t->conf, &t->ca, NULL);
    mbedtls_ssl_conf_min_tls_version(&t->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    *out = t;
    return MUSE_OK;
}

void muse_posix_tls_free(muse_posix_tls *t)
{
    if (!t)
        return;
    t_close(t);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_x509_crt_free(&t->ca);
    free(t);
}

void muse_posix_tls_transport(muse_posix_tls *t, muse_transport *tr)
{
    memset(tr, 0, sizeof *tr);
    tr->kind = MUSE_TRANSPORT_STREAM;
    tr->user = t;
    tr->connect = t_connect;
    tr->send = t_send;
    tr->recv = t_recv;
    tr->close = t_close;
}

const char *muse_posix_tls_error(const muse_posix_tls *t)
{
    return t->err;
}
