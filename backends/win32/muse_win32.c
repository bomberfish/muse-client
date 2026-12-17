/* Win32 backend: platform hooks and a TCP/TLS STREAM transport using
 * Winsock2 and Schannel. C89. See muse_win32.h. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601 /* Windows 7: TLS 1.2 in Schannel */
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#ifndef SCHANNEL_USE_BLACKLISTS
#define SCHANNEL_USE_BLACKLISTS /* SCH_CREDENTIALS (TLS 1.3) where the SDK has it */
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <subauth.h>
#include <security.h>
#include <schannel.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "muse_win32.h"

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

#ifndef SECURITY_FLAG_IGNORE_UNKNOWN_CA
#define SECURITY_FLAG_IGNORE_UNKNOWN_CA 0x00000100
#endif
#ifndef SP_PROT_TLS1_2_CLIENT
#define SP_PROT_TLS1_2_CLIENT 0x00000800
#endif
#ifndef SCH_USE_STRONG_CRYPTO
#define SCH_USE_STRONG_CRYPTO 0x00400000
#endif

/* ---- platform ------------------------------------------------------------ */

typedef LONG (WINAPI *bcrypt_gen_fn)(void *, PUCHAR, ULONG, ULONG);
typedef ULONGLONG (WINAPI *tick64_fn)(void);

#define MU_BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002

static int rng_state; /* 0 untried, 1 bcrypt, 2 cryptoapi, -1 none */
static bcrypt_gen_fn bcrypt_gen;
static HCRYPTPROV crypt_prov;

typedef void (*any_fn)(void);

/* via any_fn: FARPROC's prototype does not match the real function's */
static any_fn sym(const char *dll, const char *name)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m)
        m = LoadLibraryA(dll);
    return m ? (any_fn)GetProcAddress(m, name) : (any_fn)0;
}

/* BCryptGenRandom is looked up at run time; CryptGenRandom is the
 * fallback where bcrypt.dll is missing or fails to load. */
static int w_random(void *user, unsigned char *buf, size_t n)
{
    (void)user;
    if (rng_state == 0) {
        bcrypt_gen = (bcrypt_gen_fn)sym("bcrypt.dll", "BCryptGenRandom");
        if (bcrypt_gen)
            rng_state = 1;
        else if (CryptAcquireContextA(&crypt_prov, NULL, NULL, PROV_RSA_FULL,
                                      CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
            rng_state = 2;
        else
            rng_state = -1;
    }
    while (n > 0) {
        ULONG k = n > 0x10000000UL ? 0x10000000UL : (ULONG)n;
        if (rng_state == 1) {
            if (bcrypt_gen(NULL, buf, k, MU_BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
                return -1;
        } else if (rng_state == 2) {
            if (!CryptGenRandom(crypt_prov, (DWORD)k, buf))
                return -1;
        } else {
            return -1;
        }
        buf += k;
        n -= k;
    }
    return 0;
}

static int clock_state; /* 0 untried, 1 QPC, 2 GetTickCount64, 3 GetTickCount */
static LARGE_INTEGER qpc_freq;
static tick64_fn tick64;

static unsigned long mono_ms(void)
{
    if (clock_state == 0) {
        if (QueryPerformanceFrequency(&qpc_freq) && qpc_freq.QuadPart > 0)
            clock_state = 1;
        else if ((tick64 = (tick64_fn)sym("kernel32.dll", "GetTickCount64")))
            clock_state = 2;
        else
            clock_state = 3;
    }
    if (clock_state == 1) {
        LARGE_INTEGER c;
        LONGLONG f = qpc_freq.QuadPart, ms;
        QueryPerformanceCounter(&c);
        ms = (c.QuadPart / f) * 1000 + (c.QuadPart % f) * 1000 / f;
        return (unsigned long)(ms & 0xffffffffUL);
    }
    if (clock_state == 2)
        return (unsigned long)(tick64() & 0xffffffffUL);
    return (unsigned long)GetTickCount(); /* wraps at 2^32: allowed */
}

static unsigned long w_now(void *user)
{
    (void)user;
    return mono_ms();
}

static int log_max = MUSE_LOG_WARN;

static void w_log(void *user, int level, const char *msg)
{
    static const char *const names[] = { "error", "warn", "info", "debug" };
    (void)user;
    if (level > log_max || level < 0 || level > 3)
        return;
    fprintf(stderr, "[muse %s] %s\n", names[level], msg);
}

void muse_win32_platform(muse_platform *p, int max_level)
{
    memset(p, 0, sizeof *p);
    p->random = w_random;
    p->now_ms = w_now;
    log_max = max_level;
    if (max_level >= 0)
        p->log = w_log;
}

/* ---- transport ------------------------------------------------------------- */

#define IN_CAP   (16384 + 2048 + 512) /* one TLS record plus slack */
#define HOST_MAX 256

struct muse_win32_tls {
    SOCKET fd;
    int tls, ready, wsa;
    long connect_timeout_ms;
    char host[HOST_MAX];
    char err[160];
    HCERTSTORE ca;         /* NULL: Windows root store */
    CredHandle cred;
    int have_cred;
    CtxtHandle ctx;
    int have_ctx;
    SecPkgContext_StreamSizes sizes;
    unsigned char *in;     /* ciphertext received, not yet decrypted */
    size_t in_len;
    unsigned char *plain;  /* decrypted, not yet returned */
    size_t plain_len, plain_off;
    unsigned char *out;    /* one encrypted record */
    int peer_closed;
};

static void set_err(muse_win32_tls *t, const char *what, long code)
{
    if (code)
        sprintf(t->err, "%.100s (0x%08lx)", what, (unsigned long)code);
    else
        sprintf(t->err, "%.150s", what);
}

/* 1 ready, 0 timeout, -1 error. timeout_ms < 0 waits forever. */
static int wait_sock(SOCKET fd, int for_write, long timeout_ms)
{
    fd_set rs, ws, es;
    struct timeval tv;
    int r;
    FD_ZERO(&rs);
    FD_ZERO(&ws);
    FD_ZERO(&es);
    if (for_write)
        FD_SET(fd, &ws);
    else
        FD_SET(fd, &rs);
    FD_SET(fd, &es);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    r = select(0, &rs, &ws, &es, timeout_ms < 0 ? NULL : &tv);
    if (r == SOCKET_ERROR)
        return -1;
    if (r == 0)
        return 0;
    return FD_ISSET(fd, &es) ? -1 : 1;
}

static int sock_write_all(SOCKET fd, const unsigned char *p, size_t n)
{
    while (n > 0) {
        int k = n > 0x40000000UL ? 0x40000000 : (int)n;
        int w = send(fd, (const char *)p, k, 0);
        if (w == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) {
                if (wait_sock(fd, 1, 30000) <= 0)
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

/* Read what is available into t->in (after waiting up to timeout_ms).
 * 1 got data, 0 timeout, -1 error or EOF. */
static int fill_in(muse_win32_tls *t, long timeout_ms)
{
    int r;
    if (t->in_len >= IN_CAP)
        return -1; /* record larger than the stream sizes allow */
    r = wait_sock(t->fd, 0, timeout_ms);
    if (r <= 0)
        return r;
    r = recv(t->fd, (char *)t->in + t->in_len, (int)(IN_CAP - t->in_len), 0);
    if (r == SOCKET_ERROR)
        return WSAGetLastError() == WSAEWOULDBLOCK ? 0 : -1;
    if (r == 0)
        return -1;
    t->in_len += (size_t)r;
    return 1;
}

static int tcp_connect(muse_win32_tls *t, const char *host, unsigned port)
{
    struct addrinfo hints, *res = NULL, *ai;
    char ps[8];
    SOCKET fd = INVALID_SOCKET;
    int rc;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    sprintf(ps, "%u", port & 0xffffu);
    rc = getaddrinfo(host, ps, &hints, &res);
    if (rc != 0) {
        set_err(t, "resolve failed", rc);
        return -1;
    }
    for (ai = res; ai; ai = ai->ai_next) {
        u_long nb = 1;
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd == INVALID_SOCKET)
            continue;
        ioctlsocket(fd, FIONBIO, &nb);
        rc = connect(fd, ai->ai_addr, (int)ai->ai_addrlen);
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            int soerr = 0, sl = sizeof soerr;
            if (wait_sock(fd, 1, t->connect_timeout_ms) == 1 &&
                getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&soerr, &sl) == 0 &&
                soerr == 0)
                rc = 0;
        }
        if (rc == 0)
            break;
        closesocket(fd);
        fd = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    if (fd == INVALID_SOCKET) {
        sprintf(t->err, "connect %.120s:%u failed", host, port & 0xffffu);
        return -1;
    }
    {
        BOOL one = TRUE;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    }
    t->fd = fd;
    return 0;
}

/* ---- certificate verification -------------------------------------------- */

/* PEM bundle -> in-memory store. 0 on success with at least one cert. */
static int load_ca_file(muse_win32_tls *t, const char *path)
{
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    static const char end[] = "-----END CERTIFICATE-----";
    FILE *f = fopen(path, "rb");
    char *buf, *p;
    long n;
    int count = 0;

    if (!f)
        return -1;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) <= 0 || n > 16L << 20 ||
        fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return -1;
    }
    buf = (char *)malloc((size_t)n + 1);
    if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    buf[n] = '\0';
    t->ca = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    if (!t->ca) {
        free(buf);
        return -1;
    }
    for (p = strstr(buf, begin); p; p = strstr(p, begin)) {
        char *e = strstr(p, end);
        BYTE *der;
        DWORD dl = 0;
        if (!e)
            break;
        e += sizeof end - 1;
        if (CryptStringToBinaryA(p, (DWORD)(e - p), CRYPT_STRING_BASE64HEADER,
                                 NULL, &dl, NULL, NULL) && dl > 0 &&
            (der = (BYTE *)malloc(dl)) != NULL) {
            if (CryptStringToBinaryA(p, (DWORD)(e - p),
                                     CRYPT_STRING_BASE64HEADER, der, &dl,
                                     NULL, NULL) &&
                CertAddEncodedCertificateToStore(t->ca, X509_ASN_ENCODING, der,
                                                 dl, CERT_STORE_ADD_USE_EXISTING,
                                                 NULL))
                count++;
            free(der);
        }
        p = e;
    }
    free(buf);
    return count > 0 ? 0 : -1;
}

static int in_ca_store(HCERTSTORE store, PCCERT_CONTEXT cert)
{
    PCCERT_CONTEXT c = CertFindCertificateInStore(
        store, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, cert, NULL);
    if (!c)
        return 0;
    CertFreeCertificateContext(c);
    return 1;
}

/* Chain to a trusted root (the Windows store, or only t->ca if set), valid
 * for server authentication, with a matching host name. */
static int verify_peer(muse_win32_tls *t)
{
    PCCERT_CONTEXT cert = NULL;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CERT_CHAIN_PARA cp;
    CERT_CHAIN_POLICY_PARA pp;
    CERT_CHAIN_POLICY_STATUS ps;
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl;
    HCERTSTORE extra = NULL;
    static char server_auth[] = szOID_PKIX_KP_SERVER_AUTH;
    LPSTR usage[1];
    WCHAR whost[HOST_MAX];
    SECURITY_STATUS ss;
    int ok = 0;

    ss = QueryContextAttributesA(&t->ctx, SECPKG_ATTR_REMOTE_CERT_CONTEXT,
                                 (void *)&cert);
    if (ss != SEC_E_OK || !cert) {
        set_err(t, "certificate: none presented", ss);
        return -1;
    }
    if (!MultiByteToWideChar(CP_UTF8, 0, t->host, -1, whost, HOST_MAX)) {
        set_err(t, "certificate: bad host name", 0);
        CertFreeCertificateContext(cert);
        return -1;
    }
    usage[0] = server_auth;
    memset(&cp, 0, sizeof cp);
    cp.cbSize = sizeof cp;
    cp.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    cp.RequestedUsage.Usage.cUsageIdentifier = 1;
    cp.RequestedUsage.Usage.rgpszUsageIdentifier = usage;
    extra = cert->hCertStore;
    if (t->ca) {
        /* intermediates from the server plus the CA bundle */
        extra = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
        if (extra) {
            CertAddStoreToCollection(extra, cert->hCertStore, 0, 0);
            CertAddStoreToCollection(extra, t->ca, 0, 0);
        }
    }
    if (!extra || !CertGetCertificateChain(NULL, cert, NULL, extra, &cp, 0,
                                           NULL, &chain)) {
        set_err(t, "certificate: chain build failed", (long)GetLastError());
        goto done;
    }
    memset(&ssl, 0, sizeof ssl);
    ssl.cbSize = sizeof ssl;
    ssl.dwAuthType = AUTHTYPE_SERVER;
    ssl.pwszServerName = whost;
    memset(&pp, 0, sizeof pp);
    pp.cbSize = sizeof pp;
    pp.pvExtraPolicyPara = &ssl;
    if (t->ca) {
        /* the root must be one of ours; the system store is not trusted */
        PCERT_SIMPLE_CHAIN sc = chain->cChain ? chain->rgpChain[0] : NULL;
        PCCERT_CONTEXT root = sc && sc->cElement
                                  ? sc->rgpElement[sc->cElement - 1]->pCertContext
                                  : NULL;
        if (!root || !in_ca_store(t->ca, root)) {
            set_err(t, "certificate: not issued by the configured CA", 0);
            goto done;
        }
        ssl.fdwChecks = SECURITY_FLAG_IGNORE_UNKNOWN_CA;
        pp.dwFlags = CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG;
    }
    memset(&ps, 0, sizeof ps);
    ps.cbSize = sizeof ps;
    if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &pp,
                                          &ps)) {
        set_err(t, "certificate: policy check failed", (long)GetLastError());
        goto done;
    }
    if (ps.dwError) {
        const char *why = "certificate: verification failed";
        if (ps.dwError == (DWORD)CERT_E_CN_NO_MATCH)
            why = "certificate: host name mismatch";
        else if (ps.dwError == (DWORD)CERT_E_UNTRUSTEDROOT)
            why = "certificate: untrusted root";
        else if (ps.dwError == (DWORD)CERT_E_EXPIRED)
            why = "certificate: expired or not yet valid";
        set_err(t, why, (long)ps.dwError);
        goto done;
    }
    ok = 1;
done:
    if (chain)
        CertFreeCertificateChain(chain);
    if (extra && extra != cert->hCertStore)
        CertCloseStore(extra, 0);
    CertFreeCertificateContext(cert);
    return ok ? 0 : -1;
}

/* ---- Schannel -------------------------------------------------------------- */

#define ISC_FLAGS (ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |          \
                   ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |       \
                   ISC_REQ_STREAM | ISC_REQ_USE_SUPPLIED_CREDS |             \
                   ISC_REQ_EXTENDED_ERROR)

#define CRED_FLAGS (SCH_CRED_MANUAL_CRED_VALIDATION |                         \
                    SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO)

static SECURITY_STATUS acquire_cred(muse_win32_tls *t)
{
    SCHANNEL_CRED sc;
    SECURITY_STATUS ss;
    TimeStamp ts;
#ifdef SCH_CREDENTIALS_VERSION
    /* SCH_CREDENTIALS enables TLS 1.3 (Windows 10 1809+ SDKs and newer
     * Schannel); older systems reject it and get SCHANNEL_CRED below. */
    SCH_CREDENTIALS c;
    TLS_PARAMETERS tp;
    memset(&c, 0, sizeof c);
    memset(&tp, 0, sizeof tp);
    tp.grbitDisabledProtocols = ~(DWORD)(SP_PROT_TLS1_2_CLIENT |
                                         SP_PROT_TLS1_3_CLIENT);
    c.dwVersion = SCH_CREDENTIALS_VERSION;
    c.dwFlags = CRED_FLAGS;
    c.cTlsParameters = 1;
    c.pTlsParameters = &tp;
    ss = AcquireCredentialsHandleA(NULL, (LPSTR)UNISP_NAME_A,
                                   SECPKG_CRED_OUTBOUND, NULL, &c, NULL, NULL,
                                   &t->cred, &ts);
    if (ss == SEC_E_OK)
        return ss;
#endif
    memset(&sc, 0, sizeof sc);
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    sc.dwFlags = CRED_FLAGS;
    ss = AcquireCredentialsHandleA(NULL, (LPSTR)UNISP_NAME_A,
                                   SECPKG_CRED_OUTBOUND, NULL, &sc, NULL, NULL,
                                   &t->cred, &ts);
    return ss;
}

static void free_ctx(muse_win32_tls *t)
{
    if (t->have_ctx) {
        DeleteSecurityContext(&t->ctx);
        t->have_ctx = 0;
    }
}

/* Run InitializeSecurityContext until the handshake is done. Ciphertext
 * already in t->in is consumed first; post is 1 for a post-handshake
 * message (DecryptMessage returned SEC_I_RENEGOTIATE), which is handed to
 * Schannel before any read. deadline: mono_ms() value. */
static int handshake(muse_win32_tls *t, unsigned long deadline, int post)
{
    SecBuffer ib[2], ob[1];
    SecBufferDesc in, out;
    SECURITY_STATUS ss;
    DWORD attr;
    TimeStamp ts;
    int first = !t->have_ctx, need_read = !first && !post && t->in_len == 0;

    for (;;) {
        if (need_read) {
            long left = (long)(deadline - mono_ms());
            int r;
            if (left <= 0) {
                set_err(t, "tls handshake: timed out", 0);
                return -1;
            }
            r = fill_in(t, left);
            if (r < 0) {
                set_err(t, "tls handshake: connection closed", 0);
                return -1;
            }
            if (r == 0)
                continue;
        }
        ib[0].BufferType = SECBUFFER_TOKEN;
        ib[0].pvBuffer = t->in;
        ib[0].cbBuffer = (unsigned long)t->in_len;
        ib[1].BufferType = SECBUFFER_EMPTY;
        ib[1].pvBuffer = NULL;
        ib[1].cbBuffer = 0;
        in.ulVersion = SECBUFFER_VERSION;
        in.cBuffers = 2;
        in.pBuffers = ib;
        ob[0].BufferType = SECBUFFER_TOKEN;
        ob[0].pvBuffer = NULL;
        ob[0].cbBuffer = 0;
        out.ulVersion = SECBUFFER_VERSION;
        out.cBuffers = 1;
        out.pBuffers = ob;
        ss = InitializeSecurityContextA(&t->cred, first ? NULL : &t->ctx,
                                        t->host, ISC_FLAGS, 0, 0,
                                        first ? NULL : &in, 0,
                                        first ? &t->ctx : NULL, &out, &attr,
                                        &ts);
        if (first && ss >= 0) /* not a failure: the context exists */
            t->have_ctx = 1;
        first = 0;
        if (ob[0].cbBuffer && ob[0].pvBuffer) {
            int w = sock_write_all(t->fd, (const unsigned char *)ob[0].pvBuffer,
                                   ob[0].cbBuffer);
            FreeContextBuffer(ob[0].pvBuffer);
            if (w != 0) {
                set_err(t, "tls handshake: send failed", 0);
                return -1;
            }
        }
        if (ss == SEC_E_INCOMPLETE_MESSAGE) {
            need_read = 1;
            continue;
        }
        /* keep unprocessed bytes (next handshake message or app data) */
        if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer > 0 &&
            ib[1].cbBuffer <= t->in_len) {
            memmove(t->in, t->in + (t->in_len - ib[1].cbBuffer),
                    ib[1].cbBuffer);
            t->in_len = ib[1].cbBuffer;
        } else if (ss != SEC_E_INCOMPLETE_MESSAGE) {
            t->in_len = 0;
        }
        if (ss == SEC_E_OK)
            return 0;
        if (ss == SEC_I_CONTINUE_NEEDED) {
            need_read = t->in_len == 0;
            continue;
        }
        if (ss == SEC_I_INCOMPLETE_CREDENTIALS) {
            /* the server asked for a client certificate: we have none */
            need_read = 0;
            continue;
        }
        set_err(t, "tls handshake failed", ss);
        return -1;
    }
}

static void t_close(void *user)
{
    muse_win32_tls *t = (muse_win32_tls *)user;
    if (t->have_ctx && t->ready && t->tls && t->fd != INVALID_SOCKET) {
        /* best-effort close_notify */
        DWORD type = SCHANNEL_SHUTDOWN;
        SecBuffer b[1];
        SecBufferDesc d;
        DWORD attr;
        TimeStamp ts;
        b[0].BufferType = SECBUFFER_TOKEN;
        b[0].pvBuffer = &type;
        b[0].cbBuffer = sizeof type;
        d.ulVersion = SECBUFFER_VERSION;
        d.cBuffers = 1;
        d.pBuffers = b;
        if (ApplyControlToken(&t->ctx, &d) == SEC_E_OK) {
            b[0].BufferType = SECBUFFER_TOKEN;
            b[0].pvBuffer = NULL;
            b[0].cbBuffer = 0;
            if (InitializeSecurityContextA(&t->cred, &t->ctx, t->host,
                                           ISC_FLAGS, 0, 0, NULL, 0, NULL, &d,
                                           &attr, &ts) == SEC_E_OK &&
                b[0].pvBuffer) {
                (void)sock_write_all(t->fd, (const unsigned char *)b[0].pvBuffer,
                                     b[0].cbBuffer);
            }
            if (b[0].pvBuffer)
                FreeContextBuffer(b[0].pvBuffer);
        }
    }
    free_ctx(t);
    if (t->fd != INVALID_SOCKET) {
        closesocket(t->fd);
        t->fd = INVALID_SOCKET;
    }
    free(t->in);
    free(t->plain);
    free(t->out);
    t->in = t->plain = t->out = NULL;
    t->in_len = t->plain_len = t->plain_off = 0;
    t->ready = 0;
    t->peer_closed = 0;
}

static int t_connect(void *user, const char *host, unsigned port, int tls,
                     const char *url)
{
    muse_win32_tls *t = (muse_win32_tls *)user;
    SECURITY_STATUS ss;
    (void)url; /* STREAM transport: url is always NULL */

    t_close(t);
    t->err[0] = '\0';
    if (strlen(host) >= HOST_MAX) {
        set_err(t, "host name too long", 0);
        return -1;
    }
    strcpy(t->host, host);
    if (tcp_connect(t, host, port) != 0)
        return -1;
    t->tls = tls;
    if (!tls) {
        t->ready = 1;
        return 0;
    }
    t->in = (unsigned char *)malloc(IN_CAP);
    if (!t->in) {
        set_err(t, "out of memory", 0);
        t_close(t);
        return -1;
    }
    if (handshake(t, mono_ms() + (unsigned long)t->connect_timeout_ms, 0) != 0 ||
        verify_peer(t) != 0) {
        t_close(t);
        return -1;
    }
    ss = QueryContextAttributesA(&t->ctx, SECPKG_ATTR_STREAM_SIZES, &t->sizes);
    if (ss != SEC_E_OK) {
        set_err(t, "tls: stream sizes", ss);
        t_close(t);
        return -1;
    }
    t->out = (unsigned char *)malloc(t->sizes.cbHeader +
                                     t->sizes.cbMaximumMessage +
                                     t->sizes.cbTrailer);
    t->plain = (unsigned char *)malloc(IN_CAP);
    if (!t->out || !t->plain ||
        t->sizes.cbHeader + t->sizes.cbMaximumMessage + t->sizes.cbTrailer >
            IN_CAP) {
        set_err(t, "tls: buffers", 0);
        t_close(t);
        return -1;
    }
    t->ready = 1;
    return 0;
}

static long t_send(void *user, const unsigned char *buf, size_t n)
{
    muse_win32_tls *t = (muse_win32_tls *)user;
    size_t off = 0;
    if (!t->ready)
        return -1;
    if (!t->tls)
        return sock_write_all(t->fd, buf, n) == 0 ? (long)n : -1;
    while (off < n) {
        SecBuffer b[4];
        SecBufferDesc d;
        SECURITY_STATUS ss;
        size_t k = n - off;
        if (k > t->sizes.cbMaximumMessage)
            k = t->sizes.cbMaximumMessage;
        memcpy(t->out + t->sizes.cbHeader, buf + off, k);
        b[0].BufferType = SECBUFFER_STREAM_HEADER;
        b[0].pvBuffer = t->out;
        b[0].cbBuffer = t->sizes.cbHeader;
        b[1].BufferType = SECBUFFER_DATA;
        b[1].pvBuffer = t->out + t->sizes.cbHeader;
        b[1].cbBuffer = (unsigned long)k;
        b[2].BufferType = SECBUFFER_STREAM_TRAILER;
        b[2].pvBuffer = t->out + t->sizes.cbHeader + k;
        b[2].cbBuffer = t->sizes.cbTrailer;
        b[3].BufferType = SECBUFFER_EMPTY;
        b[3].pvBuffer = NULL;
        b[3].cbBuffer = 0;
        d.ulVersion = SECBUFFER_VERSION;
        d.cBuffers = 4;
        d.pBuffers = b;
        ss = EncryptMessage(&t->ctx, 0, &d, 0);
        if (ss != SEC_E_OK) {
            set_err(t, "tls encrypt", ss);
            return -1;
        }
        if (sock_write_all(t->fd, t->out,
                           b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer) != 0) {
            set_err(t, "tls write failed", (long)WSAGetLastError());
            return -1;
        }
        off += k;
    }
    return (long)n;
}

/* Decrypt one record from t->in. 1 plaintext ready (maybe 0 bytes, e.g. a
 * session ticket), 0 need more data, -1 error/closed. */
static int decrypt_one(muse_win32_tls *t)
{
    SecBuffer b[4];
    SecBufferDesc d;
    SECURITY_STATUS ss;
    int i;
    if (t->in_len == 0)
        return 0;
    b[0].BufferType = SECBUFFER_DATA;
    b[0].pvBuffer = t->in;
    b[0].cbBuffer = (unsigned long)t->in_len;
    for (i = 1; i < 4; i++) {
        b[i].BufferType = SECBUFFER_EMPTY;
        b[i].pvBuffer = NULL;
        b[i].cbBuffer = 0;
    }
    d.ulVersion = SECBUFFER_VERSION;
    d.cBuffers = 4;
    d.pBuffers = b;
    ss = DecryptMessage(&t->ctx, &d, 0, NULL);
    if (ss == SEC_E_INCOMPLETE_MESSAGE)
        return 0;
    if (ss == SEC_I_CONTEXT_EXPIRED) {
        t->peer_closed = 1;
        set_err(t, "connection closed by peer", 0);
        return -1;
    }
    if (ss != SEC_E_OK && ss != SEC_I_RENEGOTIATE) {
        set_err(t, "tls decrypt", ss);
        return -1;
    }
    t->plain_len = t->plain_off = 0;
    for (i = 1; i < 4; i++) {
        if (b[i].BufferType == SECBUFFER_DATA && b[i].cbBuffer) {
            memcpy(t->plain, b[i].pvBuffer, b[i].cbBuffer);
            t->plain_len = b[i].cbBuffer;
        }
    }
    {
        size_t extra = 0;
        for (i = 1; i < 4; i++)
            if (b[i].BufferType == SECBUFFER_EXTRA)
                extra = b[i].cbBuffer;
        if (extra && extra <= t->in_len)
            memmove(t->in, t->in + (t->in_len - extra), extra);
        t->in_len = extra;
    }
    if (ss == SEC_I_RENEGOTIATE) {
        /* TLS 1.3 post-handshake message (key update, ticket): feed the
         * remaining bytes back to the handshake. */
        if (handshake(t, mono_ms() + 10000UL, 1) != 0)
            return -1;
    }
    return 1;
}

static long t_recv(void *user, unsigned char *buf, size_t cap, long tmo)
{
    muse_win32_tls *t = (muse_win32_tls *)user;
    unsigned long deadline = mono_ms() + (unsigned long)(tmo < 0 ? 0 : tmo);
    if (!t->ready)
        return -1;
    if (!t->tls) {
        int r = wait_sock(t->fd, 0, tmo);
        if (r == 0)
            return 0;
        if (r < 0)
            return -1;
        r = recv(t->fd, (char *)buf, cap > 0x40000000UL ? 0x40000000 : (int)cap,
                 0);
        if (r == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK)
            return 0;
        return r > 0 ? (long)r : -1;
    }
    for (;;) {
        int r;
        if (t->plain_off < t->plain_len) {
            size_t k = t->plain_len - t->plain_off;
            if (k > cap)
                k = cap;
            memcpy(buf, t->plain + t->plain_off, k);
            t->plain_off += k;
            return (long)k;
        }
        if (t->peer_closed)
            return -1;
        r = decrypt_one(t);
        if (r < 0)
            return -1;
        if (r > 0)
            continue;
        {
            long left = tmo < 0 ? -1 : (long)(deadline - mono_ms());
            if (tmo >= 0 && left < 0)
                left = 0;
            r = fill_in(t, left);
            if (r < 0) {
                if (!t->err[0])
                    set_err(t, "connection closed", 0);
                return -1;
            }
            if (r == 0 && tmo >= 0 && (long)(deadline - mono_ms()) <= 0)
                return 0;
        }
    }
}

int muse_win32_tls_new(const char *ca_file, long connect_timeout_ms,
                       muse_win32_tls **out)
{
    muse_win32_tls *t;
    WSADATA wd;
    const char *ca = ca_file;

    *out = NULL;
    t = (muse_win32_tls *)calloc(1, sizeof *t);
    if (!t)
        return MUSE_ENOMEM;
    t->fd = INVALID_SOCKET;
    t->connect_timeout_ms = connect_timeout_ms > 0 ? connect_timeout_ms : 10000;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        free(t);
        return MUSE_EIO;
    }
    t->wsa = 1;
    if (!ca)
        ca = getenv("MUSE_CA_FILE");
    if (ca && ca[0] && load_ca_file(t, ca) != 0) {
        muse_win32_tls_free(t);
        return MUSE_EARG;
    }
    if (acquire_cred(t) != SEC_E_OK) {
        muse_win32_tls_free(t);
        return MUSE_EUNSUPPORTED;
    }
    t->have_cred = 1;
    *out = t;
    return MUSE_OK;
}

void muse_win32_tls_free(muse_win32_tls *t)
{
    if (!t)
        return;
    t_close(t);
    if (t->have_cred)
        FreeCredentialsHandle(&t->cred);
    if (t->ca)
        CertCloseStore(t->ca, 0);
    if (t->wsa)
        WSACleanup();
    free(t);
}

void muse_win32_tls_transport(muse_win32_tls *t, muse_transport *tr)
{
    memset(tr, 0, sizeof *tr);
    tr->kind = MUSE_TRANSPORT_STREAM;
    tr->user = t;
    tr->connect = t_connect;
    tr->send = t_send;
    tr->recv = t_recv;
    tr->close = t_close;
}

const char *muse_win32_tls_error(const muse_win32_tls *t)
{
    return t->err;
}
