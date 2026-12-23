/* mock_gw_server - the in-process mock gateway (tests/mock_gw.c) on a
 * plain TCP socket, for driving muse-cli end to end without a real VM.
 * POSIX test tool, not part of the library.
 *
 *   mock_gw_server PORT [nospeak | asr500 | asr500web]
 *   MUSE_GATEWAY_URL=ws://127.0.0.1:PORT/v1/noise MUSE_VM_ID=vm \
 *   MUSE_GATEWAY_TOKEN=t muse-cli voice in.wav
 *
 * Serves one connection, then exits. Routes: /api/ping, /chat/history,
 * /chat/subscribe, /chat/stream (reply "You said: <first 40 bytes>"),
 * /api/voice/dictation (final "heard N samples"), /api/voice/speak
 * ("ID3" + the request body; 404 not_found with "nospeak"),
 * /api/voice/active-voice. "asr500" refuses dictation with the HTTP 500
 * seen on a live VM; "asr500web" does so unless the request carries the
 * native client's headers. Requests are logged to stderr. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../mock_gw.h"

static int nospeak, asr500; /* asr500: 1 always, 2 without native headers */
static char said[64];

static void handler(mock_gw *m, mock_req *r, int ev)
{
    if (ev == 0)
        fprintf(stderr, "mock: %s %s\n", r->verb, r->path);
    if (strncmp(r->path, "/api/voice/dictation", 20) == 0) {
        if (ev == 0 && (asr500 == 1 || (asr500 == 2 &&
             (!strstr(r->headers, "Authorization: Bearer ") ||
              !strstr(r->headers, "x-app-id: 1181158755084833\n"))))) {
            static const char b[] = "{\"ok\":false,\"error\":{\"code\":"
                "\"internal_error\",\"message\":\"streaming asr upstream"
                " closed the session\"}}";
            mock_response(m, r->stream, 500, b, sizeof b - 1, 1);
        } else if (ev == 0) {
            static const char s[] = "{\"type\":\"session\",\"session_id\":"
                                    "\"ds1\",\"request_id\":\"rq1\"}\n";
            mock_response_ct(m, r->stream, 200, "application/x-ndjson", s,
                             sizeof s - 1, 0);
        } else if (ev == 3 && r->n_chunks == 2) {
            static const char p[] = "{\"type\":\"partial\",\"text\":\"heard\"}\n";
            mock_body(m, r->stream, p, sizeof p - 1, 0);
        } else if (ev == 1) {
            char f[128];
            sprintf(f, "{\"type\":\"final\",\"text\":\"heard %lu samples\"}\n",
                    (unsigned long)(r->body.len / 2));
            fprintf(stderr, "mock: dictation %lu bytes in %d chunks, last"
                    " chunk %lu bytes\n", (unsigned long)r->body.len,
                    r->n_chunks, (unsigned long)r->last_chunk_len);
            mock_body(m, r->stream, f, strlen(f), 0);
        }
    } else if (ev == 2) {
        fprintf(stderr, "mock: reset %s (code %d)\n", r->path, r->reset_code);
    } else if (ev != 1) {
        return;
    } else if (strcmp(r->path, "/api/ping") == 0) {
        mock_response(m, r->stream, 200, "{}", 2, 1);
    } else if (strncmp(r->path, "/chat/history", 13) == 0) {
        static const char b[] = "{\"chat_events\":[{\"seq\":5}]}";
        mock_response(m, r->stream, 200, b, sizeof b - 1, 1);
    } else if (strcmp(r->path, "/chat/subscribe") == 0) {
        static const char ack[] = "{\"subscribed\":true,\"conn_id\":\"c1\"}\n";
        m->sub_stream = r->stream;
        mock_response(m, r->stream, 200, ack, sizeof ack - 1, 0);
    } else if (strcmp(r->path, "/chat/stream") == 0) {
        static const char a[] = "{\"message_id\":\"u1\",\"session_id\":\"s0\"}\n";
        char evs[1024];
        size_t k = r->body.len < 40 ? r->body.len : 40;
        fprintf(stderr, "mock: chat body %.*s\n", (int)r->body.len,
                (const char *)r->body.p);
        memcpy(said, r->body.p, k);
        said[k] = '\0';
        mock_response(m, r->stream, 200, a, sizeof a - 1, 1);
        sprintf(evs,
                "{\"type\":\"event\",\"event\":\"delta.message_start\",\"seq\":6,"
                "\"payload\":{\"message_id\":\"a1\",\"reply_to_message_id\":"
                "\"u1\"}}\n"
                "{\"type\":\"event\",\"event\":\"delta.text_append\",\"seq\":7,"
                "\"payload\":{\"message_id\":\"a1\",\"text\":\"Hello from the"
                " mock.\"}}\n"
                "{\"type\":\"event\",\"event\":\"delta.message_done\",\"seq\":8,"
                "\"payload\":{\"message_id\":\"a1\",\"status\":\"completed\"}}\n");
        mock_body(m, m->sub_stream, evs, strlen(evs), 0);
    } else if (strcmp(r->path, "/api/voice/active-voice") == 0) {
        static const char b[] = "{\"voice_id\":\"v:mock\"}";
        mock_response(m, r->stream, 200, b, sizeof b - 1, 1);
    } else if (strcmp(r->path, "/api/voice/speak") == 0) {
        fprintf(stderr, "mock: speak body %.*s\n", (int)r->body.len,
                (const char *)r->body.p);
        if (nospeak) {
            static const char b[] = "{\"error\":{\"code\":\"not_found\"}}";
            mock_response(m, r->stream, 404, b, sizeof b - 1, 1);
        } else {
            mock_response_ct(m, r->stream, 200, "audio/mpeg", "ID3", 3, 0);
            mock_body(m, r->stream, (const char *)r->body.p, r->body.len, 1);
        }
    } else {
        mock_response(m, r->stream, 404, "{}", 2, 1);
    }
}

int main(int argc, char **argv)
{
    struct sockaddr_in sa;
    muse_transport t;
    mock_gw m;
    int ls, fd, one = 1;
    unsigned char buf[65536];

    if (argc < 2)
        return 2;
    nospeak = argc > 2 && strcmp(argv[2], "nospeak") == 0;
    asr500 = argc <= 2 ? 0 : strcmp(argv[2], "asr500") == 0 ? 1
                           : strcmp(argv[2], "asr500web") == 0 ? 2 : 0;
    ls = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)atoi(argv[1]));
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(ls, 1)) {
        perror("bind");
        return 1;
    }
    fprintf(stderr, "mock: listening\n");
    fd = accept(ls, NULL, NULL);
    close(ls);
    if (fd < 0)
        return 1;
    mock_init(&m);
    m.handler = handler;
    mock_transport(&m, &t);
    t.connect(t.user, "mock", 0, 0, NULL);
    for (;;) {
        struct pollfd p;
        ssize_t n;
        while (m.out.len) {
            n = write(fd, m.out.p, m.out.len);
            if (n <= 0)
                goto done;
            mu_buf_consume(&m.out, (size_t)n);
        }
        p.fd = fd;
        p.events = POLLIN;
        if (poll(&p, 1, 1000) < 0)
            break;
        if (!(p.revents & (POLLIN | POLLHUP)))
            continue;
        n = read(fd, buf, sizeof buf);
        if (n <= 0)
            break;
        t.send(t.user, buf, (size_t)n);
    }
done:
    fprintf(stderr, "mock: closed (client close code %d, violations %d)\n",
            m.client_close_code, m.bad);
    close(fd);
    mock_free(&m);
    return m.bad ? 1 : 0;
}
