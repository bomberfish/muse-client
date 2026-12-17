/* mock_gw.h - in-process mock of the Hatch gateway + VM daemon for tests.
 * Speaks HTTP upgrade, WebSocket (server side), Noise XX (responder) and
 * the ServiceFrame protocol. Runs synchronously inside transport send(). */
#ifndef MOCK_GW_H
#define MOCK_GW_H

#include "../src/core/mu_client.h"

#define MOCK_MAX_REQ 64

typedef struct {
    long stream;
    int service;
    char verb[16];
    char path[256];
    char headers[1024]; /* "k: v\n" lines */
    mu_buf body;
    int ended, reset, reset_code;
    int n_chunks;          /* BodyChunk frames after the head */
    size_t last_chunk_len; /* data bytes in the latest BodyChunk */
} mock_req;

struct mock_gw;
/* event: 0 request head, 1 request body ended, 2 reset by client,
 * 3 body chunk received (before 1 for the last one) */
typedef void (*mock_handler)(struct mock_gw *m, mock_req *r, int event);

typedef struct mock_gw {
    /* behaviour */
    mock_handler handler;
    void *user;
    size_t chunk_size;   /* NTF chunk size (0: protocol max) */
    size_t recv_chunk;   /* max bytes per transport recv (0: unlimited) */
    int upgrade_status;  /* 0 -> 101 */
    int cvm;             /* 0 standard, 2 confidential provisioned */
    mu_u8 rv_key[32];
    int fragment;        /* split server messages into 2 WS frames */
    int ping_frames;     /* send a WS ping before each message */
    int answer_pings;    /* respond to /api/ping */
    int corrupt_next;    /* flip a ciphertext bit in the next message */

    /* observed */
    int connected, closed, upgraded, ready;
    char host[256];
    unsigned port;
    char target[2048];   /* request target of the upgrade */
    int client_close_code;
    int bad;             /* protocol violations seen from the client */
    mock_req req[MOCK_MAX_REQ];
    int n_req;
    char msg3_notary[128];
    int client_proof_ok;
    int msg1_nonce_ok;

    /* internals */
    mu_buf in, out;
    int hs_phase;
    mu_u8 ck[32], h[32], h1[32], cnonce[32], vm_nonce[32];
    mu_cipher cs, tx, rx;
    mu_u8 e_priv[32], e_pub[32], s_priv[32], s_pub[32], re[32], rs[32];
    mu_reasm reasm;
    unsigned long rng;
    long sub_stream; /* /chat/subscribe stream id, or 0 */
} mock_gw;

/* Attestation payload a standard mock VM presents. */
#define MOCK_ATTESTATION "mock-attestation"

void mock_init(mock_gw *m);
void mock_free(mock_gw *m);
/* muse_transport wired to the mock (kind STREAM). */
void mock_transport(mock_gw *m, muse_transport *t);

/* Server -> client frames. */
void mock_response(mock_gw *m, long stream, int status, const char *body,
                   size_t n, int end);
void mock_response_ct(mock_gw *m, long stream, int status, const char *ct,
                      const char *body, size_t n, int end);
void mock_body(mock_gw *m, long stream, const char *data, size_t n, int end);
void mock_reset(mock_gw *m, long stream, unsigned long code);
void mock_close(mock_gw *m, int code);

mock_req *mock_find(mock_gw *m, const char *path);

#endif
