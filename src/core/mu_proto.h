/* mu_proto.h - Hatch Noise framing messages (internal, C89).
 *
 *   send:    ServiceFrame -> ServiceRequest{service, payload} -> chunker
 *   receive: reassembler -> ServiceResponse{payload} -> ServiceFrame
 *
 * Proto3 semantics: non-optional scalars equal to their default are not
 * written (as protobuf-es does); NoiseTransportFrame fields are proto3
 * "optional" and therefore always written. */
#ifndef MU_PROTO_H
#define MU_PROTO_H

#include "mu_pb.h"

#define MU_NTF_MAX_CHUNK  65489UL /* payload bytes per NoiseTransportFrame */
#define MU_NTF_MAX_CHUNKS 256
#define MU_NTF_MAX_PENDING 16

/* ---- NoiseTransportFrame ---- */

void mu_ntf_encode(mu_buf *b, mu_u64 chunk_id, unsigned long index,
                   unsigned long total, const mu_u8 *payload, size_t n);

typedef struct {
    mu_u64 chunk_id;
    unsigned long index, total;
    const mu_u8 *payload;
    size_t n;
} mu_ntf;

/* Returns 0 or -1 (malformed / out of range). */
int mu_ntf_decode(const mu_u8 *data, size_t n, mu_ntf *out);

typedef struct {
    mu_u8 *p;
    size_t n;
} mu_chunk;

typedef struct {
    int used;
    mu_u64 chunk_id;
    unsigned long total, have;
    size_t bytes;
    mu_chunk *chunks; /* total entries */
} mu_assembly;

typedef struct {
    const mu_alloc *a;
    size_t max_bytes; /* per assembled message */
    mu_assembly pend[MU_NTF_MAX_PENDING];
    int poisoned;
} mu_reasm;

void mu_reasm_init(mu_reasm *r, const mu_alloc *a, size_t max_bytes);
void mu_reasm_free(mu_reasm *r);
/* Feed one decrypted transport message. Returns 1 when a message is
 * complete (*out and *out_n set; free *out with mu_free), 0 when more chunks
 * are needed, or -1 on a protocol violation (the reassembler is then
 * poisoned, matching the reference client). */
int mu_reasm_feed(mu_reasm *r, const mu_u8 *data, size_t n, mu_u8 **out,
                  size_t *out_n);

/* ---- ServiceFrame ---- */

#define MU_SF_NONE     0
#define MU_SF_REQUEST  2
#define MU_SF_RESPONSE 3
#define MU_SF_BODY     4
#define MU_SF_RESET    5

#define MU_RESET_CANCELLED 1
#define MU_RESET_TIMEOUT   2
#define MU_RESET_PROTOCOL  3
#define MU_RESET_REFUSED   4
#define MU_RESET_INTERNAL  5
#define MU_RESET_UNAVAIL   6

#define MU_SF_MAX_HEADERS 64

typedef struct {
    const char *k, *v; /* not NUL-terminated */
    size_t kn, vn;
} mu_hdr;

typedef struct {
    mu_u64 stream_id;
    int kind; /* MU_SF_* */
    /* response */
    long status;
    mu_hdr headers[MU_SF_MAX_HEADERS];
    size_t n_headers; /* extra headers beyond the max are dropped */
    /* response body or body_chunk data */
    const mu_u8 *body;
    size_t body_n;
    int end_body;
    /* reset */
    unsigned long reset_code;
    const char *reason;
    size_t reason_n;
} mu_sf;

/* Request header for encoding. */
typedef struct {
    const char *k, *v;
} mu_hdr_out;

/* Encode a complete ServiceRequest wrapping a ServiceFrame. */
void mu_sf_encode_request(mu_buf *b, int service, mu_u64 stream_id,
                          const char *verb, const char *path,
                          const mu_hdr_out *h, size_t nh, const mu_u8 *body,
                          size_t body_n, int end_body);
void mu_sf_encode_body(mu_buf *b, int service, mu_u64 stream_id,
                       const mu_u8 *data, size_t n, int end_body);
void mu_sf_encode_reset(mu_buf *b, int service, mu_u64 stream_id,
                        unsigned long code, const char *reason);

/* Decode a ServiceResponse wrapping a ServiceFrame. Spans point into data.
 * Returns 0 or -1. */
int mu_sf_decode_response(const mu_u8 *data, size_t n, mu_sf *out);

#endif
