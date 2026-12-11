/* Hatch Noise framing: NoiseTransportFrame chunking and ServiceFrame. C89. */
#include <string.h>
#include "mu_proto.h"

/* ---- NoiseTransportFrame ---- */

void mu_ntf_encode(mu_buf *b, mu_u64 chunk_id, unsigned long index,
                   unsigned long total, const mu_u8 *payload, size_t n)
{
    /* all four fields are proto3 optional: always present */
    mu_pb_put_u64_field(b, 1, chunk_id);
    mu_pb_put_uint_field(b, 2, index);
    mu_pb_put_uint_field(b, 3, total);
    mu_pb_put_bytes_field(b, 4, payload, n);
}

int mu_ntf_decode(const mu_u8 *data, size_t n, mu_ntf *out)
{
    mu_pb_reader r;
    mu_pb_field f;
    int rc;

    out->chunk_id.lo = out->chunk_id.hi = 0;
    out->index = 0;
    out->total = 1;
    out->payload = NULL;
    out->n = 0;
    mu_pb_reader_init(&r, data, n);
    while ((rc = mu_pb_next(&r, &f)) == 1) {
        if (f.field == 1 && f.wire == MU_PB_VARINT) {
            out->chunk_id = f.v;
        } else if ((f.field == 2 || f.field == 3) && f.wire == MU_PB_VARINT) {
            if (f.v.hi != 0)
                return -1;
            if (f.field == 2)
                out->index = f.v.lo;
            else
                out->total = f.v.lo;
        } else if (f.field == 4 && f.wire == MU_PB_LEN) {
            out->payload = f.data;
            out->n = f.len;
        }
    }
    if (rc < 0)
        return -1;
    if (out->total < 1 || out->total > MU_NTF_MAX_CHUNKS ||
        out->index >= out->total || out->n > MU_NTF_MAX_CHUNK)
        return -1;
    return 0;
}

void mu_reasm_init(mu_reasm *r, const mu_alloc *a, size_t max_bytes)
{
    memset(r, 0, sizeof *r);
    r->a = a;
    r->max_bytes = max_bytes;
}

static void asm_drop(mu_reasm *r, mu_assembly *s)
{
    unsigned long i;
    if (s->chunks) {
        for (i = 0; i < s->total; i++) {
            if (s->chunks[i].p) {
                mu_wipe(s->chunks[i].p, s->chunks[i].n);
                mu_free(r->a, s->chunks[i].p);
            }
        }
        mu_free(r->a, s->chunks);
    }
    memset(s, 0, sizeof *s);
}

void mu_reasm_free(mu_reasm *r)
{
    int i;
    for (i = 0; i < MU_NTF_MAX_PENDING; i++)
        if (r->pend[i].used)
            asm_drop(r, &r->pend[i]);
}

static int fail(mu_reasm *r)
{
    r->poisoned = 1;
    return -1;
}

int mu_reasm_feed(mu_reasm *r, const mu_u8 *data, size_t n, mu_u8 **out,
                  size_t *out_n)
{
    mu_ntf f;
    mu_assembly *s = NULL, *slot = NULL;
    mu_u8 *msg;
    size_t off;
    unsigned long i;

    *out = NULL;
    *out_n = 0;
    if (r->poisoned || mu_ntf_decode(data, n, &f) != 0)
        return fail(r);

    /* single-chunk fast path (no state touched unless the id is pending) */
    for (i = 0; i < MU_NTF_MAX_PENDING; i++) {
        mu_assembly *p = &r->pend[i];
        if (p->used && p->chunk_id.lo == f.chunk_id.lo &&
            p->chunk_id.hi == f.chunk_id.hi)
            s = p;
        else if (!p->used && !slot)
            slot = p;
    }
    if (!s && f.total == 1) {
        if (f.n > r->max_bytes)
            return fail(r);
        msg = (mu_u8 *)mu_malloc(r->a, f.n);
        if (!msg)
            return fail(r);
        if (f.n)
            memcpy(msg, f.payload, f.n);
        *out = msg;
        *out_n = f.n;
        return 1;
    }
    if (!s) {
        if (!slot)
            return fail(r); /* too many pending assemblies */
        s = slot;
        s->chunks = (mu_chunk *)mu_malloc(r->a, f.total * sizeof(mu_chunk));
        if (!s->chunks)
            return fail(r);
        memset(s->chunks, 0, f.total * sizeof(mu_chunk));
        s->used = 1;
        s->chunk_id = f.chunk_id;
        s->total = f.total;
    }
    if (s->total != f.total || s->chunks[f.index].p) {
        asm_drop(r, s);
        return fail(r); /* inconsistent total / duplicate chunk */
    }
    s->bytes += f.n;
    if (s->bytes > r->max_bytes) {
        asm_drop(r, s);
        return fail(r);
    }
    s->chunks[f.index].p = (mu_u8 *)mu_malloc(r->a, f.n);
    if (!s->chunks[f.index].p) {
        asm_drop(r, s);
        return fail(r);
    }
    if (f.n)
        memcpy(s->chunks[f.index].p, f.payload, f.n);
    s->chunks[f.index].n = f.n;
    if (++s->have < s->total)
        return 0;

    msg = (mu_u8 *)mu_malloc(r->a, s->bytes);
    if (!msg) {
        asm_drop(r, s);
        return fail(r);
    }
    for (off = 0, i = 0; i < s->total; i++) {
        if (s->chunks[i].n)
            memcpy(msg + off, s->chunks[i].p, s->chunks[i].n);
        off += s->chunks[i].n;
    }
    *out = msg;
    *out_n = s->bytes;
    asm_drop(r, s);
    return 1;
}

/* ---- ServiceFrame ---- */

static int is_zero64(mu_u64 v)
{
    return v.lo == 0 && v.hi == 0;
}

/* Wrap frame bytes into ServiceRequest{service=1, payload=2}. */
static void wrap_request(mu_buf *b, int service, const mu_buf *frame)
{
    if (frame->err) {
        b->err = 1;
        return;
    }
    if (service != 0)
        mu_pb_put_uint_field(b, 1, (unsigned long)service);
    mu_pb_put_bytes_field(b, 2, frame->p, frame->len);
}

static void put_msg_field(mu_buf *b, unsigned field, const mu_buf *m)
{
    if (m->err) {
        b->err = 1;
        return;
    }
    mu_pb_put_bytes_field(b, field, m->p, m->len);
}

void mu_sf_encode_request(mu_buf *b, int service, mu_u64 stream_id,
                          const char *verb, const char *path,
                          const mu_hdr_out *h, size_t nh, const mu_u8 *body,
                          size_t body_n, int end_body)
{
    mu_buf req, hdr, frame;
    size_t i;

    mu_buf_init(&req, b->a);
    mu_buf_init(&hdr, b->a);
    mu_buf_init(&frame, b->a);
    if (verb[0])
        mu_pb_put_str_field(&req, 1, verb);
    if (path[0])
        mu_pb_put_str_field(&req, 2, path);
    for (i = 0; i < nh; i++) {
        mu_buf_reset(&hdr);
        if (h[i].k[0])
            mu_pb_put_str_field(&hdr, 1, h[i].k);
        if (h[i].v[0])
            mu_pb_put_str_field(&hdr, 2, h[i].v);
        put_msg_field(&req, 3, &hdr);
    }
    if (body_n)
        mu_pb_put_bytes_field(&req, 4, body, body_n);
    if (end_body)
        mu_pb_put_uint_field(&req, 5, 1);

    if (!is_zero64(stream_id))
        mu_pb_put_u64_field(&frame, 1, stream_id);
    put_msg_field(&frame, 2, &req);
    wrap_request(b, service, &frame);

    mu_buf_wipe_free(&req); /* may carry an auth-bearing body */
    mu_buf_free(&hdr);
    mu_buf_wipe_free(&frame);
}

void mu_sf_encode_body(mu_buf *b, int service, mu_u64 stream_id,
                       const mu_u8 *data, size_t n, int end_body)
{
    mu_buf chunk, frame;
    mu_buf_init(&chunk, b->a);
    mu_buf_init(&frame, b->a);
    if (n)
        mu_pb_put_bytes_field(&chunk, 1, data, n);
    if (end_body)
        mu_pb_put_uint_field(&chunk, 2, 1);
    if (!is_zero64(stream_id))
        mu_pb_put_u64_field(&frame, 1, stream_id);
    /* an empty submessage must still be present to select the oneof */
    put_msg_field(&frame, 4, &chunk);
    wrap_request(b, service, &frame);
    mu_buf_wipe_free(&chunk);
    mu_buf_wipe_free(&frame);
}

void mu_sf_encode_reset(mu_buf *b, int service, mu_u64 stream_id,
                        unsigned long code, const char *reason)
{
    mu_buf rs, frame;
    mu_buf_init(&rs, b->a);
    mu_buf_init(&frame, b->a);
    if (code)
        mu_pb_put_uint_field(&rs, 1, code);
    if (reason && reason[0])
        mu_pb_put_str_field(&rs, 2, reason);
    if (!is_zero64(stream_id))
        mu_pb_put_u64_field(&frame, 1, stream_id);
    put_msg_field(&frame, 5, &rs);
    wrap_request(b, service, &frame);
    mu_buf_free(&rs);
    mu_buf_free(&frame);
}

static int decode_header(const mu_u8 *d, size_t n, mu_hdr *h)
{
    mu_pb_reader r;
    mu_pb_field f;
    int rc;
    h->k = h->v = "";
    h->kn = h->vn = 0;
    mu_pb_reader_init(&r, d, n);
    while ((rc = mu_pb_next(&r, &f)) == 1) {
        if (f.wire != MU_PB_LEN)
            continue;
        if (f.field == 1) {
            h->k = (const char *)f.data;
            h->kn = f.len;
        } else if (f.field == 2) {
            h->v = (const char *)f.data;
            h->vn = f.len;
        }
    }
    return rc < 0 ? -1 : 0;
}

static int decode_response(const mu_u8 *d, size_t n, mu_sf *o)
{
    mu_pb_reader r;
    mu_pb_field f;
    int rc;
    mu_pb_reader_init(&r, d, n);
    while ((rc = mu_pb_next(&r, &f)) == 1) {
        if (f.field == 1 && f.wire == MU_PB_VARINT) {
            /* int32: negative values are sign-extended to 64 bits */
            o->status = (f.v.lo & 0x80000000UL)
                ? -(long)((~f.v.lo & MU_M32) + 1)
                : (long)f.v.lo;
        } else if (f.field == 2 && f.wire == MU_PB_LEN) {
            if (o->n_headers < MU_SF_MAX_HEADERS) {
                if (decode_header(f.data, f.len, &o->headers[o->n_headers]))
                    return -1;
                o->n_headers++;
            }
        } else if (f.field == 3 && f.wire == MU_PB_LEN) {
            o->body = f.data;
            o->body_n = f.len;
        } else if (f.field == 4 && f.wire == MU_PB_VARINT) {
            o->end_body = !is_zero64(f.v);
        }
    }
    return rc < 0 ? -1 : 0;
}

static int decode_body(const mu_u8 *d, size_t n, mu_sf *o)
{
    mu_pb_reader r;
    mu_pb_field f;
    int rc;
    mu_pb_reader_init(&r, d, n);
    while ((rc = mu_pb_next(&r, &f)) == 1) {
        if (f.field == 1 && f.wire == MU_PB_LEN) {
            o->body = f.data;
            o->body_n = f.len;
        } else if (f.field == 2 && f.wire == MU_PB_VARINT) {
            o->end_body = !is_zero64(f.v);
        }
    }
    return rc < 0 ? -1 : 0;
}

static int decode_reset(const mu_u8 *d, size_t n, mu_sf *o)
{
    mu_pb_reader r;
    mu_pb_field f;
    int rc;
    mu_pb_reader_init(&r, d, n);
    while ((rc = mu_pb_next(&r, &f)) == 1) {
        if (f.field == 1 && f.wire == MU_PB_VARINT) {
            o->reset_code = f.v.lo;
        } else if (f.field == 2 && f.wire == MU_PB_LEN) {
            o->reason = (const char *)f.data;
            o->reason_n = f.len;
        }
    }
    return rc < 0 ? -1 : 0;
}

int mu_sf_decode_response(const mu_u8 *data, size_t n, mu_sf *o)
{
    mu_pb_reader r;
    mu_pb_field f;
    const mu_u8 *frame = NULL, *kd = NULL;
    size_t frame_n = 0, kn = 0;
    int rc;

    memset(o, 0, sizeof *o);
    o->reason = "";

    /* ServiceResponse{payload=1} */
    mu_pb_reader_init(&r, data, n);
    while ((rc = mu_pb_next(&r, &f)) == 1) {
        if (f.field == 1 && f.wire == MU_PB_LEN) {
            frame = f.data;
            frame_n = f.len;
        }
    }
    if (rc < 0 || !frame || frame_n == 0)
        return -1; /* reference client rejects an empty payload */

    mu_pb_reader_init(&r, frame, frame_n);
    while ((rc = mu_pb_next(&r, &f)) == 1) {
        if (f.field == 1 && f.wire == MU_PB_VARINT) {
            o->stream_id = f.v;
        } else if (f.field >= 2 && f.field <= 5 && f.wire == MU_PB_LEN) {
            o->kind = (int)f.field; /* oneof: last one wins */
            kd = f.data;
            kn = f.len;
        }
    }
    if (rc < 0)
        return -1;
    switch (o->kind) {
    case MU_SF_RESPONSE: return decode_response(kd, kn, o);
    case MU_SF_BODY:     return decode_body(kd, kn, o);
    case MU_SF_RESET:    return decode_reset(kd, kn, o);
    case MU_SF_REQUEST:  return -1; /* never valid from the server */
    default:             return 0;  /* unknown kind: ignore */
    }
}
