/* Minimal protobuf wire codec. C89. */
#include "mu_pb.h"

void mu_pb_put_varint(mu_buf *b, mu_u64 v)
{
    mu_u32 lo = v.lo & MU_M32, hi = v.hi & MU_M32;
    for (;;) {
        mu_u8 byte = (mu_u8)(lo & 0x7f);
        /* shift the 64-bit value right by 7 */
        lo = ((lo >> 7) | (hi << 25)) & MU_M32;
        hi = (hi >> 7) & MU_M32;
        if (lo == 0 && hi == 0) {
            mu_buf_putc(b, byte);
            return;
        }
        mu_buf_putc(b, byte | 0x80);
    }
}

void mu_pb_put_uvarint(mu_buf *b, unsigned long v)
{
    mu_u64 x;
    x.lo = v & MU_M32;
    x.hi = (mu_u32)(((v >> 16) >> 16) & MU_M32);
    mu_pb_put_varint(b, x);
}

size_t mu_pb_uvarint_len(unsigned long v)
{
    size_t n = 1;
    while (v >= 0x80) {
        v >>= 7;
        n++;
    }
    return n;
}

void mu_pb_put_tag(mu_buf *b, unsigned field, int wire)
{
    mu_pb_put_uvarint(b, ((unsigned long)field << 3) | (unsigned long)wire);
}

void mu_pb_put_u64_field(mu_buf *b, unsigned field, mu_u64 v)
{
    mu_pb_put_tag(b, field, MU_PB_VARINT);
    mu_pb_put_varint(b, v);
}

void mu_pb_put_uint_field(mu_buf *b, unsigned field, unsigned long v)
{
    mu_pb_put_tag(b, field, MU_PB_VARINT);
    mu_pb_put_uvarint(b, v);
}

void mu_pb_put_bytes_field(mu_buf *b, unsigned field, const void *d, size_t n)
{
    mu_pb_put_tag(b, field, MU_PB_LEN);
    mu_pb_put_uvarint(b, (unsigned long)n);
    mu_buf_put(b, d, n);
}

void mu_pb_put_str_field(mu_buf *b, unsigned field, const char *s)
{
    size_t n = 0;
    while (s[n])
        n++;
    mu_pb_put_bytes_field(b, field, s, n);
}

void mu_pb_reader_init(mu_pb_reader *r, const void *data, size_t n)
{
    r->p = (const mu_u8 *)data;
    r->end = r->p + n;
    r->err = 0;
}

static int read_varint(mu_pb_reader *r, mu_u64 *out)
{
    mu_u32 lo = 0, hi = 0;
    int shift = 0;
    while (r->p < r->end) {
        mu_u32 byte = *r->p++;
        mu_u32 bits = byte & 0x7f;
        if (shift < 28) {
            lo |= bits << shift;
        } else if (shift == 28) {
            lo |= (bits << 28) & MU_M32;
            hi |= bits >> 4;
        } else if (shift < 64) {
            hi |= (bits << (shift - 32)) & MU_M32;
        } else {
            return -1;
        }
        if (!(byte & 0x80)) {
            out->lo = lo & MU_M32;
            out->hi = hi & MU_M32;
            return 0;
        }
        shift += 7;
    }
    return -1;
}

int mu_pb_next(mu_pb_reader *r, mu_pb_field *f)
{
    mu_u64 key, len;
    if (r->err)
        return -1;
    if (r->p >= r->end)
        return 0;
    if (read_varint(r, &key) != 0 || key.hi != 0)
        goto bad;
    f->field = (unsigned)(key.lo >> 3);
    f->wire = (int)(key.lo & 7);
    f->v.lo = f->v.hi = 0;
    f->data = NULL;
    f->len = 0;
    if (f->field == 0)
        goto bad;
    switch (f->wire) {
    case MU_PB_VARINT:
        if (read_varint(r, &f->v) != 0)
            goto bad;
        return 1;
    case MU_PB_LEN:
        if (read_varint(r, &len) != 0 || len.hi != 0 ||
            len.lo > (mu_u32)(r->end - r->p))
            goto bad;
        f->data = r->p;
        f->len = (size_t)len.lo;
        r->p += f->len;
        return 1;
    case MU_PB_I64:
        if (r->end - r->p < 8)
            goto bad;
        f->data = r->p;
        f->len = 8;
        r->p += 8;
        return 1;
    case MU_PB_I32:
        if (r->end - r->p < 4)
            goto bad;
        f->data = r->p;
        f->len = 4;
        r->p += 4;
        return 1;
    default:
        goto bad;
    }
bad:
    r->err = 1;
    return -1;
}
