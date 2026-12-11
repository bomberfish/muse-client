/* mu_pb.h - minimal protobuf wire codec (internal, C89).
 * Supports varint (incl. 64-bit as two halves), length-delimited, and
 * skipping fixed32/fixed64. */
#ifndef MU_PB_H
#define MU_PB_H

#include "mu_util.h"

#define MU_PB_VARINT 0
#define MU_PB_I64    1
#define MU_PB_LEN    2
#define MU_PB_I32    5

/* Writer: appends to a mu_buf. */
void mu_pb_put_varint(mu_buf *b, mu_u64 v);
void mu_pb_put_uvarint(mu_buf *b, unsigned long v);
void mu_pb_put_tag(mu_buf *b, unsigned field, int wire);
void mu_pb_put_u64_field(mu_buf *b, unsigned field, mu_u64 v);
void mu_pb_put_uint_field(mu_buf *b, unsigned field, unsigned long v);
void mu_pb_put_bytes_field(mu_buf *b, unsigned field, const void *d, size_t n);
void mu_pb_put_str_field(mu_buf *b, unsigned field, const char *s);
/* Number of bytes a varint of v needs. */
size_t mu_pb_uvarint_len(unsigned long v);

/* Reader. */
typedef struct {
    const mu_u8 *p, *end;
    int err;
} mu_pb_reader;

typedef struct {
    unsigned field;
    int wire;
    mu_u64 v;          /* VARINT */
    const mu_u8 *data; /* LEN */
    size_t len;
} mu_pb_field;

void mu_pb_reader_init(mu_pb_reader *r, const void *data, size_t n);
/* Returns 1 with *f filled, 0 at end, -1 on malformed input. */
int mu_pb_next(mu_pb_reader *r, mu_pb_field *f);

#endif
