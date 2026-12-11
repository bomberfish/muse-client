/*
 * mu_int.h - internal portable integer helpers (C89).
 *
 * C89 guarantees unsigned long has at least 32 bits but may have more
 * (LP64). All 32-bit arithmetic is therefore masked with MU_M32. No
 * long long / stdint.h is used anywhere in the core.
 */
#ifndef MU_INT_H
#define MU_INT_H

#include <limits.h>
#include <stddef.h>

#if CHAR_BIT != 8
#error "muse-client requires 8-bit bytes"
#endif

typedef unsigned char mu_u8;
typedef unsigned long mu_u32; /* at least 32 bits; always mask */

#define MU_M32 0xffffffffUL
#define MU_ROR32(x, n) ((((x) >> (n)) | ((x) << (32 - (n)))) & MU_M32)
#define MU_ROL32(x, n) ((((x) << (n)) | ((x) >> (32 - (n)))) & MU_M32)

#define MU_LOAD32_BE(p) \
    (((mu_u32)(p)[0] << 24) | ((mu_u32)(p)[1] << 16) | \
     ((mu_u32)(p)[2] << 8) | (mu_u32)(p)[3])
#define MU_STORE32_BE(p, v) do { \
    (p)[0] = (mu_u8)(((v) >> 24) & 0xff); (p)[1] = (mu_u8)(((v) >> 16) & 0xff); \
    (p)[2] = (mu_u8)(((v) >> 8) & 0xff);  (p)[3] = (mu_u8)((v) & 0xff); } while (0)

/* Overwrite memory in a way the optimiser should not elide. */
void mu_wipe(void *p, size_t n);
/* Constant-time comparison; returns 0 when equal. */
int mu_ct_cmp(const void *a, const void *b, size_t n);

#endif
