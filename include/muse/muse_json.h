/*
 * muse_json.h - tiny allocation-free JSON reader + string escaper (C89).
 *
 * Values are spans into the caller's buffer. Lookups walk the text each
 * time (O(n) per lookup), which is fine for the record sizes Muse uses and
 * keeps the code free of allocation and recursion limits beyond depth 64.
 */
#ifndef MUSE_JSON_H
#define MUSE_JSON_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MUSE_JSON_INVALID 0
#define MUSE_JSON_NULL    1
#define MUSE_JSON_FALSE   2
#define MUSE_JSON_TRUE    3
#define MUSE_JSON_NUMBER  4
#define MUSE_JSON_STRING  5 /* span includes the quotes */
#define MUSE_JSON_ARRAY   6
#define MUSE_JSON_OBJECT  7

typedef struct muse_json_val {
    int type;
    const char *p;
    size_t n;
} muse_json_val;

/* Parse/validate one complete JSON value (surrounding whitespace allowed).
 * Returns 0 on success. */
int muse_json_parse(const char *json, size_t n, muse_json_val *out);

/* Look up a dotted path: "payload.text", "chat_events.0.seq".
 * Numeric segments index arrays. Empty path returns the root.
 * Returns 0 when found. */
int muse_json_get(const char *json, size_t n, const char *path,
                  muse_json_val *out);
/* Same, starting from an already located value. */
int muse_json_get_in(const muse_json_val *v, const char *path,
                     muse_json_val *out);

/* Copy a string value, unescaped, as NUL-terminated UTF-8.
 * Returns the full unescaped length (may be >= cap: truncated), or -1
 * if v is not a valid string. */
long muse_json_str(const muse_json_val *v, char *buf, size_t cap);

/* Number value as unsigned long (integer part only, saturating; negative
 * numbers give 0). Returns 0 on success. */
int muse_json_ulong(const muse_json_val *v, unsigned long *out);

/* Iterate arrays/objects. *it starts at 0. For objects, key receives the
 * key (a string value). Returns 1 with the element, 0 at the end, -1 on
 * error. */
int muse_json_iter(const muse_json_val *container, size_t *it,
                   muse_json_val *key, muse_json_val *elem);

/* Escape s (n bytes) as a JSON string including quotes into buf.
 * Returns the required length (excluding NUL); writes at most cap-1 bytes
 * plus NUL. Invalid UTF-8 is passed through byte for byte. */
size_t muse_json_escape(const char *s, size_t n, char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
