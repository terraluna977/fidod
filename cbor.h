/* Minimal CBOR writer/reader: only what CTAP2 needs. */
#ifndef CBOR_H
#define CBOR_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* ---------- writer ---------- */
typedef struct { uint8_t *p; size_t len, cap; int err; } wbuf;

static inline void w_put(wbuf *w, const void *d, size_t n) {
    if (w->err || w->len + n > w->cap) { w->err = 1; return; }
    memcpy(w->p + w->len, d, n); w->len += n;
}
static inline void w_head(wbuf *w, int major, uint64_t v) {
    uint8_t b[5], m = (uint8_t)(major << 5); size_t n;
    if (v < 24)         { b[0] = m | (uint8_t)v; n = 1; }
    else if (v < 256)   { b[0] = m | 24; b[1] = (uint8_t)v; n = 2; }
    else if (v < 65536) { b[0] = m | 25; b[1] = (uint8_t)(v >> 8); b[2] = (uint8_t)v; n = 3; }
    else { b[0] = m | 26; b[1] = v >> 24; b[2] = v >> 16; b[3] = v >> 8; b[4] = (uint8_t)v; n = 5; }
    w_put(w, b, n);
}
static inline void w_uint(wbuf *w, uint64_t v) { w_head(w, 0, v); }
static inline void w_int(wbuf *w, int64_t v) { if (v >= 0) w_head(w, 0, v); else w_head(w, 1, (uint64_t)(-1 - v)); }
static inline void w_bytes(wbuf *w, const void *d, size_t n) { w_head(w, 2, n); w_put(w, d, n); }
static inline void w_text(wbuf *w, const char *s) { size_t n = strlen(s); w_head(w, 3, n); w_put(w, s, n); }
static inline void w_array(wbuf *w, size_t n) { w_head(w, 4, n); }
static inline void w_map(wbuf *w, size_t n) { w_head(w, 5, n); }
static inline void w_bool(wbuf *w, int b) { uint8_t v = b ? 0xF5 : 0xF4; w_put(w, &v, 1); }

/* ---------- reader ---------- */
typedef struct { const uint8_t *p, *end; int err; } rbuf;

static inline int r_head(rbuf *r, int *major, uint64_t *v) {
    if (r->err || r->p >= r->end) { r->err = 1; return -1; }
    uint8_t b = *r->p++; int ai = b & 31; *major = b >> 5;
    if (ai < 24) { *v = ai; return 0; }
    if (ai > 27) { r->err = 1; return -1; }          /* no indefinite lengths */
    int n = 1 << (ai - 24);
    if (r->end - r->p < n) { r->err = 1; return -1; }
    *v = 0; while (n--) *v = (*v << 8) | *r->p++;
    return 0;
}
static inline void r_skip(rbuf *r, int depth) {
    int m; uint64_t v;
    if (depth > 8 || r_head(r, &m, &v)) { r->err = 1; return; }
    switch (m) {
    case 2: case 3:
        if ((uint64_t)(r->end - r->p) < v) { r->err = 1; return; }
        r->p += v; break;
    case 4: for (uint64_t i = 0; i < v && !r->err; i++) r_skip(r, depth + 1); break;
    case 5: for (uint64_t i = 0; i < v * 2 && !r->err; i++) r_skip(r, depth + 1); break;
    case 6: r_skip(r, depth + 1); break;
    default: break;
    }
}
/* want = 2 (byte string) or 3 (text string); returns pointer into input */
static inline int r_str(rbuf *r, int want, const uint8_t **s, size_t *n) {
    int m; uint64_t v;
    if (r_head(r, &m, &v)) return -1;
    if (m != want || (uint64_t)(r->end - r->p) < v) { r->err = 1; return -1; }
    *s = r->p; *n = (size_t)v; r->p += v; return 0;
}
static inline int r_int(rbuf *r, int64_t *out) {
    int m; uint64_t v;
    if (r_head(r, &m, &v)) return -1;
    if (m == 0) *out = (int64_t)v;
    else if (m == 1) *out = -1 - (int64_t)v;
    else { r->err = 1; return -1; }
    return 0;
}
static inline int r_map(rbuf *r, uint64_t *n) { int m; if (r_head(r, &m, n) || m != 5) { r->err = 1; return -1; } return 0; }
static inline int r_arr(rbuf *r, uint64_t *n) { int m; if (r_head(r, &m, n) || m != 4) { r->err = 1; return -1; } return 0; }
static inline int r_bool(rbuf *r, int *b) {
    int m; uint64_t v;
    if (r_head(r, &m, &v) || m != 7 || (v != 20 && v != 21)) { r->err = 1; return -1; }
    *b = (v == 21); return 0;
}
#endif
