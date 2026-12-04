#ifndef CTAP2_H
#define CTAP2_H
#include <stddef.h>
#include <stdint.h>

typedef void (*tick_fn)(void *);

extern long g_approve_secs;   /* -t: -1 always ask (default), 0 remember until exit, N seconds */
extern int g_verbose;   /* 0 = quiet, 1 = decoded events (-v), 2 = + raw packets (-vv) */

/* prompt.c: ask the user; call tick() periodically (used for CTAPHID keepalive) */
int prompt_confirm(const char *msg, tick_fn tick, void *ctx);

/* in[0] = CTAP2 command byte, rest = CBOR. out[0] = status byte, rest = CBOR. */
size_t ctap2_handle(const uint8_t *in, size_t inlen, uint8_t *out, size_t outcap,
                    tick_fn tick, void *ctx);
#endif
