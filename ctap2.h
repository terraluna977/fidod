#ifndef CTAP2_H
#define CTAP2_H
#include <stddef.h>
#include <stdint.h>

/* Called every ~200 ms while waiting for the user. Returns non-zero to abort the wait
 * (browser cancelled / moved on). */
typedef int (*tick_fn)(void *);

extern long g_approve_secs;   /* -t: -1 always ask (default), 0 remember until exit, N seconds */
extern int g_verbose;   /* 0 = quiet, 1 = decoded events (-v), 2 = + raw packets (-vv) */

extern int g_ui_zenity;   /* -u zenity: use dialogs instead of the terminal */

/* prompt.c: returns 1 = approved, 0 = denied, -1 = aborted by tick() */
int prompt_confirm(const char *msg, tick_fn tick, void *ctx);
/* Ask for a secret in a GUI dialog (zenity mode only). 0 = ok. */
int prompt_password(const char *title, char *buf, size_t cap);

/* in[0] = CTAP2 command byte, rest = CBOR. out[0] = status byte, rest = CBOR. */
size_t ctap2_handle(const uint8_t *in, size_t inlen, uint8_t *out, size_t outcap,
                    tick_fn tick, void *ctx);
#endif
