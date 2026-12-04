#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <termios.h>
#include <unistd.h>
#include "ctap2.h"

int prompt_confirm(const char *msg, tick_fn tick, void *ctx)
{
    tcflush(0, TCIFLUSH);                       /* drop stray keystrokes typed earlier */
    fprintf(stderr, "\n[fidod] %s [y/N] ", msg);
    fflush(stderr);
    for (int waited = 0; waited < 150; waited++) {       /* 150 * 200 ms = 30 s */
        struct pollfd p = { .fd = 0, .events = POLLIN };
        int r = poll(&p, 1, 200);
        if (r < 0) { if (errno == EINTR) { fprintf(stderr, "(interrupted)\n"); return 0; } continue; }
        if (r == 0) { if (tick) tick(ctx); continue; }
        char buf[64];
        ssize_t n = read(0, buf, sizeof buf);
        if (n <= 0) { fprintf(stderr, "(stdin closed or EOF: denied)\n"); return 0; }
        if (buf[0] == 'y' || buf[0] == 'Y') { /* fprintf(stderr, "(approved)\n"); */ return 1; }
        if (buf[0] == 'n' || buf[0] == 'N') { /* fprintf(stderr, "(denied)\n"); */ return 0; }
        if (buf[0] == '\n') continue;           /* bare Enter: not an answer, keep waiting */
        fprintf(stderr, "(denied: got 0x%02x, type y or n) ", (unsigned char)buf[0]);
        fflush(stderr);
    }
    fprintf(stderr, "(timeout: denied)\n");
    return 0;
}
