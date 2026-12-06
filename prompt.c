/* User interaction: terminal (default) or zenity dialogs (-u zenity). */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include "ctap2.h"

int g_ui_zenity;

/* ---------- running a child process (zenity) ---------- */
static void drain(int fd, char *out, size_t cap, size_t *n, int *eof) {
    char tmp[256]; ssize_t k;
    while ((k = read(fd, tmp, sizeof tmp)) > 0)
        for (ssize_t i = 0; out && i < k; i++) if (*n + 1 < cap) out[(*n)++] = tmp[i];
    if (k == 0) *eof = 1;
}
/* Returns the exit status (0..255), -1 on failure, -2 if tick() aborted the wait.
 * argv is executed directly: no shell is involved. */
static int run_child(char *const argv[], char *out, size_t cap, tick_fn tick, void *ctx) {
    int pfd[2];
    if (pipe(pfd) < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        dup2(pfd[1], 1); close(pfd[0]); close(pfd[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(pfd[1]);
    fcntl(pfd[0], F_SETFL, O_NONBLOCK);
    size_t n = 0; int eof = 0, st = 0, aborted = 0, failed = 0;
    for (int it = 0; ; it++) {
        struct pollfd p = { .fd = eof ? -1 : pfd[0], .events = POLLIN };
        poll(&p, 1, 100);                                /* also the 100 ms sleep */
        drain(pfd[0], out, cap, &n, &eof);
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) { drain(pfd[0], out, cap, &n, &eof); break; }
        if (w < 0 && errno != EINTR) { failed = 1; break; }
        if (it % 2 == 1 && tick && tick(ctx)) {          /* every ~200 ms */
            aborted = 1; kill(pid, SIGTERM);
            while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
            break;
        }
    }
    if (out) out[n] = 0;
    close(pfd[0]);
    if (aborted) return -2;
    if (failed || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

/* Text comes from websites (user names are chosen by the site): strip control characters. */
static void sanitize(char *dst, size_t cap, const char *src) {
    size_t n = 0;
    for (; *src && n + 1 < cap; src++) { unsigned char c = (unsigned char)*src; dst[n++] = (c < 0x20 || c == 0x7f) ? ' ' : (char)c; }
    dst[n] = 0;
}

int prompt_password(const char *title, char *buf, size_t cap) {
    char t[160], tt[120]; sanitize(tt, sizeof tt, title);
    for (size_t l = strlen(tt); l && (tt[l - 1] == ' ' || tt[l - 1] == ':'); ) tt[--l] = 0;
    snprintf(t, sizeof t, "--title=fidod: %s", tt);
    char *argv[] = { "zenity", "--password", t, NULL };
    int rc = run_child(argv, buf, cap, NULL, NULL);
    if (rc != 0) { fprintf(stderr, "[fidod] passphrase dialog failed or was cancelled (status %d)\n", rc); return -1; }
    for (size_t l = strlen(buf); l && (buf[l - 1] == '\n' || buf[l - 1] == '\r'); ) buf[--l] = 0;
    return 0;
}

static int confirm_zenity(const char *msg, tick_fn tick, void *ctx) {
    char clean[320], text[360];
    sanitize(clean, sizeof clean, msg);
    snprintf(text, sizeof text, "--text=%s", clean);     /* one argv entry: cannot be parsed as an option */
    fprintf(stderr, "[fidod] %s\n", clean);
    char *argv[] = { "zenity", "--question", "--no-markup", "--title=fidod: security key", "--width=420",
                     "--timeout=30", "--ok-label=Allow", "--cancel-label=Deny", text, NULL };
    int rc = run_child(argv, NULL, 0, tick, ctx);
    if (rc == 0)  { fprintf(stderr, "[fidod]   (approved)\n"); return 1; }
    if (rc == -2) { fprintf(stderr, "[fidod]   (cancelled by browser)\n"); return -1; }
    if (rc == 1 || rc == 5) { fprintf(stderr, "[fidod]   (%s)\n", rc == 5 ? "timeout: denied" : "denied"); return 0; }
    fprintf(stderr, "[fidod]   zenity failed (status %d): installed? DISPLAY/WAYLAND_DISPLAY set? Denied.\n", rc);
    return 0;
}

/* ---------- terminal ---------- */
int prompt_confirm(const char *msg, tick_fn tick, void *ctx)
{
    if (g_ui_zenity) return confirm_zenity(msg, tick, ctx);

    tcflush(0, TCIFLUSH);                       /* drop stray keystrokes typed earlier */
    fprintf(stderr, "\n[fidod] %s [y/N] ", msg);
    fflush(stderr);
    for (int waited = 0; waited < 150; waited++) {       /* 150 * 200 ms = 30 s */
        struct pollfd p = { .fd = 0, .events = POLLIN };
        int r = poll(&p, 1, 200);
        if (r < 0) { if (errno == EINTR) { fprintf(stderr, "(interrupted)\n"); return 0; } continue; }
        if (r == 0) {
            if (tick && tick(ctx)) { fprintf(stderr, "(cancelled by browser)\n"); return -1; }
            continue;
        }
        char buf[64];
        ssize_t n = read(0, buf, sizeof buf);
        if (n <= 0) { fprintf(stderr, "(stdin closed or EOF: denied)\n"); return 0; }
        if (buf[0] == 'y' || buf[0] == 'Y') { fprintf(stderr, "(approved)\n"); return 1; }
        if (buf[0] == 'n' || buf[0] == 'N') { fprintf(stderr, "(denied)\n"); return 0; }
        if (buf[0] == '\n') continue;           /* bare Enter: not an answer, keep waiting */
        fprintf(stderr, "(denied: got 0x%02x, type y or n) ", (unsigned char)buf[0]);
        fflush(stderr);
    }
    fprintf(stderr, "(timeout: denied)\n");
    return 0;
}
