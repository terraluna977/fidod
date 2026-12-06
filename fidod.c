/* fidod: virtual FIDO2 HID device on Linux (uhid) + CTAPHID transport. */
#include <errno.h>
#include <poll.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <linux/uhid.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "ctap2.h"
#include "cred.h"
#include <sodium.h>

#define PKT 64
#define MAXMSG 7609
#define CID_BROADCAST 0xffffffffu
enum { CMD_PING = 0x01, CMD_MSG = 0x03, CMD_INIT = 0x06, CMD_CBOR = 0x10,
       CMD_CANCEL = 0x11, CMD_KEEPALIVE = 0x3B, CMD_ERROR = 0x3F };

static const uint8_t rdesc[] = {
    0x06,0xD0,0xF1, 0x09,0x01, 0xA1,0x01,
    0x09,0x20, 0x15,0x00, 0x26,0xFF,0x00, 0x75,0x08, 0x95,0x40, 0x81,0x02,
    0x09,0x21, 0x15,0x00, 0x26,0xFF,0x00, 0x75,0x08, 0x95,0x40, 0x91,0x02,
    0xC0
};

static int ufd = -1;
static volatile sig_atomic_t quit;
static uint32_t cur_cid, next_cid = 1;
char g_pass[256];

/* ---------- debug output (-v / -vv) ---------- */
int g_verbose;
#define VLOG(...) do { if (g_verbose) { fprintf(stderr, "[fidod] " __VA_ARGS__); } } while (0)

static void dump(const char *dir, const uint8_t *p, size_t n) {
    if (g_verbose < 2) return;
    fprintf(stderr, "%s", dir);
    for (size_t i = 0; i < n; i++) fprintf(stderr, "%02x", p[i]);
    fputc('\n', stderr);
}
static const char *ctap_cmd_name(int c) {
    switch (c) { case 0x01: return "makeCredential"; case 0x02: return "getAssertion"; case 0x04: return "getInfo";
                 case 0x06: return "clientPIN"; case 0x07: return "reset"; case 0x08: return "getNextAssertion";
                 case 0x0A: return "credentialManagement"; case 0x0B: return "selection"; } return "unknown";
}
static const char *ctap_status_name(int s) {
    switch (s) { case 0x00: return "OK"; case 0x01: return "INVALID_COMMAND"; case 0x12: return "INVALID_CBOR";
                 case 0x14: return "MISSING_PARAMETER"; case 0x19: return "CREDENTIAL_EXCLUDED";
                 case 0x26: return "UNSUPPORTED_ALGORITHM"; case 0x27: return "OPERATION_DENIED";
                 case 0x28: return "KEY_STORE_FULL"; case 0x2D: return "KEEPALIVE_CANCEL"; case 0x2E: return "NO_CREDENTIALS";
                 case 0x30: return "NOT_ALLOWED"; case 0x7F: return "OTHER"; } return "?";
}
static const char *hid_err_name(int e) {
    switch (e) { case 0x01: return "INVALID_CMD"; case 0x02: return "INVALID_PAR"; case 0x03: return "INVALID_LEN";
                 case 0x04: return "INVALID_SEQ"; case 0x05: return "MSG_TIMEOUT"; case 0x06: return "CHANNEL_BUSY";
                 case 0x0B: return "INVALID_CHANNEL"; case 0x7F: return "OTHER"; } return "?";
}

/* ---------- uhid ---------- */
static void uhid_send_packet(const uint8_t *pkt) {
    dump("-> ", pkt, PKT);
    struct uhid_event ev; memset(&ev, 0, sizeof ev);
    ev.type = UHID_INPUT2; ev.u.input2.size = PKT;
    memcpy(ev.u.input2.data, pkt, PKT);
    if (write(ufd, &ev, sizeof ev) < 0) perror("uhid write");
}
static int uhid_create(void) {
    struct uhid_event ev; memset(&ev, 0, sizeof ev);
    ev.type = UHID_CREATE2;
    strcpy((char *)ev.u.create2.name, "fidod virtual FIDO2 key");
    ev.u.create2.rd_size = sizeof rdesc;
    memcpy(ev.u.create2.rd_data, rdesc, sizeof rdesc);
    ev.u.create2.bus = 0x03;                 /* BUS_USB */
    ev.u.create2.vendor = 0x1209;            /* pid.codes test VID: change for your own use */
    ev.u.create2.product = 0xF1D0;
    ev.u.create2.version = 2;
    return write(ufd, &ev, sizeof ev) < 0 ? -1 : 0;
}

/* ---------- CTAPHID send ---------- */
static void put_cid(uint8_t *p, uint32_t cid) { p[0] = cid >> 24; p[1] = cid >> 16; p[2] = cid >> 8; p[3] = cid; }

static void send_msg(uint32_t cid, uint8_t cmd, const uint8_t *d, size_t len) {
    uint8_t pkt[PKT]; memset(pkt, 0, PKT);
    put_cid(pkt, cid); pkt[4] = 0x80 | cmd; pkt[5] = len >> 8; pkt[6] = len;
    size_t n = len < 57 ? len : 57, off = n;
    if (n) memcpy(pkt + 7, d, n);
    uhid_send_packet(pkt);
    for (uint8_t seq = 0; off < len; seq++) {
        memset(pkt, 0, PKT); put_cid(pkt, cid); pkt[4] = seq;
        n = len - off < 59 ? len - off : 59;
        memcpy(pkt + 5, d + off, n); off += n;
        uhid_send_packet(pkt);
    }
}
static void send_error(uint32_t cid, uint8_t code) {
    VLOG("cid %08x: HID error 0x%02x (%s)\n", (unsigned)cid, code, hid_err_name(code));
    send_msg(cid, CMD_ERROR, &code, 1);
}
static void do_init(uint32_t cid, const uint8_t *nonce) {
    uint8_t r[17]; uint32_t nc = cid;
    if (cid == CID_BROADCAST) { nc = next_cid++; if (next_cid == CID_BROADCAST) next_cid = 1; }
    VLOG("INIT on cid %08x -> channel %08x\n", (unsigned)cid, (unsigned)nc);
    memcpy(r, nonce, 8); put_cid(r + 8, nc);
    r[12] = 2;  r[13] = 1; r[14] = 0; r[15] = 0;         /* CTAPHID v2, device v1.0.0 */
    r[16] = 0x04 | 0x08;                                 /* CBOR | NMSG (no CTAP1/U2F) */
    send_msg(cid, CMD_INIT, r, 17);
}

/* A packet that arrived while a user prompt was open; handled after the prompt is gone. */
static uint8_t stash[PKT];
static int stash_valid;

/* Called every ~200 ms while a prompt is open: keeps the browser waiting, and notices when
 * the browser cancels or abandons the request. Returns non-zero to close the prompt. */
static int keepalive_tick(void *unused) {
    (void)unused;
    uint8_t st = 2;                                      /* UPNEEDED */
    send_msg(cur_cid, CMD_KEEPALIVE, &st, 1);
    int abort_wait = 0;
    for (;;) {
        struct pollfd pf = { .fd = ufd, .events = POLLIN };
        if (poll(&pf, 1, 0) <= 0) break;
        struct uhid_event ev;
        if (read(ufd, &ev, sizeof ev) <= 0) break;
        if (ev.type == UHID_STOP) { quit = 1; continue; }
        if (ev.type != UHID_OUTPUT) continue;
        const uint8_t *d = ev.u.output.data; size_t sz = ev.u.output.size;
        if (sz == PKT + 1) { d++; sz--; }
        if (sz < PKT || !(d[4] & 0x80)) continue;        /* ignore continuation packets */
        dump("<- ", d, sz);
        uint32_t cid = (uint32_t)d[0] << 24 | d[1] << 16 | d[2] << 8 | d[3];
        uint8_t cmd = d[4] & 0x7f; size_t len = (size_t)d[5] << 8 | d[6];
        if (cmd == CMD_INIT) {                           /* INIT must be answered even when busy */
            if (len == 8 && cid != 0) do_init(cid, d + 7); else send_error(cid, 0x03);
            if (cid == cur_cid) abort_wait = 1;
        } else if (cid != cur_cid) {
            send_error(cid, 0x06);                       /* channel busy */
        } else {
            VLOG("%s while prompting: dropping the prompt\n", cmd == CMD_CANCEL ? "CANCEL" : "new request");
            if (cmd != CMD_CANCEL) { memcpy(stash, d, PKT); stash_valid = 1; }
            abort_wait = 1;
        }
    }
    return abort_wait || quit;
}

/* ---------- CTAPHID receive ---------- */
static struct { int active; uint32_t cid; uint8_t cmd, seq; size_t len, got; uint8_t buf[MAXMSG]; } rx;
static uint8_t txbuf[MAXMSG];

static void dispatch(void) {
    uint32_t cid = rx.cid; rx.active = 0;
    switch (rx.cmd) {
    case CMD_INIT:
        if (rx.len != 8) { send_error(cid, 0x03); return; }
        do_init(cid, rx.buf);
        break;
    case CMD_PING:
        VLOG("PING cid %08x (%zu bytes)\n", (unsigned)cid, rx.len);
        send_msg(cid, CMD_PING, rx.buf, rx.len); break;
    case CMD_CBOR: {
        cur_cid = cid;
        int cc = rx.len ? rx.buf[0] : -1;
        VLOG("CBOR cid %08x: %s (0x%02x), %zu bytes\n", (unsigned)cid, cc < 0 ? "empty" : ctap_cmd_name(cc), cc & 0xff, rx.len);
        size_t n = ctap2_handle(rx.buf, rx.len, txbuf, sizeof txbuf, keepalive_tick, NULL);
        if (n) {
            VLOG("  -> status 0x%02x %s, %zu bytes of CBOR\n", txbuf[0], ctap_status_name(txbuf[0]), n - 1);
            send_msg(cid, CMD_CBOR, txbuf, n);
        } else send_error(cid, 0x01);
        break; }
    case CMD_CANCEL: VLOG("CANCEL cid %08x\n", (unsigned)cid); break;
    case CMD_MSG:    VLOG("MSG (CTAP1/U2F) on cid %08x: not supported\n", (unsigned)cid); send_error(cid, 0x01); break;
    default:
        VLOG("unknown HID command 0x%02x on cid %08x\n", rx.cmd, (unsigned)cid);
        send_error(cid, 0x01);
    }
}
static void handle_packet(const uint8_t *p) {
    uint32_t cid = (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
    if (cid == 0) { send_error(cid, 0x0B); return; }
    if (p[4] & 0x80) {                                   /* init packet */
        if (rx.active && rx.cid != cid) { send_error(cid, 0x06); return; }  /* busy */
        size_t len = (size_t)p[5] << 8 | p[6];
        if (len > MAXMSG) { send_error(cid, 0x03); return; }
        rx.cid = cid; rx.cmd = p[4] & 0x7f; rx.len = len; rx.seq = 0; rx.active = 1;
        rx.got = len < 57 ? len : 57;
        memcpy(rx.buf, p + 7, rx.got);
        if (rx.got >= rx.len) dispatch();
    } else {                                             /* continuation */
        if (!rx.active || rx.cid != cid) return;
        if (p[4] != rx.seq) { rx.active = 0; send_error(cid, 0x04); return; }
        size_t n = rx.len - rx.got < 59 ? rx.len - rx.got : 59;
        memcpy(rx.buf + rx.got, p + 5, n); rx.got += n; rx.seq++;
        if (rx.got >= rx.len) dispatch();
    }
}

/* ---------- main ---------- */
/* -P file: first line is the vault passphrase ("-" = stdin). Refuses files others can read. */
static int read_passfile(const char *path) {
    int fd = strcmp(path, "-") ? open(path, O_RDONLY | O_CLOEXEC) : 0;
    if (fd < 0) { perror(path); return -1; }
    struct stat st;
    if (fd != 0 && (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || (st.st_mode & 077))) {
        fprintf(stderr, "%s: must be a regular file that group/others cannot access (chmod 600)\n", path);
        close(fd); return -1;
    }
    char buf[sizeof g_pass]; size_t n = 0; char ch;
    while (n + 1 < sizeof buf && read(fd, &ch, 1) == 1 && ch != '\n') buf[n++] = ch;
    buf[n] = 0;
    if (fd != 0) close(fd);
    if (!n) { fprintf(stderr, "%s: empty passphrase\n", path); return -1; }
    memcpy(g_pass, buf, n + 1); sodium_memzero(buf, sizeof buf);
    return 0;
}
static void on_sig(int s) { (void)s; quit = 1; }

int main(int argc, char **argv) {
    char dir[512]; const char *home = getenv("HOME");
    snprintf(dir, sizeof dir, "%s/.fido", home ? home : ".");
    sodium_memzero(g_pass, sizeof g_pass);
    for (int o; (o = getopt(argc, argv, "d:p:P:u:vt:")) != -1; ) {
        if (o == 'd') snprintf(dir, sizeof dir, "%s", optarg);
        else if (o == 'p') { snprintf(g_pass, sizeof g_pass, "%s", optarg);
                             memset(optarg, 'x', strlen(optarg)); }   /* hide it from ps */
        else if (o == 'P') { if (read_passfile(optarg)) return 2; }
        else if (o == 'u') {
            if (!strcmp(optarg, "zenity")) g_ui_zenity = 1;
            else if (!strcmp(optarg, "tty")) g_ui_zenity = 0;
            else { fprintf(stderr, "-u needs tty or zenity\n"); return 2; }
        }
        else if (o == 'v') g_verbose++;
        else if (o == 't') {
            char *end; long v = strtol(optarg, &end, 10);
            if (*optarg == 0 || *end || v < 0) { fprintf(stderr, "-t needs seconds >= 0 (0 = until exit)\n"); return 2; }
            g_approve_secs = v;
        }
        else { fprintf(stderr, "usage: %s [-v|-vv] [-t seconds] [-u tty|zenity] [-d keydir] [-P passfile|-] [-p pass]\n", argv[0]); return 2; }
    }
    if (store_open(dir)) return 1;                       /* passphrase prompt happens here */
    if (g_approve_secs == 0) fprintf(stderr, "[fidod] sign-ins are remembered per site until fidod exits (-t 0)\n");
    else if (g_approve_secs > 0) fprintf(stderr, "[fidod] sign-ins are remembered per site for %ld s (-t)\n", g_approve_secs);

    ufd = open("/dev/uhid", O_RDWR | O_CLOEXEC);
    if (ufd < 0) { perror("open /dev/uhid (modprobe uhid? permissions?)"); return 1; }
    if (uhid_create() < 0) { perror("UHID_CREATE2"); return 1; }

    struct sigaction sa = { .sa_handler = on_sig };      /* no SA_RESTART: read() gets EINTR */
    sigaction(SIGINT, &sa, NULL); sigaction(SIGTERM, &sa, NULL);
    fprintf(stderr, "[fidod] virtual authenticator up. Ctrl-C to quit.\n");

    while (!quit) {
        struct uhid_event ev;
        ssize_t n = read(ufd, &ev, sizeof ev);
        if (n < 0) { if (errno == EINTR) continue; perror("read"); break; }
        if (ev.type == UHID_OUTPUT) {
            const uint8_t *d = ev.u.output.data; size_t sz = ev.u.output.size;
            if (sz == PKT + 1) { d++; sz--; }            /* strip report ID if present */
            dump("<- ", d, sz);
            if (sz >= PKT) handle_packet(d);
            while (stash_valid) { uint8_t s[PKT]; memcpy(s, stash, PKT); stash_valid = 0; handle_packet(s); }
        } else if (ev.type == UHID_STOP) break;
    }
    struct uhid_event ev; memset(&ev, 0, sizeof ev); ev.type = UHID_DESTROY;
    if (write(ufd, &ev, sizeof ev) < 0) { /* ignore */ }
    close(ufd);
    return 0;
}
