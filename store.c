/* Vault layout:
 *   <dir>/vault                      magic | ops | mem | salt | nonce | AEAD("fidod-vault-v1")
 *   <dir>/cred/<hex rpIdHash>/<hex credId>.cred   nonce(24) | AEAD(credential), AD = rpIdHash
 * Key = argon2id(passphrase, salt). Cipher = XChaCha20-Poly1305. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <sodium.h>
#include "cred.h"
#include "ctap2.h"

#define NPUB crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
#define ABYT crypto_aead_xchacha20poly1305_ietf_ABYTES
#define VMAGIC "FIDOVLT1"
#define VAD "vault"

static const char CHECK[] = "fidod-vault-v1";
#define CHECKLEN (sizeof CHECK - 1)
#define VAULTLEN (8 + 4 + 4 + 16 + NPUB + CHECKLEN + ABYT)

static char g_root[512];
static unsigned char *vkey;
extern char g_pass[256];

/* ---------- small helpers ---------- */
static void be32w(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = (uint8_t)v; }
static uint32_t be32r(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

static void mkdir0700(const char *p) {
    if (mkdir(p, 0700) < 0 && errno != EEXIST) perror(p);
}
static int write_file(const char *path, const uint8_t *d, size_t n) {
    char tmp[1200]; snprintf(tmp, sizeof tmp, "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { perror(tmp); return -1; }
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, d + off, n - off);
        if (w < 0) { if (errno == EINTR) continue; perror("write"); close(fd); unlink(tmp); return -1; }
        off += (size_t)w;
    }
    fsync(fd); close(fd);
    if (rename(tmp, path) < 0) { perror("rename"); unlink(tmp); return -1; }
    return 0;
}
static ssize_t read_file(const char *path, uint8_t *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap);
    close(fd);
    return n;
}
static int read_pass(const char *prompt, char *buf, size_t cap) {
    if (g_ui_zenity) return prompt_password(prompt, buf, cap);
    struct termios old, nw; int tty = isatty(0);
    fputs(prompt, stderr); fflush(stderr);
    if (tty) { tcgetattr(0, &old); nw = old; nw.c_lflag &= ~(tcflag_t)ECHO; tcsetattr(0, TCSAFLUSH, &nw); }
    size_t n = 0; char ch; int ok = 0;
    while (read(0, &ch, 1) == 1) {
        if (ch == '\n') { ok = 1; break; }
        if (n + 1 < cap) buf[n++] = ch;
    }
    buf[n] = 0;
    if (tty) { tcsetattr(0, TCSAFLUSH, &old); fputc('\n', stderr); }
    return ok ? 0 : -1;
}
static int derive(const char *pw, const uint8_t *salt, uint32_t ops, uint32_t mem, unsigned char *key) {
    return crypto_pwhash(key, 32, pw, strlen(pw), salt, ops, mem, crypto_pwhash_ALG_ARGON2ID13);
}

/* ---------- vault file ---------- */
static int vault_create(const char *path) {
    char p1[256], p2[256];
    fprintf(stderr, "[fidod] no vault found: creating a new one in %s\n", g_root);
    if (g_pass[0]) {                               /* -p / -P given: use it for the new vault */
        snprintf(p1, sizeof p1, "%s", g_pass); sodium_memzero(g_pass, sizeof g_pass);
    } else {
        if (read_pass("New vault passphrase: ", p1, sizeof p1) || !p1[0]) { fprintf(stderr, "empty passphrase\n"); return -1; }
        if (read_pass("Repeat passphrase:     ", p2, sizeof p2) || strcmp(p1, p2)) { fprintf(stderr, "passphrases differ\n"); return -1; }
    }
    uint8_t v[VAULTLEN], *salt = v + 16, *nonce = v + 32;
    uint32_t ops = crypto_pwhash_OPSLIMIT_MODERATE, mem = crypto_pwhash_MEMLIMIT_MODERATE;
    memcpy(v, VMAGIC, 8); be32w(v + 8, ops); be32w(v + 12, mem);
    randombytes_buf(salt, 16); randombytes_buf(nonce, NPUB);
    fprintf(stderr, "[fidod] deriving key...\n");
    if (derive(p1, salt, ops, mem, vkey)) { fprintf(stderr, "key derivation failed (out of memory?)\n"); return -1; }
    unsigned long long cl;
    crypto_aead_xchacha20poly1305_ietf_encrypt(v + 32 + NPUB, &cl, (const uint8_t *)CHECK, CHECKLEN,
                                               (const uint8_t *)VAD, sizeof VAD - 1, NULL, nonce, vkey);
    sodium_memzero(p1, sizeof p1); sodium_memzero(p2, sizeof p2);
    return write_file(path, v, VAULTLEN);
}
static int vault_unlock(const char *path) {
    uint8_t v[VAULTLEN + 8];
    ssize_t n = read_file(path, v, sizeof v);
    if (n != (ssize_t)VAULTLEN || memcmp(v, VMAGIC, 8)) { fprintf(stderr, "bad vault file %s\n", path); return -1; }
    uint32_t ops = be32r(v + 8), mem = be32r(v + 12);
    for (int tries = 0; tries < 3; tries++) {
        char pw[256];
        if ( g_pass[0] != '\0') {
            strncpy(pw, g_pass, sizeof pw);
            sodium_memzero(g_pass, sizeof g_pass); /* so if it fails, the cmdline pass will be ignored */
        }
        else if (read_pass("Vault passphrase: ", pw, sizeof pw)) return -1;

        if (derive(pw, v + 16, ops, mem, vkey)) { fprintf(stderr, "key derivation failed\n"); return -1; }
        sodium_memzero(pw, sizeof pw);
        uint8_t out[CHECKLEN + 1]; unsigned long long ol;
        if (crypto_aead_xchacha20poly1305_ietf_decrypt(out, &ol, NULL, v + 32 + NPUB, CHECKLEN + ABYT,
                (const uint8_t *)VAD, sizeof VAD - 1, v + 32, vkey) == 0 &&
            ol == CHECKLEN && !memcmp(out, CHECK, CHECKLEN)) return 0;
        fprintf(stderr, "wrong passphrase\n");
    }
    return -1;
}

/* ---------- credential (de)serialisation ---------- */
static size_t pack(const struct cred *c, uint8_t *o, size_t cap) {
    size_t rl = strlen(c->rp), nl = strlen(c->uname);
    int dl = i2d_PrivateKey(c->key, NULL);
    if (dl <= 0 || 32 + 1 + rl + 1 + c->uidlen + 1 + nl + 2 + (size_t)dl > cap) return 0;
    size_t p = 0;
    memcpy(o, c->id, 32); p = 32;
    o[p++] = (uint8_t)rl; memcpy(o + p, c->rp, rl); p += rl;
    o[p++] = (uint8_t)c->uidlen; memcpy(o + p, c->uid, c->uidlen); p += c->uidlen;
    o[p++] = (uint8_t)nl; memcpy(o + p, c->uname, nl); p += nl;
    o[p++] = (uint8_t)(dl >> 8); o[p++] = (uint8_t)dl;
    unsigned char *q = o + p;
    if (i2d_PrivateKey(c->key, &q) != dl) return 0;
    return p + (size_t)dl;
}
static int unpack(const uint8_t *p, size_t n, struct cred *c) {
    size_t o = 0, l;
#define NEED(k) do { if (n - o < (size_t)(k)) return -1; } while (0)
    NEED(32); memcpy(c->id, p, 32); o = 32;
    NEED(1); l = p[o++]; NEED(l); if (l >= sizeof c->rp) return -1;
    memcpy(c->rp, p + o, l); c->rp[l] = 0; o += l;
    NEED(1); l = p[o++]; NEED(l); if (l > sizeof c->uid) return -1;
    memcpy(c->uid, p + o, l); c->uidlen = l; o += l;
    NEED(1); l = p[o++]; NEED(l); if (l >= sizeof c->uname) return -1;
    memcpy(c->uname, p + o, l); c->uname[l] = 0; o += l;
    NEED(2); l = (size_t)p[o] << 8 | p[o + 1]; o += 2; NEED(l);
    const unsigned char *q = p + o;
    c->key = d2i_PrivateKey(EVP_PKEY_EC, NULL, &q, (long)l);
    return c->key ? 0 : -1;
#undef NEED
}

/* ---------- public API ---------- */
int store_save(const struct cred *c) {
    uint8_t pt[1024], buf[NPUB + sizeof pt + ABYT];
    size_t pl = pack(c, pt, sizeof pt);
    if (!pl) return -1;
    unsigned long long cl;
    randombytes_buf(buf, NPUB);
    crypto_aead_xchacha20poly1305_ietf_encrypt(buf + NPUB, &cl, pt, pl, c->rph, 32, NULL, buf, vkey);
    sodium_memzero(pt, sizeof pt);

    char rh[65], ih[65], d1[600], d2[800], f[1100];
    sodium_bin2hex(rh, sizeof rh, c->rph, 32);
    sodium_bin2hex(ih, sizeof ih, c->id, 32);
    snprintf(d1, sizeof d1, "%s/cred", g_root);
    snprintf(d2, sizeof d2, "%s/%s", d1, rh);
    snprintf(f, sizeof f, "%s/%s.cred", d2, ih);
    mkdir0700(d1); mkdir0700(d2);
    return write_file(f, buf, NPUB + cl);
}

static void load_one(const char *path, const uint8_t *rph) {
    uint8_t buf[NPUB + 1024 + ABYT], pt[1024];
    ssize_t n = read_file(path, buf, sizeof buf);
    unsigned long long pl;
    if (n < (ssize_t)(NPUB + ABYT) ||
        crypto_aead_xchacha20poly1305_ietf_decrypt(pt, &pl, NULL, buf + NPUB, (size_t)n - NPUB,
                                                   rph, 32, buf, vkey) != 0) {
        fprintf(stderr, "[fidod] cannot decrypt %s (corrupt, moved, or other vault)\n", path);
        return;
    }
    int slot = -1;
    for (int i = 0; i < MAXCRED; i++) if (!creds[i].used) { slot = i; break; }
    if (slot < 0) { fprintf(stderr, "[fidod] too many credentials, skipping %s\n", path); sodium_memzero(pt, sizeof pt); return; }
    struct cred *c = &creds[slot];
    memset(c, 0, sizeof *c);
    uint8_t h[32];
    if (unpack(pt, pl, c) || (EVP_Digest(c->rp, strlen(c->rp), h, NULL, EVP_sha256(), NULL), memcmp(h, rph, 32))) {
        fprintf(stderr, "[fidod] invalid credential data in %s\n", path);
        EVP_PKEY_free(c->key); memset(c, 0, sizeof *c);
    } else {
        memcpy(c->rph, rph, 32); c->used = 1;
        fprintf(stderr, "[fidod]   loaded: %-30s user %s\n", c->rp, c->uname);
    }
    sodium_memzero(pt, sizeof pt);
}

int store_open(const char *dir) {
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); return -1; }
    snprintf(g_root, sizeof g_root, "%s", dir);
    vkey = sodium_malloc(32);                      /* guarded, mlock'ed */
    if (!vkey) { fprintf(stderr, "sodium_malloc failed\n"); return -1; }
    mkdir0700(g_root);

    char vp[600]; snprintf(vp, sizeof vp, "%s/vault", g_root);
    int rc = access(vp, F_OK) == 0 ? vault_unlock(vp) : vault_create(vp);
    if (rc) return -1;

    char cdir[600]; snprintf(cdir, sizeof cdir, "%s/cred", g_root);
    DIR *d = opendir(cdir);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            uint8_t rph[32]; size_t bl;
            if (strlen(e->d_name) != 64 ||
                sodium_hex2bin(rph, 32, e->d_name, 64, NULL, &bl, NULL) || bl != 32) continue;
            char sub[800]; snprintf(sub, sizeof sub, "%s/%s", cdir, e->d_name);
            DIR *d2 = opendir(sub); if (!d2) continue;
            struct dirent *f;
            while ((f = readdir(d2))) {
                size_t l = strlen(f->d_name);
                if (l < 6 || strcmp(f->d_name + l - 5, ".cred")) continue;
                char path[1100]; snprintf(path, sizeof path, "%s/%s", sub, f->d_name);
                load_one(path, rph);
            }
            closedir(d2);
        }
        closedir(d);
    }
    int n = 0; for (int i = 0; i < MAXCRED; i++) n += creds[i].used;
    fprintf(stderr, "[fidod] vault %s unlocked, %d credential(s) loaded\n", g_root, n);
    return 0;
}
