/* CTAP2: getInfo, makeCredential, getAssertion, getNextAssertion.
 * Credentials live in memory for now (store.c comes next). */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "cbor.h"
#include "ctap2.h"

enum {
    ST_OK = 0x00, ST_INVALID_CMD = 0x01, ST_INVALID_CBOR = 0x12, ST_MISSING_PARAM = 0x14,
    ST_EXCLUDED = 0x19, ST_UNSUPPORTED_ALG = 0x26, ST_STORE_FULL = 0x28, ST_DENIED = 0x27,
    ST_CANCEL = 0x2D, ST_NO_CRED = 0x2E, ST_NOT_ALLOWED = 0x30, ST_OTHER = 0x7F
};

/* make up your own: `uuidgen` and paste the bytes */
static const uint8_t AAGUID[16] = { 0xf1,0xd0,0xf1,0xd0,0x13,0x37,0x42,0x42,
                                    0x9a,0xbc,0xde,0xad,0xbe,0xef,0x00,0x01 };

#include "cred.h"
struct cred creds[MAXCRED];

/* ---------- helpers ---------- */
static int key_is(const uint8_t *k, size_t n, const char *s) { return n == strlen(s) && !memcmp(k, s, n); }

static void copy_text(char *dst, size_t cap, const uint8_t *s, size_t n) {
    if (n >= cap) n = cap - 1;
    memcpy(dst, s, n); dst[n] = 0;
}
static void hash_rp(const char *rp, uint8_t out[32]) {
    EVP_Digest(rp, strlen(rp), out, NULL, EVP_sha256(), NULL);
}
static int pubxy(EVP_PKEY *k, uint8_t x[32], uint8_t y[32]) {
    BIGNUM *bx = NULL, *by = NULL; int ok = 0;
    if (EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_EC_PUB_X, &bx) &&
        EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_EC_PUB_Y, &by) &&
        BN_bn2binpad(bx, x, 32) == 32 && BN_bn2binpad(by, y, 32) == 32) ok = 1;
    BN_free(bx); BN_free(by);
    return ok;
}
static int sign_es256(EVP_PKEY *k, const uint8_t *msg, size_t n, uint8_t *sig, size_t *sl) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c && EVP_DigestSignInit(c, NULL, EVP_sha256(), NULL, k) == 1 &&
             EVP_DigestSign(c, sig, sl, msg, n) == 1;      /* DER-encoded, as WebAuthn wants */
    EVP_MD_CTX_free(c);
    return ok;
}
static void parse_rp(rbuf *r, char *rp, size_t cap) {
    uint64_t n; if (r_map(r, &n)) return;
    for (uint64_t i = 0; i < n && !r->err; i++) {
        const uint8_t *k, *v; size_t kl, vl;
        if (r_str(r, 3, &k, &kl)) return;
        if (key_is(k, kl, "id")) { if (!r_str(r, 3, &v, &vl)) copy_text(rp, cap, v, vl); }
        else r_skip(r, 0);
    }
}
static void parse_user(rbuf *r, uint8_t *uid, size_t *uidlen, char *name, size_t cap) {
    uint64_t n; if (r_map(r, &n)) return;
    for (uint64_t i = 0; i < n && !r->err; i++) {
        const uint8_t *k, *v; size_t kl, vl;
        if (r_str(r, 3, &k, &kl)) return;
        if (key_is(k, kl, "id")) {
            if (r_str(r, 2, &v, &vl)) return;
            if (vl > 64) { r->err = 1; return; }
            memcpy(uid, v, vl); *uidlen = vl;
        } else if (key_is(k, kl, "name")) {
            if (!r_str(r, 3, &v, &vl)) copy_text(name, cap, v, vl);
        } else r_skip(r, 0);
    }
}
/* reads one PublicKeyCredentialDescriptor; returns id pointer/len (or NULL) */
static void parse_desc(rbuf *r, const uint8_t **id, size_t *idl) {
    uint64_t n; *id = NULL; *idl = 0;
    if (r_map(r, &n)) return;
    for (uint64_t i = 0; i < n && !r->err; i++) {
        const uint8_t *k; size_t kl;
        if (r_str(r, 3, &k, &kl)) return;
        if (key_is(k, kl, "id")) r_str(r, 2, id, idl); else r_skip(r, 0);
    }
}

/* ---------- getInfo ---------- */
static int get_info(wbuf *w) {
    w_map(w, 3);
    w_uint(w, 1); w_array(w, 1); w_text(w, "FIDO_2_0");
    w_uint(w, 3); w_bytes(w, AAGUID, 16);
    w_uint(w, 4); w_map(w, 4);
    w_text(w, "rk");   w_bool(w, 1);
    w_text(w, "up");   w_bool(w, 1);
    w_text(w, "uv");   w_bool(w, 1);   /* we do our own verification: no PIN asked by browser */
    w_text(w, "plat"); w_bool(w, 0);
    return ST_OK;
}

/* ---------- makeCredential ---------- */
static int make_credential(rbuf *r, wbuf *w, tick_fn tick, void *ctx) {
    const uint8_t *cdh = NULL; size_t cdhl = 0;
    char rp[128] = "", uname[64] = "";
    uint8_t uid[64]; size_t uidlen = 0;
    int have_user = 0, alg_ok = 0, excluded = 0;
    uint64_t n;

    if (r_map(r, &n)) return ST_INVALID_CBOR;
    for (uint64_t i = 0; i < n && !r->err; i++) {
        int64_t key; if (r_int(r, &key)) break;
        switch (key) {
        case 1: r_str(r, 2, &cdh, &cdhl); break;
        case 2: parse_rp(r, rp, sizeof rp); break;
        case 3: parse_user(r, uid, &uidlen, uname, sizeof uname); have_user = 1; break;
        case 4: {                                   /* pubKeyCredParams */
            uint64_t an; if (r_arr(r, &an)) break;
            for (uint64_t j = 0; j < an && !r->err; j++) {
                uint64_t mn; if (r_map(r, &mn)) break;
                for (uint64_t k = 0; k < mn && !r->err; k++) {
                    const uint8_t *s; size_t sl;
                    if (r_str(r, 3, &s, &sl)) break;
                    if (key_is(s, sl, "alg")) { int64_t a; if (!r_int(r, &a) && a == -7) alg_ok = 1; }
                    else r_skip(r, 0);
                }
            }
            break; }
        case 5: {                                   /* excludeList */
            uint64_t an; uint8_t h[32]; if (r_arr(r, &an)) break;
            hash_rp(rp, h);
            for (uint64_t j = 0; j < an && !r->err; j++) {
                const uint8_t *id; size_t idl; parse_desc(r, &id, &idl);
                for (int c = 0; id && c < MAXCRED; c++)
                    if (creds[c].used && idl == 32 && !memcmp(creds[c].id, id, 32) &&
                        !memcmp(creds[c].rph, h, 32)) excluded = 1;
            }
            break; }
        default: r_skip(r, 0);                      /* options, extensions, pinAuth... */
        }
    }
    if (r->err) return ST_INVALID_CBOR;
    if (g_verbose)
        fprintf(stderr, "[fidod]   makeCredential: rp='%s' user='%s' uid_len=%zu es256=%s excluded=%s\n",
                rp, uname, uidlen, alg_ok ? "yes" : "NO", excluded ? "yes" : "no");
    if (!cdh || cdhl != 32 || !rp[0] || !have_user) return ST_MISSING_PARAM;
    if (!alg_ok) return ST_UNSUPPORTED_ALG;
    if (excluded) return ST_EXCLUDED;

    int slot = -1;
    for (int i = 0; i < MAXCRED; i++) if (!creds[i].used) { slot = i; break; }
    if (slot < 0) return ST_STORE_FULL;

    char msg[300];
    snprintf(msg, sizeof msg, "REGISTER a new passkey for '%s' (user '%s')?", rp, uname);
    { int pr = prompt_confirm(msg, tick, ctx);
      if (pr < 0) return ST_CANCEL;
      if (!pr) return ST_DENIED; }

    struct cred *c = &creds[slot];
    memset(c, 0, sizeof *c);
    RAND_bytes(c->id, 32);
    c->key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!c->key) return ST_OTHER;
    hash_rp(rp, c->rph);
    snprintf(c->rp, sizeof c->rp, "%s", rp);
    memcpy(c->uid, uid, uidlen); c->uidlen = uidlen;
    snprintf(c->uname, sizeof c->uname, "%s", uname);
    if (store_save(c)) {                             /* persist before we claim success */
        fprintf(stderr, "[fidod] cannot save credential to vault!\n");
        EVP_PKEY_free(c->key); memset(c, 0, sizeof *c);
        return ST_OTHER;
    }
    c->used = 1;

    uint8_t x[32], y[32];
    if (!pubxy(c->key, x, y)) return ST_OTHER;

    /* authData = rpIdHash | flags | signCount | AAGUID | credIdLen | credId | COSE_Key */
    uint8_t ad[256]; wbuf a = { ad, 0, sizeof ad, 0 };
    uint8_t flags = 0x01 | 0x04 | 0x40;              /* UP | UV | AT */
    uint8_t zero4[4] = {0}, l2[2] = { 0, 32 };
    w_put(&a, c->rph, 32); w_put(&a, &flags, 1); w_put(&a, zero4, 4);
    w_put(&a, AAGUID, 16); w_put(&a, l2, 2); w_put(&a, c->id, 32);
    w_map(&a, 5);
    w_uint(&a, 1);  w_uint(&a, 2);                   /* kty: EC2 */
    w_uint(&a, 3);  w_int(&a, -7);                   /* alg: ES256 */
    w_int(&a, -1);  w_uint(&a, 1);                   /* crv: P-256 */
    w_int(&a, -2);  w_bytes(&a, x, 32);
    w_int(&a, -3);  w_bytes(&a, y, 32);
    if (a.err) return ST_OTHER;

    w_map(w, 3);
    w_uint(w, 1); w_text(w, "none");                 /* fmt */
    w_uint(w, 2); w_bytes(w, ad, a.len);             /* authData */
    w_uint(w, 3); w_map(w, 0);                       /* attStmt */
    fprintf(stderr, "[fidod] registered credential for %s\n", rp);
    return ST_OK;
}

/* ---------- getAssertion / getNextAssertion ---------- */
static struct { int idx[MAXCRED]; int n, next; uint8_t cdh[32]; uint8_t flags; } pend;

/* ---- per-site approval window (-t): -1 = always ask, 0 = until exit, N = N seconds ---- */
long g_approve_secs = -1;
static struct { int used; uint8_t rph[32]; long t; } appr[16];

static long now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (long)t.tv_sec; }
static int approval_valid(const uint8_t *h) {
    if (g_approve_secs < 0) return 0;
    for (int i = 0; i < 16; i++)
        if (appr[i].used && !memcmp(appr[i].rph, h, 32))
            return g_approve_secs == 0 || now_s() - appr[i].t <= g_approve_secs;
    return 0;
}
static void approval_record(const uint8_t *h) {
    if (g_approve_secs < 0) return;
    int slot = -1;
    for (int i = 0; i < 16 && slot < 0; i++) if (appr[i].used && !memcmp(appr[i].rph, h, 32)) slot = i;
    for (int i = 0; i < 16 && slot < 0; i++) if (!appr[i].used) slot = i;
    if (slot < 0) slot = 0;
    appr[slot].used = 1; memcpy(appr[slot].rph, h, 32); appr[slot].t = now_s();
}

static void build_assertion(wbuf *w, struct cred *c, const uint8_t *cdh, int with_user, int ncreds, uint8_t flags) {
    uint8_t ad[37], tbs[37 + 32], sig[128]; size_t sl = sizeof sig;
    memcpy(ad, c->rph, 32); ad[32] = flags; memset(ad + 33, 0, 4);   /* UP|UV, counter 0 */
    memcpy(tbs, ad, 37); memcpy(tbs + 37, cdh, 32);
    if (!sign_es256(c->key, tbs, sizeof tbs, sig, &sl)) { w->err = 1; return; }

    w_map(w, 3 + (with_user ? 1 : 0) + (ncreds > 1 ? 1 : 0));
    w_uint(w, 1); w_map(w, 2); w_text(w, "id"); w_bytes(w, c->id, 32);
                               w_text(w, "type"); w_text(w, "public-key");
    w_uint(w, 2); w_bytes(w, ad, 37);
    w_uint(w, 3); w_bytes(w, sig, sl);
    if (with_user) {
        w_uint(w, 4); w_map(w, 2); w_text(w, "id"); w_bytes(w, c->uid, c->uidlen);
                                   w_text(w, "name"); w_text(w, c->uname);
    }
    if (ncreds > 1) { w_uint(w, 5); w_uint(w, ncreds); }
}

static int get_assertion(rbuf *r, wbuf *w, tick_fn tick, void *ctx) {
    char rp[128] = "";
    const uint8_t *cdh = NULL; size_t cdhl = 0;
    struct { const uint8_t *id; size_t len; } allow[16]; int nallow = 0;
    int up = 1;                                      /* options.up (default true) */
    uint64_t n;

    if (r_map(r, &n)) return ST_INVALID_CBOR;
    for (uint64_t i = 0; i < n && !r->err; i++) {
        int64_t key; if (r_int(r, &key)) break;
        switch (key) {
        case 1: { const uint8_t *s; size_t sl; if (!r_str(r, 3, &s, &sl)) copy_text(rp, sizeof rp, s, sl); break; }
        case 2: r_str(r, 2, &cdh, &cdhl); break;
        case 3: {
            uint64_t an; if (r_arr(r, &an)) break;
            for (uint64_t j = 0; j < an && !r->err; j++) {
                const uint8_t *id; size_t idl; parse_desc(r, &id, &idl);
                if (id && nallow < 16) { allow[nallow].id = id; allow[nallow].len = idl; nallow++; }
            }
            break; }
        case 5: {                                   /* options */
            uint64_t on; if (r_map(r, &on)) break;
            for (uint64_t j = 0; j < on && !r->err; j++) {
                const uint8_t *s; size_t sl; if (r_str(r, 3, &s, &sl)) break;
                if (key_is(s, sl, "up")) { int b; if (!r_bool(r, &b)) up = b; }
                else r_skip(r, 0);
            }
            break; }
        default: r_skip(r, 0);
        }
    }
    if (r->err) return ST_INVALID_CBOR;
    if (!rp[0] || !cdh || cdhl != 32) return ST_MISSING_PARAM;

    uint8_t h[32]; hash_rp(rp, h);
    pend.n = pend.next = 0;
    for (int i = 0; i < MAXCRED; i++) {
        if (!creds[i].used || memcmp(creds[i].rph, h, 32)) continue;
        if (nallow) {
            int ok = 0;
            for (int a = 0; a < nallow; a++)
                if (allow[a].len == 32 && !memcmp(allow[a].id, creds[i].id, 32)) ok = 1;
            if (!ok) continue;
        }
        pend.idx[pend.n++] = i;
    }
    if (g_verbose)
        fprintf(stderr, "[fidod]   getAssertion: rp='%s' allowList=%d matching credentials=%d\n",
                rp, nallow, pend.n);
    if (!pend.n) return ST_NO_CRED;
    memcpy(pend.cdh, cdh, 32);

    int need_prompt = 1;
    pend.flags = 0x01 | 0x04;                        /* UP | UV */
    if (!up && nallow > 0) {
        /* silent probe ("does this credential exist?"): the answer carries no UP flag,
         * so relying parties will not accept it as a login; nothing to approve */
        need_prompt = 0; pend.flags = 0x00;
        if (g_verbose) fprintf(stderr, "[fidod]   up=false probe: answering without prompt\n");
    } else if (approval_valid(h)) {
        need_prompt = 0;
        fprintf(stderr, "[fidod] auto-approved sign-in to '%s' as '%s' (-t %ld)\n",
                rp, creds[pend.idx[0]].uname, g_approve_secs);
    }
    if (need_prompt) {
        char msg[300];
        snprintf(msg, sizeof msg, "SIGN IN to '%s' as '%s'%s?", rp, creds[pend.idx[0]].uname,
                 pend.n > 1 ? " (and other matching accounts)" : "");
        int pr = prompt_confirm(msg, tick, ctx);
        if (pr < 0) { pend.n = 0; return ST_CANCEL; }
        if (!pr) { pend.n = 0; return ST_DENIED; }
        approval_record(h);
    }

    build_assertion(w, &creds[pend.idx[0]], pend.cdh, nallow == 0 || pend.n > 1, pend.n, pend.flags);
    pend.next = 1;
    return ST_OK;
}

static int get_next_assertion(wbuf *w) {
    if (g_verbose)
        fprintf(stderr, "[fidod]   getNextAssertion: %d of %d\n", pend.next + 1, pend.n);
    if (pend.next >= pend.n) return ST_NOT_ALLOWED;
    build_assertion(w, &creds[pend.idx[pend.next++]], pend.cdh, 1, 0, pend.flags);
    return ST_OK;
}

/* ---------- dispatcher ---------- */
size_t ctap2_handle(const uint8_t *in, size_t inlen, uint8_t *out, size_t outcap,
                    tick_fn tick, void *ctx)
{
    if (inlen < 1 || outcap < 2) return 0;
    wbuf w = { out + 1, 0, outcap - 1, 0 };
    rbuf r = { in + 1, in + inlen, 0 };
    int st;
    switch (in[0]) {
    case 0x01: st = make_credential(&r, &w, tick, ctx); break;
    case 0x02: st = get_assertion(&r, &w, tick, ctx); break;
    case 0x04: st = get_info(&w); break;
    case 0x08: st = get_next_assertion(&w); break;
    default:   st = ST_INVALID_CMD;
    }
    if (st == ST_OK && w.err) st = ST_OTHER;
    out[0] = (uint8_t)st;
    return st == ST_OK ? 1 + w.len : 1;
}
