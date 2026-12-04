#ifndef CRED_H
#define CRED_H
#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#define MAXCRED 256

struct cred {
    int used;
    uint8_t id[32], rph[32];          /* credential id, sha256(rpId) */
    char rp[128];
    uint8_t uid[64]; size_t uidlen;   /* WebAuthn user handle */
    char uname[64];
    EVP_PKEY *key;
};
extern struct cred creds[MAXCRED];

/* Create/unlock the vault in `dir` (asks for a passphrase) and load all credentials. 0 = ok. */
int store_open(const char *dir);
/* Encrypt and write one credential to the vault. 0 = ok. */
int store_save(const struct cred *c);
#endif
