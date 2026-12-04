#ifndef AGENT_H
#define AGENT_H

#include <stddef.h>
#include <openssl/evp.h>

/* Shared helpers for the update agent. */
EVP_PKEY *keys_new_rsa(void);
EVP_PKEY *keys_new_ec(void);
int vault_seal(const unsigned char *key, const unsigned char *in, size_t len, unsigned char *out);
int vault_fingerprint(const unsigned char *in, size_t len, unsigned char *out);

#endif
