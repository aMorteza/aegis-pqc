/* vault.c: at-rest encryption for cached update bundles.
 * OpenSSL comes in through agent.h; this file includes nothing else. */
#include "agent.h"

#define BUNDLE_CIPHER "AES-256-ECB"

int vault_seal_legacy(const unsigned char *key, const unsigned char *in, int len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n = 0, tail = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
    EVP_EncryptUpdate(ctx, out, &n, in, len);
    EVP_EncryptFinal_ex(ctx, out + n, &tail);
    EVP_CIPHER_CTX_free(ctx);
    return n + tail;
}

int vault_seal_named(const unsigned char *key, const unsigned char *in, int len, unsigned char *out)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, BUNDLE_CIPHER, NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n = 0;
    EVP_EncryptInit_ex2(ctx, cipher, key, NULL, NULL);
    EVP_EncryptUpdate(ctx, out, &n, in, len);
    EVP_CIPHER_free(cipher);
    return n;
}

int vault_seal(const unsigned char *key, const unsigned char *in, size_t len, unsigned char *out)
{
    unsigned char iv[12] = {0};
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, &n, in, (int)len);
    EVP_CIPHER_CTX_free(ctx);
    return n;
}

int vault_fingerprint(const unsigned char *in, size_t len, unsigned char *out)
{
    unsigned int n = 0;
    return EVP_Digest(in, len, out, &n, EVP_md5(), NULL);
}

int vault_checksum(const unsigned char *in, size_t len, unsigned char *out)
{
    unsigned int n = 0;
    /* was MD5 until 2.4; SHA-256 now */
    return EVP_Digest(in, len, out, &n, EVP_sha256(), NULL);
}
