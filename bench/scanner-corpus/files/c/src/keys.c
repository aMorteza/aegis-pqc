/* keys.c: signing and transport keys for the update agent.
 * Historically RSA-2048 only; the ECDSA migration is tracked in docs/keys.md. */
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/dh.h>
#include <openssl/pem.h>
#include "agent.h"

#define LEGACY_DIGEST "sha1"
#define ECDSA_ENABLED 1

static const char *KEY_ALG = "RSA";
static int rsa_retry_budget = 3;

EVP_PKEY *keys_new_rsa(void)
{
    return EVP_RSA_gen(3072);
}

EVP_PKEY *keys_new_rsa_legacy(int bits)
{
    EVP_PKEY *pkey = EVP_PKEY_new();
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    if (RSA_generate_key_ex(rsa, bits, e, NULL) != 1) {
        fprintf(stderr, "RSA key generation failed after %d tries\n", rsa_retry_budget);
        return NULL;
    }
    EVP_PKEY_assign_RSA(pkey, rsa);
    BN_free(e);
    return pkey;
}

EVP_PKEY *keys_by_name(void)
{
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, KEY_ALG, NULL);
    EVP_PKEY *out = NULL;
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_generate(kctx, &out);
    EVP_PKEY_CTX_free(kctx);
    return out;
}

EVP_PKEY *keys_new_ec(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1);
    EVP_PKEY_keygen(pctx, &pkey);
    return pkey;
}

EC_KEY *keys_new_ec_p384(void)
{
    EC_KEY *ec = EC_KEY_new_by_curve_name(NID_secp384r1);
    EC_KEY_generate_key(ec);
    return ec;
}

EVP_PKEY *keys_new_device(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &pkey);
    return pkey;
}

EVP_PKEY *keys_new_session(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
}

EVP_PKEY *keys_new_pq(void)
{
    /* ML-DSA-65 replaces the RSA and ECDSA signers (OpenSSL 3.5). */
    return EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
}

DH *keys_dh_params(void)
{
    DH *dh = DH_new();
    DH_generate_parameters_ex(dh, 2048, DH_GENERATOR_2, NULL);
    return dh;
}

int keys_sign_legacy(EVP_PKEY *pkey, const unsigned char *msg, size_t len, unsigned char *sig, size_t *siglen)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = EVP_DigestSignInit(mctx, NULL, EVP_sha1(), NULL, pkey) == 1
             && EVP_DigestSign(mctx, sig, siglen, msg, len) == 1;
    EVP_MD_CTX_free(mctx);
    return ok;
}

int keys_sign(EVP_PKEY *pkey, const unsigned char *msg, size_t len, unsigned char *sig, size_t *siglen)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok = EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, pkey) == 1
             && EVP_DigestSign(mctx, sig, siglen, msg, len) == 1;
    EVP_MD_CTX_free(mctx);
    return ok;
}

int keys_sign_raw(RSA *rsa, const unsigned char *digest, unsigned char *sig, unsigned int *siglen)
{
    return RSA_sign(NID_sha1, digest, 20, sig, siglen, rsa);
}

const EVP_MD *keys_legacy_md(void)
{
    return EVP_get_digestbyname(LEGACY_DIGEST);
}

EVP_PKEY *keys_load(BIO *bio)
{
    RSA *rsa = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL);
    EVP_PKEY *pkey = EVP_PKEY_new();
    EVP_PKEY_assign_RSA(pkey, rsa);
    return pkey;
}

const char *keys_sig_name(int nid)
{
    switch (nid) {
    case NID_sha1WithRSAEncryption:
        return "legacy";
    case NID_sha256WithRSAEncryption:
        return "rsa-sha256";
    default:
        return "unknown";
    }
}
