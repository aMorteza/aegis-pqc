/* box.c: device-to-device messages with libsodium (Ed25519 identities, X25519 boxes). */
#include <string.h>
#include <sodium.h>

struct identity {
    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
    unsigned char sk[crypto_sign_SECRETKEYBYTES];
};

int box_init(void)
{
    return sodium_init();
}

void identity_new(struct identity *id)
{
    crypto_sign_keypair(id->pk, id->sk);
}

int identity_sign(const struct identity *id, const unsigned char *m, unsigned long long mlen, unsigned char *sig)
{
    return crypto_sign_detached(sig, NULL, m, mlen, id->sk);
}

int identity_verify(const unsigned char *pk, const unsigned char *m, unsigned long long mlen, const unsigned char *sig)
{
    return crypto_sign_verify_detached(sig, m, mlen, pk);
}

int box_seal(unsigned char *c, const unsigned char *m, unsigned long long mlen, const unsigned char *n,
             const unsigned char *peer_pk, const unsigned char *sk)
{
    return crypto_box_easy(c, m, mlen, n, peer_pk, sk);
}

void box_keypair(unsigned char *pk, unsigned char *sk)
{
    crypto_box_keypair(pk, sk);
}

int box_shared(unsigned char *q, const unsigned char *sk, const unsigned char *peer_pk)
{
    return crypto_scalarmult(q, sk, peer_pk);
}

int box_secret(unsigned char *c, const unsigned char *m, unsigned long long mlen, const unsigned char *n,
               const unsigned char *k)
{
    /* symmetric: XSalsa20-Poly1305, not a public-key box */
    return crypto_secretbox_easy(c, m, mlen, n, k);
}

void box_digest(unsigned char *out, const unsigned char *in, unsigned long long len)
{
    crypto_generichash(out, crypto_generichash_BYTES, in, len, NULL, 0);
}

size_t box_sig_size(void)
{
    return crypto_sign_bytes();
}
