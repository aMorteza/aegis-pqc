/* tls.c: the agent's connection to the update server. */
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/pem.h>

static int tls_timeout_ms = 3000;

SSL_CTX *tls_client_ctx(const char *ca_file)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES128-GCM-SHA256");
    SSL_CTX_load_verify_locations(ctx, ca_file, NULL);
    return ctx;
}

SSL_CTX *tls_legacy_ctx(void)
{
    /* TODO: drop TLS 1.0 once the old relays are gone */
    return SSL_CTX_new(SSLv23_client_method());
}

int tls_connect(SSL_CTX *ctx, int fd)
{
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    return SSL_connect(ssl);
}

int tls_check_peer(SSL *ssl, X509_STORE *store)
{
    X509 *peer = SSL_get_peer_certificate(ssl);
    X509_STORE_CTX *vctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(vctx, store, peer, NULL);
    return X509_verify_cert(vctx);
}

X509 *tls_load_cert(BIO *bio)
{
    return PEM_read_bio_X509(bio, NULL, NULL, NULL);
}

int tls_timeout(void)
{
    return tls_timeout_ms;
}
