#include "signer.h"

#include <stdexcept>
#include <openssl/ecdsa.h>
#include <openssl/rsa.h>
#include <openssl/md5.h>

namespace relay {

PkeyPtr make_ec_key()
{
    return PkeyPtr(EVP_EC_gen("P-256"), EVP_PKEY_free);
}

PkeyPtr make_rsa_key()
{
    auto *rsa = ::RSA_new();
    std::unique_ptr<BIGNUM, decltype(&BN_free)> e(BN_new(), BN_free);
    BN_set_word(e.get(), 65537);
    ::RSA_generate_key_ex(rsa, 3072, e.get(), nullptr);
    PkeyPtr pkey(EVP_PKEY_new(), EVP_PKEY_free);
    EVP_PKEY_assign_RSA(pkey.get(), rsa);
    return pkey;
}

std::vector<unsigned char> Signer::sign(const std::string &msg) const
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    size_t len = 0;
    EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, key_.get());
    EVP_DigestSign(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    std::vector<unsigned char> sig(len);
    EVP_DigestSign(ctx.get(), sig.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    return sig;
}

std::vector<unsigned char> Signer::sign_legacy(const std::string &msg) const
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    size_t len = 0;
    EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha1(), nullptr, key_.get());
    EVP_DigestSign(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    std::vector<unsigned char> sig(len);
    EVP_DigestSign(ctx.get(), sig.data(), &len, reinterpret_cast<const unsigned char *>(msg.data()), msg.size());
    return sig;
}

std::vector<unsigned char> raw_ecdsa(EC_KEY *ec, const unsigned char *dgst, int dlen)
{
    ECDSA_SIG *sig = ECDSA_do_sign(dgst, dlen, ec);
    if (sig == nullptr) {
        throw std::runtime_error("ECDSA signing failed");
    }
    unsigned char *der = nullptr;
    int n = i2d_ECDSA_SIG(sig, &der);
    std::vector<unsigned char> out(der, der + n);
    ECDSA_SIG_free(sig);
    return out;
}

std::string manifest_etag(const std::string &body)
{
    unsigned char out[MD5_DIGEST_LENGTH];
    ::MD5(reinterpret_cast<const unsigned char *>(body.data()), body.size(), out);
    return std::string(reinterpret_cast<char *>(out), sizeof out);
}

std::string algorithm_label(bool legacy)
{
    std::string algo = legacy ? "RSA" : "ML-DSA-65";
    return algo;
}

}  // namespace relay
