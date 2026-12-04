// verify.cc: checks device attestations. OpenSSL comes in through signer.h only.
#include "signer.h"

#include <string>

namespace relay {
namespace legacy {
bool RSA_sign_blob(const std::string &blob);  // in-house helper, not OpenSSL
}

bool verify_device(EVP_PKEY *device_pub, const std::string &msg, const std::string &sig)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, device_pub);
    return EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char *>(sig.data()), sig.size(),
                            reinterpret_cast<const unsigned char *>(msg.data()), msg.size()) == 1;
}

PkeyPtr make_device_key()
{
    EVP_PKEY *raw = nullptr;
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
        EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY_keygen_init(ctx.get());
    EVP_PKEY_keygen(ctx.get(), &raw);
    return PkeyPtr(raw, EVP_PKEY_free);
}

std::string legacy_digest(const std::string &in)
{
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    EVP_Digest(in.data(), in.size(), out, &n, EVP_md5(), nullptr);
    return std::string(reinterpret_cast<char *>(out), n);
}

bool forward(const std::string &blob)
{
    return legacy::RSA_sign_blob(blob);
}

}  // namespace relay
