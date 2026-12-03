#pragma once

#include <memory>
#include <string>
#include <vector>
#include <openssl/evp.h>

namespace relay {

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

// Signs release manifests. The key type is chosen at construction.
class Signer {
public:
    explicit Signer(PkeyPtr key) : key_(std::move(key)) {}
    std::vector<unsigned char> sign(const std::string &msg) const;
    std::vector<unsigned char> sign_legacy(const std::string &msg) const;

private:
    PkeyPtr key_;
    bool use_rsa_ = false;
};

PkeyPtr make_ec_key();
PkeyPtr make_rsa_key();

}  // namespace relay
