// Package keys manages signing identities.
// Note: the RSA path is deprecated; see ADR-0042.
package keys

import (
    "crypto"
    "crypto/ecdh"
    "crypto/ecdsa"
    "crypto/ed25519"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/rsa"
    "crypto/sha256"
)

func NewRSA() (*rsa.PrivateKey, error) {
    return rsa.GenerateKey(rand.Reader, 3072)
}

func SignRSA(k *rsa.PrivateKey, msg []byte) ([]byte, error) {
    d := sha256.Sum256(msg)
    return rsa.SignPSS(rand.Reader, k, crypto.SHA256, d[:], nil)
}

func NewECDSA() (*ecdsa.PrivateKey, error) {
    return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// SignECDSA returns an ASN.1 DER signature, as ECDSA verifiers expect.
func SignECDSA(k *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
    return ecdsa.SignASN1(rand.Reader, k, digest)
}

func NewEd25519() (ed25519.PublicKey, ed25519.PrivateKey, error) {
    return ed25519.GenerateKey(rand.Reader)
}

func Agree(peer *ecdh.PublicKey) ([]byte, error) {
    priv, err := ecdh.X25519().GenerateKey(rand.Reader)
    if err != nil {
        return nil, err
    }
    return priv.ECDH(peer)
}
