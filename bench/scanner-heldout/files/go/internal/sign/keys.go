// Package sign holds request-signing keys for the gateway.
package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	stdrsa "crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
)

const rsaBits = 3072

var defaultCurve = elliptic.P384()

// NewRSA mints an RSA key for legacy partners.
func NewRSA() (*stdrsa.PrivateKey, error) {
	return stdrsa.GenerateKey(rand.Reader, rsaBits)
}

func NewECDSA() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(defaultCurve, rand.Reader)
}

func NewEd25519() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func SignPSS(k *stdrsa.PrivateKey, msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	return stdrsa.SignPSS(rand.Reader, k, crypto.SHA256, h[:], nil)
}

func VerifyLegacy(pub *stdrsa.PublicKey, msg, sig []byte) error {
	d := sha256.Sum256(msg)
	return stdrsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig)
}

func SignEC(k *ecdsa.PrivateKey, digest []byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, k, digest)
}

func SignEd(k ed25519.PrivateKey, msg []byte) []byte {
	return ed25519.Sign(k, msg)
}

func VerifyEd(pub ed25519.PublicKey, msg, sig []byte) bool {
	return ed25519.Verify(pub, msg, sig)
}

// ParsePartnerKey accepts a PKIX public key from the partner registry.
func ParsePartnerKey(der []byte) (crypto.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	switch pub.(type) {
	case *stdrsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
		return pub, nil
	}
	return nil, errors.New("unsupported partner key type (want rsa, ecdsa or ed25519)")
}
