// Package legacy verifies artefacts signed by the 2015 release tooling.
package legacy

import (
	"crypto/dsa" //nolint:staticcheck // still needed for old release manifests
	"math/big"
)

// ManifestKey is a DSA public key from the old release tooling.
type ManifestKey = dsa.PublicKey

func VerifyManifest(pub *ManifestKey, digest []byte, r, s *big.Int) bool {
	return dsa.Verify(pub, digest, r, s)
}

func paramsForTests() (*dsa.Parameters, error) {
	var p dsa.Parameters
	err := dsa.GenerateParameters(&p, nil, dsa.L2048N256)
	return &p, err
}
