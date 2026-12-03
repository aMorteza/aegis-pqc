package auth

import (
	"crypto"
	"fmt"
	"time"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

var partnerMethod = jwtlib.SigningMethodES384

type Claims struct {
	Tenant string `json:"tnt"`
	jwtlib.RegisteredClaims
}

// Mint issues a gateway session token.
func Mint(key crypto.Signer, tenant string) (string, error) {
	c := Claims{Tenant: tenant, RegisteredClaims: jwtlib.RegisteredClaims{
		ExpiresAt: jwtlib.NewNumericDate(time.Now().Add(10 * time.Minute)),
	}}
	tok := jwtlib.NewWithClaims(jwtlib.SigningMethodRS256, c)
	return tok.SignedString(key)
}

// VerifyPartner checks tokens issued by partner IdPs.
func VerifyPartner(raw string, pub crypto.PublicKey) (*Claims, error) {
	var c Claims
	_, err := jwtlib.ParseWithClaims(raw, &c, func(t *jwtlib.Token) (any, error) {
		return pub, nil
	}, jwtlib.WithValidMethods([]string{partnerMethod.Alg()}))
	if err != nil {
		return nil, fmt.Errorf("partner token: %w", err)
	}
	return &c, nil
}
