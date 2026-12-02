package token

import (
    "crypto/rsa"
    "time"

    "github.com/golang-jwt/jwt/v5"
)

func Issue(k *rsa.PrivateKey, sub string) (string, error) {
    claims := jwt.RegisteredClaims{Subject: sub, ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}
    return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(k)
}

func Parse(raw string, pub *rsa.PublicKey) (*jwt.Token, error) {
    return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return pub, nil },
        jwt.WithValidMethods([]string{"ES256", "RS256"}))
}
