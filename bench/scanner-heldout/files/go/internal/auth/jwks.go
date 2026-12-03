package auth

import (
	"context"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
)

// VerifyDetached verifies a JWS from the billing service with its JWKS.
func VerifyDetached(ctx context.Context, jwksURL string, msg []byte) ([]byte, error) {
	set, err := jwk.Fetch(ctx, jwksURL)
	if err != nil {
		return nil, err
	}
	key, _ := set.Key(0)
	return jws.Verify(msg, jws.WithKey(jwa.RS256, key))
}
