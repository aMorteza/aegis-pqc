package auth

import (
	"fmt"

	"golang.org/x/crypto/ssh"
)

// AllowedOperatorKey enforces the operator key policy for the admin tunnel.
func AllowedOperatorKey(authorized []byte) (ssh.PublicKey, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey(authorized)
	if err != nil {
		return nil, err
	}
	switch key.Type() {
	case ssh.KeyAlgoED25519:
		return key, nil
	case ssh.KeyAlgoRSA:
		return key, nil
	default:
		return nil, fmt.Errorf("operator key type %q not allowed", key.Type())
	}
}
