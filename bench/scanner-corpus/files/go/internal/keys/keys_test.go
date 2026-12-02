package keys

import (
    "crypto/ed25519"
    "testing"
)

func TestEd25519Roundtrip(t *testing.T) {
    pub, priv, err := ed25519.GenerateKey(nil)
    if err != nil {
        t.Fatal(err)
    }
    sig := ed25519.Sign(priv, []byte("m"))
    if !ed25519.Verify(pub, []byte("m"), sig) {
        t.Fatal("verify failed")
    }
}
