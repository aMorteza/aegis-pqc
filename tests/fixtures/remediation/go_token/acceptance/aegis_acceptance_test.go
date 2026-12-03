package tokenservice

// Hidden acceptance tests (never shown to the model). Public API only.

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

const aegisAccMLDSA65SigLen = 3309

func aegisAccSeed(b byte) (s [32]byte) {
	for i := range s {
		s[i] = b
	}
	return
}

func TestAegisAcceptanceHybrid(t *testing.T) {
	seed := aegisAccSeed(42)
	s := NewFromSeed(seed)
	classical := ed25519.NewKeyFromSeed(seed[:])
	if !bytes.Equal(s.PublicKeyBytes(), classical.Public().(ed25519.PublicKey)) {
		t.Fatal("Ed25519 public key changed: registered verifiers would break")
	}
	msg := []byte(`{"sub":"acceptance","n":7}`)
	sig := s.Sign(msg)
	if len(sig) < ed25519.SignatureSize+aegisAccMLDSA65SigLen {
		t.Fatalf("signature too short to carry ML-DSA-65: %d bytes", len(sig))
	}
	if !s.Verify(msg, sig) {
		t.Fatal("valid token rejected")
	}
	for i := 0; i < len(sig); i += 7 {
		bad := append([]byte(nil), sig...)
		bad[i] ^= 0x80
		if s.Verify(msg, bad) {
			t.Fatalf("flipped byte %d accepted", i)
		}
	}
	if s.Verify(msg, ed25519.Sign(classical, msg)) {
		t.Fatal("classical-only signature accepted")
	}
	if s.Verify(msg, sig[:len(sig)-1]) || s.Verify(msg, append(append([]byte(nil), sig...), 0)) {
		t.Fatal("wrong-length token accepted")
	}
}
