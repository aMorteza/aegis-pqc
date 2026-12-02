package tokenservice

import "testing"

func TestRoundtrip(t *testing.T) {
	var seed [32]byte
	seed[0] = 7
	s := NewFromSeed(seed)
	sig := s.Sign([]byte("hello"))
	if !s.Verify([]byte("hello"), sig) {
		t.Fatal("valid token rejected")
	}
	if s.Verify([]byte("other"), sig) {
		t.Fatal("token accepted for another payload")
	}
	if len(s.PublicKeyBytes()) != 32 {
		t.Fatal("public key size changed")
	}
}
