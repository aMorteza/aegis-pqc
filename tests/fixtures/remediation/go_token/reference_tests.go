package tokenservice

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func seedOf(b byte) (s [32]byte) {
	for i := range s {
		s[i] = b
	}
	return
}

var corpus = [][]byte{{}, []byte("hello"), []byte(`{"sub":"alice"}`), bytes.Repeat([]byte{0xab}, 300)}

func flip(sig []byte, i int) []byte {
	out := append([]byte(nil), sig...)
	out[i] ^= 1
	return out
}

func TestHybridEquivalenceAndTamper(t *testing.T) {
	s := NewFromSeed(seedOf(9))
	for _, m := range corpus {
		sig := s.Sign(m)
		if !s.Verify(m, sig) {
			t.Fatal("valid token rejected")
		}
		if s.Verify(append(append([]byte(nil), m...), 'x'), sig) {
			t.Fatal("token accepted for another payload")
		}
		for _, i := range []int{0, 13, 14, 14 + 63, 14 + 64, len(sig) - 1} {
			if s.Verify(m, flip(sig, i)) {
				t.Fatalf("tampered byte %d accepted", i)
			}
		}
		for _, n := range []int{0, 13, 14, 14 + 10, 14 + 64, len(sig) - 1} {
			if s.Verify(m, sig[:n]) {
				t.Fatalf("truncated token (%d bytes) accepted", n)
			}
		}
		if s.Verify(m, append(append([]byte(nil), sig...), 0)) {
			t.Fatal("token with trailing byte accepted")
		}
	}
}

func TestClassicalOnlySignatureRejected(t *testing.T) {
	s := NewFromSeed(seedOf(9))
	seed := seedOf(9)
	classical := ed25519.NewKeyFromSeed(seed[:])
	for _, m := range corpus {
		if s.Verify(m, ed25519.Sign(classical, m)) {
			t.Fatal("classical-only signature accepted")
		}
	}
}
