package sign

import (
	"crypto/ed25519"
	"testing"
)

// fakeSigner stands in for an HSM-backed ECDSA signer in handler tests.
type fakeSigner struct{ sig []byte }

func (f fakeSigner) Sign(_ []byte) ([]byte, error) { return f.sig, nil }

func TestEd25519RoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sig := SignEd(priv, []byte("hello"))
	if !VerifyEd(pub, []byte("hello"), sig) {
		t.Fatal("ed25519 verify failed")
	}
}

func TestFakeSignerReturnsFixture(t *testing.T) {
	f := fakeSigner{sig: []byte("ecdsa-fixture")}
	got, _ := f.Sign(nil)
	if string(got) != "ecdsa-fixture" {
		t.Fatalf("unexpected %q", got)
	}
}

func TestCacheKeyStable(t *testing.T) {
	if CacheKey("/a") != CacheKey("/a") {
		t.Fatal("md5 cache key not stable")
	}
}
