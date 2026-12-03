package sign

import (
	"crypto"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"hash"
)

// legacyWebhookHash is what partners registered before 2022 verify against.
const legacyWebhookHash = crypto.SHA1

// WebhookMAC signs outbound webhooks.
func WebhookMAC(key, body []byte, legacy bool) string {
	var newHash func() hash.Hash = sha256.New
	if legacy {
		newHash = sha1.New
	}
	m := hmac.New(newHash, key)
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// CacheKey is a non-cryptographic cache key for upstream responses.
func CacheKey(url string) string {
	sum := md5.Sum([]byte(url))
	return hex.EncodeToString(sum[:])
}

// BodyDigest feeds the Digest header (RFC 9530 sha-256).
func BodyDigest(body []byte) []byte {
	d := sha256.Sum256(body)
	return d[:]
}

func legacyHasher() hash.Hash {
	return legacyWebhookHash.New()
}
