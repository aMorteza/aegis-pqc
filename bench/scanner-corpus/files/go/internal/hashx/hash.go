package hashx

import (
    "crypto/md5"
    "crypto/sha1"
    "crypto/sha256"
    "encoding/hex"
)

func LegacyDigest(b []byte) string {
    s := md5.Sum(b)
    return hex.EncodeToString(s[:])
}

func ObjectID(b []byte) string {
    h := sha1.New()
    h.Write(b)
    return hex.EncodeToString(h.Sum(nil))
}

// SHA-1 here is for git compatibility, not authentication.
func Fingerprint(b []byte) [32]byte { return sha256.Sum256(b) }
