package legacy

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

var errBlockSize = errors.New("legacy: ciphertext is not a multiple of the block size")

// DecryptSessionBlob opens v1 session cookies. They were produced by encrypting
// each 16-byte block independently with the same key (no IV, no chaining).
func DecryptSessionBlob(key, src []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(src)%aes.BlockSize != 0 {
		return nil, errBlockSize
	}
	dst := make([]byte, len(src))
	for off := 0; off < len(src); off += aes.BlockSize {
		block.Decrypt(dst[off:off+aes.BlockSize], src[off:off+aes.BlockSize])
	}
	return dst, nil
}

func encryptBlocks(b cipher.Block, src []byte) []byte {
	out := make([]byte, len(src))
	for i := 0; i+b.BlockSize() <= len(src); i += b.BlockSize() {
		b.Encrypt(out[i:], src[i:])
	}
	return out
}

// SealSession is the v2 format.
func SealSession(key, nonce, plaintext []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, nil), nil
}
