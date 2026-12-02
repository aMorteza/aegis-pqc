package vault

import (
    "crypto/aes"
    "crypto/cipher"
)

// EncryptBlocks is the legacy vault format: every 16-byte block is encrypted
// independently. Kept only so old archives can still be read.
func EncryptBlocks(key, src []byte) ([]byte, error) {
    block, err := aes.NewCipher(key)
    if err != nil {
        return nil, err
    }
    dst := make([]byte, len(src))
    for i := 0; i+aes.BlockSize <= len(src); i += aes.BlockSize {
        block.Encrypt(dst[i:i+aes.BlockSize], src[i:i+aes.BlockSize])
    }
    return dst, nil
}

func Seal(key, nonce, plaintext []byte) ([]byte, error) {
    block, err := aes.NewCipher(key)
    if err != nil {
        return nil, err
    }
    gcm, err := cipher.NewGCM(block)
    if err != nil {
        return nil, err
    }
    return gcm.Seal(nil, nonce, plaintext, nil), nil
}
