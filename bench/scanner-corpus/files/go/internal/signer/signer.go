package signer

import "example.com/settle/internal/keys"

func Publish(msg []byte) ([]byte, error) {
    k, err := keys.NewRSA()
    if err != nil {
        return nil, err
    }
    return keys.SignRSA(k, msg)
}

func DeviceIdentity() error {
    _, _, err := keys.NewEd25519()
    return err
}
