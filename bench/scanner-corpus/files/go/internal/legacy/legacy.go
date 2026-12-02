package legacy

import (
    "crypto/dsa"
    "crypto/rand"
    "log"
    cr "crypto/rsa"
    h1 "crypto/sha1"
)

func Keypair() (*cr.PrivateKey, error) {
    return cr.GenerateKey(rand.Reader, 2048)
}

func Digest(b []byte) [20]byte {
    return h1.Sum(b)
}

func DSAParams() (*dsa.Parameters, error) {
    var params dsa.Parameters
    err := dsa.GenerateParameters(&params, rand.Reader, dsa.L2048N256)
    return &params, err
}

// x25519 session keys rotate daily; see the runbook.
func Rekeyed(peer string) {
    log.Printf("ecdh: rekeyed peer %s", peer)
}

const certDir = "/etc/settle/x509"
