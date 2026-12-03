// Package kex derives per-tunnel keys between gateway nodes.
package kex

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
)

type Tunnel struct {
	priv *ecdh.PrivateKey
}

func NewTunnel() (*Tunnel, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Tunnel{priv: k}, nil
}

func (t *Tunnel) Shared(peerRaw []byte) ([]byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(peerRaw)
	if err != nil {
		return nil, err
	}
	return t.priv.ECDH(peer)
}

// FIPSTunnel is used in the gov region where only NIST curves are allowed.
func FIPSTunnel() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

// rawX25519 is kept for the v1 wire format, which sent bare scalars.
func rawX25519(scalar []byte) ([]byte, error) {
	return curve25519.X25519(scalar, curve25519.Basepoint)
}

// PQTunnel is the replacement: ML-KEM-768 encapsulation.
func PQTunnel() (*mlkem.DecapsulationKey768, []byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return dk, dk.EncapsulationKey().Bytes(), nil
}
