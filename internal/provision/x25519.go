package provision

import (
	"crypto/ecdh"
	"errors"
)

func x25519Public(priv []byte) ([]byte, error) {
	if len(priv) != 32 {
		return nil, errors.New("provision: x25519 private key must be 32 bytes")
	}
	key, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return key.PublicKey().Bytes(), nil
}
