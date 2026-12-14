package ephemeral

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
)

// newKeypair generates a WireGuard-compatible X25519 key pair. It returns the
// public key in hex and the raw private key bytes (for later wiping).
func newKeypair() (pubHex string, priv []byte, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	priv = key.Bytes()
	pub := key.PublicKey().Bytes()
	return hex.EncodeToString(pub), priv, nil
}

// wipe zeroes sensitive memory.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
