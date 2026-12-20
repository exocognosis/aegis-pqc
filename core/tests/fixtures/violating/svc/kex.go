package svc

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
)

func Keys() {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	_ = priv
	k, _ := rsa.GenerateKey(rand.Reader, 3072) // RSA release-signing key
	_ = k
}
