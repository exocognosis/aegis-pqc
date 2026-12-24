package keyexchange

import (
	"crypto/ecdh"
	"crypto/rand"
)

// KeyExchange is a classical X25519 only key agreement.
// The GO-X25519-001 refactor target.
type KeyExchange struct {
	sk *ecdh.PrivateKey
}

func New() (*KeyExchange, error) {
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyExchange{sk: sk}, nil
}

func NewFromPrivateKey(sk *ecdh.PrivateKey) *KeyExchange { return &KeyExchange{sk: sk} }

func (k *KeyExchange) PublicKeyBytes() []byte { return k.sk.PublicKey().Bytes() }

func (k *KeyExchange) Exchange(peerPublicKey []byte) ([]byte, error) {
	peer, err := ecdh.X25519().NewPublicKey(peerPublicKey)
	if err != nil {
		return nil, err
	}
	return k.sk.ECDH(peer)
}
