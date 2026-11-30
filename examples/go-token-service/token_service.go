package tokenservice

import "crypto/ed25519"

// TokenService is a classical Ed25519 only token signer.
// The GO-ED25519-001 refactor target.
type TokenService struct {
	sk ed25519.PrivateKey
	pk ed25519.PublicKey
}

func NewFromSeed(seed [32]byte) *TokenService {
	sk := ed25519.NewKeyFromSeed(seed[:])
	return &TokenService{sk: sk, pk: sk.Public().(ed25519.PublicKey)}
}

func (s *TokenService) PublicKeyBytes() []byte { return s.pk }

func (s *TokenService) Sign(payload []byte) []byte { return ed25519.Sign(s.sk, payload) }

func (s *TokenService) Verify(payload, signature []byte) bool {
	return ed25519.Verify(s.pk, payload, signature)
}
