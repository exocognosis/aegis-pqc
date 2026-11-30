package tokenservice

// TokenService: MIGRATED by Aegis-PQC to hybrid Ed25519 + ML-DSA-65.
// Public API unchanged (NewFromSeed / Sign / Verify / PublicKeyBytes).
type TokenService struct {
	signer *HybridSigner
}

func NewFromSeed(seed [32]byte) *TokenService {
	return &TokenService{signer: NewHybridFromSeeds(seed, seed)}
}

func (s *TokenService) PublicKeyBytes() []byte { return s.signer.EdPublicKeyBytes() }

func (s *TokenService) Sign(payload []byte) []byte { return s.signer.Sign(payload) }

func (s *TokenService) Verify(payload, signature []byte) bool {
	return s.signer.Verify(payload, signature)
}
