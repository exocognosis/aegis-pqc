package tokenservice

import (
	"crypto/ed25519"
	"testing"
)

func corpus() [][]byte {
	full := make([]byte, 256)
	for i := range full {
		full[i] = byte(i)
	}
	return [][]byte{{}, []byte("hello"), []byte(`{"sub":"alice","amt":42}`), full}
}

func TestEquivalenceValidAndTamper(t *testing.T) {
	h := NewFromSeed([32]byte{9})
	for _, m := range corpus() {
		sig := h.Sign(m)
		if !h.Verify(m, sig) {
			t.Fatal("valid hybrid signature rejected")
		}
		bad := append([]byte{}, sig...)
		bad[len(bad)-1] ^= 1
		if h.Verify(m, bad) {
			t.Fatal("tampered signature accepted")
		}
		if h.Verify([]byte("other"), sig) {
			t.Fatal("signature verified for wrong payload")
		}
	}
}

func TestPQCPresenceClassicalSigRejected(t *testing.T) {
	classical := ed25519.NewKeyFromSeed([]byte{9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	h := NewFromSeed([32]byte{9})
	for _, m := range corpus() {
		if h.Verify(m, ed25519.Sign(classical, m)) {
			t.Fatal("classical-only signature accepted: PQC half missing")
		}
	}
}

func TestAPICompat(t *testing.T) {
	h := NewFromSeed([32]byte{1})
	if len(h.PublicKeyBytes()) != ed25519.PublicKeySize {
		t.Fatal("public key size changed")
	}
}
