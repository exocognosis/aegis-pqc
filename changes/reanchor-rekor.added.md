- `aegis reanchor <file> --rekor https://REKOR` (opt-in, no default log) adds a Sigstore Rekor
  `hashedrekord` entry for the exact anchor payload as the unsigned `rekor` field. Only the payload's
  SHA-256 and a witness public key are published; the witness is an ECDSA P-256 key created on first use,
  because Rekor cannot verify ML-DSA or SLH-DSA. `aegis reanchor verify ... --rekor-key LOG.pem
  [--require-rekor]` (or `AEGIS_REKOR_KEYS`) checks offline that the entry binds the payload, that the
  witness signature verifies, that the RFC 6962 inclusion proof leads to the logged root, and that the
  signed entry timestamp verifies under the pinned log key. It does not check checkpoints against
  witnesses or consistency with later trees.
