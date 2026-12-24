- `--crypto-backend` on `aegis migrate*` and `aegis remediate` picks the library the emitted code calls, with FIPS-capable
  native targets: Go standard library `crypto/mldsa` (Go 1.27+), pyca/cryptography >= 48 (`pyca`) and `aws-lc-rs` (with a
  `fips` cargo feature). `--crypto-provider openssl` still works and means `pyca`, now with 48.0.0 as the minimum.
- New pattern `GO-X25519-001`: Go X25519 to X25519 + ML-KEM-768 with `crypto/mlkem` (`aegis migrate-go` on
  `examples/go-key-exchange`). `remediate` plans it under its own policy, outside the bundled pilot scope.
