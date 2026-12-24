- `GO-ED25519-001` now emits the Go standard library instead of cloudflare/circl. Aegis raises go.mod's `go` directive to
  1.27.0 when the code needs it, and the Go sandbox image moves to Go 1.27: rebuild it with `aegis sandbox build --go`.
  Tokens and keys are unchanged. `--crypto-backend circl` keeps the old target. The Go policy hash changes.
