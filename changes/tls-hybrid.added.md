- `aegis tls-hybrid` moves a Rust crate's outgoing TLS to a preferred X25519MLKEM768 key exchange with a fixed template, and
  judges it by the ClientHello that goes out on the wire. It also signs an "already hybrid" result for Rust and Go. No model is
  called. See `docs/TLS-HYBRID.md`.
- `aegis sandbox build --rust` takes `--toolchain` for a project's pinned Rust version and `--native-libs` for crates that
  build C code.
