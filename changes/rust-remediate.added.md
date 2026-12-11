- Rust remediation runs fully sandboxed. `aegis remediate` now vendors a Cargo workspace's crates in the networked
  resolve phase (`cargo vendor` through the allowlisting proxy; only Cargo.toml files, the root Cargo.lock and empty
  target stubs are staged, nothing is built) and runs `cargo test --offline` in the `--network none` sandbox with the
  vendor directory mounted read-only in place of crates.io. Crates the dependency phase adds, and any patched
  lockfile, get their own vendor set. The vendor hash is bound into the signed bundle as the resolved dependency hash.
  Git and alternate-registry dependencies HOLD with a reason.
- New Rust sandbox image (`docker/sandbox-rust.Dockerfile`, `aegis sandbox build --rust`, tag
  `aegis-sandbox-rust:local`), picked automatically for a Cargo repository when no `--image` or
  `AEGIS_SANDBOX_IMAGE` is set.
- `aegis qualify` vendors the shipped tree's crates for the hidden Rust acceptance tests under Docker.
