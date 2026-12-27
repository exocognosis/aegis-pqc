- `aegis remediate` and `aegis preflight` now include Rust TLS: each crate with a supported TLS client goes through the
  `tls-hybrid` engine, and the results are signed into the same run record. New options: `--tls-driver`,
  `--tls-features`, `--allow-git-host`, `--no-tls`.
- `aegis tls-hybrid --features` for clients behind optional cargo features; an optional websocket client stays optional.
- `--allow-git-host` now also covers work items: Rust projects with git dependencies can be tested when Cargo.lock pins
  each one to a full commit. Off by default; the HOLD names the option and the host.
- `--test-exclude CRATE` leaves out of a Rust workspace's tests a crate that cannot build offline. Refused for a crate that
  a work item or its patch changes; the signed test command shows it.
- `--test-skip TEST` leaves out one Go or Rust test the sandbox cannot run (network, raw sockets, Docker, a TPM). Refused
  for a test in a work item's own package. The signed test command shows it, and the run record names a skipped test in
  any other crate the patch changes.
- `--tls-test-skip CRATE=TEST` does the same for the TLS step: a crate's own tests that need, say, a TPM. The signed record
  names them. The TLS connection test itself cannot be left out.
- `--sandbox-tmp`, `--sandbox-memory` and `--sandbox-timeout` for large builds. The defaults are unchanged.
