# Hybrid TLS for Rust clients: `aegis tls-hybrid`

Moves one crate's outgoing TLS to a preferred X25519MLKEM768 key exchange, or shows that it already is hybrid. The patch
is a fixed template and the test is Aegis's own. No model is called.

```bash
aegis sandbox build --rust --native-libs --toolchain 1.90.0   # the version in the repository's rust-toolchain file
aegis tls-hybrid <repo> --project rust/main --package my-crate --driver drive.rs --out out
```

## As a step of `aegis remediate`

`aegis remediate` and `aegis preflight` find these crates themselves; `aegis tls-hybrid` is the same engine for one crate.

```bash
aegis preflight <repo> --out pre      # lists each crate: READY, or what it still needs
aegis remediate <repo> --out out --tls-driver my-crate=drive.rs --tls-features my-crate=ws
```

- The step runs after the work items, and also when no work item is ready. It calls no model.
- Each result is a row under `tls` in the signed `remediation-run.json`. The row cites, by hash, the crate's own signed record
  in `out/tls/<crate>/`, next to its `change.patch` and `attestation.json`. The patches are not applied to `out/tree`, and
  each one is made against the original repository: two that change the same `Cargo.lock` may need a merge.
- Workspace members that inherit one `rustls` line are run once. The row names the others under `also_covers`: they get the
  same change, but only the named crate's ClientHello was measured.
- The exit code is 0 only when every work item is a `SHIP` and every TLS row is a `SHIP` or `ALREADY-HYBRID`.
- `--no-tls` leaves the step out. So does `--only`, which reruns single work items, and `--sandbox none` makes it a `HOLD`.
- TLS HOLDs are in the run record, not in `escalations.jsonl`. `aegis mcp` and `aegis fleet` do not run this step.
- Under `--policy cnsa-2.0` it is a `HOLD`: X25519MLKEM768 uses ML-KEM-768.

## What it handles

| Pattern | Before | Change |
|---|---|---|
| `RS-TLS-PREFER-001` | rustls 0.23 with aws-lc-rs: the hybrid group is listed last and only an X25519 key is sent | adds the rustls feature `prefer-post-quantum`: one manifest line |
| `RS-TLS-WEBSOCKET-001` | `tokio_tungstenite::connect_async` over native-tls, or over rustls with the system roots | sends those calls to a small helper with the same signature that lists the hybrid group first |

Any other shape is a `HOLD` with the reason. The full list is in `aegis/scope/rust-tls-v1.json`.

The package needs a library target: the test is an integration test, and it cannot call into a program. A crate that builds its
own TLS connector, or that chooses its provider in another way, is a `HOLD` too. When `tokio-tungstenite`
is optional and the crate builds without it, the patched crate must still do so: the new dependencies are optional too,
and the features that turn on `tokio-tungstenite` turn them on.

A client behind a cargo feature that is off by default needs `--features NAME` (`--tls-features CRATE=NAME` in
`remediate`). The features are on in every build and test, they are in the signed bundle under
`mutation_gate.handshake.cargo_features`, and the added test is compiled only when they are on.

A crate whose own tests need hardware or a network the sandbox does not have needs `--tls-test-skip CRATE=TEST` in
`aegis remediate`, with the exact names `cargo test` prints, module path
included (`evidence::boots_with_tpm`, not `boots_with_tpm`). The signed record names them: run them where they can run before you merge.

## The driver

The test needs the crate to open a connection. When the crate takes its provider from `aws_lc_rs::default_provider()`,
Aegis has a driver of its own. That driver opens a rustls client with the same default provider: it shows what the crate's
rustls build offers, not a connection made by the crate's code, and the record says `aegis: rustls default provider`. To test
the crate's own client, or when there is no default provider, write a driver that uses only the public API:

```rust
fn drive(port: u16) {
    let url = format!("wss://localhost:{port}");
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    assert!(runtime.block_on(my_crate::Client::connect(&url)).is_err()); // the listener hangs up after the hello
}
```

The driver is not trusted. If it does not reach the changed code, the original and the patch look the same on the wire
or a mutant survives, and the item is a `HOLD`.

## What a SHIP means

1. The crate's own tests pass before and after the patch, offline, with its pinned toolchain.
2. The original code sends a ClientHello without a preferred hybrid key share. A test that merely fails to build, or never
   connects, does not count.
3. The patched code sends exactly two key shares, X25519MLKEM768 and then X25519, and still offers P-256 and P-384.
4. Every mutant (group order, each group removed, helper unused, each call site reverted) changes the ClientHello.
5. The key shares of every run are in the signed bundle, under `mutation_gate.handshake`.

It does **not** mean that a deployed server negotiates the hybrid group, and it says nothing about certificates: those
signatures stay classical. With the websocket pattern, a baseline on native-tls reflects the OpenSSL in the sandbox image;
OpenSSL 3.5 and later can be hybrid already.

The websocket pattern turns on rustls's `aws_lc_rs` backend. A program that also turns on `ring` then has two, and rustls
panics in code that uses the plain `ClientConfig::builder()` unless the program calls `CryptoProvider::install_default()`.
The helper passes its own provider, so it is not affected. The run builds one package and does not see this: check the
programs that use the crate, and workspace-wide builds, which combine features.

## Already hybrid

If the original ClientHello is hybrid, the verdict is `ALREADY-HYBRID`: signed evidence in the run record, never a `SHIP`.
Go works the same way for one package, with a test you write:

```bash
aegis tls-hybrid <repo> --project node --go-package ./pkg/p2p --driver hybrid_kx_test.go --out out
```

The test must pass, and must fail when the same code runs with `GODEBUG=tlsmlkem=0`.

## Git dependencies

By default a lockfile source other than crates.io is refused. `--allow-git-host github.com` accepts git dependencies from that
host if `Cargo.lock` pins them to a full commit over https. The sources are listed in the signed bundle. In
`aegis remediate` the option covers the work items too.
