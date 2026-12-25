# Hybrid TLS for Rust clients: `aegis tls-hybrid`

Moves one crate's outgoing TLS to a preferred X25519MLKEM768 key exchange, or shows that it already is hybrid. The patch
is a fixed template and the test is Aegis's own. No model is called.

```bash
aegis sandbox build --rust --native-libs --toolchain 1.90.0   # the version in the repository's rust-toolchain file
aegis tls-hybrid <repo> --project rust/main --package my-crate --driver drive.rs --out out
```

## What it handles

| Pattern | Before | Change |
|---|---|---|
| `RS-TLS-PREFER-001` | rustls 0.23 with aws-lc-rs: the hybrid group is listed last and only an X25519 key is sent | adds the rustls feature `prefer-post-quantum`: one manifest line |
| `RS-TLS-WEBSOCKET-001` | `tokio_tungstenite::connect_async` over native-tls, or over rustls with the system roots | sends those calls to a small helper with the same signature that lists the hybrid group first |

Any other shape is a `HOLD` with the reason. The full list is in `aegis/scope/rust-tls-v1.json`.

The package needs a library target: the test is an integration test, and it cannot call into a program. A crate that builds its
own TLS connector, or that chooses its provider in another way, is a `HOLD` too. When `tokio-tungstenite`
is optional and the crate builds without it, the patched crate must still do so.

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
host if `Cargo.lock` pins them to a full commit over https. The sources are listed in the signed bundle. `aegis remediate`
does not have this option.
