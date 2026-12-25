- Rust dependency resolution now stages only the manifests the workspace uses. An excluded or unrelated project in the same
  repository no longer makes the run refuse.
- A Rust workspace that takes the same crate version from crates.io and from a git source now resolves: Aegis keeps cargo's
  own offline cache when `cargo vendor` cannot lay the crates out. A failed cargo step also says why.
