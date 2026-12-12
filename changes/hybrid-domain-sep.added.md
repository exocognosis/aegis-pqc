- Mutation gate operators: `weaken-combiner` (`verify_a and verify_b` → `or`; Python, Go,
  Rust) and `const-rng` (`os.urandom(n)` / `secrets.token_bytes(n)` / `random.randbytes(n)` /
  `get_random_bytes(n)` → `bytes(n)`; Python only). A `const-rng` mutant is killed only by a
  test that two fresh nonces, seeds or keys differ; mark a justified one equivalent by fingerprint.
