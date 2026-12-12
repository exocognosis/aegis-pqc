- `aegis remediate --crypto-provider pqcrypto|openssl` picks the library behind ML-DSA and ML-KEM in
  Python output. `openssl` emits code that calls pyca/cryptography (>= 46) on the deployment's OpenSSL,
  so the PQC operations run inside a FIPS 140-3 validated provider where the OpenSSL build loads one.
  Aegis does not check or claim validation, and cryptography's own wheels ship without a FIPS module.
  Templates keep their call shape through a small adapter class. Secret keys become the FIPS 204 / 203
  seeds, so keys do not move between providers. `openssl` with an L1 key exchange is refused, because
  cryptography has no ML-KEM-512. Go and Rust output is unaffected. The default (`pqcrypto`) output and
  every L3 hash are unchanged.
