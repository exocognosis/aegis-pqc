- `aegis remediate` migrates Rust key exchange on secp256k1 (the `secp256k1` crate's ECDH) to a hybrid with ML-KEM-768
  (`ECDH-SECP256K1 -> HYBRID-SECP256K1-MLKEM768 (Rust)`). The patch may cross the crates of one Cargo workspace. It must
  keep every unit test assertion (a call or struct inside one may only gain an ML-KEM value), cover the ML-KEM values
  wherever the ephemeral EC keys are hashed or signed, and pass the real values there. An
  exchange whose other side is outside the repository HOLDs as `external_peer`. Reports call these findings
  "ECDH (key exchange)" instead of "ECDSA/ECDH".
- Pilot scope v7 (`aegis/scope/pilot-v7.json`, scope hash `4d0a4b7bf9f50c375143d525acaed47e3659bf2a8c2002916a26ae2618c370a5`)
  is the default: v6 plus that policy. `pilot-v1` to `pilot-v6` stay loadable with `--scope`, unchanged.
