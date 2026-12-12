- Pilot scope v6 (`aegis/scope/pilot-v6.json`, scope hash `be3780db85f83eb487a6411a1d66a0ca62c3f645f2fe6ccc86d6cb1ef9c2b0d3`)
  is the default. It adds Python RSA (`PY-RSA-SIG-001`) and ECDSA (`PY-ECDSA-001`) signatures with a staged rollout
  (`RSA -> HYBRID-RSA-MLDSA65`, `ECDSA -> HYBRID-ECDSA-MLDSA65`). RSA encryption, ECDH, standard formats (JWT, X.509,
  TLS, SSH, PGP, CMS), prehashed signing and secp256k1 stay out of scope and HOLD. `pilot-v1` to `pilot-v5` stay
  loadable with `--scope`, unchanged (v5 hash `196b516d8c2414db1437502ec33136cc8252bf7f82d3006aa410b2a76e69678e`).
