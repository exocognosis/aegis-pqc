- Pilot scope v6 (`aegis/scope/pilot-v6.json`, scope hash `5a5888ca54cd950cdc58c542d26b4870318f950e3759f55562330e09c422873b`)
  is the default. It adds Python RSA (`PY-RSA-SIG-001`) and ECDSA (`PY-ECDSA-001`) signatures with a staged rollout
  (`RSA -> HYBRID-RSA-MLDSA65`, `ECDSA -> HYBRID-ECDSA-MLDSA65`). RSA encryption, ECDH, standard formats (JWT, X.509,
  TLS, SSH, PGP, CMS), prehashed signing and secp256k1 stay out of scope and HOLD. `pilot-v1` to `pilot-v5` stay
  loadable with `--scope`, unchanged (v5 hash `196b516d8c2414db1437502ec33136cc8252bf7f82d3006aa410b2a76e69678e`).
