- Pilot scope v5 (`aegis/scope/pilot-v5.json`, scope hash `196b516d8c2414db1437502ec33136cc8252bf7f82d3006aa410b2a76e69678e`)
  is the default. It adds Go Ed25519 (`GO-ED25519-001`, crypto/ed25519 to Ed25519+ML-DSA-65 via circl, cutover) and
  Python X25519 key agreement (`PY-X25519-001`, pyca/cryptography to X25519+ML-KEM-768, cutover). `pilot-v1` to
  `pilot-v4` stay loadable with `--scope`, unchanged. The wire-contract and unscanned-site checks still recognise
  signatures only; for key agreement and Go they are recorded as not implemented.
