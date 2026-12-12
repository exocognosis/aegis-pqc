- `aegis remediate --security-level L1|L3|L5` picks the NIST security level of the migration output:
  L1 = ML-DSA-44 / ML-KEM-512 (constrained targets), L3 = ML-DSA-65 / ML-KEM-768 (default, unchanged
  output), L5 = ML-DSA-87 / ML-KEM-1024 (NIST category 5, the sizes CNSA 2.0 names; a hybrid with
  Ed25519 or X25519 is not itself CNSA 2.0 compliant). The level renders the Python, Rust and Go
  templates, the key-exchange template, and each policy's task and example, so model prompts follow it
  too. Policy ids are unchanged. Off L3 the signed policy definition carries `security_level`, so the
  policy hash differs. At L3 every hash, template and fixture is byte-identical. Aegis's own signing
  (attestations, DSSE, re-anchors, fleet keys) does not change with the level.
