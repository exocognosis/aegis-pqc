- Python RSA and ECDSA signature policies, `RSA -> HYBRID-RSA-MLDSA65` (rule `RSA_KEYGEN`, pattern `PY-RSA-SIG-001`)
  and `ECDSA -> HYBRID-ECDSA-MLDSA65` (rule `ECDSA`, pattern `PY-ECDSA-001`), with staged-shape reference examples
  (`aegis/sig_templates.py`). Items with a `non_signature`, `external_format`, `prehashed` or `curve_secp256k1`
  finding HOLD before any model call. Staged items of these policies get their own model prompts
  (`SYSTEM_PROMPTS_STAGED_SIG`: `classical_len`, SHA-256 of DER SubjectPublicKeyInfo peer keys, original
  padding/hash/curve, randomised ECDSA signatures), also served by `aegis mcp`, and their own rollout record steps and
  risks (RSA-2048/4096 and ECDSA signature sizes). The Ed25519 staged prompts, rollout text and policy hashes are
  unchanged.
- The RSA and ECDSA reference examples now pass the rollout shape check, the ML-DSA key pair is persisted as one
  atomically created file, and the RSA `classical_len` rounds up to whole bytes.
