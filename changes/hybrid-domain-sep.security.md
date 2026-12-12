- **Hybrid signature wire format v2 (`AEGIS-HYBRID-2`), breaking.** Both halves of a hybrid
  Ed25519 + ML-DSA-65 signature now sign `AEGIS-HYBRID-2 || 0x00 || payload` instead of the
  bare payload. Under v1 an attacker could strip the ML-DSA half and replay the Ed25519 half
  to any classical verifier of the same key (signature-stripping downgrade). This applies to
  the Python, Rust and Go templates and to the staged-rollout helper (`HELPER_VERSION` 2).
  Classical-mode signatures are unchanged. v1 and v2 do not interoperate in either direction,
  so a fleet already in `sign-hybrid` or `hybrid-only` has no safe partial-upgrade order:
  set every service back to `accept-both` (which signs classical only), install the v2
  helper everywhere, then advance the mode again, and re-issue long-lived hybrid tokens. An
  installed v1 helper no longer matches the shipped SHA3, so the gate's intact check rejects it
  until the v2 file replaces it. ML-DSA uses a message prefix rather than a FIPS 204 context string,
  because the helper's one-argument `sign_pqc` callables cannot pass a context; the prefix
  gives the same separation and one format across all three languages.
