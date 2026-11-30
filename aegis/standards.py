"""NIST PQC standards registry: the single source of truth for FIPS 203/204/205
coverage in Aegis-PQC. Every planner recommendation and report names its
standard from here, so the three standards can never drift apart in the code.

Selection policy:
- Key establishment            -> ML-KEM-768        (FIPS 203)
- General-purpose signatures   -> ML-DSA-65         (FIPS 204)
- Long-lived / conservative    -> SLH-DSA-SHA2-128f (FIPS 205), hash-based,
  signatures (firmware, root CA, code signing, TNFL re-anchors): security rests
  only on hash assumptions, signing is infrequent, and the 17 KB signature
  size is acceptable where ML-DSA's lattice assumption is not the only bet.
"""
STANDARDS = {
 "FIPS 203": {"algorithm":"ML-KEM-768","kind":"key-encapsulation","parameter_set":"ML-KEM-768",
   "public_key_bytes":1184,"ciphertext_bytes":1088,"shared_secret_bytes":32,
   "use":"Hybrid key establishment (X25519 + ML-KEM-768), the HNDL fix."},
 "FIPS 204": {"algorithm":"ML-DSA-65","kind":"signature","parameter_set":"ML-DSA-65",
   "public_key_bytes":1952,"signature_bytes":3309,
   "use":"General-purpose hybrid signatures and attestation bundle signing."},
 "FIPS 205": {"algorithm":"SLH-DSA-SHA2-128f","kind":"signature (hash-based, stateless)","parameter_set":"SLH-DSA-SHA2-128f",
   "public_key_bytes":32,"signature_bytes":17088,
   "use":"Conservative long-lived signatures: firmware, root/offline CA, code signing, and TNFL re-anchors of finalized history."},
}
def select(surface, horizon="standard"):
    """surface: 'key-agreement' or 'signature'. horizon: 'standard' or 'long-lived'."""
    if surface=="key-agreement": return STANDARDS["FIPS 203"]
    if surface=="signature" and horizon=="long-lived": return STANDARDS["FIPS 205"]
    return STANDARDS["FIPS 204"]
def coverage_line():
    return "Standards coverage: FIPS 203 ML-KEM (key establishment) | FIPS 204 ML-DSA (signatures) | FIPS 205 SLH-DSA (hash-based long-lived signatures)"
