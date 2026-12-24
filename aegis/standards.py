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
# `--policy cnsa-2.0` (aegis/policy_profile.py): the category 5 parameter sets. SLH-DSA is FIPS 205, not CNSA 2.0.
STANDARDS_CNSA2 = {
 "FIPS 203": {**STANDARDS["FIPS 203"],"algorithm":"ML-KEM-1024","parameter_set":"ML-KEM-1024",
   "public_key_bytes":1568,"ciphertext_bytes":1568,"use":"Hybrid key establishment (X25519 + ML-KEM-1024), the HNDL fix."},
 "FIPS 204": {**STANDARDS["FIPS 204"],"algorithm":"ML-DSA-87","parameter_set":"ML-DSA-87",
   "public_key_bytes":2592,"signature_bytes":4627},
 "FIPS 205": {**STANDARDS["FIPS 205"],"algorithm":"SLH-DSA-SHA2-256f","parameter_set":"SLH-DSA-SHA2-256f",
   "public_key_bytes":64,"signature_bytes":49856},
}
def registry(profile="nist-default"):
    return STANDARDS_CNSA2 if profile=="cnsa-2.0" else STANDARDS
def select(surface, horizon="standard", profile="nist-default"):
    """surface: 'key-agreement' or 'signature'. horizon: 'standard' or 'long-lived'."""
    STANDARDS=registry(profile)
    if surface=="key-agreement": return STANDARDS["FIPS 203"]
    if surface=="signature" and horizon=="long-lived": return STANDARDS["FIPS 205"]
    return STANDARDS["FIPS 204"]
def coverage_line():
    return "Standards coverage: FIPS 203 ML-KEM (key establishment) | FIPS 204 ML-DSA (signatures) | FIPS 205 SLH-DSA (hash-based long-lived signatures)"
