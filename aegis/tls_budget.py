"""TLS 1.3 first-flight byte budget for post-quantum certificate chains.

A TLS 1.3 server answers the ClientHello with one flight: ServerHello (with its key share), EncryptedExtensions,
Certificate, CertificateVerify and Finished. A new TCP connection may send about 10 segments before it waits for an
ACK (RFC 6928 initial window): about 14,600 bytes at an MSS of 1,460. A larger flight costs one more round trip on
every new connection. With post-quantum signatures this becomes the binding constraint: an ML-DSA-65 leaf plus
intermediate is about 11 KB before any key share or handshake signature.

The estimate adds sizes fixed by the standards (public keys and signatures from FIPS 204/205, ciphertexts from
FIPS 203) to DER and TLS framing overhead calibrated against measured OpenSSL 3.5 + oqs-provider handshakes
(https://github.com/aMorteza/pqc-tls-bench, minimal leaf + intermediate certificates, no SCTs): the model matches
those measurements to within 8 bytes. Real WebPKI certificates carry more extensions (AIA, CRL distribution points,
policies, longer names), so the result is a lower bound. Bytes below the window are not free either: Cloudflare's
2021 measurements show handshake slowdowns well before the window fills, and failures with chains above ~10 kB.
"""
from __future__ import annotations

import base64
import re

# Public key and signature sizes in bytes. ML-DSA: FIPS 204 Table 2. SLH-DSA: FIPS 205 Table 2.
# Classical: typical DER sizes (ECDSA signatures vary by a couple of bytes).
SIGNATURES = {
    "ECDSA-P256": {"public_key": 65, "signature": 72, "standard": "FIPS 186-5"},
    "ECDSA-P384": {"public_key": 97, "signature": 104, "standard": "FIPS 186-5"},
    "Ed25519": {"public_key": 32, "signature": 64, "standard": "FIPS 186-5"},
    "RSA-2048": {"public_key": 270, "signature": 256, "standard": "FIPS 186-5"},
    "ML-DSA-44": {"public_key": 1312, "signature": 2420, "standard": "FIPS 204"},
    "ML-DSA-65": {"public_key": 1952, "signature": 3309, "standard": "FIPS 204"},
    "ML-DSA-87": {"public_key": 2592, "signature": 4627, "standard": "FIPS 204"},
    "SLH-DSA-SHA2-128s": {"public_key": 32, "signature": 7856, "standard": "FIPS 205"},
    "SLH-DSA-SHA2-128f": {"public_key": 32, "signature": 17088, "standard": "FIPS 205"},
}

# Bytes of the server's key_share on the wire, TLS group name -> bytes. X25519 and X25519MLKEM768 are measured;
# the others add the same 14 bytes of framing to their FIPS 203 ciphertext and classical share.
KEY_SHARES = {
    "X25519": 32,
    "X25519MLKEM768": 1134,       # ML-KEM-768 ciphertext 1,088 + X25519 32 + framing
    "SecP256r1MLKEM768": 1167,    # ML-KEM-768 ciphertext 1,088 + P-256 point 65 + framing
    "MLKEM768": 1102,
    "MLKEM1024": 1582,
    "SecP384r1MLKEM1024": 1679,
}

CERT_OVERHEAD = 330        # DER of a minimal leaf certificate apart from its public key and issuer signature (measured)
CA_CERT_OVERHEAD = 302     # the same for a CA certificate: no SAN or extended key usage (measured)
TLS_OVERHEAD = 273         # ServerHello, EncryptedExtensions, Finished, message and record headers (measured)
SCT_BYTES = 49             # one embedded SCT apart from its log signature: version, log ID, timestamp, lengths
SCT_LIST_BYTES = 16        # the SCT list extension wrapper, once per certificate that embeds SCTs
MSS = 1460
INITCWND = 10              # segments, RFC 6928
# Headroom a chain needs before it is suggested as a fix or reported as a comfortable fit: real WebPKI certificates
# carry more extensions than the minimal ones the model is calibrated on (AIA, CRL distribution points, policies).
SAFETY_MARGIN = 1024

# Recommended chain for TLS server certificates when Aegis plans an X.509 migration: the end-entity and issuing CA
# from FIPS 204, the offline root from FIPS 205 (see aegis/rules.py, X509 replacement).
RECOMMENDED_CHAIN = ("ML-DSA-65", "ML-DSA-65", "SLH-DSA-SHA2-128f")
RECOMMENDED_KEX = "X25519MLKEM768"

# Chains tried, in order, when the estimate does not fit: each step gives up as little strength as possible.
_FALLBACKS = (
    ("ML-DSA-65", "ML-DSA-65", "ML-DSA-65"),
    ("ML-DSA-44", "ML-DSA-65", "ML-DSA-65"),
    ("ML-DSA-44", "ML-DSA-44", "ML-DSA-65"),
    ("ML-DSA-44", "ML-DSA-44", "ML-DSA-44"),
)


def _sig(name: str) -> dict:
    if name not in SIGNATURES:
        raise ValueError(f"unknown signature algorithm {name!r}; known: {', '.join(SIGNATURES)}")
    return SIGNATURES[name]


def extra_round_trips(flight_bytes: int, mss: int = MSS, initcwnd: int = INITCWND) -> int:
    """Slow-start rounds beyond the first needed to send `flight_bytes`: the window doubles each round."""
    if mss <= 0 or initcwnd <= 0:
        raise ValueError("mss and initcwnd must be positive")
    segments = -(-flight_bytes // mss)
    sent, window, rounds = 0, initcwnd, 0
    while sent < segments:
        sent += window
        window *= 2
        rounds += 1
    return max(0, rounds - 1)


def certificate_bytes(subject: str, issuer: str, scts: int = 0, sct_signature: str = "ECDSA-P256",
                      ca: bool = False) -> int:
    """Estimated DER size of a certificate holding a `subject` key, signed by an `issuer` key."""
    size = (CA_CERT_OVERHEAD if ca else CERT_OVERHEAD) + _sig(subject)["public_key"] + _sig(issuer)["signature"]
    if scts:
        size += SCT_LIST_BYTES + scts * (SCT_BYTES + _sig(sct_signature)["signature"])
    return size


def first_flight(leaf: str, intermediate: str | None, root: str | None, kex: str = RECOMMENDED_KEX, scts: int = 2,
                 sct_signature: str = "ECDSA-P256", mss: int = MSS, initcwnd: int = INITCWND,
                 chain_bytes: list[int] | None = None) -> dict:
    """Estimate the server's first flight for a leaf (+ intermediate) chain; the root is never sent.

    `scts` embedded SCTs are counted in the leaf (today's CT logs sign with ECDSA). Pass `chain_bytes` (DER sizes
    of the certificates the server sends, e.g. from `pem_certificates`) to use a real chain instead of the model;
    SCTs embedded in those certificates are then already counted."""
    if scts < 0:
        raise ValueError("scts must be zero or more")
    if kex not in KEY_SHARES:
        raise ValueError(f"unknown key exchange {kex!r}; known: {', '.join(KEY_SHARES)}")
    source = "file" if chain_bytes is not None else "model"
    if chain_bytes is None:
        if intermediate:
            chain_bytes = [certificate_bytes(leaf, intermediate, scts, sct_signature),
                           certificate_bytes(intermediate, root, ca=True)]
        else:
            chain_bytes = [certificate_bytes(leaf, root, scts, sct_signature)]
    chain = sum(chain_bytes)
    cv = _sig(leaf)["signature"]
    total = TLS_OVERHEAD + KEY_SHARES[kex] + chain + cv
    window = mss * initcwnd
    extra = extra_round_trips(total, mss, initcwnd)
    return {"source": source, "leaf": leaf, "intermediate": intermediate, "root": root, "key_exchange": kex,
            "certificates_sent_bytes": list(chain_bytes), "chain_bytes": chain, "certificate_verify_bytes": cv,
            "key_share_bytes": KEY_SHARES[kex], "tls_overhead_bytes": TLS_OVERHEAD, "first_flight_bytes": total,
            "initial_window_bytes": window, "headroom_bytes": window - total, "extra_round_trips": extra,
            "fits": extra == 0, "tight": extra == 0 and window - total < SAFETY_MARGIN}


def describe(est: dict) -> str:
    if est.get("source") == "file":
        chain = f"chain from file ({len(est['certificates_sent_bytes'])} certificates, {est['leaf']} leaf key)"
    else:
        chain = " / ".join(a for a in (est["leaf"], est["intermediate"], est["root"]) if a)
    head = (f"{chain} with {est['key_exchange']}: estimated first flight {est['first_flight_bytes']:,} B "
            f"(chain {est['chain_bytes']:,} B, CertificateVerify {est['certificate_verify_bytes']:,} B, "
            f"key share {est['key_share_bytes']:,} B)")
    if est["tight"]:
        return (f"{head}; fits the {est['initial_window_bytes']:,} B initial window by only {est['headroom_bytes']:,} B: "
                f"real certificates with more extensions may not.")
    if est["fits"]:
        return f"{head}; fits the {est['initial_window_bytes']:,} B initial window ({est['headroom_bytes']:,} B headroom)."
    n = est["extra_round_trips"]
    return (f"{head}; over the {est['initial_window_bytes']:,} B initial window by {-est['headroom_bytes']:,} B: "
            f"+{n} round trip{'s' if n > 1 else ''} on every new connection (+{n * 50} ms at 50 ms RTT, "
            f"+{n * 600} ms at 600 ms RTT).")


def advise(leaf: str = RECOMMENDED_CHAIN[0], intermediate: str | None = RECOMMENDED_CHAIN[1],
           root: str = RECOMMENDED_CHAIN[2], kex: str = RECOMMENDED_KEX, **kw) -> dict:
    """Estimate a chain and, if it does not fit comfortably, name the first chain in `_FALLBACKS` that fits with
    at least SAFETY_MARGIN bytes of headroom."""
    est = first_flight(leaf, intermediate, root, kex, **kw)
    out = {"estimate": est, "summary": describe(est), "fits_alternative": None}
    if not est["fits"] or est["tight"]:
        for alt in _FALLBACKS:
            if alt == (leaf, intermediate, root):
                continue
            a = first_flight(*alt, kex, **kw)
            if a["fits"] and not a["tight"]:
                out["fits_alternative"] = {"estimate": a, "summary": describe(a)}
                break
    return out


def plan_advisory() -> dict:
    """Advisory attached to X.509 and TLS plan steps (aegis/planner.py)."""
    adv = advise()
    note = ("For TLS servers moving to post-quantum certificates: " + adv["summary"])
    if adv["fits_alternative"]:
        note += " Smallest change that fits: " + adv["fits_alternative"]["summary"]
    else:
        note += (" No FIPS 204 chain of this depth fits; consider fewer certificates on the wire "
                 "(intermediate suppression, Merkle Tree Certificates) or accept the extra round trip.")
    note += " Estimate is a lower bound for real WebPKI certificates; run `aegis tls-budget` for your chain."
    return {"note": note, "recommended": adv["estimate"],
            "alternative": adv["fits_alternative"]["estimate"] if adv["fits_alternative"] else None}


# ---------------------------------------------------------------- real chains
_PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)
_OID_TO_SIG = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87", "1.3.101.112": "Ed25519",
}


def pem_certificates(pem: bytes) -> list[bytes]:
    """DER bytes of each certificate in a PEM file, in file order (the order a server sends them)."""
    return [base64.b64decode(b"".join(m.group(1).split())) for m in _PEM_CERT.finditer(pem)]


def leaf_algorithm(der: bytes) -> str | None:
    """Signature algorithm of a certificate's public key, if it can be named; None otherwise."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        cert = x509.load_der_x509_certificate(der)
        oid = cert.public_key_algorithm_oid.dotted_string
        if oid in _OID_TO_SIG:
            return _OID_TO_SIG[oid]
        key = cert.public_key()
        if isinstance(key, ec.EllipticCurvePublicKey):
            return {"secp256r1": "ECDSA-P256", "secp384r1": "ECDSA-P384"}.get(key.curve.name)
        if isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048:
            return "RSA-2048"
    except Exception:  # unknown key type or unparsable certificate: the caller asks for --leaf
        return None
    return None


def cli_main(argv: list[str]) -> int:
    """aegis tls-budget [--chain FILE] [--leaf ALG] [--intermediate ALG|none] [--root ALG] [--kex GROUP]
    [--scts N] [--sct-signature ALG] [--mss N] [--initcwnd N] [--json]"""
    import json
    opt = lambda k, d=None: argv[argv.index(k) + 1] if k in argv and argv.index(k) + 1 < len(argv) else d
    if "-h" in argv or "--help" in argv:
        print(cli_main.__doc__)
        print("Signature algorithms: " + ", ".join(SIGNATURES))
        print("Key exchanges: " + ", ".join(KEY_SHARES))
        return 0
    try:
        kw = {"scts": int(opt("--scts", 2)), "sct_signature": opt("--sct-signature", "ECDSA-P256"),
              "mss": int(opt("--mss", MSS)), "initcwnd": int(opt("--initcwnd", INITCWND))}
        leaf, root = opt("--leaf"), opt("--root", RECOMMENDED_CHAIN[2])
        inter = opt("--intermediate", RECOMMENDED_CHAIN[1])
        inter = None if inter.lower() == "none" else inter
        kex = opt("--kex", RECOMMENDED_KEX)
        if opt("--chain"):
            with open(opt("--chain"), "rb") as fh:
                ders = pem_certificates(fh.read())
            if not ders:
                print("tls-budget: no certificates found in " + opt("--chain"))
                return 2
            leaf = leaf or leaf_algorithm(ders[0])
            if not leaf:
                print("tls-budget: cannot name the leaf key algorithm; pass --leaf (one of: "
                      + ", ".join(SIGNATURES) + ")")
                return 2
            est = first_flight(leaf, None, None, kex, chain_bytes=[len(d) for d in ders], **kw)
            res = {"estimate": est, "summary": describe(est), "fits_alternative": None}
        else:
            res = advise(leaf or RECOMMENDED_CHAIN[0], inter, root, kex, **kw)
    except (ValueError, OSError) as e:
        print(f"tls-budget: {e}")
        return 2
    if "--json" in argv:
        print(json.dumps(res, indent=2))
    else:
        print(res["summary"])
        if res["fits_alternative"]:
            print("Smallest change that fits: " + res["fits_alternative"]["summary"])
    return 0 if res["estimate"]["fits"] else 1
