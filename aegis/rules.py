# Detection rules: (id, pattern, algorithm, category, severity, hndl, replacement, fips)
# TNFL (trust now, forge later) base flag by rule id: authenticity surfaces whose
# signatures an adversary can forge after a cryptographically relevant quantum
# computer exists, breaking trust in anything signed today. Key agreement and
# hashes are NOT TNFL (they are the HNDL / Grover axes instead).
TNFL_BASE = {"RSA_KEYGEN":True, "ECDSA":True, "ED25519":True, "DSA_DH":True,
             "JWT_CLASSICAL":True, "X509":True, "ECDH_X25519":False,
             "SHA1_MD5":False, "AES_WEAK_ECB":False, "TLS_CLASSICAL":False}
# Context that makes signed evidence long-lived: it must still be trusted years
# from now, past the NIST IR 8547 horizon, so a later forgery rewrites history.
TNFL_LONG_LIVED = ["cert", "checkpoint", "audit", "attest", "notar", "timestamp",
  "archive", "ledger", "evidence", "finality", "finalized", "block", "root",
  "codesign", "code_sign", "code-sign", "firmware", "release", "provenance",
  "history", "record"]
RULES = [
 ("RSA_KEYGEN", r"\bRSA\b|rsa::|RsaKeyPair|generate.*rsa|PKCS1(?!\d)|pkcs1(?!\d)", "RSA", "signature/encryption", 9, True, "ML-DSA-65 (sign) / ML-KEM-768 (enc)", "FIPS 204/203"),
 ("ECDSA", r"\becdsa\b|ECDSA|P256|P384|secp256k1|secp256r1|nist256p1", "ECDSA/ECDH", "signature/key-agreement", 9, True, "ML-DSA-65 / ML-KEM-768 hybrid", "FIPS 204/203"),
 ("ED25519", r"[Ee]d25519|ED25519|ed25519", "Ed25519", "signature", 8, False, "ML-DSA-65 (hybrid Ed25519+ML-DSA during transition)", "FIPS 204"),
 ("ECDH_X25519", r"\bX25519\b|\bECDH\b|Curve25519|curve25519|x25519", "X25519/ECDH", "key-agreement", 10, True, "Hybrid X25519 + ML-KEM-768", "FIPS 203"),
 ("DSA_DH", r"\bDSA\b|DiffieHellman|\bdh_key|modp", "DSA/DH", "signature/key-agreement", 8, True, "ML-DSA-65 / ML-KEM-1024", "FIPS 204/203"),
 ("SHA1_MD5", r"\bSHA-?1\b|\bMD5\b|sha1\(|md5\(", "SHA-1/MD5", "hash", 6, False, "SHA-256/SHA3-256 (hashes are Grover-weakened, not Shor-broken)", "-"),
 ("AES_WEAK_ECB", r"AES.*ECB|MODE_ECB|aes-.*-ecb", "AES-ECB / weak mode", "symmetric", 5, False, "AES-256-GCM", "-"),
 ("JWT_CLASSICAL", r"jsonwebtoken|jwt\.sign|RS256|ES256(?![0-9])", "JWT RS256/ES256", "token signing", 8, False, "Hybrid ML-DSA JWT (alg migration plan required)", "FIPS 204"),
 ("TLS_CLASSICAL", r"tls|TLS|openssl|rustls|boringssl", "TLS stack reference", "transport", 7, True, "TLS 1.3 with hybrid ML-KEM key exchange", "FIPS 203"),
 ("X509", r"x509|X509|Certificate::|asn1|ASN\.1", "X.509 / ASN.1", "certificate", 7, False, "Hybrid X.509: ML-DSA-65 end-entity (FIPS 204), SLH-DSA root/offline CA (FIPS 205)", "FIPS 204"),
]
LANGUAGES = {".rs":"Rust",".go":"Go",".py":"Python",".ts":"TypeScript",".js":"JavaScript",".java":"Java",".cpp":"C++",".cc":"C++",".c":"C",".h":"C/C++ header",".rb":"Ruby",".cs":"C#",".tsx":"TypeScript",".mts":"TypeScript",".cts":"TypeScript",".jsx":"JavaScript",".mjs":"JavaScript",".cjs":"JavaScript",".cxx":"C++",".hpp":"C/C++ header",".hh":"C/C++ header",".hxx":"C/C++ header"}
SKIP_DIRS = {".git","node_modules","target","vendor","__pycache__",".venv","dist","build",".aegis"}  # .aegis: run artifacts

# Import / module binding required for a finding to be "import_resolved" (scanner P0 item 2). Applied,
# case-insensitively, to the file's import text only (Python imports, Go/JS/TS import and require paths, Java
# imports, Rust `use` and crate paths, C/C++ #include, C# using, Ruby require). A rule whose name also occurs in
# everyday code (RSA, DSA, tls, MD5, x509) is demoted, not dropped, when its file imports none of these.
_CRYPTO = (r"cryptography|\bcrypto\b|crypto/|\bCrypto(?:dome)?\b|openssl|bouncycastle|java\.security|javax\.crypto|"
           r"security\.cryptography|\bring\b|sodium|nacl|node:crypto|webcrypto|subtle")
RULE_IMPORTS = {
    "RSA_KEYGEN":    _CRYPTO + r"|\brsa\b|pkcs|jose|jwt|jsonwebtoken|pycryptodome",
    "ECDSA":         _CRYPTO + r"|ecdsa|elliptic|\bp256\b|\bp384\b|\bk256\b|secp256k1|coincurve|\becc\b",
    "ED25519":       _CRYPTO + r"|ed25519|dalek|noble|paramiko|tweetnacl",
    "ECDH_X25519":   _CRYPTO + r"|x25519|curve25519|ecdh|dalek|noble|tweetnacl",
    "DSA_DH":        _CRYPTO + r"|\bdsa\b|\bdh\b|diffie",
    "SHA1_MD5":      _CRYPTO + r"|hashlib|digest|\bsha1\b|\bmd5\b|commons\.codec|hashing",
    "AES_WEAK_ECB":  _CRYPTO + r"|\baes\b|cipher",
    "JWT_CLASSICAL": r"jwt|jose|jsonwebtoken|jwcrypto|authlib|nimbus|auth0",
    "TLS_CLASSICAL": r"\bssl\b|\btls\b|crypto/tls|openssl|rustls|boring|javax\.net\.ssl|net\.security|node:tls|"
                     r"node:https|^https$|hyper_tls|native_tls|urllib3",
    "X509":          _CRYPTO + r"|x509|asn1|webpki|rustls|\bpem\b|\bder\b|java\.security\.cert",
}
