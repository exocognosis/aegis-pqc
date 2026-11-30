# Detection rules: (id, pattern, algorithm, category, severity, hndl, replacement, fips)
RULES = [
 ("RSA_KEYGEN", r"\bRSA\b|rsa::|RsaKeyPair|generate.*rsa|PKCS1|pkcs1", "RSA", "signature/encryption", 9, True, "ML-DSA-65 (sign) / ML-KEM-768 (enc)", "FIPS 204/203"),
 ("ECDSA", r"\becdsa\b|ECDSA|P256|P384|secp256k1|secp256r1|nist256p1", "ECDSA/ECDH", "signature/key-agreement", 9, True, "ML-DSA-65 / ML-KEM-768 hybrid", "FIPS 204/203"),
 ("ED25519", r"[Ee]d25519|ED25519|ed25519", "Ed25519", "signature", 8, False, "ML-DSA-65 (hybrid Ed25519+ML-DSA during transition)", "FIPS 204"),
 ("ECDH_X25519", r"\bX25519\b|\bECDH\b|Curve25519|curve25519|x25519", "X25519/ECDH", "key-agreement", 10, True, "Hybrid X25519 + ML-KEM-768", "FIPS 203"),
 ("DSA_DH", r"\bDSA\b|DiffieHellman|\bdh_key|modp", "DSA/DH", "signature/key-agreement", 8, True, "ML-DSA-65 / ML-KEM-1024", "FIPS 204/203"),
 ("SHA1_MD5", r"\bSHA-?1\b|\bMD5\b|sha1\(|md5\(", "SHA-1/MD5", "hash", 6, False, "SHA-256/SHA3-256 (hashes are Grover-weakened, not Shor-broken)", "-"),
 ("AES_WEAK_ECB", r"AES.*ECB|MODE_ECB|aes-.*-ecb", "AES-ECB / weak mode", "symmetric", 5, False, "AES-256-GCM", "-"),
 ("JWT_CLASSICAL", r"jsonwebtoken|jwt\.sign|RS256|ES256(?![0-9])", "JWT RS256/ES256", "token signing", 8, False, "Hybrid ML-DSA JWT (alg migration plan required)", "FIPS 204"),
 ("TLS_CLASSICAL", r"tls|TLS|openssl|rustls|boringssl", "TLS stack reference", "transport", 7, True, "TLS 1.3 with hybrid ML-KEM key exchange", "FIPS 203"),
 ("X509", r"x509|X509|Certificate::|asn1|ASN\.1", "X.509 / ASN.1", "certificate", 7, False, "PQC / hybrid X.509 (ML-DSA certs)", "FIPS 204"),
]
LANGUAGES = {".rs":"Rust",".go":"Go",".py":"Python",".ts":"TypeScript",".js":"JavaScript",".java":"Java",".cpp":"C++",".cc":"C++",".c":"C",".h":"C/C++ header",".rb":"Ruby",".cs":"C#"}
SKIP_DIRS = {".git","node_modules","target","vendor","__pycache__",".venv","dist","build"}
