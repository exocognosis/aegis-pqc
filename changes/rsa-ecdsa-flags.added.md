- Python pyca/cryptography RSA and ECDSA signature sites: `X.sign(...)`/`X.verify(...)` with `padding.PSS` or
  `padding.PKCS1v15` (also through a local name) is a `RSA_KEYGEN` finding, with `ec.ECDSA(...)` an `ECDSA` finding,
  and the `serialization.load_*_key` call in the same function becomes a finding of the same rule. RSA
  `encrypt`/`decrypt` (OAEP, PKCS1v15) and `exchange(ec.ECDH(), ...)` call sites are findings too, flagged below. New findings are
  numbered after existing ones, so no existing finding ID changes.
- Four context flags on `RSA_KEYGEN`/`ECDSA` findings in Python, which the RSA/ECDSA policies will forbid:
  `non_signature` (`encrypt`/`decrypt` with OAEP or PKCS1v15, `exchange(ec.ECDH(), ...)`, an
  `ec.derive_private_key` key used only for exchange; every `RSA_KEYGEN` finding in a file that uses
  `padding.OAEP` and every `ECDSA` finding in a file that uses `ec.ECDH`, in any form), `external_format` (whole
  file: imports `jwt`, `jose`, `josepy`,
  `authlib`, `cryptography.x509`, `ssl`, `paramiko`, `asyncssh`, `OpenSSL`, `gnupg`, `pgpy` or PKCS#7, or uses
  `Encoding.OpenSSH`), `prehashed` (`utils.Prehashed(...)`) and `curve_secp256k1` (`ECDSA` only).
- `RSA_KEYGEN` and `ECDSA` join the already-hybrid rules: in any language, such a finding in a file that uses
  ML-KEM/ML-DSA is flagged `already_hybrid` and is inventoried, never planned.
- `mixed_signature` on `RSA_KEYGEN`/`ECDSA` findings in a Python file that also holds a code finding (not a
  comment, string literal or test file) of another signature rule (`ED25519`, `RSA_KEYGEN`, `ECDSA`, `DSA_DH`):
  the RSA/ECDSA policies forbid it, so a file mixing signature schemes HOLDs before any model call.
- More file-wide flags on Python `RSA_KEYGEN`/`ECDSA` findings: `non_signature` on every `RSA_KEYGEN` finding in a
  file with an `.encrypt(`/`.decrypt(` call of exactly two positional arguments (RSA encryption's shape, whatever the
  padding is called) or a `Crypto.Cipher`/`Cryptodome.Cipher` import; `curve_secp256k1` on every `ECDSA` finding in
  a file that names secp256k1 outside a comment (any library, any spelling); and `non_pyca` on both rules in a file
  that does not import `cryptography.hazmat` (PyCryptodome, python-ecdsa, rsa ...). The RSA/ECDSA policies forbid
  `non_pyca` too.
- `external_format` also covers any import with a dotted component `jwt` or `jose` (`google.auth.jwt`) and
  `jwcrypto`, `joserfc`, `signxml`, `cose`, `pycose`, `fido2`, `webauthn`, `asn1crypto`, `pyhanko` and `endesive`.
