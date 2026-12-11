# TLS first-flight byte budget

Post-quantum certificates make the TLS 1.3 handshake large enough to cost round trips. A TLS 1.3 server answers the
ClientHello with one flight: ServerHello (with its key share), EncryptedExtensions, Certificate, CertificateVerify and
Finished. A new TCP connection may send about 10 segments before it waits for an ACK (RFC 6928 initial window), about
14,600 bytes at an MSS of 1,460. A larger flight waits for ACKs: one more round trip on every new connection, which is
+50 ms on a 50 ms path and +600 ms on a satellite link.

`aegis/tls_budget.py` estimates that flight and checks it against the window.

## In the scan report

Every plan step whose findings include the `X509` or `TLS_CLASSICAL` rule gets a `tls_first_flight` advisory in
`migration-plan.json` and a "TLS budget" line in `REPORT.md`. It estimates the chain Aegis recommends for X.509
(ML-DSA-65 end-entity and issuing CA, SLH-DSA-SHA2-128f root) with hybrid X25519 + ML-KEM-768, and, when that does not
fit, names the smallest change that does:

```
TLS budget: For TLS servers moving to post-quantum certificates: ML-DSA-65 / ML-DSA-65 / SLH-DSA-SHA2-128f with
X25519MLKEM768: estimated first flight 29,907 B (chain 25,191 B, ...); over the 14,600 B initial window by 15,307 B:
+1 round trip on every new connection ... Smallest change that fits: ML-DSA-44 / ML-DSA-44 / ML-DSA-65 with
X25519MLKEM768: estimated first flight 13,070 B ...; fits the 14,600 B initial window (1,530 B headroom).
```

The root is never sent, but its signature is: it sits inside the intermediate certificate. An SLH-DSA-SHA2-128f
signature is 17,088 B, so a hash-based root alone exceeds the window for any chain that sends its intermediate. Keep
SLH-DSA for roots whose intermediates clients already hold, or for signatures outside the TLS handshake.

## `aegis tls-budget`

```bash
aegis tls-budget                                              # the recommended chain (exit 1: over the window)
aegis tls-budget --leaf ML-DSA-44 --intermediate ML-DSA-44 --root ML-DSA-65
aegis tls-budget --chain fullchain.pem --kex X25519MLKEM768   # a real chain: sizes from the file
aegis tls-budget --scts 2 --sct-signature ML-DSA-44           # if CT logs move to post-quantum signatures
aegis tls-budget --mss 1448 --initcwnd 10 --json
```

Exit status: 0 when the flight fits, 1 when it does not, 2 on bad input. With `--chain`, the certificates are measured
as they appear in the file (the order a server sends them), and the leaf key algorithm is read from the certificate
(ML-DSA, ECDSA P-256/P-384, Ed25519, RSA-2048) or given with `--leaf`.

## How the estimate is built

first flight = TLS overhead + key share + certificates sent + CertificateVerify signature

- Public key and signature sizes come from FIPS 204 and FIPS 205; key shares from FIPS 203 ciphertexts plus the
  classical share.
- Certificate DER overhead and TLS framing are calibrated on measured OpenSSL 3.5.10 + oqs-provider 0.12.0 handshakes
  ([pqc-tls-bench](https://github.com/aMorteza/pqc-tls-bench), minimal leaf + intermediate certificates, no SCTs). The
  model matches all eight measured ECDSA and ML-DSA configurations, with X25519 and X25519MLKEM768, to within 8 bytes
  (`tests/test_tls_budget.py`).
- Two embedded SCTs with ECDSA log signatures are counted in the leaf by default (`--scts`).
- A chain that fits with less than 1,024 bytes of headroom is reported as tight and never suggested as the fix.

## Limits

- It is a lower bound. Real WebPKI certificates carry more extensions than the minimal calibration certificates, and
  bytes below the window are not free: Cloudflare measured handshake slowdowns well before the window fills, and
  failures for some clients with chains above about 10 kB.
- The window is not universal. With TCP timestamps the MSS is often 1,448 B, and some servers and CDNs raise the
  initial window. Use `--mss` and `--initcwnd` for your stack.
- Certificates are modeled as pure ML-DSA. Composite (hybrid ML-DSA + ECDSA) certificates add roughly 140 bytes per
  certificate for the classical key and signature.
- The recommended chain reads the X.509 rule's "SLH-DSA root/offline CA" as an ML-DSA-65 issuing CA under an SLH-DSA
  root. If the issuing CA is SLH-DSA as well, the leaf carries a 17,088-byte signature and the flight is larger still.
- OCSP staples and SCTs delivered in a TLS extension are not counted. QUIC's 3x anti-amplification limit is not
  modeled.
