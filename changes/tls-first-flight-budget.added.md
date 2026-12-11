- TLS first-flight byte budget (`aegis/tls_budget.py`, docs/TLS-BUDGET.md): plan steps for `X509` and
  `TLS_CLASSICAL` findings carry a `tls_first_flight` advisory, shown as a "TLS budget" line in `REPORT.md`. It
  estimates the server's first TLS 1.3 flight (certificates sent + CertificateVerify + key share) against TCP's
  initial window (10 x 1,460 B) and names the smallest FIPS 204 chain that fits with at least 1 KB of headroom when the recommended one does not:
  ML-DSA-65 end-entity and CA under an SLH-DSA-SHA2-128f root is about 29.9 KB, an extra round trip per new
  connection; ML-DSA-44 end-entity and CA under an ML-DSA-65 root is about 13.1 KB. Calibrated on measured
  OpenSSL 3.5 + oqs-provider handshakes (within 8 bytes).
- `aegis tls-budget`: the same estimate for any chain (`--leaf`, `--intermediate`, `--root`, `--kex`, `--scts`,
  `--mss`, `--initcwnd`) or for a real PEM chain (`--chain fullchain.pem`); exit 0 when it fits, 1 when it does not, 2 on bad input.
