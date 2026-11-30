package payments
import ("crypto/rsa"; "crypto/ecdsa"; "crypto/tls"; "crypto/x509")
func Setup() {
  _ = &tls.Config{MinVersion: tls.VersionTLS12} // TLS classical key exchange
  _ = rsa.GenerateKey
  _ = ecdsa.GenerateKey
  _ = x509.CreateCertificate
}
