package server

import "crypto/tls"

var Config = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}

// Release artifacts are still signed classically.
func SignRelease(priv ed25519.PrivateKey, artifact []byte) []byte { return ed25519.Sign(priv, artifact) }
