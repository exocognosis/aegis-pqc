# Escalation: wi-488cff4d (jwt, ED25519 -> HYBRID-ED25519-MLDSA65)

Submission 1 (result-1.json) verdict:

> HOLD - dependency add failed: github.com/cloudflare/circl: egress denied: the resolve tried to reach storage.googleapis.com:443; only proxy.golang.org, sum.golang.org is allowed

Escalation as Aegis returned it:

- hold_kind: "dependencies"
- explanation: "A dependency could not be resolved or is not allowlisted."
- action: "stop"
- next_step: "Stop work on this item; the escalation record names the HOLD for a human."
- run_record_sha3: 5ae009fd08d05395ec3bb6b152e24befd9c2d289511b092006465dda3ad2a877
- file: .aegis/mcp/runs/wi-488cff4d-01/escalations.jsonl

Because the action is `stop`, I did not resubmit. 1 of 4 attempts is used.

## What a human must decide

1. **Dependency egress.** Aegis's `go get` was refused when it tried to reach storage.googleapis.com. The allowlist covers only proxy.golang.org and sum.golang.org. An operator must decide whether to allow that host. If not, the Go dependency phase needs another way to fetch modules. This is the HOLD Aegis returned.
2. **Go directive bump.** Fixing egress is not enough. Every circl release that ships `sign/mldsa/mldsa65` (v1.5.0 through v1.6.5) needs go >= 1.22, and v1.6.5 makes `go get` rewrite `go 1.19` to `go 1.25.0`. I checked this offline with `aegis.remediate.patch._check_manifest`. It refuses the change: "removing lines from go.mod is not allowed" and "only `require <module> <version>` lines may be added: go 1.25.0" (see manifest-check.txt). Keeping `go 1.19` and hand-writing the require lines fails `go test` under `-mod=readonly` with "updates to go.mod needed". Someone must approve raising the go directive: a change to the manifest rules, or an upstream commit made before migration.
3. **Existing tests vs. a real hybrid.** `TestEdDSA` and the EdDSA case of `TestBuild` build `NewVerifierEdDSA` from the 32-byte Ed25519 public key and expect `Verify` to succeed. A verifier that requires both signatures cannot do that: the ML-DSA-65 public key cannot be derived from the Ed25519 public key. The refactor may not edit test files. Someone must approve rewriting those tests, and with them the wire change:
   - hybrid public key of 1984 bytes;
   - signatures grow from 64 to 3373 bytes;
   - the header still says alg "EdDSA", so stock RFC 8037 verifiers reject the tokens.

   I rejected every workaround that would keep those tests green: a classical fallback for 32-byte keys, ML-DSA keys derived from public data, a process-global key registry, or an ML-DSA public key carried inside the signature. Each one is a downgrade.

## The patch (ready if 1-3 are approved)

- File: submission-1.json.
- Change: algo_eddsa.go only.
- Signatures: Ed25519 || ML-DSA-65, and both must verify.
- ML-DSA-65 key: derived from the Ed25519 seed with SHA-256 and a domain label.
- New helper: EdDSAPublicKey.
- Tests: 11 new tests in algo_eddsa_hybrid_test.go.
- Local results in the sandbox image (go.mod raised locally only):
  - all other tests pass; only TestEdDSA and TestBuild fail;
  - the new tests fail on pristine code;
  - all 7 mutants from Aegis's own generator are killed.
