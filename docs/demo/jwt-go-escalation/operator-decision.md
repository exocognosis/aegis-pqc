# Operator decision on the escalation (result 1)

The agent stopped after result 1 (action `stop`) and named three decisions (escalation-note.md).

1. Egress: an engine bug. proxy.golang.org answers the circl v1.6.5 zip with a 302 to its own download store on
   storage.googleapis.com, which the Go allowlist lacked. Fixed in aegis-pqc commit 9651aca (Go integrity is unchanged:
   go.sum and sum.golang.org pin every module).
2. go directive: left to Aegis. Aegis runs `go get` for a declared dependency itself; the agent's diff does not edit go.mod.
3. Rewriting TestEdDSA / TestBuild: not approved. Aegis never lets a patch change existing test assertions, and these
   tests pin the standard JWT "EdDSA" wire format (32-byte public keys) that a cutover breaks by design.

Action: the engine checkout (aegis-src) moved from 92fd25b to 9651aca and the operator resubmitted submission 1 unchanged
as attempt 2, to show where the item stands once the egress bug is gone. No model was called.

## After result 2

Result 2 got past the download and was refused by Aegis's own go.mod rules: its `go get` raised `go 1.19` to
`go 1.25.0` (circl v1.6.5 declares go 1.25.0; every circl with ML-DSA needs >= 1.22). Engine fix: aegis-pqc commit
bdf6ec7 (accept one go directive raised by Aegis's own dependency step). The engine checkout moved to bdf6ec7 and the operator
resubmitted submission 1 unchanged as attempt 3. No model was called.
