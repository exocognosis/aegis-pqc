# Live Go Ed25519 run on a real repository: three HOLDs, two engine fixes, a clean escalation (2026-12-11)

**Target:** [cristalhq/jwt](https://github.com/cristalhq/jwt) @ `2b29b4ee`, work item `wi-488cff4d`
(`ED25519 -> HYBRID-ED25519-MLDSA65`, `algo_eddsa.go`). **Scope:** `aegis-pilot@5`, the first pilot scope with Go; Go items are a cutover.
**Agent:** Claude Opus 5.5 (`claude-opus-5-5`), unattended, submitting through the Aegis MCP methods under the HOLD policy.
178,048 tokens, 47 tool calls, about 14 minutes. **Outcome: no SHIP.** The item needs a human decision that Aegis rightly refuses to make.

## What happened

| Attempt | Engine | Verdict | Cause |
|---|---|---|---|
| 1 (agent) | 92fd25b | HOLD, action `stop` | Egress denied. proxy.golang.org answers the circl v1.6.5 zip with a 302 to `storage.googleapis.com`, which the Go allowlist lacked. **Engine bug, fixed in 9651aca.** |
| 2 (operator, unchanged) | 9651aca | HOLD, action `stop` | Aegis's own `go get` raised `go 1.19` to `go 1.25.0`, as circl requires (every release with ML-DSA needs go 1.22 or later). Aegis's own go.mod rules then refused the change. **Engine bug, fixed in bdf6ec7.** |
| 3 (operator, unchanged) | bdf6ec7 | HOLD | The dependency step passes. The existing `TestEdDSA` and `TestBuild` fail because they pin the standard JWT `EdDSA` format (32-byte public keys), which a hybrid cutover changes by design. **Not an engine bug.** |

After attempt 1 the agent stopped, as the `stop` action requires. It wrote `escalation-note.md` naming three decisions:
allow the egress host, allow the `go` directive raise, and approve rewriting the two tests. It refused every workaround
that would make those tests pass by weakening the hybrid back to classical. The operator took the first two
(`operator-decision.md`) because they were engine bugs, and resubmitted the agent's submission unchanged each time
(`submission-1.sha256`). No model was called after attempt 1. The third decision stays with a human. Aegis never lets
a patch change existing test assertions. A JWT library should probably add a new algorithm identifier rather than
change `EdDSA` in place, and that is a design choice for the maintainers. Attempt 4 is unused.

Locally, the agent's patch passed 48 tests with those two skipped, 11 of them new, and its new tests killed all 7
mutants Aegis derives.

## Verify it yourself

`aegis verify-run docs/demo/jwt-go-escalation/runs/<run>/remediation-run.json --trust $(cat docs/demo/jwt-go-escalation/signer-fingerprint.txt)`
reports each of the three signed run records as VALID, with that attempt's HOLD.

## What this run shows

- An agent that reads the escalation and stops cleanly, quoting it, instead of resubmitting.
- Two gaps that only a live repository exposed, both fixed with regression tests in the same PR. The Go path now gets past dependency resolution on a real repository.
- Where the line sits: when a migration changes a standard wire format, the existing tests catch it, and Aegis hands the item to a human.

## Reproduce

Run `sh harness/setup.sh 92fd25b <run-dir> https://github.com/cristalhq/jwt 2b29b4eef4e4fbad296c3c96b974396b133ddc32 jwt`,
then give an agent `harness/agent-brief.md` (the Go brief) with `{WORK_ITEM}` set to `wi-488cff4d`. Not published: the
signing key (`home/`), the agent's scratch copies and its module cache.
