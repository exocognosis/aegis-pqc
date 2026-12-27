"""HOLD verdict classification, shared by `aegis mcp` (aegis_explain_hold) and escalation records."""
from __future__ import annotations

# (reason that opens the verdict, kind, what to do). First match wins, so more specific reasons come first.
HOLD_KINDS = (
    ("precondition failed", "precondition", "The work item fails a policy precondition (no anchor finding, low "
     "confidence, unsupported construct). Not fixable by a patch: inventory only."),
    ("not eligible", "precondition", "The work item fails a policy precondition (no anchor finding, low "
     "confidence, unsupported construct). Not fixable by a patch: inventory only."),
    ("out of pilot scope", "scope", "The policy, language or path is outside the pilot scope. An operator must "
     "decide; the MCP server never overrides scope."),
    ("existing tests fail", "baseline", "The repository's own tests fail (or there are none) before any change. "
     "Fix the test suite first."),
    ("uncommitted changes", "workspace", "The repository has uncommitted changes, which must not become the "
     "baseline. Commit or discard them, then retry; no attempt was used."),
    ("could not check the git working tree", "workspace", "The git working tree could not be checked, so the "
     "baseline is unknown. Fix the checkout (is it a git repository?), then retry; no attempt was used."),
    ("signer unavailable", "signing", "No usable bundle signer in the MCP server's environment; nothing "
     "ran and no attempt was used. The reason names the fix (key, pqcrypto, KMS); an operator must apply it."),
    ("bundle unsigned", "signing", "The bundle could not be signed; the reason names the fix (key, pqcrypto, KMS)."),
    ("unsigned", "signing", "The bundle could not be signed; the reason names the fix (key, pqcrypto, KMS)."),
    ("context too large", "context", "The work item's files exceed the model context budget. A patch cannot fix "
     "this: split the item (fewer files) or raise the context limit."),
    ("rollout shape", "patch", "The patch breaks the staged-rollout contract: PQC calls must sit inside the "
     "callables passed to the rollout helper. The reason names each site; revise the patch."),
    ("wire contract", "patch", "The patch put the PQC signature in a new side-channel field or header; the existing "
     "field must carry the hybrid encoding. Revise the patch, or decline if that wire format is externally fixed."),
    ("post-patch re-scan", "patch", "Classical sign or verify paths in the item's files have no PQC companion after "
     "the patch. The reason names each site: cover them, or keep them out with a suppression (a human decision)."),
    ("key exchange shape", "architecture", "The item's key agreement is static-static DH, multi-DH authentication "
     "(3DH/X3DH) or a static Noise pattern: no 1:1 ML-KEM form exists. Tagged for protocol redesign (ephemeral "
     "encapsulation, transcript binding, explicit authentication), which no patch to the call site makes."),
    ("signing mode", "patch", "The patch leaves a hedged ML-DSA signature or an ML-KEM ciphertext hashed, keyed or "
     "byte-compared; those bytes differ on every call. Refactor the consumer to the canonical payload, or record a "
     "deterministic-mode decision for a verified backend (none on the pinned pqcrypto)."),
    ("system gate", "gate", "A Layer 5 system-level gate failed after the mutation gate passed: a PQC artifact still "
     "reaches a byte-equality, hash or size sink (taint_sinks_clean), the suite failed under seeded or unseeded "
     "entropy (state_equivalence_fuzz_runs), or a wire object exceeds a transport cap (transport_boundary_check). "
     "The signed bundle names the gate; its run record carries the evidence. A human must review."),
    ("policy", "patch", "The migrated files name a parameter set the --policy profile does not allow, or no "
     "post-quantum parameter set at all. The reason lists them; revise the patch to the profile's parameter sets."),
    ("size budget", "architecture", "The hybrid artifact cannot fit a size limit the code declares (a column width, "
     "a header or datagram size). Tagged for architectural review: a schema migration, protocol limit or transport "
     "change is needed, which no patch to the crypto call site makes."),
    ("awaiting_answer", "retry", "The patch or tests failed a check; the feedback says which. Revise and "
     "resubmit."),
    ("budget", "budget", "All attempts for this work item are used. An operator can reset with "
     "`aegis mcp --reset-budgets`."),
    ("no mutants", "gate", "No mutant could be generated for this patch, so the mutation gate cannot judge it. "
     "A human must review the change."),
    ("mutation", "gate", "A patch-derived mutant survived: the tests do not detect that change. Strengthen the "
     "tests (tamper and classical-only rejection) or the patch."),
    ("dependency manifest not resolvable: the project requires python", "sandbox", "The project's requires-python "
     "excludes the sandbox interpreter, so its own tests cannot run there. Not a patch problem: run it in a sandbox "
     "image whose Python matches (`aegis setup <repo>` builds it; `aegis supervisor` does so automatically)."),
    ("dependency", "dependencies", "A dependency could not be resolved or is not allowlisted."),
    ("refusal", "refusal", "The submission declined the migration; the work item needs a human decision."),
    ("invalid_output", "model", "The model's reply was not valid JSON for its schema. Retry, or use a model (or "
     "--tool-mode json) that follows the schema."),
    ("max_tokens", "model", "The model's reply hit its output limit before it finished. Retry with a smaller item "
     "or a larger output limit."),
    ("provider_error", "model", "The model endpoint returned an error (credentials, credit, rate limit, network). "
     "Fix the endpoint and retry; nothing was applied."),
    ("unsupported", "model", "The model or endpoint does not support a feature this step needs. Use a provider "
     "that does."),
    ("replay_divergence", "replay", "A replayed transcript or answer book no longer matches what the engine asks. "
     "Record it again on this engine version."),
    ("tls crate not found", "precondition", "A --tls-driver or --tls-features option names a crate the repository does "
     "not have, or one with no TLS client. Correct the name in the option."),
    ("internal", "internal", "An internal error stopped the run and nothing was applied. Report it with the run "
     "record."),
)


def explain_hold(verdict: str) -> dict:
    """Classify a HOLD by the reason that opens it ("HOLD - <reason>: <detail>"), so words inside the detail
    never decide the kind. Free text without that shape falls back to the first known reason found anywhere."""
    v = (verdict or "").strip().lower()
    head = v[len("hold - "):] if v.startswith("hold - ") else v
    for match in (head.startswith, v.__contains__):
        for needle, kind, text in HOLD_KINDS:
            if match(needle):
                return {"kind": kind, "explanation": text, **hold_action(verdict)}
    return {"kind": "other", "explanation": "See docs/PILOT-RUNBOOK.md for HOLD reasons.", **hold_action(verdict)}


# ------------------------------------------------------------------ what an agent may do next (fail-closed)
# retry:  revise the same submission using the feedback, within the item's attempt budget.
# change: no resubmission of the same shape helps; change approach (a smaller item, another tool mode or a live
#         recording), then start again. Still automatic, still inside every gate.
# stop:   only a human can clear it. Write the escalation and stop work on this item.
# Anything not listed, and any unknown verdict, is "stop": the policy never invents a retry.
RETRY, CHANGE, STOP = "retry", "change", "stop"
HOLD_ACTIONS = {
    "rollout shape": (RETRY, "Move the PQC calls inside the callables passed to the rollout helper; keep the classical "
                             "path unchanged at the default mode."),
    "wire contract": (RETRY, "Carry the hybrid signature in the existing field; add no new field or header."),
    "signing mode": (RETRY, "Key, hash or compare the canonical signed payload (message + signer key id), not the "
                            "signature or ciphertext bytes; invalidate signature-keyed state at cutover."),
    "post-patch re-scan": (RETRY, "Give every classical sign or verify path the reason names a PQC companion."),
    "awaiting_answer": (RETRY, "Read the feedback, fix what it names, resubmit."),
    "mutation": (RETRY, "Add tests that kill each survivor: tamper, classical-only and wrong-key rejection."),
    "invalid_output": (CHANGE, "Rerun with --tool-mode json, or with a model that follows the tool schema."),
    "max_tokens": (CHANGE, "Rerun with a smaller work item or a larger output limit."),
    "context too large": (CHANGE, "Split the work item into fewer files, then run each part."),
    "dependency manifest not resolvable: the project requires python": (
        CHANGE, "Build the sandbox image whose Python matches requires-python (`aegis setup <repo>`), then rerun."),
    "replay_divergence": (CHANGE, "Record a fresh transcript live on this engine version, then replay that."),
}
_STOP_NEXT = "Stop work on this item; the escalation record names the HOLD for a human."


def hold_action(verdict: str) -> dict:
    """{"action": retry|change|stop, "next_step": str} for a HOLD verdict, matched exactly like explain_hold (so free
    text gets the same reason, kind and action). SHIP, NOT REQUESTED and empty text are not HOLDs: stop, no step."""
    v = (verdict or "").strip().lower()
    if not v or v.startswith(("ship", "not requested")):
        return {"action": STOP, "next_step": ""}
    head = v[len("hold - "):] if v.startswith("hold - ") else v
    for match in (head.startswith, v.__contains__):
        for needle, _kind, _text in HOLD_KINDS:
            if match(needle):
                action, step = HOLD_ACTIONS.get(needle, (STOP, _STOP_NEXT))
                return {"action": action, "next_step": step}
    return {"action": STOP, "next_step": _STOP_NEXT}
