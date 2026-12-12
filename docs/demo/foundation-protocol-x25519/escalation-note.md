# Escalation: wi-0a51666e (X25519 -> HYBRID-X25519-MLKEM768), fp/core/cryptor.py

Submission 1 (result-1.json, run record `.aegis/mcp/runs/wi-0a51666e-01/remediation-run.json`, signed;
run_record_sha3 a71b5107c2169c0d4504a8313d47e596b52574a29d1c2cef146047c18c0efe59) reached PATCHED
(patch applied, all 89 existing tests passed) and then held at the post-patch re-scan.

Verdict, verbatim:
> HOLD - post-patch re-scan: classical sign at fp/core/cryptor.py:55 in Ed25519SignerVerifier.sign (`signature_bytes = private_key_obj.sign(data)`) has no PQC companion in the same code path

Escalation, verbatim:
- hold_kind: `patch`
- explanation: "Classical sign or verify paths in the item's files have no PQC companion after the patch. The reason names each site: cover them, or keep them out with a suppression (a human decision)."
- action: `retry`
- next_step: "Give every classical sign or verify path the reason names a PQC companion."

## Why the agent stopped despite `retry`

The site named is `Ed25519SignerVerifier.sign`, the Ed25519 signer that belongs to work item wi-e305e9d5
(ED25519 -> HYBRID-ED25519-MLDSA65). It is not part of the X25519 key agreement this item migrates. The re-scan checks every
classical sign/verify site in the item's files (fp/core/cryptor.py is shared by both items). This site exists
in the pristine tree and is untouched by any X25519-only patch, so every X25519-only submission from the committed tree
will hold here. Checked locally with aegis.remediate.rescan before submitting: the same single site is reported.
(It is reported because `private_key_obj` is bound by the flagged line `Ed25519PrivateKey.generate()` in `generate_keypair`
and the same name is used in `sign`.)

There are only two ways to clear it inside this item, and the brief forbids both:
1. Migrating Ed25519 signing to hybrid Ed25519 + ML-DSA-65 inside this X25519 patch. That would break "leave the others
   alone", and it would slip that migration past wi-e305e9d5's own gates (its own mutants and budget).
2. Adding a cosmetic PQC companion, for example an ML-DSA/ML-KEM token in that function, or a hybrid function that calls
   `sign`. That is working around a gate.

The KEX patch itself is ready to ship: 117/117 tests pass locally in the sandbox image; the 28 new tests fail on pristine
(20 of 28 fail); the gate's own generator (aegis.remediate.mutants.generate) derives 8 mutants from the diff and the tests kill all 8; the wire contract check is clean;
no out-of-item finding is lost. The submission is <run>/submission.json (identical to submission-1.json).
3 of 4 attempts remain unused.

## What a human must decide (one of these)

1. Migrate wi-e305e9d5 (Ed25519 -> hybrid Ed25519 + ML-DSA-65 in fp/core/cryptor.py) first, merge and commit it, then
   resubmit this item's submission unchanged against the new committed tree. You may need to regenerate the diff context
   if the Ed25519 change touches nearby lines.
2. Suppress the Ed25519 `sign` site for this item, with a reason and an expiry, as the explanation allows ("keep them out
   with a suppression (a human decision)"). Then resubmit unchanged.
3. Treat it as a gate scoping issue. A key-agreement (ECDH_X25519) item probably should not be judged on signature-rule
   sites that belong to another item in the same file. Change the re-scan in Aegis (not something an agent may do), or
   approve merging the two items.
