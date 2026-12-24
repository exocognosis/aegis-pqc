- `--policy nist-default|cnsa-2.0` on `aegis scan`, `plan` (new command), `remediate`, `preflight` and `migrate*`.
  `cnsa-2.0` plans and emits ML-KEM-1024, ML-DSA-87 and SLH-DSA-SHA2-256f, flags ML-KEM-768 / ML-DSA-65 in scanned code
  as non-compliant, HOLDs a patch that ships any other parameter set, and signs bundles and run records with ML-DSA-87
  (`aegis keygen cnsa-2.0`, or an `ML_DSA_87` KMS key). Bundles gain the signed fields `policy_profile` and
  `policy_parameters` (measured in the migrated files). `--require-policy` on `tools/aegis-verify.py`,
  `aegis verify-bundle` and `aegis verify-run` checks them and the signer's key against the verifier's own table. The
  profile enforces parameter sets, not CNSA 2.0 compliance: SLH-DSA is not in the CNSA 2.0 suite, and output is hybrid
  (docs/PILOT-RUNBOOK.md). Default scans, plans and policy hashes are unchanged.
