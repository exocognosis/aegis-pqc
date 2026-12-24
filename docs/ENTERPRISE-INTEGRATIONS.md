# Enterprise integrations

Workflows for feeding Aegis output into tools you already run. What was tested, on 2026-12-21:

| Workflow | Tested against | Not tested |
|---|---|---|
| CBOM into Dependency-Track | A real Dependency-Track 4.14.8 API server: upload, processing, policy violation | The upload button in the web UI; 5.x (source read only) |
| DSSE envelope checks | The commands below run in Aegis's test suite; cosign 3.0.4 run by hand; workflow checked with `actionlint` | The workflow on GitHub's own runners |
| AWS KMS signing | A KMS-shaped fake in the test suite | A live AWS account, and the IAM policies below |

These commands need an Aegis commit that has `aegis cbom` and `--require-policy`; Aegis 1.0.0 as published in earlier commits
does not. Install it as the [README](../README.md) shows. Replace values in `<angle brackets>`.

## OWASP Dependency-Track

`aegis cbom` writes a CycloneDX 1.6 CBOM. **Do not upload that file to Dependency-Track as it is.** Neither 4.14.8 nor
5.2.3 has the `cryptographic-asset` component type. 4.14.8 answers `200 OK`, then fails the whole file in the background,
and the project stays empty. Support is tracked in
[DependencyTrack/dependency-track#3145](https://github.com/DependencyTrack/dependency-track/issues/3145).

`--for dependency-track` writes the same assets as `data` components, which it does accept:

<!-- test: cbom -->
```bash
aegis cbom . --out cbom.json                                  # the standard CBOM: archive this one
aegis cbom . --out cbom.dt.json --for dependency-track        # the one to upload
```

### Upload through the API

Create an API key under **Administration → Access Management → Teams**. The team needs `BOM_UPLOAD`,
`PROJECT_CREATION_UPLOAD` (for `autoCreate`) and `VIEW_PORTFOLIO`.

```bash
export DT_URL=https://<dependency-track-api-host>
export DT_API_KEY=<key>          # from your secret store

TOKEN=$(curl -sSf -X POST "$DT_URL/api/v1/bom" -H "X-Api-Key: $DT_API_KEY" \
  -F autoCreate=true -F projectName=payments-crypto -F projectVersion=main \
  -F "bom=@cbom.dt.json" | jq -r .token)

# 200 only means "received". Wait for processing, then check that components arrived.
while [ "$(curl -sSf -H "X-Api-Key: $DT_API_KEY" "$DT_URL/api/v1/event/token/$TOKEN" | jq -r .processing)" = true ]; do sleep 2; done
PROJECT=$(curl -sSf -H "X-Api-Key: $DT_API_KEY" \
  "$DT_URL/api/v1/project/lookup?name=payments-crypto&version=main" | jq -r .uuid)
curl -sSf -H "X-Api-Key: $DT_API_KEY" "$DT_URL/api/v1/component/project/$PROJECT" | jq -e 'length > 0'
```

Use a project of its own (`payments-crypto`), not the one that holds your software SBOM: each upload replaces the
project's components.

### Upload through the UI

**Projects → Create Project**, open it, then **Components → Upload BOM** and choose `cbom.dt.json`.

### Turn findings into policy violations

Each asset is in the group `aegis-crypto-asset`, so a policy can match it. In **Policy Management**, create a policy with
state `FAIL` and one condition: subject **Coordinates**, operator **matches**, group `aegis-crypto-asset`, name `RSA`,
version `*`. The next upload then reports a violation on the `RSA` component.

Risk axes, the target standard and the location count are component properties (`aegis:*`). These assets have no package
URL, so Dependency-Track reports no vulnerabilities for them. That is expected.

## DSSE, Sigstore and in-toto in GitHub Actions

`aegis export-dsse` wraps a signed bundle in a DSSE envelope with an in-toto Statement v1. Run it where the signing key
is, and commit the envelope:

<!-- test: export-dsse -->
```bash
mkdir -p .aegis/evidence
aegis export-dsse <run-record.json> --out .aegis/evidence/run.dsse.json
aegis keygen --show              # the fingerprint to pin in CI
```

**Sigstore does not verify this signature.** The envelope is signed with ML-DSA; cosign 3.0.4 cannot load the key and
rejects the envelope. The two signatures answer different questions, so check both:

| Signature | Made by | Says |
|---|---|---|
| Aegis DSSE (ML-DSA) | Your Aegis key, pinned by fingerprint | The source tree with this hash passed the mutation gate under this policy |
| Sigstore attestation (ECDSA) | The GitHub workflow's identity | This repository's CI saw and accepted that evidence |

A signature alone does not say which commit it is for: an old envelope from another change is still validly signed. So the
script also hashes the checkout and compares it with the signed tree hash. Save it as `ci/verify-evidence.sh`, and merge it
and the workflow **before** you run `aegis remediate`, because they are part of the hashed tree:

<!-- test: verify-evidence -->
```bash
#!/usr/bin/env bash
# usage, from the root of a clean checkout: verify-evidence.sh <envelope.dsse.json>
# needs aegis, jq, and AEGIS_TRUSTED_KEYS=<fingerprint>[,<fingerprint>]
set -euo pipefail
envelope=$1
: "${AEGIS_TRUSTED_KEYS:?pin at least one signer fingerprint}"

# 1. The envelope and the bundle inside it, both against the pinned keys (aegis reads AEGIS_TRUSTED_KEYS).
aegis verify-dsse "$envelope"

# 2. The parameter sets, on the now authenticated bundle.
bundle=$(mktemp); trap 'rm -f "$bundle"' EXIT
jq -r .payload "$envelope" | base64 -d | jq .predicate > "$bundle"
aegis verify-bundle "$bundle" --require-policy "${AEGIS_POLICY:-nist-default}"

# 3. The evidence is for exactly this source tree (.git and .aegis are not hashed). -I: import nothing from the checkout.
signed=$(jq -r .payload "$envelope" | base64 -d | jq -r '.subject[0].digest.sha3_256')
actual=$(python3 -I -c 'from aegis.remediate.orchestrator import tree_sha3; print(tree_sha3("."))')
[ "$signed" = "$actual" ] || { echo "evidence is for tree $signed, this checkout is $actual" >&2; exit 1; }

# 4. Your in-toto policy: the predicate type, a SHIP verdict and a full mutation score.
jq -r .payload "$envelope" | base64 -d | jq -e '
  ._type == "https://in-toto.io/Statement/v1"
  and (.predicateType | endswith("ATTESTATION-FORMAT.md#bundle-v1"))
  and .predicate.verdict == "SHIP"
  and .predicate.mutation_gate.passed == true
  and .predicate.mutation_gate.kill_rate == 1' > /dev/null
echo "evidence accepted: $envelope"
```

Bundles made before `--policy` existed have no `policy_profile` field and fail step 2. For format 1.2 and later bundles,
add `--require-scope`, `--require-rollout` and `--base-commit` with
[`tools/aegis-verify.py`](PILOT-RUNBOOK.md#verify-the-bundle-reviewer-auditor-or-ci).

The workflow, `.github/workflows/aegis-evidence.yml`:

<!-- test: workflow -->
```yaml
name: aegis-evidence
on:
  pull_request:
    paths: [".aegis/evidence/**"]
  push:
    branches: [main]
    paths: [".aegis/evidence/**"]
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.12"
      - run: pip install "aegis-pqc @ git+https://github.com/exocognosis/aegis-pqc@<commit-sha>"
      - name: Verify the Aegis envelope
        env:
          AEGIS_TRUSTED_KEYS: ${{ vars.AEGIS_TRUSTED_KEYS }}
        run: bash ci/verify-evidence.sh .aegis/evidence/run.dsse.json

  attest:
    needs: verify
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write       # Sigstore keyless signing
      attestations: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: jq -r .payload .aegis/evidence/run.dsse.json | base64 -d | jq .predicate > predicate.json
      - uses: actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2
        with:
          subject-path: .aegis/evidence/run.dsse.json
          predicate-type: https://github.com/exocognosis/aegis-pqc/blob/main/docs/ATTESTATION-FORMAT.md#bundle-v1
          predicate-path: predicate.json
```

- The tree must match exactly, so the pull request holds the Aegis patch and its envelope and nothing else. Turn on
  "Require branches to be up to date before merging"; otherwise the merged tree differs and the check fails.
- The workflow runs only when evidence changes. It does not make evidence mandatory: a change that adds no envelope is not
  checked. Later commits are not covered by it either.
- Keep the pinned fingerprint in a repository or organization **variable**, not in the repository. A pull request could
  otherwise change the evidence and the pin together.
- Protect `ci/verify-evidence.sh` and the workflow with CODEOWNERS for the same reason.
- `actions/attest` on a private repository needs a GitHub plan that includes artifact attestations.

Anyone downstream then checks the Sigstore side with the GitHub CLI, and the Aegis side with the script above:

```bash
gh attestation verify .aegis/evidence/run.dsse.json --repo <owner>/<repo> \
  --predicate-type "https://github.com/exocognosis/aegis-pqc/blob/main/docs/ATTESTATION-FORMAT.md#bundle-v1"
```

## AWS KMS signing

With `AEGIS_SIGNER=kms` the ML-DSA key never leaves KMS. Create it once:

```bash
aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY --description "Aegis evidence signing"
aws kms create-alias --alias-name alias/aegis-evidence --target-key-id <key-id>
```

Use `--key-spec ML_DSA_87` if you run Aegis with `--policy cnsa-2.0`. Aegis refuses a key of the wrong size.

### Least-privilege policy for the signing role

Aegis makes two calls: `GetPublicKey`, then `Sign` with a raw message of under 4,096 bytes.

<!-- test: iam-signer -->
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadTheEvidencePublicKey",
      "Effect": "Allow",
      "Action": "kms:GetPublicKey",
      "Resource": "arn:aws:kms:<region>:<account-id>:key/<key-id>"
    },
    {
      "Sid": "SignEvidenceWithMlDsaOnly",
      "Effect": "Allow",
      "Action": "kms:Sign",
      "Resource": "arn:aws:kms:<region>:<account-id>:key/<key-id>",
      "Condition": {
        "StringEquals": {
          "kms:SigningAlgorithm": "ML_DSA_SHAKE_256",
          "kms:MessageType": "RAW"
        }
      }
    }
  ]
}
```

Name the key ARN, not the alias: an alias can be pointed at another key. This works only if the key policy lets the
account delegate to IAM, which the default key policy does. Verifiers need no AWS access; they pin the fingerprint.

### Sign from GitHub Actions without stored credentials

Trust policy for the role, limited to one repository and branch:

<!-- test: iam-trust -->
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"Federated": "arn:aws:iam::<account-id>:oidc-provider/token.actions.githubusercontent.com"},
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:<owner>/<repo>:ref:refs/heads/main"
        }
      }
    }
  ]
}
```

### Configure and check

```bash
pip install "aegis-pqc[kms] @ git+https://github.com/exocognosis/aegis-pqc"
export AWS_REGION=<region>
export AEGIS_SIGNER=kms
export AEGIS_KMS_KEY_ID=arn:aws:kms:<region>:<account-id>:key/<key-id>
aegis kms-check                                      # checks settings and boto3; it does not call AWS

# The fingerprint that verifiers pin:
aws kms get-public-key --key-id "$AEGIS_KMS_KEY_ID" --query PublicKey --output text | base64 -d > kms-pub.der
python -c "import hashlib; from aegis.kms_signer import spki_to_raw; print(hashlib.sha3_256(spki_to_raw(open('kms-pub.der','rb').read())).hexdigest())"
```

Then run `aegis remediate` as usual. The bundle records `"backend": "aws-kms"`.

- **`aegis export-dsse` does not work with KMS.** KMS signs at most 4,096 bytes and a DSSE payload is larger. With a KMS
  key, commit the attestation bundle itself and verify it with `aegis verify-bundle`.
- `kms:Sign` on this key is the power to issue evidence. Give it to the pipeline that runs the gate, not to developers,
  and alert on `Sign` calls from any other principal in CloudTrail.
