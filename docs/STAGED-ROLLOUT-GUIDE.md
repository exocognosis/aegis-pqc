# Staged rollout guide: hybrid signatures without breaking clients

For CTOs and staff engineers who own a service that signs something (tokens, webhooks, receipts) and must move it from
Ed25519 to hybrid Ed25519 + ML-DSA-65. The commands and settings are in the
[pilot runbook](PILOT-RUNBOOK.md#staged-rollout-of-a-signature-patch); this guide covers the order, the wire format and
the capacity work. For many repositories, use [`aegis fleet`](FLEET.md).

## The problem

| | Ed25519 | Hybrid Ed25519 + ML-DSA-65 | Hybrid Ed25519 + ML-DSA-87 (`cnsa-2.0`) |
|---|---|---|---|
| Signature halves | 64 B | 3,373 B (64 + 3,309) | 4,691 B (64 + 4,627) |
| On the wire, with Aegis's 16-byte header | 64 B | **3,389 B** | 4,707 B |
| As base64url, no padding | 86 chars | **4,519 chars** | 6,276 chars |
| As hex | 128 chars | 6,778 chars | 9,414 chars |
| Public key to distribute | 32 B | 32 B + 1,952 B | 32 B + 2,592 B |

Size budgets by the wire row, not by 3,373 B. Two things break in a one-step switch:

1. **Old verifiers reject new signatures.** They expect exactly 64 bytes.
2. **Something in the path truncates or refuses 4.5 KB**: a column, a header limit, a cookie, a queue attribute.

So verifiers change first, signers second, and the classical path closes last.

## The three phases

One environment variable, `AEGIS_PQC_SIGNATURE_MODE`, moves each process. The code is deployed once, before phase 1.

| Phase | Mode | Signers emit | Verifiers accept | Protects against a forged Ed25519 signature |
|---|---|---|---|---|
| 1. Dual-verify | `accept-both` (default) | classical | classical and hybrid | No |
| 2. Hybrid sign | `sign-hybrid` | hybrid | classical and hybrid | No: a classical-only forgery is still accepted |
| 3. Enforce PQC | `hybrid-only` | hybrid | hybrid only | **Yes** |

Only phase 3 changes your security. Phases 1 and 2 exist to get there without an outage, so put a date on phase 3 before
you start phase 1.

`classical` is a fourth mode, for rollback before phase 2. A verifier in that mode rejects hybrid signatures, so never
return to it once any signer emits them.

### Before phase 1: accept only a staged patch

`aegis remediate` writes staged patches for Python Ed25519, RSA and ECDSA signatures. Go, Rust and key-exchange patches
are always a cutover: use this guide's order for them, but build the mode switch yourself.

Make CI refuse a patch that is not staged. The strategy is a signed field, so it cannot be edited after the fact:

<!-- test: require-rollout -->
```bash
python3 -I tools/aegis-verify.py bundle docs/demo/airlock-unattended/attestation-wi-7ddbab25.json \
  --trust 2215a5b9ac7d82f43668b2b25aba7f0d34bdb62072e16bf87225f6d622a0338b \
  --require-rollout staged --min-mutation-score 1.0 --min-mutants 9 --max-equivalent 0
```

That is a published bundle, so the command runs as is. For your own, change the path and pin your own signer.

### Phase 1: dual-verify

1. Merge and deploy the patch to **every** signer and verifier. Nothing changes on the wire.
2. Give each verifier the signer's ML-DSA-65 public key: `AEGIS_PQC_PEER_KEYS` names a JSON file of
   `{"<Ed25519 public key hex>": "<ML-DSA-65 public key hex>"}`.
3. If a signer loads a stored Ed25519 key, store its ML-DSA key next to it. The patch refuses to invent one.
4. Finish the [size checklist](#sizing-checklist) in every environment.

**Exit when** every verifier runs the new code, holds the key, and has accepted a hybrid test signature sent through the
real path (load balancer, gateway, queue, database).

**Rollback:** redeploy the old version. No hybrid signature exists yet.

### Phase 2: hybrid sign

1. List the verifiers that still run old code. **Drain them to zero** before the first signer moves: they reject every
   hybrid signature.
2. Move one signer to `sign-hybrid`, then the rest.
3. Watch verification failures, 431 and 413 responses, and p99 latency.

**Exit when** every signer has been in `sign-hybrid` for longer than the longest lifetime of a classical signature. For
tokens that is the expiry time. For stored signatures that never expire, re-sign or
[re-anchor](REANCHOR-ARTIFACT-DEMO.md) them first; otherwise phase 3 makes them invalid.

**Rollback:** signers go back to `accept-both`. Verifiers stay where they are, because hybrid signatures are in
circulation.

### Phase 3: enforce PQC

Set `hybrid-only` on every verifier and signer. A classical-only signature is now refused, even if it is valid.

Two checks, because they prove different things:

- **Before merge, the mutation gate.** Aegis breaks the patch on purpose and requires a test to fail each time. For a
  staged patch the mutants include `strip-pqc-verify` (the ML-DSA check removed), `accept-all`, and `pin-mode` (the mode
  switch stuck on each value). A gate at 9/9 means the tests notice if the classical-only fallback comes back.
- **After deployment, a probe.** The gate cannot see your environment variables. Send each verifier a valid
  classical-only signature and require a rejection. Keep the probe running: it catches a verifier restarted with an old
  configuration.

**Rollback:** back to `sign-hybrid`. That reopens the downgrade window, so treat it as an incident.

## Framing

Keep the field you have. The hybrid signature goes in the **same** JSON field or header as the old one:

```text
"AEGIS-HYBRID-2" (14 bytes) | u16 big-endian length of the classical signature | classical signature | ML-DSA signature
```

Both halves sign `"AEGIS-HYBRID-2" || 0x00 || payload`, not the bare payload, so a half cut out of a hybrid signature
does not verify on its own.

Do not add a `pqc_sig` field beside `sig`. Old verifiers ignore it and new ones can be stripped of it, so an attacker
deletes the field and is back to forging Ed25519. Aegis HOLDs patches that do this (`wire contract`).

JSON body, before and after. Only the length of `sig` changes:

```json
{"kid": "orders-2026", "payload": "eyJvcmRlciI6NDJ9", "sig": "<86 characters>"}
{"kid": "orders-2026", "payload": "eyJvcmRlciI6NDJ9", "sig": "QUVHSVMtSFlCUklELTIAQ...<4,519 characters>"}
```

HTTP header:

```http
POST /webhooks/orders HTTP/1.1
Content-Type: application/json
X-Signature: QUVHSVMtSFlCUklELTIAQ...<4,519 characters>
```

A header this long fits the common 8 KB limits, but leaves little room for a cookie or a bearer token beside it. Prefer
the body when you control both ends.

This script shows all three phases and both framings. Your repository gets the helper as `aegis_pqc_rollout.py`:

<!-- test: phases -->
```python
import base64, json
from aegis.data import aegis_pqc_rollout as rollout      # in your repository: import aegis_pqc_rollout as rollout
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

ed = Ed25519PrivateKey.generate()
ml_pk, ml_sk = ml_dsa_65.keygen()

def sign(mode, payload):
    return rollout.sign(mode, payload, ed.sign, lambda m: bytes(ml_dsa_65.sign(ml_sk, m)))

def check(call):                                         # both libraries raise on a bad signature
    try:
        call()
        return True
    except Exception:
        return False

def verify(mode, payload, sig):
    return rollout.verify(mode, payload, sig,
                          lambda s, m: check(lambda: ed.public_key().verify(s, m)),
                          lambda s, m: check(lambda: ml_dsa_65.verify(ml_pk, m, s)))

b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
payload = json.dumps({"order": 42}, separators=(",", ":")).encode()

classical = sign("accept-both", payload)                 # phase 1: nothing changes on the wire
hybrid = sign("sign-hybrid", payload)                    # phase 2
assert (len(classical), len(hybrid)) == (64, 3389)
assert (len(b64(classical)), len(b64(hybrid))) == (86, 4519)
assert b64(hybrid).startswith("QUVHSVMtSFlCUklELTIAQ")

assert verify("accept-both", payload, classical) and verify("accept-both", payload, hybrid)      # phase 1
assert verify("sign-hybrid", payload, classical) and verify("sign-hybrid", payload, hybrid)      # phase 2
assert verify("hybrid-only", payload, hybrid)                                                    # phase 3
assert not verify("hybrid-only", payload, classical), "classical-only fallback is still open"
assert not verify("classical", payload, hybrid)                                                  # why old verifiers drain first

body = json.dumps({"kid": "orders-2026", "payload": b64(payload), "sig": b64(hybrid)})
header = {"X-Signature": b64(hybrid)}
print(len(body), len(header["X-Signature"]))
```

## Sizing checklist

### Database columns

| Stored as | Ed25519 today | Size for ML-DSA-65 | Size for ML-DSA-87 |
|---|---|---|---|
| Raw bytes | `BINARY(64)` | `VARBINARY(3389)` | `VARBINARY(4707)` |
| base64url | `VARCHAR(86)` | `VARCHAR(4519)` | `VARCHAR(6276)` |
| base64, padded | `VARCHAR(88)` | `VARCHAR(4520)` | `VARCHAR(6276)` |
| Hex | `CHAR(128)` | `VARCHAR(6778)` | `VARCHAR(9414)` |
| PostgreSQL | `BYTEA` | `BYTEA`, no change | `BYTEA`, no change |

Choose `VARBINARY(8192)` if you do not want to do this again for ML-DSA-87. An RSA or ECDSA classical half adds its own
length: RSA-2048 is 256 B instead of 64.

- [ ] Widen columns **before** phase 2, including replicas, archives, warehouse tables and audit logs.
- [ ] Remove fixed-length checks such as `CHECK (length(sig) = 64)`, in the database and in the application.
- [ ] Turn off silent truncation (MySQL strict mode on). A truncated signature is lost.
- [ ] Drop indexes on the signature column. PostgreSQL B-tree rows stop at about 2.7 KB and InnoDB index keys at 3,072 B.
      Index a SHA-256 of the signature if you need lookups.
- [ ] Never use the signature as a cache key, deduplication key or primary key. ML-DSA signatures are randomized, so
      signing twice gives two different values.
- [ ] Recalculate storage: 100 million rows go from about 6 GB to about 340 GB of raw signatures.

### Transport

- [ ] Headers. Common defaults are 8 KB for nginx and Apache, and 16 KB in total for Node.js. Check every hop.
- [ ] Cookies stop at about 4 KB in browsers. A hybrid signature **does not fit**; move it to the body or a server session.
- [ ] URLs. Do not put a hybrid signature in a query string.
- [ ] Queues and logs. Check message attribute limits and log line truncation.
- [ ] Datagrams. A hybrid signature does not fit in one 1,500-byte packet.
- [ ] Request size alarms and WAF rules that flag long headers.

`aegis remediate` HOLDs an item when the code declares a limit the hybrid cannot fit (`size budget`). It reads code, not
your infrastructure, so the list above is still yours to walk.
