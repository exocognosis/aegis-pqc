# Suppressions and baselines

Silence known noise without code changes, and never invisibly. Implementation: `aegis/suppress.py`.

## Suppression file

`<repo>/.aegis/suppressions.json` is picked up automatically (or pass `--suppressions FILE` to `aegis scan`):

```json
{"version": 1,
 "suppressions": [
   {"id": "F1-3da7b999e94a7452d660baa5b35440c7", "reason": "SSH key-type identifier, not a usage",
    "expires": "2027-06-30", "author": "security@example.com"},
   {"path": "app/report/*.py", "rule": "RSA_KEYGEN", "reason": "\"RSA\" is the South Africa region code here",
    "expires": "2027-06-30", "author": "security@example.com"}
 ]}
```

- Match by stable finding id (`F1-…`, survives line shifts), or by path glob + rule id.
- `reason`, `expires` (ISO date) and `author` are required. Loading fails closed: unknown keys, a missing or empty
  field, a bad date, an unknown rule, or both/neither match kinds stop the scan with an error.
- An entry past its `expires` date is **not applied**; it is listed under `suppressions.expired` and the CLI prints a
  note. Entries that matched nothing are listed under `suppressions.unused`.

## Baseline

`aegis scan <repo> --write-baseline baseline.json` records every current finding id. A later
`aegis scan <repo> --baseline baseline.json` (a whole previous `inventory.json` also works) marks findings whose id is
in the baseline `baseline: true` and reports `baseline.known`, `baseline.new` and `baseline.resolved` (ids in the
baseline that no longer occur).

## What silencing does

| | Suppressed / in baseline |
|---|---|
| Inventory (`findings`, `finding_count`) | kept, with `suppression` {reason, expires, author, match} or `baseline: true` |
| Ranking: exposure counts, `by_algorithm`, mapper, call-graph hotspots, CBOM, planner | excluded |
| Remediation planning | unplanned with reason `suppressed: <reason>` or `in baseline: accepted known finding` |
| Patch protection (`lost_findings`) | still protected: a patch may not change or remove it |
| Signed bundles | the inventory records the suppression file's SHA3-256 and the applied ids; the bundle signs the inventory hash, so editing the file changes a signed hash |
