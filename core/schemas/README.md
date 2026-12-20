# Vendored schemas (ADR 0001 Phase 4)

Fetched once on 2026-12-19 and pinned below; tests validate against these copies and never fetch. The Core binary
does not read them (no run-time schema validation, no network).

- CycloneDX 1.6: `https://raw.githubusercontent.com/CycloneDX/specification/e833d732337dd33aceb45ff1991f896796f1e5e7/schema/<file>`
  (tag `1.6.2`). `bom-1.6.schema.json` references `spdx.schema.json` and `jsf-0.82.schema.json` by relative name.
  Licence: Apache-2.0 (CycloneDX specification repository).
- SARIF 2.1.0: `https://raw.githubusercontent.com/oasis-tcs/sarif-spec/a560296ca8c921f3bdb8d4a8db57ab83dae968a7/sarif-2.1/schema/sarif-schema-2.1.0.json`
  (OASIS SARIF TC; `id` = the 2.1.0 errata01 schema URI). Licence: OASIS IPR policy (see the sarif-spec repository).

| File | Bytes | SHA-256 |
|---|---|---|
| `bom-1.6.schema.json` | 262666 | 18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d |
| `jsf-0.82.schema.json` | 8058 | 8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae |
| `sarif-schema-2.1.0.json` | 112768 | c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e |
| `spdx.schema.json` | 14830 | c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6 |
