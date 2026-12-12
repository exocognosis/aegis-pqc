- `aegis fuzz` now also throws malformed input at the migrated API. Signatures are truncated at every
  header and field boundary, oversized by up to 4 KiB, replaced by random bytes, and given a corrupted
  u16 length field: `verify` must return `False` without raising. Key-exchange transcripts are
  truncated, oversized and randomised: `respond` must raise or return a different secret. A verifier
  that raises on any input is now reported as a `verify_raised` failure, where before it crashed the
  harness.
