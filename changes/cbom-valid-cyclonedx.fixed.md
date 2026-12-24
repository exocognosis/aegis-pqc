- The Python plane's CBOM is now valid CycloneDX 1.6 (checked against the vendored schema): no top-level `summary`, real
  `primitive` values, TLS and X.509 findings as `protocol` and `certificate` assets, and `evidence.occurrences` instead of
  `evidence.locations`. Consumers that read the old fields need the new ones.
- `aegis cbom <repo> [--policy P] [--out FILE]` writes the CBOM alone. `--for dependency-track` writes the assets as `data` components,
  because Dependency-Track 4.14.8 accepts a CBOM upload and then fails to process its `cryptographic-asset` components.
