- `aegis setup <repo>`: the one setup line for both migration paths. It creates the bundle signing key only if none
  exists, and builds the sandbox image whose Python matches the repository (or the Rust image) when it is missing or
  was built by another Aegis version (images now carry an `org.aegis-pqc.version` label). Runs (`remediate`,
  `preflight`, MCP tools, fleet claims) pick that local image per repository; `--image` and `AEGIS_SANDBOX_IMAGE`
  still win, and without a local build the published image is used as before.
- `aegis remediate` runs the zero-token preflight before any model call and runs only READY items; with none READY it
  prints the HOLDs and exits 1 without calling the model. Answer-book replays are unchanged.
- `aegis mcp` logs a readiness line on start (signer fingerprint or the setup hint, and the sandbox image).
- The Python-mismatch HOLD and the missing-image hint now name `aegis setup <repo>`.
- README Quickstart: one install-and-setup line, then either driver (Aegis's agent loop with your model, or your MCP
  coding agent).
