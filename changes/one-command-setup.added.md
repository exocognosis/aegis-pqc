- `aegis setup <repo>`: the one setup line for both migration paths. It creates the bundle signing key only if none
  exists, builds the sandbox image whose Python matches the repository (or the Rust image), and saves the Python image
  as the default (`$AEGIS_HOME/sandbox.json`; `--image` and `AEGIS_SANDBOX_IMAGE` still win).
- `aegis remediate` runs the zero-token preflight before any model call and runs only READY items; with none READY it
  prints the HOLDs and exits 1 without calling the model. Answer-book replays are unchanged.
- `aegis mcp` logs a readiness line on start (signer fingerprint or the setup hint, and the sandbox image).
- README Quickstart: one install-and-setup line, then either driver (Aegis's agent loop with your model, or your MCP
  coding agent).
