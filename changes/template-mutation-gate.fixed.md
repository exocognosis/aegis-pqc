- The mutation gate of the four template commands (`aegis migrate`, `migrate-kex`, `migrate-go`, `migrate-rs`) did not
  test its mutants. It truncated each mutant file before reading it, so every mutant was an empty file and every kill was
  an import or build error. Three mutants had also drifted from their templates and were skipped without failing the
  gate, among them "ML-DSA verification removed" for Go and Rust. The gate now writes the real mutant, fails when a
  mutant no longer applies, and never counts a mutant that does not build as killed. The generated tests gained the
  cases this exposed as missing (hybrid header checked; ML-DSA half verified, not just decoded). **SHIP bundles from
  these four commands made by earlier versions do not show that the tests catch PQC removal: run them again.**
  `aegis remediate` and MCP runs use a different gate and are not affected.
