- Large Rust workspaces need far less disk: the sandbox builds without debug info or incremental state, and on macOS
  tree copies are APFS clones.
- Go and Rust mutants meet the tests of their own package first; the whole suite runs only for a mutant those miss. The
  result is the same, in a fraction of the time on a large repository. The run record names the first command.
