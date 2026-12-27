- **A work item could be READY after tests that do not cover it.** One test command was picked for the whole repository,
  so a Rust item in a subfolder passed on an unrelated Python test, and a workspace member passed on the root crate's
  tests. Each item is now judged by the tests of its own Go module or Cargo workspace, with its own dependencies and
  baseline, and holds when it has none. Mixed repositories list each project under `projects` in the report.
- Rust documentation tests can run in the sandbox. They are linked and run in the temporary directory, which was mounted
  without permission to run programs, so a project with doc tests always held.
- Rust and Go projects below the repository root are resolved, tested and given new dependencies in place.
- A repository with links into a git submodule that is not checked out no longer stops with a traceback. The links are
  listed under `skipped_links`, and a failing baseline names the missing submodules.
- A Cargo target path that leaves its crate but stays in the repository is accepted.
- The TLS step keeps a crate in its own Cargo workspace when another project depends on it.
