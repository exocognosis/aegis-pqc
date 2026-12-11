- Go remediation runs fully sandboxed. `aegis remediate` now fills a Go module cache in the networked resolve phase
  (`go mod download` through the allowlisting proxy, `proxy.golang.org`, its download store `storage.googleapis.com` and `sum.golang.org` only; only go.mod and go.sum
  are staged, nothing is built) and runs `go test` in the `--network none` sandbox with the cache mounted read-only
  (`GOPROXY=off`, `-mod=readonly`, `GOTOOLCHAIN=local`). A dependency Aegis adds with `go get` (circl) gets its own
  cache. The go.mod, go.sum and module-cache hashes are bound into the signed bundle. A `go.work`, a committed
  `vendor/` directory, a `replace` to a local path, or a `go` directive newer than the image toolchain HOLDs with a reason.
- New Go sandbox image (`docker/sandbox-go.Dockerfile`, `aegis sandbox build --go`, tag `aegis-sandbox-go:local`),
  picked automatically for a repository with a root go.mod; `aegis setup` builds it. `aegis qualify` caches the shipped
  tree's modules for the hidden Go acceptance tests under Docker.
