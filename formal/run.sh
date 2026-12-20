#!/usr/bin/env bash
# Run the ProVerif models in the pinned image with --network=none and compare against formal/expected.txt.
# Exit 0 = every result as expected, 1 = a result differs, 2 = the prover could not run.
set -euo pipefail
cd "$(dirname "$0")"
IMG="${AEGIS_PROVERIF_IMAGE:-aegis-proverif:2.05}"
docker image inspect "$IMG" >/dev/null 2>&1 || { echo "build first: docker build -t $IMG -f formal/Dockerfile.proverif formal" >&2; exit 2; }
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
cp downgrade.pv "$work/auth_pq.pv"
sed 's|(\* LEAK \*)|out(c, skS);|' downgrade.pv > "$work/quantum.pv"
# mktemp -d is 0700; the proverif image runs as a non-root user with a different uid, which then cannot traverse the
# read-only mount. Make the dir and the models world-readable so /w/<model>.pv is readable inside the container.
chmod 0755 "$work"; chmod 0644 "$work"/*.pv
: > "$work/got.txt"
for m in auth_pq quantum; do
  docker run --rm --network=none -v "$work":/w:ro "$IMG" "/w/$m.pv" > "$work/$m.log" 2>&1 || { cat "$work/$m.log" >&2; exit 2; }
  grep '^RESULT' "$work/$m.log" | sed -E "s/^/$m /; s/([a-z])_[0-9]+/\1/g" >> "$work/got.txt"
done
cat "$work/got.txt"
docker run --rm --network=none --entrypoint opam "$IMG" exec -- proverif -help 2>&1 | head -1 | sed 's/^/prover: /' || true
diff -u expected.txt "$work/got.txt" && echo "FORMAL: all results as expected"
