#!/bin/sh
# ADR 0001 Phase 4 licensing isolation: core/ stands alone. Copies the tracked files under core/ (nothing else) to
# an empty directory and builds + tests there offline with the vendored crates; refuses include paths that leave
# core/; checks every vendored crate's licence against an allowlist.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
git -C "$here" ls-files -z core | (cd "$here" && xargs -0 tar cf -) | (cd "$tmp" && tar xf -)
# core/vendor is the air-gap carry (scripts/core-vendor.sh), not tracked: bring it along, nothing else.
[ -d "$here/core/vendor" ] || { echo "run scripts/core-vendor.sh first"; exit 2; }
cp -R "$here/core/vendor" "$tmp/core/vendor"
python3 - "$tmp/core/vendor" "$tmp/core" <<'PY'
import os, re, sys
core = os.path.realpath(sys.argv[2])
esc = []
for dp, _, fs in os.walk(os.path.join(core, "crates")):
    for fn in fs:
        if fn.endswith(".rs"):
            for rel in re.findall(r'include_(?:str|bytes)!\("([^"]+)"\)', open(os.path.join(dp, fn)).read()):
                t = os.path.realpath(os.path.join(dp, rel))
                if not t.startswith(core + os.sep):
                    esc.append(f"{os.path.join(dp, fn)}: {rel}")
if esc:
    sys.exit("include escapes core/:\n" + "\n".join(esc))
ALLOW = {"MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "Unicode-3.0", "Unicode-DFS-2016", "BSD-2-Clause",
         "BSD-3-Clause", "ISC", "Zlib", "Unlicense", "BSL-1.0", "0BSD", "CC0-1.0"}
bad = []
for d in sorted(os.listdir(sys.argv[1])):
    t = open(os.path.join(sys.argv[1], d, "Cargo.toml")).read()
    m = re.search(r'^license\s*=\s*"([^"]+)"', t, re.M)
    lic = m.group(1) if m else None
    terms = re.split(r"\s+(?:OR|AND)\s+|/|[()]", lic or "")
    if not lic or any(x.strip() and x.strip() not in ALLOW for x in terms):
        bad.append(f"{d}: {lic}")
print("\n".join(bad) if bad else f"vendored licences OK ({len(os.listdir(sys.argv[1]))} crates)")
sys.exit(1 if bad else 0)
PY
(cd "$tmp/core" && cargo --config .cargo/vendor-config.toml test -q --workspace --offline --locked >/dev/null 2>&1) || { echo "core/ does not build+test standalone"; exit 1; }
grep -q "Apache License" "$tmp/core/LICENSE" || { echo "core/LICENSE missing"; exit 1; }
echo "core isolation OK: builds and tests standalone from core/ + core/vendor (offline, locked); includes stay inside core/"
