#!/usr/bin/env bash
# Mechanical plane boundary for the Deterministic Core (ADR 0001): the Core's normal dependency graph must contain
# no networking, async-runtime, TLS or LLM-SDK crates. Exit 0 = clean, 1 = a denied crate is present.
set -euo pipefail
source "$(dirname "$0")/core-env.sh"
cd "$CORE_DIR"
DENY='^(reqwest|hyper|hyper-[a-z-]+|h2|tokio|tokio-[a-z-]+|async-std|ureq|curl|curl-sys|isahc|surf|attohttpc|openssl|openssl-sys|native-tls|rustls|rustls-[a-z-]+|webpki|webpki-roots|socket2|mio|tungstenite|async-openai|anthropic[a-z-]*|openai[a-z-]*|llm[a-z-]*)$'
tree() { cargo tree --locked --offline -e normal,build --prefix none --format '{p}' "$@" 2>/dev/null \
  || cargo tree --locked -e normal,build --prefix none --format '{p}' "$@"; }
# Whole workspace (aegis-probe included: it uses std sockets only, never a networking crate).
crates="$(tree --workspace | awk '{print $1}' | sort -u)"
# The aegis-core binary must not link the probe at all.
if tree -p aegis-core | awk '{print $1}' | grep -qx aegis-probe; then
  echo "aegis-core depends on aegis-probe: the scan/check binary must stay socket-free" >&2; exit 1
fi
bad="$(printf '%s\n' "$crates" | grep -E "$DENY" || true)"
echo "core dependency graph: $(printf '%s\n' "$crates" | wc -l | tr -d ' ') crates"
if [ -n "$bad" ]; then echo "DENIED crates in Core graph:" >&2; echo "$bad" >&2; exit 1; fi
# Source-level: no std::net / process spawning in Core crates.
# Source-level: no sockets or process spawning in any Core crate except aegis-probe (sockets, explicit --target only).
if grep -rnE 'std::net|TcpStream|UdpSocket|std::process::Command' $(ls -d crates/*/src | grep -v aegis-probe); then
  echo "network or process use in Core sources" >&2; exit 1
fi
echo "boundary OK: no network, TLS, async-runtime or LLM crates; aegis-core links no probe; sockets only in aegis-probe"
