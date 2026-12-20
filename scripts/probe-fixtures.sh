#!/usr/bin/env bash
# aegis-probe against real peers (OpenSSL 3.5.x s_server, OpenSSH 10.x sshd) in local containers.
# Each case states the server configuration and the exit code / verdict the probe must produce.
# Online step: building the fixture image (apk). The probes themselves only touch 127.0.0.1.
set -euo pipefail
source "$(dirname "$0")/core-env.sh"
PROBE="${AEGIS_PROBE_BIN:-$CORE_DIR/target/release/aegis-probe}"
[ -x "$PROBE" ] || (cd "$CORE_DIR" && cargo build --release --locked -q -p aegis-probe)
IMG=aegis-probe-fixtures:local
docker build -q -t "$IMG" "$CORE_DIR/tests/probe-fixtures" >/dev/null
ids=()
cleanup() { [ ${#ids[@]} -eq 0 ] || docker rm -f "${ids[@]}" >/dev/null 2>&1 || true; }
trap cleanup EXIT
tls() { # port groups [extra]
  ids+=("$(docker run -d -p "127.0.0.1:$1:4433" "$IMG" openssl s_server -quiet -accept 4433 -tls1_3 \
      -cert /cert.pem -key /key.pem -groups "$2" ${3:-} -naccept 100)")
}
ssh() { # port kexalgorithms
  ids+=("$(docker run -d -p "127.0.0.1:$1:22" "$IMG" /usr/sbin/sshd -D -e -o "KexAlgorithms=$2")")
}
tls 14431 "X25519MLKEM768:X25519:P-256"
tls 14432 "X25519MLKEM768:SecP384r1MLKEM1024"
tls 14433 "X25519:P-256"
tls 14434 "X25519:X25519MLKEM768" "-serverpref"
ssh 14441 "mlkem768x25519-sha256,curve25519-sha256"
ssh 14442 "mlkem768x25519-sha256"
ssh 14443 "curve25519-sha256,ecdh-sha2-nistp256"
ssh 14444 "sntrup761x25519-sha512@openssh.com"
sleep 3
fail=0
check() { # name expected-exit expected-substring args...
  local name="$1" want="$2" needle="$3"; shift 3
  set +e; out="$("$PROBE" "$@" 2>/dev/null)"; got=$?; set -e
  if [ "$got" = "$want" ] && grep -q -- "$needle" <<<"$out"; then r=ok; else r=MISMATCH; fail=1; fi
  printf '%-44s exit=%s (want %s)  %-8s %s\n' "$name" "$got" "$want" "$r" "$needle"
}
check "tls hybrid-first + classical, pqc-required" 1 CLASSICAL_FALLBACK_ENABLED tls --target 127.0.0.1:14431
check "tls hybrid-first + classical, transitional" 0 '"selected": "X25519MLKEM768"' tls --target 127.0.0.1:14431 --mode transitional
check "tls PQC-only groups, pqc-required"          0 '"compliant": true'      tls --target 127.0.0.1:14432
check "tls classical-only groups"                  1 NO_PQC_KEX               tls --target 127.0.0.1:14433 --mode transitional
check "tls server prefers classical"               1 CLASSICAL_PREFERRED      tls --target 127.0.0.1:14434 --mode transitional
check "tls auth never inferred from kex"           0 '"auth_state": "not_observed' tls --target 127.0.0.1:14432
check "ssh mlkem + curve25519, pqc-required"       1 CLASSICAL_FALLBACK_ENABLED ssh --target 127.0.0.1:14441
check "ssh mlkem + curve25519, transitional"       0 '"kex_state": "mixed"'   ssh --target 127.0.0.1:14441 --mode transitional
check "ssh mlkem-only, pqc-required"               1 KEX_NOT_AUTH             ssh --target 127.0.0.1:14442
check "ssh classical-only"                         1 NO_PQC_KEX               ssh --target 127.0.0.1:14443 --mode transitional
check "ssh sntrup-only (not FIPS 203)"             1 NON_STANDARD_PQC         ssh --target 127.0.0.1:14444 --mode transitional
check "unreachable target"                         2 ''                       tls --target 127.0.0.1:1
exit $fail
