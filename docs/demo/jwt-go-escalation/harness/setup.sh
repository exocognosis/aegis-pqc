#!/bin/sh
# Clean-environment setup for an unattended Aegis MCP run, using the one-command setup. No step needs a human.
# Usage: setup.sh <aegis-git-ref> <run-dir> [<target-url> <target-commit> [<target-name>]]
set -eu
REF="$1"; RUN="$2"
TARGET_URL="${3:-https://github.com/sneg55/airlock}"
TARGET_COMMIT="${4:-4663d54cbfa1fdd66305313e198e76b8de974d92}"
TARGET="${5:-$(basename "$TARGET_URL" .git)}"
PY="${PYTHON:-python3}"
mkdir -p "$RUN" && cd "$RUN" && RUN="$(pwd)"
git clone -q https://github.com/exocognosis/aegis-pqc aegis-src && git -C aegis-src checkout -q "$REF"
git -C aegis-src rev-parse HEAD > aegis-commit.txt
"$PY" -m venv venv && venv/bin/pip install -q -e "aegis-src[mcp]" > pip.log 2>&1
venv/bin/pip freeze > pip-freeze.txt
mkdir -p ws && git clone -q "$TARGET_URL" ws/"$TARGET" && git -C ws/"$TARGET" checkout -q "$TARGET_COMMIT"
git -C ws/"$TARGET" remote get-url origin > target-origin.txt
# The one setup line: signing key (created, none exists yet) + the sandbox image matching the target's Python.
# No AEGIS_SANDBOX_IMAGE export: runs pick that image per repository.
mkdir -p home && export AEGIS_HOME="$RUN/home"
unset AEGIS_SANDBOX_IMAGE
venv/bin/aegis setup ws/"$TARGET" > setup.txt 2>&1
sed -n 's/.*fingerprint: \([0-9a-f]\{64\}\).*/\1/p' setup.txt > signer-fingerprint.txt
IMAGE="$(sed -n 's/^runs on this repository pick \([^ ]*\) automatically.*/\1/p' setup.txt)"
echo "$IMAGE" > sandbox-image-tag.txt
docker image inspect "$IMAGE" --format '{{.Id}}' > sandbox-image-id.txt
cat > env.sh <<ENV
export AEGIS_HOME="$RUN/home"
unset AEGIS_SANDBOX_IMAGE
export TARGET="$TARGET"
export TEST_IMAGE="$IMAGE"   # for the agent's own local test runs only; Aegis picks it by itself
ENV
echo "setup ok: aegis $(cat aegis-commit.txt) signer $(cat signer-fingerprint.txt) image $IMAGE"
