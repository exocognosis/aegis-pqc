# Offline and air-gapped installation

This page is for networks that block package downloads. You build a self-contained bundle on a connected host,
move it across, and install it with no network access. Every artifact in the bundle is pinned, and the release images
are signed.

**No release is published yet:** the PyPI wheel and the GHCR images below do not exist until the first `vX.Y.Z` tag. Until
then, skip step 1 and build the wheel and images from a checkout (`--images build` in step 2). They carry no Sigstore or
cosign signature.

| Artifact | Where it comes from | How you check it |
|---|---|---|
| `aegis-pqc` wheel | PyPI / GitHub release, built by `release.yml` | Sigstore bundle ([RELEASING.md](RELEASING.md#verifying-a-release-users)) |
| Scanner image `ghcr.io/exocognosis/aegis-pqc` | `container.yml` on a `vX.Y.Z` tag, linux/amd64 + linux/arm64 | `cosign verify` (keyless), SBOM + provenance attestations |
| Sandbox image `ghcr.io/exocognosis/aegis-sandbox-python` | same workflow | same |
| Offline bundle `aegis-offline-<version>-<platform>.tar.gz` | `tools/make-offline-bundle.sh`, run by you | outer `.sha256` (send it out of band) plus `SHA256SUMS` inside, which `install.sh` checks |

Both Dockerfiles pin their base image by multi-arch index digest. Python dependencies are pinned in
`requirements.txt` and `requirements-agents.txt`.

## Target requirements

- Linux on x86_64 or aarch64, glibc 2.34 or newer. That means RHEL/Rocky/Alma 9, Ubuntu 22.04 or later, or
  Debian 12 or later. The `pqcrypto` 1.0.0 wheels are `manylinux_2_34`, so RHEL 8 is not supported.
- CPython 3.11 or 3.12, the same minor version the bundle was built for. `python3 -m venv` must work (on
  Debian/Ubuntu that needs the `python3-venv` package).
- `sha256sum` or `shasum`, which nearly every distribution ships.
- Docker, but only if you load the images, which you need for `aegis remediate`. `aegis scan` needs no Docker.

## 1. Verify the release images (connected host, once a release is published)

Do this before you bundle images. Cosign signatures and attestations stay in the registry and do not travel inside a
`docker save` tarball. Check them here, record the digest, and pull by digest.

```bash
V=X.Y.Z   # the release you are bundling
for img in aegis-pqc aegis-sandbox-python; do
  cosign verify "ghcr.io/exocognosis/$img:$V" \
    --certificate-identity "https://github.com/exocognosis/aegis-pqc/.github/workflows/container.yml@refs/tags/v$V" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
done
```

`cosign verify` prints the verified digest (`"docker-manifest-digest": "sha256:..."`). The same digests appear in the
summary of the tag's "Container images" workflow run. To see the SBOM and SLSA provenance that BuildKit attached:

```bash
docker buildx imagetools inspect "ghcr.io/exocognosis/aegis-pqc@sha256:<digest>" --format '{{ json .SBOM }}'
docker buildx imagetools inspect "ghcr.io/exocognosis/aegis-pqc@sha256:<digest>" --format '{{ json .Provenance }}'
```

The attestation manifests are entries in the signed image index, so the cosign signature on the index digest covers
them too.

**Prefer a registry?** If you run an internal registry, you can mirror by digest with
`cosign copy ghcr.io/exocognosis/aegis-pqc@sha256:<digest> registry.internal/aegis-pqc`, which copies the image
together with its signature. You can then re-verify inside the closed network. `cosign verify --offline` checks the
transparency-log proof stored with the signature instead of querying Rekor. It still needs the Sigstore trusted root,
which you can copy from the connected host. This path has not been tested by the project; the bundle path below has.

## 2. Build the bundle (connected host)

From a checkout of the release tag (`git checkout vX.Y.Z`), or of a pinned commit until a release exists:

```bash
# Once a release is published (recommended for partners): the Sigstore-verified wheel and cosign-verified GHCR images
# (set V as in step 1):
pip download aegis-pqc==$V --no-deps -d dist/      # then verify it per docs/RELEASING.md
tools/make-offline-bundle.sh --arch x86_64 --python-version 3.12 \
  --wheel dist/aegis_pqc-$V-py3-none-any.whl --images pull

# Works today: build the wheel and the images from this checkout:
tools/make-offline-bundle.sh --arch aarch64 --python-version 3.11 --images build

# Scanner only, no images:
tools/make-offline-bundle.sh
```

| Option | Meaning |
|---|---|
| `--arch x86_64\|aarch64` | Target CPU (default: the build host's) |
| `--python-version 3.11\|3.12` | Target CPython (default 3.12) |
| `--glibc X.Y` | Oldest target glibc (default 2.34). Wheels newer than this are not accepted |
| `--wheel PATH` | Use this `aegis-pqc` wheel instead of building one |
| `--with SPEC` | Add an extra requirement, e.g. `'anthropic[bedrock]'`, `'anthropic[vertex]'` or `boto3` (KMS signing) |
| `--images none\|build\|pull` | Leave images out, build them locally, or pull them from GHCR. `pull` runs `cosign verify` and fails if verification fails. Locally built images are tagged `<version>-local`, so they are never mistaken for the signed release |
| `--no-verify` | With `--images pull`, skip cosign. Not recommended; the bundle `MANIFEST` records `images_cosign_verified=NO` |

The build host needs network access to PyPI, plus Docker and cosign when you bundle images. The script downloads
**binary wheels only** for the target platform (`pip download --only-binary=:all: --platform ... --python-version ...`),
constrained to the repository's pins. If any dependency has no wheel for the target, the build fails; nothing is left
to compile on the target.

`requirements*.txt` pin only the direct dependencies. Transitive dependencies (pydantic, httpx2, cffi and others)
resolve to the newest compatible release on the day you build. The bundle's `constraints.txt` then freezes exactly
what was downloaded, so every install from one bundle is identical. Keep the bundle you validated rather than
rebuilding it for each site. The output is:

```text
dist/aegis-offline-<version>-linux-<arch>-py<X.Y>.tar.gz
dist/aegis-offline-<version>-linux-<arch>-py<X.Y>.tar.gz.sha256
```

Inside the tarball:

```text
install.sh  SHA256SUMS  MANIFEST  constraints.txt  extra-requirements.txt
wheelhouse/*.whl                    aegis-pqc + every dependency (32 wheels with the agents extra)
images/aegis-pqc.tar                (with --images) docker save of the scanner image
images/aegis-sandbox-python.tar     (with --images) docker save of the sandbox image
images.txt                          image ref, image ID, and the verified registry digest
```

## 3. Transfer

Copy the `.tar.gz` across with your usual transfer process. Send the `.sha256` value through a separate channel,
such as the change ticket or a signed email, so the receiving side can confirm it got the file you built. If you want
a signature rather than a hash, `cosign sign-blob` the tarball on the build host and `cosign verify-blob` it on the
receiving side.

## 4. Install (closed network)

```bash
sha256sum -c aegis-offline-<version>-<platform>.tar.gz.sha256      # or compare against the value sent out of band
tar -xzf aegis-offline-<version>-<platform>.tar.gz
sh aegis-offline-<version>-<platform>/install.sh --venv /opt/aegis
/opt/aegis/bin/aegis scan path/to/repo --out report/
```

`install.sh` is POSIX sh and never uses the network. It:

1. checks every file against `SHA256SUMS` and refuses to continue if a file was changed, added (an extra wheel could
   shadow a pinned one) or removed;
2. checks that the host's OS, CPU and Python version match the bundle;
3. runs `pip install --no-index --find-links wheelhouse --only-binary=:all: -c constraints.txt "aegis-pqc[agents]==<version>"`.
   It sets `PIP_CONFIG_FILE=/dev/null`, so a local `pip.conf` cannot redirect it;
4. runs `docker load` on each image in `images/`. If the bundle contains images and Docker is missing, it fails
   loudly; pass `--no-images` to skip them on purpose.

Other flags: `--python /path/to/python3.12` picks the interpreter. `--images-only` verifies the bundle and only loads
the images, for when Python and Docker run on different hosts. If you leave out `--venv`, it installs into the chosen
interpreter's environment.

## 5. What still needs the network

`aegis scan`, `aegis verify`, attestation and every other command that does not call a model run fully offline.

`aegis remediate` makes outbound connections only for the following:

| Connection | Who sets it | Notes |
|---|---|---|
| **Model endpoint** | operator: `--provider` / `--base-url` / `--region` / `--project` | The only connection a remediation needs. Point it at the partner's own endpoint: `--provider openai-compat --base-url https://llm.internal/v1` (https, or `http://localhost`/`127.0.0.1`), or a Bedrock/Vertex/Foundry endpoint reachable from the closed network. Bedrock and Vertex need the matching SDK extra in the bundle (`--with 'anthropic[bedrock]'` or `--with 'anthropic[vertex]'`). |
| Dependency-resolve phase (optional) | operator: `--index-url` / `--egress-host` | Installs the *target repository's* dependencies into a cache before the offline test run. It goes only through the allowlisting egress proxy, which reaches the index host and nothing else. Point it at a partner-internal index: `--index-url https://pypi.internal/simple` (https is required with the docker sandbox). Add `--egress-host files.internal` if the index serves files from another host. `--no-resolve-deps` turns the phase off. |
| AWS KMS (optional) | `AEGIS_SIGNER=kms` | Only when the signing key is kept in KMS. Add `--with boto3` to the bundle and allow the KMS endpoint, or a VPC endpoint for it. |

Tests run in the sandbox with `--network none`. The egress proxy runs from the sandbox image, so it adds no extra
image.

**Pass the loaded sandbox image explicitly.** `aegis remediate` defaults to `--image python:3.12-slim-bookworm`.
If that image is missing locally, Docker tries to pull it from Docker Hub, which fails in a closed network:

```bash
/opt/aegis/bin/aegis remediate path/to/repo --out out \
  --image ghcr.io/exocognosis/aegis-sandbox-python:<version> \
  --provider openai-compat --base-url https://llm.internal/v1 --model <model> \
  --index-url https://pypi.internal/simple
```
