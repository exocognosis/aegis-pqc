# Releasing Aegis-PQC

Releases are built and published by `.github/workflows/release.yml` when a `vX.Y.Z` tag is pushed. Nobody uploads
from a laptop: PyPI accepts the upload only from that workflow (trusted publishing), and every artifact is signed with
Sigstore by the same workflow identity.

## One-time setup (repository owner)

1. Create the GitHub environment `pypi` (Settings → Environments). Adding required reviewers makes every publish
   wait for a human approval.
2. On PyPI, add a trusted publisher for the project `aegis-pqc` (a pending publisher if the project does not exist
   yet): owner `exocognosis`, repository `aegis-pqc`, workflow `release.yml`, environment `pypi`.

## Cutting a release

1. Set `__version__` in `aegis/__init__.py` and run `python tools/changelog.py release X.Y.Z`: it moves the
   `## [Unreleased]` notes and every fragment in `changes/` under `## [X.Y.Z] - YYYY-MM-DD` and deletes the fragments
   (`preview` shows the notes first). Merge to `main`.
2. Optional dry run: run the Release workflow manually (Actions → Release → Run workflow). It builds, smoke-tests the
   wheel in a clean environment, writes the SBOM and signs, and publishes nothing.
3. Tag and push: `git tag -s vX.Y.Z -m "Aegis-PQC vX.Y.Z" && git push origin vX.Y.Z`.
4. The workflow checks that the tag matches the package version, then:
   - builds the sdist and wheel and runs `twine check`;
   - installs the wheel in a clean environment and scans `examples/vuln-sample`;
   - writes a CycloneDX SBOM (`aegis-pqc-X.Y.Z.cdx.json`);
   - signs the sdist, wheel and SBOM with Sigstore;
   - builds the Deterministic Core binaries with `--network=none` and writes the dependency manifest
     (`DEPENDENCY-MANIFEST.md`); both are listed in `SHA256SUMS`, which the signed SLSA provenance covers;
   - publishes the sdist and wheel to PyPI, with PEP 740 attestations;
   - creates the GitHub release with the CHANGELOG section as notes and attaches every file and its `.sigstore.json`
     bundle.

## Verifying a release (users)

No release has been published yet. These steps apply from the first `vX.Y.Z` tag; until then, install from a pinned
commit ([PILOT-RUNBOOK.md](PILOT-RUNBOOK.md#install-from-the-repository)).

```bash
pip download aegis-pqc==X.Y.Z --no-deps -d dist/
python -m pip install sigstore
python -m sigstore verify github dist/aegis_pqc-X.Y.Z-py3-none-any.whl \
  --bundle aegis_pqc-X.Y.Z-py3-none-any.whl.sigstore.json \
  --cert-identity "https://github.com/exocognosis/aegis-pqc/.github/workflows/release.yml@refs/tags/vX.Y.Z"
```

The `.sigstore.json` bundles and the SBOM are attached to the GitHub release. PyPI also shows the PEP 740
attestation for each distribution.
