# Releasing

Every change reaches `main` through a pull request, squash-merged, after the `pr-gate` check passed. **Every merge is a
release**: the `release` workflow builds, attests and publishes it. Deploying a release stays a manual step (a restart
locks the gate until somebody unlocks it with a passkey, so there is nothing to gain from deploying automatically).

**The exception: documentation.** A pull request that changes only `*.md` files and `docs/**` is decided by its
files, not by a label: `pr-gate` still runs and passes (it is the required check) but skips vet, the tests, the
cross-build and the image; its merge starts no release and takes no version number. A merge that changes only
documentation and `.github/**` is not a release either – the workflows are in no binary or image – but its pull
request runs the whole `pr-gate`. Anything else in the change (code, `examples/`, `Dockerfile`, `VERSION`) makes it
an ordinary release.

## Versions

`VERSION` holds `MAJOR.MINOR` and is changed by hand in a pull request when the line changes. The workflow adds the
PATCH: the highest existing tag `vMAJOR.MINOR.N` plus one, or `0` for a new line. Each merged pull request therefore
gets its own version (`v1.0.1`, `v1.0.2`, …); changing `VERSION` to `1.1` makes the next merge `v1.1.0`. The `pr-gate` check
refuses a `VERSION` that is not `MAJOR.MINOR` or that goes down. Tags `v*` are created by the workflow; do not create
them by hand – a manual tag starts nothing, but a higher PATCH would shift the numbering of the next release.

## What a release contains

- **Binaries** `agent-gate_<version>_<os>_<arch>[.exe]` (linux and windows, amd64 and arm64; linux also
  32-bit ARMv7 as `linux_armv7`) and `SHA256SUMS`.
- **The container image** `ghcr.io/jetsoft-cz/agent-gate:<version>` (linux/amd64); `:latest` points to the newest
  release for convenience – never deploy it, deploy the digest.
- **`deploy.json`**: `version`, `image`, `digest`, `ref` (`image@digest`) and `commit` – what a deployment pins.
- **Build provenance** (GitHub artifact attestations) for the binaries and the image. Verify before deploying:

  ```
  gh attestation verify oci://ghcr.io/jetsoft-cz/agent-gate@sha256:… --repo jetsoft-cz/agent-gate
  gh attestation verify agent-gate_v1.0.1_linux_amd64 --repo jetsoft-cz/agent-gate
  ```

The binaries and the image report their version (`agent-gate version`); a local build reports `dev`.

## Deploying

Take `deploy.json` from the release, verify the attestation of its digest, and point the platform at `ref`
(for App Service: `linuxFxVersion = DOCKER|ghcr.io/jetsoft-cz/agent-gate@sha256:…`; the package is public, no registry
credentials). Then restart and unlock (deploy.md §15, *Upgrading*).

## Repository settings (main)

A ruleset on `main`: pull request required, the `pr-gate` check required, no force push, no deletion; squash merge is the
only merge method; head branches are deleted after the merge. A ruleset on tags `v*` forbids moving and deleting them,
so a published release keeps pointing to the commit it was built from. Creating tags is not restricted: a ruleset cannot
exempt GitHub Actions in a repository, so forbidding creation would stop the release workflow too.
