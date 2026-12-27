# Signed image and provenance

**Status: prepared, not yet run.** `.github/workflows/supply-chain.yml` has
never run on GitHub, and it has been switched off there since 2026-12-26, so
that a merge into `main` cannot publish an image by itself. No image has been
published, signed or attested, and no Scorecard result exists. The commands below
are written from the tools' documentation and the pinned binaries' help text;
none has been run against a published image.

## What a run does

It runs only on a push to `main` or a manual dispatch, and refuses to publish
from any ref but `main`. It never runs on a pull request.

| Job | Steps, in order | Token scopes beyond reading |
|---|---|---|
| `publish signed image` | build the `Dockerfile`; run the image stage of the gate on it; write a CycloneDX SBOM with Trivy; push to `ghcr.io/zacharon/secure-pipeline:<commit>`; sign the digest with cosign (keyless); attach the SBOM as a cosign attestation; record build provenance with `actions/attest-build-provenance`; verify the signature and attestation | `packages`, `id-token`, `attestations` |
| `openssf scorecard` | score the repository; keep the SARIF; upload it to code scanning | `security-events` |

An image that fails the gate stops the job before the login and the push.

## Before the first run

Read these first, because once the workflow is switched on, merging to `main`
can start the publish.

1. **Publishing is public and permanent in part.** Keyless signing writes an
   entry to Sigstore's public transparency log (Rekor) naming this repository,
   workflow and ref. It cannot be removed.
2. **Switched on, it can start by itself.** Merging into `main` is a push, and
   each push would publish again. Whether pushes start runs here is recorded in
   the [trigger investigation](github-trigger-investigation.md).
3. **To publish only when you choose,** switch the workflow on, start it by hand,
   and switch it off again when it has finished (commands below).

## First run

```
gh workflow enable supply-chain.yml --repo Zacharon/secure-pipeline
gh workflow run supply-chain.yml --repo Zacharon/secure-pipeline --ref main
gh run list --repo Zacharon/secure-pipeline --workflow supply-chain.yml
gh run watch RUN_ID --repo Zacharon/secure-pipeline
gh workflow disable supply-chain.yml --repo Zacharon/secure-pipeline
```

The run summary ends with a line `published ghcr.io/zacharon/secure-pipeline@sha256:...`.

### Package visibility

A package published for the first time may be private. If a command below asks
for a login, open the package page (repository front page, Packages), then
Package settings, then Change visibility. GitHub does not let a public package
be made private again.

## Verify from your own machine

Get cosign the same checksum-verified way the workflow does (it lands in
`.tools/bin`):

```
python scripts/install_scanners.py cosign
```

Then, in Git Bash, with the digest from the run summary:

```
IMAGE=ghcr.io/zacharon/secure-pipeline@sha256:PASTE_DIGEST
IDENTITY=https://github.com/Zacharon/secure-pipeline/.github/workflows/supply-chain.yml@refs/heads/main
ISSUER=https://token.actions.githubusercontent.com

# 1. The signature was made by this workflow on main.
.tools/bin/cosign verify --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$IMAGE"

# 2. The SBOM attestation, signed by the same identity.
.tools/bin/cosign verify-attestation --type cyclonedx \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$IMAGE" > sbom-attestation.json

# 3. Build provenance, checked by the GitHub CLI.
gh attestation verify "oci://$IMAGE" --repo Zacharon/secure-pipeline \
  --signer-workflow Zacharon/secure-pipeline/.github/workflows/supply-chain.yml
```

A control that should fail, so you know the check can say no: repeat command 1
with `@refs/heads/other` at the end of `IDENTITY`. It must exit non-zero.

## Evidence to keep

Save the output of the three commands and the control, the run URL and the
digest under `evidence/supply-chain/`, then change the status line at the top
of this file and the "Prepared" list in the README. GitHub deletes run logs
after about 90 days, so save the log too:

```
gh run view RUN_ID --repo Zacharon/secure-pipeline --log > evidence/supply-chain/run.log
```

## Limits

- The publish job does not wait for the `security-gate` workflow. It runs the
  image stage itself; the other stages are enforced only by the ruleset on
  `main`.
- A signature says which workflow built the image. It does not say the image
  has no vulnerabilities, and an advisory published later does not remove it.
- The image is not reproducible: `apk upgrade` takes whatever fixes exist on
  the day.
- The Scorecard action is pinned by commit, but at that commit it pulls its
  container image by version tag, not by digest.
- Scorecard documents `workflow_dispatch` as experimental. Its results are not
  published to the public Scorecard API (`publish_results: false`), so there is
  no badge.
