# DIRECTION

How this repository was specified, what was decided and why, what went wrong
while building it, and how to check each claim in the README.

## 1. Goal brief

The project definition, verbatim from the owner's brief:

> 1. Automated Security Pipeline
>    - What it is: Set up a simple CI/CD pipeline using GitHub Actions to automatically scan code for vulnerabilities.
>    - Why it stands out: This mirrors real-world DevSecOps practices, showing you understand "shift-left" security.
>    - How to build it: Use a free GitHub account to create a repository, then add a workflow that runs a free scanner like Trivy to check for high-risk issues.

And the later item this repository also covers, verbatim:

> 3. Secure CI/CD Pipeline: Build a GitHub Actions pipeline that fails the build on high-severity findings, preventing risky code from reaching the main branch.

Working rules given with the brief: every gate ships with a negative control
it must fail on; every number in the README comes from a committed script;
say what was not run; no compliance claims.

## 2. Decisions

### Shape

| Decision | Alternatives | Why |
|---|---|---|
| One gate program (`gate/`) that CI and a laptop both run, with the scanners behind it | Call each scanner directly from workflow YAML | The policy then lives in one file instead of in six sets of scanner flags, the pass/fail decision is unit-testable, and "what CI does" can be reproduced with one command. Cost: the gate's own Python is now part of the trusted path. |
| Policy in `security/policy.toml`, strictly validated | Scanner-native flags (`--severity`, `--exit-code`) | A reader can see the whole gate in one screen. Unknown keys and a policy without HIGH and CRITICAL are refused, so the gate cannot be weakened silently. |
| HIGH and CRITICAL fail in every severity stage; `sast` also fails on MEDIUM at MEDIUM confidence or higher | HIGH and CRITICAL everywhere | Bandit has no CRITICAL and rates `pickle.loads` as MEDIUM (rule B301 in `reports/fixture-findings.txt`). With the plain default it passes. |
| Unfixed vulnerabilities are reported, not failed (`unfixed = "report"`) | Fail on them | Nobody can clear them by upgrading, so a failing build teaches people to add exceptions. They stay in the report and start failing the day a fix ships. The risk is stated in the README. |
| One exception route (`security/exceptions.toml`) with reason, owner, expiry; 90-day cap; scanner-native ignores disabled and their files treated as findings | `.trivyignore`, `# nosec`, `gitleaks:allow` | Those have no reason and never expire. |
| Negative control as a first-class command (`python -m gate control`) with required finding ids per stage in `fixtures/insecure/expected.toml` | Only assert "exit code non-zero" | A stage can fail for the wrong reason (a crash, a different finding). Requiring named ids makes "caught" mean something. |
| The fixture is excluded by path after scanning, with a counted, printed effect | Scanner `--skip-dirs` / exclude flags | Scanner-side excludes are invisible in the output. This way every report says how many findings the exclusion dropped, and a test asserts they are all under `fixtures/insecure/`. |
| Mutation tests on a copy of the real service (`tests/test_mutations.py`) | Rely on the fixture alone | The fixture is under an excluded path, so it does not prove the main scan path fails. These do. |
| A stage with nothing to scan is an ERROR | Treat as PASS | An empty scan is the most common way a security job goes green without checking anything. |
| Matrix job for the six tree stages, separate jobs for image, negative control and tests | Seven hand-written jobs; a composite action | Each stage still gets its own check (`gate / sca` and so on), with one copy of the steps. A composite action would have needed its own pin checking and Dependabot directory. |
| Gate writes SARIF itself | Each scanner's SARIF output | Code scanning then shows the gate's decision: failing findings as errors, reported-only as warnings, exceptions as suppressions with their reason. |
| SARIF upload only when the repository is public and the run is not from a fork | Always upload; never upload | Designed for the public case. Code scanning on a private repository needs GitHub Code Security, and a fork's token is read-only, so the step is skipped there instead of failing. SARIF is always kept as an artifact. Source: <https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning>. |
| Weekly scheduled run | Only on push and pull request | New advisories arrive for unchanged code. |
| Ruleset requires 0 approving reviews, no bypass actors | 1 approval; admin bypass | Solo maintainer: nobody else can approve, so 1 would block every merge. With no bypass, the owner goes through the checks too. |
| Ruleset drift is a `policy` stage finding, and the ruleset is validated against GitHub's OpenAPI schema extracted to `security/schemas/` | A test only; hand-checked fields | The gate job itself goes red if someone renames a job without updating the ruleset. The schema is pinned to one commit of `github/rest-api-description` and regenerated by `scripts/fetch_ruleset_schema.py`. |
| Required checks tied to `integration_id` 15368 | Context name only | 15368 is the GitHub Actions app (`gh api apps/github-actions`). Another app cannot satisfy the check by name. |
| `demo.py --base-images` scans the two `FROM` images from the registry | Leave the image stage wholly unexercised locally | No Docker here. This at least runs the image stage's code and policy on real images, in both directions. It is labelled base-image-only everywhere it appears. |
| Bandit rule B101 (`assert`) skipped via `skip_rules` in the policy | Leave it on | It is LOW, so it can never fail this gate, and pytest files would add a few hundred reported-only lines. The skip is in the policy file and printed in the stage's inputs. |

### Trivy: action or binary

Checked on 2026-11-16 with `gh api repos/<repo>/security-advisories`:

- [GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
  (CVE-2026-33634, critical, published 2026-03-21). On 2026-03-19 an attacker
  with stolen credentials published a malicious Trivy v0.69.4, force-pushed 76
  of 77 version tags of `aquasecurity/trivy-action` to an infostealer, and
  replaced all 7 tags of `aquasecurity/setup-trivy`. Malicious v0.69.5 and
  v0.69.6 images went to Docker Hub on 2026-03-22. The advisory says users
  who pinned the actions to a safe commit SHA, and users of v0.69.3 or
  earlier binaries, were not affected.
- [GHSA-9p44-j4g5-cfx5](https://github.com/aquasecurity/trivy-action/security/advisories/GHSA-9p44-j4g5-cfx5)
  (CVE-2026-26189, published 2026-02-18): script injection in `trivy-action`
  0.31.0 to 0.34.0, fixed in 0.34.1.
- Three further Trivy advisories from June 2026
  ([GHSA-mcj4-mphf-j9ff](https://github.com/aquasecurity/trivy/security/advisories/GHSA-mcj4-mphf-j9ff),
  [GHSA-8rc5-4fr6-64pw](https://github.com/aquasecurity/trivy/security/advisories/GHSA-8rc5-4fr6-64pw),
  [GHSA-q3fv-x8vg-qqm4](https://github.com/aquasecurity/trivy/security/advisories/GHSA-q3fv-x8vg-qqm4))
  are fixed in 0.71.0, 0.71.1 and 0.72.0. The pinned 0.76.2 is later than all
  three.
- `aquasecurity/setup-trivy` lists no advisories of its own.

Decision: no Trivy action at all. `scripts/install_scanners.py` downloads the
v0.76.2 release archive and refuses it unless its SHA-256 equals the value in
`security/tools.toml`. Reasons: a SHA-pinned action would also have been safe
according to the advisory, but the action still downloads a Trivy binary at
run time, which is a second thing to pin; the binary route pins the one
artifact that actually runs, with one mechanism that also covers gitleaks and
actionlint; and it works the same on a laptop. What this does not give: the
hash in `tools.toml` was copied from the release's own checksums file, so it
proves the download did not change after pinning, not that the release was
good when pinned. v0.76.2 was 11 days old when pinned. Sigstore verification
of the release would be stronger and is not done.

### Dependencies and tools

| Item | Version | Why this one | Alternatives |
|---|---|---|---|
| Python | 3.11 | `tomllib` in the standard library; matches the image | 3.12+ would also work |
| waitress | 3.0.2 | The service's one runtime dependency. Pure Python, no transitive dependencies, so the SCA result is easy to read. The fixture pins 2.1.2, the same package with published fixed CVEs. | gunicorn (not on Windows), Flask (more dependencies) |
| Trivy | 0.76.2 | Named in the brief. One tool for dependencies, Dockerfile and image, plus the SBOM. | Grype + Syft, pip-audit, Checkov, hadolint |
| gitleaks | 8.30.1 | Scans the tree and git history, JSON output, redaction flag | trufflehog, detect-secrets |
| Bandit | 1.9.4 | Standard Python SAST, pip-installable with hashes, no account | Semgrep (heavier, rules need choosing), CodeQL (needs GitHub to run) |
| actionlint | 1.7.12 | Catches untrusted-input use in `run:` and expression errors | zizmor would add more supply-chain checks; the pin check here covers the three that matter most for this file |
| pytest | 9.2.0 | Tests | unittest |
| jsonschema | 4.26.0 | Validates the ruleset against GitHub's schema | Hand-written field checks |
| PyYAML | 6.0.3 | Reads the workflow to compute check names and in tests. Was already installed as a Bandit dependency; now pinned directly. | A regex over the workflow |
| uv | 0.12.15 | Compiles `requirements*.txt` with hashes. Not needed to install or run. | pip-tools |
| actions/checkout | v7.0.1, `3d3c42e5aac5ba805825da76410c181273ba90b1` | SHA from `gh api repos/actions/checkout/git/ref/tags/v7.0.1` | |
| actions/setup-python | v7.1.0, `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | Same lookup | |
| actions/upload-artifact | v7.0.2, `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | Same lookup | |
| github/codeql-action/upload-sarif | v4.39.3, `33d7b85da1a04171e211befe2c739303b9a4c066` | Same lookup. The tag is annotated, so the tag object was dereferenced to its commit. | |
| Base image | `python:3.11.18-alpine3.24@sha256:7fbad8e4…` | Small, pinned by digest. The digest was confirmed against Docker Hub's registry API on 2026-11-16. | distroless (no shell for the healthcheck), slim Debian (more packages to patch) |
| Docker build in CI | `docker build` on the runner | Already installed on `ubuntu-latest`; no build action to pin | docker/build-push-action |

Scanner release hashes in `security/tools.toml` were compared with each
project's published checksums file on 2026-11-16 and match.

## 3. Corrections

> **Status: no owner review of this code yet.** This repository was built by an AI agent from the brief above in one autonomous run. Entries below are real or absent. The owner adds entries as they review.

## 4. What the AI got wrong

The build was done by two AI sessions. The first was cut off partway and left
files but no commits; the second took over from the files alone. Both sets of
mistakes are listed.

### Found in the first session's work by the second

1. **The pipeline was missing.** The first session wrote the gate engine, the
   policy, the fixture and the installer, and was cut off
   before writing the workflow, any test, the README, `demo.py` or a single
   commit. The one file the project is named after did not exist. It built
   inside-out and ran out of budget before the deliverable.
2. **A comment promised a test that did not exist.** `security/policy.toml`
   said "A test fails if any of these is not git-ignored". There were no
   tests. The test now exists (`test_local_only_dirs_are_all_git_ignored`).
3. **A comment pointed at a file that did not exist.** The `Dockerfile`
   referred to `.github/dependabot.yml`; it had not been written.
4. **An unused dependency.** `jsonschema` was pinned in `requirements-dev.in`
   and imported nowhere. It is used now, for the ruleset schema check.
5. **The negative control could go green without the image stage.**
   `python -m gate control` exits 0 when a stage is NOT RUN, unless that stage
   was named with `--stage`. Right for a laptop, wrong for CI, where a missing
   image would have read as a pass. Added `--require-all`, used by the CI job.
6. **A wrong-version scanner on PATH blocked a correct one.** `gate/tools.py`
   took the first hit on PATH and failed on a version mismatch even when
   `.tools/bin` held the pinned version. It now tries both.

Checked and found sound: the scanner hashes, the base image digest, the
finding ids in `expected.toml` (all reproduced on a rerun), and the gate
logic, which the new tests exercise without changes to its decisions.

### The second session's own

7. **The gate failed its own repository.** The new
   `scripts/fetch_ruleset_schema.py` used `urllib.request.urlopen`. The first
   full `demo.py` run came back `sast FAIL` with Bandit B310 (MEDIUM, HIGH
   confidence) on that line. The script also carried a `# noqa` comment
   written out of habit, which does nothing here: the gate ignores inline
   suppressions by design. Fixed by reusing the HTTPS-only downloader from
   `install_scanners.py`.
8. **A documentation link from memory was stale.** The first README draft
   cited a code scanning docs URL that now redirects (HTTP 301) to a
   different page. Replaced after checking every cited URL with `curl`.
9. **Hand-typed counts in the first README draft.** "Nine required checks",
   "seven specific ways", "three invalid exceptions", "four jobs". None came
   from a script. Removed or replaced with generated tables.
10. **A hard-coded image name in the table generator.** `readme_tables.py`
    first printed `alpine:3.10.0` as a literal. It now reads the `FROM` line.
11. **The README block replacer could not fill an empty block.** The regex
    needed a line between the markers. Noticed on reading, before it ran;
    the markers now always hold a line.
12. **One shell command that wrote four files failed on quoting** and wrote
    nothing. The files were then written one at a time.
13. **A test's pattern silently lost a backslash.** The check that committed
    reports contain no machine paths was patched in through a shell
    here-document, which collapsed `\\` to `\`. The resulting pattern matched
    `D:/x` but not a Windows path with backslashes, and the test still passed
    because the reports are clean. Caught by printing the pattern. The pattern
    is now a named constant with its own test of what it must and must not
    match.
14. **A rename half-happened.** The scanner installer script was renamed to
    `install_scanners.py` with a command whose failure was swallowed, so every
    reference was updated and the file was not. The next directory listing
    showed it. Fixed before any test ran against the broken state.

Not a mistake, but worth knowing: the test suite passed on its first full
run. That is why the suite includes tests whose job is to show the checks can
fail (a policy without HIGH is refused, a scanner that returns nothing turns
the control to MISSED, three different schema violations are rejected, a
tampered download is refused).

## 5. Verification

Set up once: create a virtual environment, `pip install --require-hashes -r
requirements-dev.txt`, and `python scripts/install_scanners.py` (or point
`TRIVY_BIN`, `GITLEAKS_BIN`, `ACTIONLINT_BIN` at existing binaries).

| README claim | Command that checks it |
|---|---|
| Gate policy table | `python scripts/readme_tables.py --check` (rebuilds it from `security/policy.toml` and compares) |
| Results table: every local stage PASS on the repository, CAUGHT on the fixture, verdict line and its counts | `python demo.py` rewrites `reports/` and the table. `python -m pytest tests/test_negative_control.py -q` asserts it stage by stage with the real scanners. |
| A policy without HIGH and CRITICAL is refused; unknown keys are refused | `python -m pytest tests/test_policy.py -q` |
| Exceptions need reason, owner and near expiry; invalid ones suppress nothing | `python -m pytest tests/test_exceptions.py -q` |
| Fixture `.trivyignore` and invalid exceptions hide nothing | `python -m pytest tests/test_negative_control.py -q -k hide_nothing` |
| Scanner ignore files are findings | `python -m gate control --stage policy` (look for `suppression-file`) |
| A control that passes, or fails for another reason, is MISSED | `python -m pytest tests/test_engine.py -q -k control` |
| Breaking the real service fails the matching stage; the unmodified copy passes | `python -m pytest tests/test_mutations.py -q` |
| The only path exclusion is `fixtures/insecure`, and it only drops fixture findings | `python -m pytest -q -k "path_exclusion"` |
| Base-image table and package list | `python demo.py --base-images` (needs network access to Docker Hub) |
| Required-checks table; ruleset names only checks the workflow defines, and all of them | `python -m pytest tests/test_workflow_and_ruleset.py -q` and `python -m gate run --stage policy` |
| Ruleset matches GitHub's request schema | `python -m pytest -q -k schema`; regenerate the schema with `python scripts/fetch_ruleset_schema.py` and `git diff` should be empty |
| Actions pinned to SHAs, read-only token, no `pull_request_target`, no expression in `run:` | `python -m pytest tests/test_workflow_and_ruleset.py -q` and `python -m gate run --stage workflow` |
| Each pinned SHA is the tag it claims | `gh api repos/actions/checkout/git/ref/tags/v7.0.1` and likewise for the other three (for `codeql-action`, follow the tag object with `gh api repos/github/codeql-action/git/tags/<sha>`) |
| Scanner downloads are refused on a hash mismatch | `python -m pytest -q -k installer` |
| Pinned hashes equal the published ones | Compare `security/tools.toml` with `trivy_0.76.2_checksums.txt`, `gitleaks_8.30.1_checksums.txt` and `actionlint_1.7.12_checksums.txt` on each release page |
| Trivy incident details | Read the linked advisories; `gh api repos/aquasecurity/trivy/security-advisories` |
| Ruleset and code scanning plan limits | The two linked GitHub Docs pages |
| README tables are in sync with the committed reports | `python scripts/readme_tables.py --check` |
| Exit codes 0, 1, 2 | `python -m pytest tests/test_cli_and_installer.py -q` |
| Whole suite | `python -m pytest -q` |

Not verifiable from this repository yet, and stated as such in the README:
anything that happens on GitHub (the workflow run, the image build and scan,
the SBOM, SARIF upload, Dependabot, the ruleset being accepted and enforced,
push protection ignoring the fixture key).

## 6. Out of scope

- Deploying the service anywhere. There is no registry push and no release job.
- Dynamic testing (DAST), fuzzing, and license compliance.
- Signing, provenance attestation, and SBOM attestation.
- Languages other than Python and IaC other than the Dockerfile.
- Organization-level controls: org rulesets, required workflows, secret
  scanning push protection settings, CODEOWNERS enforcement.
- macOS and ARM assets in `scripts/install_scanners.py`.
- Any compliance mapping. That is a separate repository's job.
