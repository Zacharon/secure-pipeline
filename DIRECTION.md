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
| CRITICAL, HIGH and UNKNOWN fail in every severity stage, at any confidence; `sast` also fails on MEDIUM at MEDIUM confidence or higher | HIGH and CRITICAL only; a confidence floor for every severity | Bandit has no CRITICAL and rates `pickle.loads` as MEDIUM (rule B301 in `reports/fixture-findings.txt`), so MEDIUM is added. A confidence floor on HIGH let a HIGH through with no exception, which the round-2 review caught; HIGH now fails at any confidence (orchestrator's decision). UNKNOWN is Trivy's value for a vulnerability nobody has rated: it fails, because unrated is not low. |
| Unfixed vulnerabilities fail like any other; `unfixed = "fail"` is the only accepted value | `unfixed = "report"` (the first design) | Changed in round 2 on the orchestrator's decision. `report` let an unfixable CRITICAL through with no record of anyone accepting it. Accepting one now takes a dated, owned exception, which is the point of having a register. Cost: a vulnerability with no fix keeps the build red until someone writes that entry. |
| Two rulesets: `main.json` (checks, pull request, no force push or deletion, no bypass) and `gate-code-owners.json` (code-owner review only, bypassable by the admin role in `pull_request` mode); 0 required approvals | One ruleset with code-owner review and no bypass (round 2); rely on the checks alone; require 1 approval | A pull request is judged by the gate code on its own branch, so the checks cannot guard their own edits (threat-model F-SP-1). With one ruleset and no bypass, a solo owner could never merge a gate change. The orchestrator chose the split. GitHub aggregates rulesets and grants bypass per ruleset, so the bypass reaches code-owner review and nothing else, and every use of it is a recorded pull request merge. That is an audit record, not a second reviewer. |
| One exception route (`security/exceptions.toml`) with reason, owner, expiry; 90-day cap; scanner-native ignores and in-tree configs disabled by flags, and their files treated as findings anywhere in the tree | `.trivyignore`, `# nosec`, `gitleaks:allow` | Those have no reason and never expire. Flags alone are not enough (gitleaks cannot be told to ignore a root `.gitleaks.toml`), and a file check alone is not enough (it checked only the root until round 2), so both are used. |
| Scanners never run code or settings from the scanned tree or the caller's environment: `python -I`, absolute-PATH lookup, binaries inside the tree refused, an allowlisted environment, explicit severity flags | Inherit the environment and trust PATH | Round-3 review: a planted `bandit.py` and `TRIVY_SEVERITY=CRITICAL` each made the gate pass or miss. An allowlist of variables is short and testable; a denylist of `TRIVY_*` and friends would trail every new release. |
| The workflow is checked against an allowlist (`gate/workflow_guard.py`), with the denylist kept as a second layer | A longer denylist | Round-3 review found three shapes a denylist missed. The allowlist makes any workflow change also a change in `gate/`, both code-owned. Cost: editing the workflow means editing the allowlist. |
| Scanner exit codes and report shapes are validated; anything unexpected is an ERROR | Trust any parseable JSON | A crashed scanner that leaves a partial or empty report is the quietest way for a gate to pass. Bandit and gitleaks run with "exit 0 regardless of findings", so any other code is a failure; actionlint exit 1 must come with findings and exit 0 without; Trivy must report SchemaVersion 2 and a Target, Class and Type for every result. |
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

### Signing, provenance and Scorecard (added 2026-12-10, not yet run)

| Decision | Alternatives | Why |
|---|---|---|
| A second workflow file, `supply-chain.yml`, on push to `main` and `workflow_dispatch` only | More jobs in `security-gate.yml` with a job-level `if:` | A job skipped by `if:` reports Success, which this gate treats as a finding. A separate file also keeps signing and package scopes out of the workflow that runs pull request code, and its job names never appear on a pull request. |
| Required checks are the jobs of workflows that run on `pull_request`; requiring any other job is a finding | Require every job | `main.json` has no bypass actors, so a required check that never reports would block every merge for good. |
| The release workflow is matched exactly: jobs, steps, order, commands, inputs, environment and scopes | The gate workflow's looser allowlist | It can publish and sign. Order matters: the image gate must come before the push. |
| The first step refuses any ref but `refs/heads/main` | Trust the dispatcher | `workflow_dispatch` can be started from any branch. |
| cosign 3.1.6 binary, pinned with its SHA-256 in `security/tools.toml`, not installed by an action | `sigstore/cosign-installer` | One install mechanism for every binary, and one fewer third-party action with a signing token in reach. |
| SBOM from the pinned Trivy | syft | Already pinned and verified; no second tool. |
| `actions/attest-build-provenance` v4.2.2 | `actions/attest` | Named in the brief. At v4 it is a wrapper that calls `actions/attest` at a pinned commit, and its README recommends `actions/attest` for new work, so this is worth revisiting. |
| Scorecard with `publish_results: false` | Publish to the public API and add a badge | Publishing needs `id-token: write` on that job and puts results on a public service. That is the owner's call. |

Action commits were read with `git ls-remote` on 2026-12-10
(`ossf/scorecard-action` v2.6.0 is an annotated tag, so the dereferenced commit
is pinned). The cosign hashes were copied from the release's
`cosign_checksums.txt`; the Windows binary was downloaded with the installer
and matched. The Linux binary has not been downloaded here.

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

### Found by the round-2 cross-vendor review

An independent review by a different vendor's model (GPT-6.1 Sol) of commit
7328499 returned six findings, all reproduced or confirmed before fixing.
Each one was a way for the gate to pass without anything being fixed.

15. **A `.bandit` file in any subdirectory switched SAST off.** The policy
    stage looked for scanner config files at the root only, but Bandit walks
    its whole target for `.bandit` and obeys it. Reproduced: a tree with a
    `shell=True` call failed `sast` with B602; adding `docs/.bandit` with
    `tests = B301` turned it to PASS, and `policy` passed too. Plain Bandit
    run on the fixture with its new `docs/.bandit` reports only `B301`.
    Fixed in `gate/scanners.py` (`scan_sast` passes an empty trusted `--ini`;
    Trivy now gets `--config ""`, actionlint an empty `-config-file`,
    gitleaks runs without `GITLEAKS_CONFIG*`) and `gate/exceptions.py`
    (`find_suppression_files` walks the whole tree and adds `trivy.yml`,
    `.semgrepignore` and nested actionlint configs). After: `sast` FAIL with
    B602 and `policy` FAIL with `suppression-file`. Tests:
    `test_nested_bandit_config_does_not_switch_tests_off`,
    `test_fixture_nested_bandit_config_is_ignored_by_the_control`,
    `test_scanner_config_files_in_subdirectories_are_findings`,
    `test_actionlint_config_in_the_tree_does_not_silence_errors`.
16. **The policy let HIGH and CRITICAL through without an exception.**
    `unfixed = "report"` made an unfixed CRITICAL reported-only, and the
    Bandit confidence floor made a HIGH at LOW confidence reported-only. The
    first was a recorded decision (it was in the README's known limits); the
    review's point, which stands, is that it bypassed the exception register
    the gate exists to enforce. Fixed in `gate/policy.py` (`parse_policy`
    accepts only `unfixed = "fail"` and requires CRITICAL, HIGH and UNKNOWN)
    and `gate/engine.py` (`evaluate` applies the confidence floor only to
    severities a stage adds). The clean tree still passes: it has no
    finding at those severities, so no exception entry was needed. Tests:
    `test_unfixed_vulnerability_fails_the_build`,
    `test_unfixed_vulnerability_can_be_accepted_only_by_a_dated_exception`,
    `test_unfixed_must_be_fail`,
    `test_sast_high_fails_at_any_confidence_and_medium_needs_medium_confidence`.
17. **A committed file in a skipped directory was invisible.** Findings under
    `out/`, `.tools/` and the other local-only directories were dropped, and
    a test only checked those names were in `.gitignore`, which does not stop
    `git add -f`. Reproduced: a committed `out/tracked_secret.py` holding the
    fixture key left `secrets` and `policy` both PASS. Fixed in
    `gate/exceptions.py` (`tracked_local_only_files` runs `git ls-files`
    under those directories; each hit is a policy finding, and outside a git
    checkout their presence is itself a finding) and `gate/engine.py`
    (`evaluate` keeps findings in tracked files there). After: `policy` FAIL
    with `tracked-file-in-local-only-dir`, `secrets` FAIL with
    `generic-api-key`. Tests: `test_tracked_file_under_a_local_only_directory_fails`,
    `test_untracked_files_under_a_local_only_directory_are_still_skipped`,
    `test_local_only_directory_outside_git_cannot_be_verified`,
    `test_finding_in_a_tracked_file_under_a_local_only_directory_is_kept`.
18. **A failed scanner or a malformed report could pass.** Bandit exit 2
    with JSON was trusted; actionlint exit 1 with empty output was an empty
    list; a Trivy result with only `Class` counted as a scanned manifest; an
    unknown or missing severity became below-threshold; gitleaks `{}` was an
    empty report. Fixed in `gate/scanners.py`: every `parse_*` validates
    fields, types and allowed values and raises `ScanError`; each `scan_*`
    checks the scanner's documented exit codes; `actionlint_findings` ties
    exit 1 to findings and exit 0 to none; and `run_stage` in
    `gate/engine.py` refuses a severity outside the policy's list. Tests:
    `test_malformed_*_report_is_an_error` (32 cases),
    `test_actionlint_exit_codes_are_checked_against_the_report`,
    `test_bandit_nonzero_exit_with_valid_json_is_an_error`,
    `test_gitleaks_object_report_is_an_error`,
    `test_trivy_class_only_result_is_an_error`,
    `test_finding_with_a_severity_the_policy_cannot_judge_is_an_error`.
    One point of difference with the review, kept on purpose: Trivy's own
    `UNKNOWN` severity (a real, documented value for an unrated
    vulnerability) is not an ERROR, because that would make the stage unable
    to run whenever the database holds an unrated CVE, with no exception
    route. It fails the build instead, which also means it is not a pass.
19. **`-x ./out` also skipped `./outside.py` on Linux.** Not reproducible on
    Windows, so confirmed in Bandit's source instead: `discover_files` only
    turns `./out` into `./out/*` when the directory exists, and
    `_is_file_included` also does a plain substring test, so `./out` matches
    `./outside.py`. Windows paths start `.\`, which is why it passed here.
    Fixed in `gate/scanners.py` (`bandit_exclusions` always passes
    `./NAME/*`). Tests: `test_bandit_exclusions_stop_at_the_directory_boundary`
    (calls Bandit's own matcher with Linux-style paths, and asserts the bare
    name really does exclude `./outside.py`),
    `test_file_named_like_a_local_only_directory_is_scanned`.
20. **Following the documented exception procedure would have broken the
    tests.** `test_this_repository_has_no_exceptions_and_no_ignore_files`
    asserted the register was `{}`. Replaced by
    `test_real_exception_register_has_no_invalid_entries` and
    `test_register_with_only_comments_is_valid_and_empty`.
21. **The README claimed what had not been observed.** Its first sentence
    said the pipeline "blocks a merge", with "the evidence that it really
    does block", though at that time the workflow had never run and the
    ruleset was not applied; and it said Dependabot "proposes" updates for a
    repository that was not yet on GitHub. Found by the agent building the SOC 2 mapping repository from
    this README. Reworded to separate what is designed from what was
    observed locally.

Two mistakes of mine while fixing those:

22. **The first `local-only-dir-unverifiable` finding was dropped by the rule
    it reports.** It was attached to the path `out`, which is a local-only
    directory, so `evaluate` discarded it and the stage passed. Caught by its
    own test on the first run. The finding now has no path.
23. **Another shell here-document broke on quoting** and applied none of a
    multi-file patch. Patches were then run from script files.

### Found by the threat-model pass

The `threat-models` repository modelled this one at commit 7328499.

24. **A pull request is judged by its own edited gate (F-SP-1, HIGH).**
    Everything the checks run is read from the pull request's branch, and
    the ruleset required no review, so one pull request could switch the
    control off and get green checks. Confirmed by reading the workflow and
    the ruleset. Fixed: `.github/CODEOWNERS` owns the gate's files, the
    ruleset sets `require_code_owner_review: true`, `gate/ruleset.py`
    (`check_code_owners`) fails the policy stage if that is switched off or
    a file in `GATE_PATHS` has no owner, and `scripts/gate_changes.py`
    writes a job-summary line when a pull request touches those files. The
    limit is stated in the README: with one maintainer this is a lock, and
    the checks on such a pull request still come from the edited gate. I
    added `tests/` and all of `scripts/` to the paths asked for, because the
    `tests` job is a required check and reads both. Tests:
    `test_ruleset_requires_code_owner_review_with_zero_approvals`,
    `test_turning_off_code_owner_review_is_a_finding`,
    `test_every_file_the_gate_reads_has_a_code_owner`,
    `test_missing_or_partial_codeowners_is_a_finding`,
    `test_gate_changes_lists_only_owned_files`.
25. **The workflow stage missed steps and jobs that cannot fail (F-SP-2,
    MEDIUM).** `continue-on-error`, a trailing `|| true`, and a job-level
    `if:` were not flagged; GitHub documents that a skipped job reports
    Success and does not block a merge even when required. Fixed in
    `gate/scanners.py` (`check_workflow_text` adds `continue-on-error` and
    `error-swallowed`; new `check_workflow_jobs` adds `job-level-if`). The
    fixture's `bad.yml` has all three and `expected.toml` requires them.
    Tests: `test_pin_check_flags_steps_that_cannot_fail`,
    `test_job_level_if_is_flagged_and_step_level_if_is_not`.
26. **Nothing compares the live ruleset with the committed one (F-SP-3,
    MEDIUM).** Not fixed in code: it needs a token with admin read access
    that cannot be tested here. Stated in the README's ruleset section and
    known limits, and listed as a next step.
27. **The secrets stage reports a secret after it is public (F-SP-4, LOW).**
    The README now says to rotate first and remove second, and the publish
    steps start with confirming push protection is on.

### Round 3: the single ruleset locked the owner out

28. **Round 2's fix for F-SP-1 made the repository unusable for its owner.**
    One ruleset with `require_code_owner_review: true` and no bypass meant a
    solo maintainer could never merge a pull request touching the gate paths,
    which include `tests/` and `scripts/`. I reported the consequence but
    built it anyway. The orchestrator split the ruleset. Verified first in
    GitHub's docs: rulesets on one branch are aggregated and bypass is
    granted per ruleset (stated as "bypass permissions for your ruleset",
    not as an explicit cross-ruleset rule); "For pull requests only" means
    the actor must open a pull request and can then bypass and merge it,
    with a trail in the audit log. Not found in GitHub's docs: the
    `RepositoryRole` id for admin. `5` comes from public ruleset exports
    (Azure/azure-sdk-tools uses the same two-file layout) and is marked as
    unverified in the README. `gate/ruleset.py` now checks the two files
    separately (`check_ruleset` for `main.json`, which still fails on any
    bypass actor, and `check_code_owner_ruleset`, which requires code-owner
    review, `pull_request` as every bypass mode, and no other rule).
    Tests: `test_code_owner_review_lives_in_its_own_bypassable_ruleset`,
    `test_code_owner_bypass_that_is_not_pull_request_only_is_a_finding`,
    `test_status_checks_moved_into_the_bypassable_ruleset_is_a_finding`,
    `test_missing_code_owner_ruleset_is_a_finding`,
    `test_weakened_ruleset_is_a_finding`.

### Found by the cross-vendor re-review

The same reviewer (GPT-6.1 Sol) re-read the round-2 fixes, confirmed they
held, and found eight more ways past the gate. Each was checked before
fixing; the first three were reproduced with the real scanners.

29. **The scanned tree could replace Bandit.** `python -m bandit` ran with
    the scanned tree as its working directory, so a root `bandit.py` that
    printed a clean report was imported instead of Bandit. Reproduced: a tree
    with a `shell=True` call and that file gave `sast` PASS and `policy`
    PASS. The same class of problem for binaries: on Windows,
    `shutil.which("git")` returned `.\git.EXE` from the current directory,
    which is the scanned tree when the gate runs from the repository root.
    Fixed in `gate/scanners.py` (`scan_sast` runs `python -I`) and
    `gate/tools.py` (`which` searches absolute `PATH` entries only;
    `find_candidates` refuses a binary inside the scanned tree except the
    repository's own `.tools/bin`; git lookups use it too). The fixture now
    has a fake `bandit.py`. After: `sast` FAIL with B602. Tests:
    `test_planted_bandit_module_is_not_imported`, `test_bandit_runs_isolated`,
    `test_scanner_binary_inside_the_scanned_tree_is_refused`,
    `test_program_lookup_ignores_the_current_directory`.
30. **Trivy inline ignore comments still worked.** Pinned Trivy 0.76.2 has
    no flag to turn them off (`--ignorefile ""` covers only the file).
    Observed with the binary: a comment above an `ADD` line removed DS-0005
    in seven spellings (with or without `AVD-`, lower-case id, `tfsec`
    prefix, an expiry date, mid-line after other words); an upper-case
    prefix and a tab after `#` were not honoured, matching Trivy's parser
    source (`pkg/iac/ignore/parse.go`). Fixed in `gate/exceptions.py`
    (`find_inline_ignores`, `inline_ignore_rule`): a policy finding for any
    such comment anywhere in the tree, matched more loosely than Trivy does.
    The fixture `Dockerfile` has one, and Trivy drops its DS-0004 there,
    which shows the comment is live. Tests: `test_inline_ignore_is_recognised`
    (9 spellings), `test_text_that_is_not_an_inline_ignore`,
    `test_inline_ignore_anywhere_in_the_tree_is_a_policy_finding`,
    `test_fixture_inline_ignore_is_caught_by_the_control`.
31. **Environment variables could narrow a scan.** Reproduced:
    `TRIVY_SEVERITY=CRITICAL TRIVY_IGNORE_UNFIXED=true` turned the control's
    `sca` (CVE-2024-49769 dropped) and `iac` (DS-0002 dropped) to MISSED.
    Fixed in `gate/tools.py`: `run` gives every scanner an environment built
    from `SCANNER_ENV` (an allowlist); `gate/scanners.py` passes
    `--severity UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL` and
    `--ignore-unfixed=false`. Offline use now goes through the gate's own
    `GATE_TRIVY_SKIP_DB_UPDATE=1`, which reports carry. Tests:
    `test_scanner_environment_is_an_allowlist`,
    `test_trivy_severity_and_unfixed_are_passed_as_flags`,
    `test_dangerous_environment_variables_have_no_effect`.
32. **The workflow guard was a denylist and missed three shapes**: `cmd ||`
    with `true` on the next line, `set +e; cmd; echo done`, and a step-level
    `if: ${{ false }}`. Replaced by an allowlist in the new
    `gate/workflow_guard.py` (`check_workflow_contract`): known jobs only,
    exactly one gate step per job with the exact command and no `if`, every
    other `run:` from a fixed list, actions from a fixed list at their
    pinned commits with listed inputs, no `shell`, `working-directory`,
    `defaults`, `continue-on-error` or unlisted `env`. The denylist stays as
    a second layer. The three cases are in the fixture's `bad.yml`, with
    their ids in `expected.toml`. Tests: `test_real_workflow_matches_the_allowlist`,
    `test_weakened_gate_step_is_a_finding` (6 cases including the three),
    `test_weakened_setup_is_a_finding` (5 cases). Also added: two jobs that
    produce the same check name are an error
    (`test_two_jobs_producing_the_same_check_name_is_an_error`), since a
    second workflow could otherwise stand in for a required check.
33. **A ruleset `exclude` could take `main` out.** Adding `refs/heads/main`
    to `conditions.ref_name.exclude` gave no finding. Fixed in
    `gate/ruleset.py` (`_common`): `exclude` must be empty and `include`
    must cover the default branch, in both rulesets. Tests:
    `test_ruleset_exclude_list_must_be_empty`,
    `test_ruleset_include_must_cover_the_default_branch`.
34. **CODEOWNERS was not evaluated the way GitHub evaluates it.** Ownerless
    lines were dropped instead of clearing ownership, owner text was not
    validated, and only one sample file per directory was checked. Fixed in
    `gate/ruleset.py`: `pattern_regex` (gitignore subset as GitHub documents
    it, including `docs/*` not reaching subdirectories), `parse_codeowners`
    (invalid owners and unsupported syntax are reported and the line is
    skipped, as GitHub does), `effective_owners` (last match wins, empty
    owners clear), and `check_codeowners_file` over every tracked file
    matching `GATE_PATH_PATTERNS`. Tests:
    `test_ownerless_line_after_an_owned_one_clears_ownership`,
    `test_invalid_owner_text_is_skipped_like_github_does`,
    `test_every_file_is_checked_not_a_sample`,
    `test_codeowners_pattern_matching` (11 cases),
    `test_codeowners_last_match_wins_and_owner_syntax`.
35. **Malformed Bandit metrics passed.** The reviewer's report
    `{"errors":[],"metrics":{"_totals":null,"./app.py":null},"results":[]}`
    was accepted. Fixed in `parse_bandit`: every metrics entry must be an
    object with non-negative numeric `loc`, `nosec`, `SEVERITY.*` and
    `CONFIDENCE.*`. Tests: `test_reviewer_bandit_metrics_payload_is_an_error`
    and five new `test_malformed_bandit_report_is_an_error` cases.
36. **The base-image table did not say how it was made.** It was produced
    by `python demo.py --base-images`, scanning registry images with Trivy
    and no Docker, on 2026-11-16. The README now says so next to the table.

Found by me while checking item 30:

37. **A Dockerfile that does not parse was silently skipped.** Trivy logs
    "Failed to parse file", exits 0 and reports no result for it. In this
    repository the fixture's Dockerfile would still be a target, so `iac`
    would pass with the real `Dockerfile` unscanned. Fixed in
    `gate/scanners.py` (`expected_files`, `_require_scanned`): every
    Dockerfile and every `requirements*.txt` outside the local-only
    directories must appear in Trivy's results, or the stage is an ERROR.
    Test: `test_unparseable_dockerfile_is_an_error_not_a_pass`.
38. **Two of my own test strings tripped the new inline-ignore check** on
    the first full run: the `tfsec` and upper-case variants in
    `tests/test_bypasses.py` were not split like the others, so the
    repository's own `policy` stage failed. The check was right; the strings
    are now split.

### Found by the cross-vendor re-review, round 4

A scoped review of f46aa5c..c3c205e confirmed the round-3 fixes held and
found five more problems. Each was checked first.

39. **The CODEOWNERS matcher could grant ownership GitHub would not.** An
    appended ownerless `/gate/engine\.py` left the check passing: my parser
    treated the backslash as a literal, while git honours the escape and
    clears ownership. `/g**.py` crossed directories here but not in git
    (checked with `git check-ignore --no-index`). Fixed in `gate/ruleset.py`
    with the orchestrator's design: a fixed subset (`unsupported_reason`;
    anything else is `codeowners-unsupported-pattern` and grants nothing,
    owners or not), `CodeownersRule` matching git inside the subset, and
    `effective_owners` failing closed: the last rule that might match
    decides, and a match that only reaches a file through its directory with
    a wildcard file pattern (`/docs/*` on `docs/a/b.md`, where git says yes
    and GitHub's docs say no) grants nothing. Tests:
    `test_escaped_ownerless_line_is_unsupported_and_fails_closed`,
    `test_embedded_double_star_is_unsupported`,
    `test_wildcard_file_pattern_does_not_own_subdirectories`,
    `test_codeowners_matching_agrees_with_git` (15 patterns x 16 paths).
40. **The inline-ignore check tokenised differently from Trivy.** Splitting
    on all whitespace broke `trivy:foo:<tab>:ignore:DS-0002` into two words;
    Trivy splits on single spaces, keeps the tab inside the word, and honours
    the `ignore` pair. Files over 5 MB were skipped, and binary files too.
    Fixed in `gate/exceptions.py`: `inline_ignore_rules` applies Trivy's
    exact tokenisation and then the lenient one; `find_inline_ignores`
    streams every file git tracks or would add (`git ls-files -co
    --exclude-standard`; every file outside a checkout), whatever its size or
    content; a file that exists but cannot be read makes the policy stage an
    ERROR. Symbolic links are not followed, as Trivy does not follow them.
    Tests: `test_inline_ignore_with_a_tab_inside_the_word`,
    `test_large_file_is_read_not_skipped` (5.7 MB),
    `test_unreadable_file_is_an_error`.
41. **A lookup test would fail on Ubuntu.** It created `git` without the
    execute bit and expected `which` to find it; `os.access(X_OK)` rejects
    that on Linux. Not observable on Windows, where every file passes X_OK.
    Fixed with `os.chmod(..., 0o700)` (`0o755` was flagged by Bandit as
    B103, MEDIUM, which failed the repository's own `sast` stage on the
    first run). No other lookup test depends on the execute bit.
42. **A Trivy cache could replace the IaC checks.** Confirmed in Trivy's
    source (`InitBuiltinChecks` loads `<cache>/policy/content` when
    `--skip-check-update` is set) and with the binary: a cache holding
    `policy/content` with one empty rule made Trivy report no IaC findings
    at all on the fixture, through `--cache-dir` or `TRIVY_CACHE_DIR`. The
    shared cache on the build machine had in fact gained a downloaded
    bundle during these rounds, so earlier IaC results came from it, not
    from the embedded checks. Fixed in `gate/scanners.py` (`scan_iac`): a
    fresh, empty, gate-owned `--cache-dir` per run, and no
    `TRIVY_CACHE_DIR` or `XDG_CACHE_HOME` in the IaC environment, so Trivy
    uses the checks embedded in the pinned binary. Chosen over pinning a
    checks bundle by digest because it needs no download and no second pin.
    The vulnerability database stays in the shared cache for `sca` and
    `image`. Tests: `test_iac_scan_uses_a_fresh_cache_and_no_cache_variables`,
    `test_planted_checks_bundle_in_a_cache_has_no_effect`.
43. **The procedure for Dependabot action bumps was only in DIRECTION.** A
    normal bump fails the exact-SHA allowlist. The README now has the three
    steps: review, update `ALLOWED_ACTIONS` and pin-dependent tests in the
    same pull request, expect code-owner review because it touches `gate/`.
44. **My first patch for item 39 cut too much** (it would have deleted the
    owner parser along with the old matcher). The script stopped before
    writing, so nothing was lost; the boundary was corrected.

Not a mistake, but worth knowing: the test suite passed on its first full
run. That is why the suite includes tests whose job is to show the checks can
fail (a policy without HIGH is refused, a scanner that returns nothing turns
the control to MISSED, three different schema violations are rejected, a
tampered download is refused).

### Found by an independent review in the 2026-11-20 review pass

A review pass over all six portfolio repositories included a review of this
one by another AI vendor. Each finding below was reproduced here before it
was fixed, and each fix has a test that fails with the fix removed.

1. **A file at the repository root could run inside the gate** (major). CI
   ran `python -m gate`, which puts the working directory first on Python's
   import path, and CODEOWNERS owns the gate's directories, not the root.
   Reproduced in a throwaway copy: a root-level `yaml.py` ran in place of
   PyYAML and `run --stage policy` exited 0. The same held for `python -m pip`
   and for `python -m pytest` (a root `conftest.py` or `pytest.ini`), and
   `tests/conftest.py` and `scripts/gate_changes.py` put the root first on the
   path themselves. Fix: every CI step starts Python with `-P` or runs a
   script under `scripts/`; the gate runs through `scripts/run_gate.py`, which
   refuses to start without `-P` and adds the root at the end of the path;
   pytest runs with `-c tests/pytest.ini tests`; the two path inserts now
   append. Tests: `tests/test_root_isolation.py`, which plants the files in a
   copy of the repository, with a negative control for each plain command.
   The first version of the pytest test passed even with `-c` removed,
   because it named a path under `tests/` and pytest then found
   `tests/pytest.ini` by itself. It now runs the CI command exactly.
2. **An exception could switch off the checks that police exceptions**
   (major). The register accepted `policy` and `workflow` entries, so a valid
   entry could suppress a finding about an invalid entry, a scanner ignore
   file, or a non-blocking workflow step. Those two stages now refuse
   exceptions (`exception-stage-not-allowed`). Test:
   `test_policy_and_workflow_findings_cannot_be_excepted`.
3. **Deleting `.github/rulesets/` silenced the ruleset and CODEOWNERS
   checks** (minor). `find_ruleset_problems` returned before both. A tree with
   CI workflows now gets both findings and the CODEOWNERS check; a tree with no
   workflows still has nothing to require. Requiring rulesets everywhere was
   tried first and broke ten existing tests that gate an empty temporary tree;
   one test that asserts the exact policy findings of a tree with a workflow and
   no rulesets now lists the three new ones. Test:
   `test_missing_ruleset_files_are_findings_and_codeowners_is_still_checked`.
4. **The allowlist did not require the image smoke test or check token
   scopes** (minor). Removing the non-root and health check, or widening a
   job's permissions, still matched. The image job must now keep its smoke
   test and SBOM steps (`workflow-required-step-missing`), and permissions
   are held to read-only at the top level and `security-events: write` on the
   two SARIF jobs only (`workflow-permissions-not-allowed`). Tests:
   `test_the_image_job_must_keep_its_smoke_test`,
   `test_token_permissions_are_held_to_the_allowlist`. The README's scanner
   table had listed job permissions and `set +e` under "does not find"; it now
   says what the allowlist catches.

The negative control's workflow fixture had its skipped gate step written as
the old pytest command; it now carries the new one, so the control still
requires `workflow-conditional-step`. Suite: 276 passed, in the local form
and in the CI form (`python -P -m pytest -q -c tests/pytest.ini tests`).

At the time of that pass none of this had run on GitHub. Run 45018359945
(section 5) later ran it. `-P` needs Python 3.11, which every job sets up.

A review of these repairs by the same vendor found three faults in them,
each fixed:

- `tests/test_root_isolation.py` copied the whole checkout and then, in its
  negative controls, ran the plain `python -m` commands in that copy. In CI
  the checkout is the pull request under test, so those controls would have
  run the pull request's root files inside the tests job: the hole the file
  exists to close. The tests now build small trees from code-owned paths only
  (`gate/`, `scripts/run_gate.py`, three files from `tests/`, `security/`)
  and plant the root files themselves.
- The pytest test could not notice the `-c tests/pytest.ini` pin being
  dropped, because the command also names `tests` and pytest then finds that
  file by itself. The tests now read every command from the workflow, and
  `test_the_ci_test_command_pins_its_config` asserts the pin.
- The missing-ruleset rule treated any `.github/workflows/` folder as a
  workflow. It now uses the same discovery as the rest of the gate
  (`workflow_files`). Test:
  `test_a_workflows_folder_with_no_workflow_file_requires_no_rulesets`.

A second review of those repairs found two more. The new discovery used the
glob `*.y*ml`, which matches names such as `notes.yhtml` that the workflow
scanner skips; the scanner, the check-name map and the missing-ruleset rule now
share one `workflow_files()` (regular files ending exactly in `.yml` or
`.yaml`), and the test has a near-match file and a folder named `old.yml`. And
the isolation tests asserted only how their planted files behaved, so going
back to copying the whole checkout would not have failed them;
`test_the_test_tree_holds_no_file_from_the_checkout_root` now does.

A third review noted that the shared discovery was tested only through the
missing-ruleset rule. In the follow-up round (2026-11-22)
`test_the_workflow_scanner_lints_only_real_workflow_files` stubs actionlint and
requires it to receive only the real workflow file; it fails with the scanner's
old discovery put back.
A review of that test found it filtered the command to `.github/` paths, so an
extra absolute path passed; it now checks the whole command, and fails when an
extra input is injected.

## 5. Verification

Set up once: create a virtual environment, `pip install --require-hashes -r
requirements-dev.txt`, and `python scripts/install_scanners.py` (or point
`TRIVY_BIN`, `GITLEAKS_BIN`, `ACTIONLINT_BIN` at existing binaries).

| README claim | Command that checks it |
|---|---|
| Gate policy table | `python scripts/readme_tables.py --check` (rebuilds it from `security/policy.toml` and compares) |
| Results table: every local stage PASS on the repository, CAUGHT on the fixture, verdict line and its counts | `python demo.py` rewrites `reports/` and the table. `python -m pytest tests/test_negative_control.py -q` asserts it stage by stage with the real scanners. |
| A policy without CRITICAL, HIGH and UNKNOWN, or with `unfixed` other than `fail`, is refused; unknown keys are refused | `python -m pytest tests/test_policy.py -q` |
| HIGH fails at any confidence; an unfixed vulnerability fails unless excepted | `python -m pytest tests/test_engine.py -q -k "confidence or unfixed"` |
| Scanner config files anywhere in the tree are findings, and in-tree configs are ignored by the scanners; tracked files in skipped directories fail; `./outside.py` is scanned | `python -m pytest tests/test_bypasses.py -q` |
| Nothing from the scanned tree runs (Bandit as `python -I`, no binaries from the tree or the current directory); scanner environment is an allowlist; Trivy inline ignores are findings; a skipped Dockerfile is an ERROR | `python -m pytest tests/test_bypasses.py -q -k "planted or isolated or binary or lookup or inline or environment or severity or unparseable"` |
| The workflow is held to an allowlist, and the three reviewer cases fail it | `python -m pytest tests/test_workflow_and_ruleset.py -q -k "allowlist or weakened"` and `python -m gate control --stage workflow` |
| CODEOWNERS: only a fixed pattern subset is accepted, matching agrees with `git check-ignore`, ambiguity grants no ownership | `python -m pytest tests/test_workflow_and_ruleset.py -q -k "agrees_with_git or unsupported or wildcard_file or escaped"` |
| IaC scans use the checks built into Trivy, whatever cache is configured; inline ignores are found in files of any size | `python -m pytest tests/test_bypasses.py -q -k "checks_bundle or fresh_cache or tab_inside or large_file or unreadable"` |
| Ruleset exclude must be empty; CODEOWNERS evaluated last-match-wins over every tracked gate file | `python -m pytest tests/test_workflow_and_ruleset.py -q -k "exclude or include or codeowners or ownerless or invalid_owner or sample"` |
| Base-image table provenance | `python demo.py --base-images` (pulls the two `FROM` images from Docker Hub; no Docker needed) |
| A failed scanner, an odd exit code, or a malformed report is an ERROR | `python -m pytest tests/test_parsers.py tests/test_bypasses.py -q` |
| Code-owner review is required in its own ruleset, bypassable only through a pull request merge, and covers every file the gate reads; `main.json` has no bypass | `python -m pytest tests/test_workflow_and_ruleset.py -q -k "code_owner or codeowners or weakened"` |
| `continue-on-error`, `\|\| true` and job-level `if:` are flagged | `python -m gate control --stage workflow` and `python -m pytest -q -k "cannot_fail or job_level"` |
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
| Nothing at the repository root runs in a CI job; the plain commands would run it | `python -m pytest tests/test_root_isolation.py -q` |
| Policy and workflow findings cannot be excepted | `python -m pytest tests/test_exceptions.py -q -k cannot_be_excepted` |
| Missing ruleset files are findings; the allowlist requires the image smoke test and exact token scopes | `python -m pytest tests/test_workflow_and_ruleset.py -q -k "missing_ruleset or smoke_test or token_permissions"` |
| The release workflow's scopes and actions are refused anywhere else, and a changed or reordered release step is a finding | `python -m pytest tests/test_supply_chain.py -q` |
| Whole suite | `python -m pytest -q` |

### What GitHub has run

Checked on the evening of 2026-12-26. Every run has the same 9 jobs: `gate / policy`,
`gate / workflow`, `gate / secrets`, `gate / sast`, `gate / sca`,
`gate / iac`, `gate / image`, `negative control` and `tests`.

| Run | Started by | Commit | Result |
|---|---|---|---|
| [45018359945](https://github.com/Zacharon/secure-pipeline/actions/runs/45018359945), 2026-11-22 | hand | `500daea` | all 9 passed ([record](evidence/github-runs/45018359945/)) |
| [51274781979](https://github.com/Zacharon/secure-pipeline/actions/runs/51274781979), 2026-12-23 | hand | `4becb81` | all 9 passed, first upload to code scanning |
| [52023592851](https://github.com/Zacharon/secure-pipeline/actions/runs/52023592851), 2026-12-26 | pull request #1 | `638a45f` | all 9 passed |
| [52024848825](https://github.com/Zacharon/secure-pipeline/actions/runs/52024848825), 2026-12-26 | pull request #2, the vulnerable pin | `b7ac20d` | `gate / sca`, `gate / image` and `tests` failed, 6 passed ([record](evidence/merge-block/)) |
| [52029004553](https://github.com/Zacharon/secure-pipeline/actions/runs/52029004553), 2026-12-26 | pull request #3 | `6d51714` | all 9 passed, and it merged under the same rule |
| [52029353138](https://github.com/Zacharon/secure-pipeline/actions/runs/52029353138), 2026-12-26 | push to `main`, the merge of #3 | `012f5ee` | all 9 passed |

They cover the workflow on a runner, the image build, smoke test and scan, the
SBOM and SARIF artifacts, the code-scanning upload and the test suite on Ubuntu.

`main.json` was applied on 2026-12-26. GitHub accepted it, and the rule it
stores matches the file apart from fields GitHub adds itself. With it active,
GitHub refused to merge pull request #2 ([record](evidence/merge-block/)).

No schedule has started a run; the cause is not determined
([trigger investigation](docs/github-trigger-investigation.md)).

Not observed on GitHub: `gate-code-owners.json` being accepted and enforced,
code-owner review blocking a gate change, and a run of `supply-chain.yml`.

## 6. Out of scope

- Deploying the service anywhere. The supply-chain workflow publishes an
  image; nothing runs it.
- Dynamic testing (DAST), fuzzing, and license compliance.
- Languages other than Python and IaC other than the Dockerfile.
- Organization-level controls: org rulesets, required workflows, secret
  scanning push protection settings, CODEOWNERS enforcement.
- macOS and ARM assets in `scripts/install_scanners.py`.
- Any compliance mapping. That is a separate repository's job.
