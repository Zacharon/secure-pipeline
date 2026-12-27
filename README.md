# secure-pipeline

A GitHub Actions pipeline that blocks a merge when a security scan finds a HIGH
or CRITICAL issue, and proves that the scanner gate itself still fails when it
should: the same gate is pointed at a deliberately insecure tree and has to fail
there, stage by stage, before it is allowed to say the real code is clean.

The code it guards is a two-route demo service in this repository
(`app/server.py`). It does not guard the separate `secure-app` project.

## Proof

**GitHub refused a merge because the checks failed**

On 2026-12-26 [pull request #2](https://github.com/Zacharon/secure-pipeline/pull/2)
moved one dependency to a release with two published vulnerabilities.
`gate / sca` found them in the requirements, `gate / image` found them again in
the built image, and GitHub answered the merge command with:

> Pull request Zacharon/secure-pipeline#2 is not mergeable: the base branch
> policy prohibits the merge.

The rule has no bypass, not even for the owner. The pull request was made for
this test and closed without merging. The next one,
[#3](https://github.com/Zacharon/secure-pipeline/pull/3), had all nine checks green and
merged under the same rule. The refused command, the checks, the logs and the
rule as GitHub stores it are in [`evidence/merge-block/`](evidence/merge-block/).

**Has run on GitHub**

- **By itself, on pull requests and on pushes to `main`.** The first of each were
  [run 52023592851](https://github.com/Zacharon/secure-pipeline/actions/runs/52023592851)
  for pull request #1 and
  [run 52029353138](https://github.com/Zacharon/secure-pipeline/actions/runs/52029353138)
  for the merge of pull request #3, both on the evening of 2026-12-26.
- In the first of them all 9 jobs passed: `gate / policy`, `gate / workflow`,
  `gate / secrets`, `gate / sast`, `gate / sca`, `gate / iac`, `gate / image`,
  `negative control` and `tests`. The image was built, ran as uid 10001,
  answered `/healthz` and passed the image scan; the negative control was caught
  by 7 of 7 stages; the test job reported 333 passed.
- **Twice before that, started by hand:**
  [run 45018359945](https://github.com/Zacharon/secure-pipeline/actions/runs/45018359945)
  on 2026-11-22 at commit `500daea`, and
  [run 51274781979](https://github.com/Zacharon/secure-pipeline/actions/runs/51274781979)
  on 2026-12-23 at commit `4becb81`. The same 9 jobs passed both times. The job
  list and full logs of the first are kept in
  [`evidence/github-runs/45018359945/`](evidence/github-runs/45018359945/),
  because GitHub deletes logs after about 90 days.
- Since the repository became public, runs upload the results of all seven
  stages to
  [code scanning](https://github.com/Zacharon/secure-pipeline/security/code-scanning).
  The run of 2026-12-23 uploaded 14 warnings from `gate / sast`, none severe
  enough to fail the gate.

**Has not happened**

- No weekly schedule has started a run. The cause is not determined:
  [trigger investigation](docs/github-trigger-investigation.md).
- The second rule, code-owner review for changes to the gate itself, is
  committed and not applied.

**Prepared, waiting for the owner**

- [Signed image and provenance](docs/supply-chain-signing.md): a second
  workflow publishes the image to GHCR, signs it with cosign keyless, attaches
  an SBOM attestation, records build provenance and runs OpenSSF Scorecard.
  Not yet run, and switched off on GitHub so that a merge cannot publish by
  itself.

**Runs locally**

- `python demo.py` (gate and negative control, rewrites [`reports/`](reports/))
  and `python -m pytest -q`. Local runs were on Windows without Docker, so the
  image stage is marked NOT RUN LOCALLY there.

There is no status badge: the weekly scan has never started on its own, so this
is not a monitored pipeline.

This code was written by an AI agent (Claude) under the direction of the
repository owner. [DIRECTION.md](DIRECTION.md) records the brief, every
decision, what the AI got wrong, and how to check each claim made here. All
keys, findings fixtures and data in this repository are synthetic.

## What is here

- `app/`, `Dockerfile`: a two-route Python service and its container image.
  Small on purpose. It exists so the scanners have real code, a real
  dependency and a real image to look at.
- `gate/`: the gate. It runs each scanner, applies one policy file to the
  findings and decides pass or fail. CI and a laptop run the same gate code;
  CI starts it through `scripts/run_gate.py` (see below).
- `security/policy.toml`: the policy. What fails the build, how unfixed
  vulnerabilities are treated, how an exception is recorded.
- `fixtures/insecure/`: the negative control. A tree with one deliberate
  flaw per stage.
- `.github/workflows/security-gate.yml`: the pipeline. One job per control.
- `.github/workflows/supply-chain.yml`: publish, sign and attest the image,
  and score the repository. Push to `main` or manual only. Prepared, not yet
  run, switched off on GitHub.
- `.github/rulesets/`: two branch rulesets. `main.json` makes those jobs
  required before a merge and has been **active since 2026-12-26**.
  `gate-code-owners.json` is committed, not applied.

## Pipeline

```mermaid
flowchart TD
    pr["Pull request, push to main,<br/>or weekly schedule"] --> wf["security-gate workflow"]
    pol[("security/policy.toml<br/>security/exceptions.toml")] -. read by every job .-> gates

    subgraph gates["One job per control: scripts/run_gate.py run --stage NAME"]
        direction LR
        g1["gate / policy<br/>exceptions, ignore files,<br/>ruleset drift"]
        g2["gate / workflow<br/>actionlint + pin check"]
        g3["gate / secrets<br/>gitleaks"]
        g4["gate / sast<br/>Bandit"]
        g5["gate / sca<br/>Trivy, dependencies"]
        g6["gate / iac<br/>Trivy, Dockerfile"]
        g7["gate / image<br/>docker build, SBOM,<br/>Trivy image scan"]
    end

    wf --> gates
    wf --> nc["negative control<br/>same gate on fixtures/insecure,<br/>every stage must FAIL"]
    wf --> tests["tests<br/>pytest"]

    gates --> art["Artifacts: SARIF per stage,<br/>CycloneDX SBOM"]
    gates --> cs["Code scanning alerts<br/>(public repository only)"]

    gates --> req{"All required<br/>checks green?"}
    nc --> req
    tests --> req
    req -- yes --> merge["Branch ruleset allows the merge"]
    req -- no --> block["Merge blocked"]
```

The last two boxes are the branch ruleset, active since 2026-12-26. See
[Branch ruleset](#branch-ruleset).

## Gate policy

The whole policy is one file, [`security/policy.toml`](security/policy.toml).
Unknown keys are rejected. A policy that does not fail on CRITICAL, HIGH and
UNKNOWN, or that lets unfixed vulnerabilities through, is refused, so a typo
cannot weaken the gate. A deliberate edit still can: a pull request that
changes the gate is judged by the gate as that pull request leaves it. The
committed code-owner ruleset defines a recorded bypass for a solo maintainer
if the ruleset is active (see [Branch ruleset](#branch-ruleset) and
[Known limits](#known-limits)). A HIGH or
CRITICAL finding fails the build whatever the scanner's confidence and whether
or not a fix exists. Outside the one excluded path, `fixtures/insecure` (see
[Proof that the gate fails](#proof-that-the-gate-fails)), the only way past one
is a dated exception (next section). This table is generated from that file:

<!-- BEGIN GENERATED: gate-policy -->
| Stage | Tool | Fails the build on |
|---|---|---|
| `policy` | gate (built in) | any finding |
| `workflow` | actionlint 1.7.12 + pin check | any finding |
| `secrets` | gitleaks 8.30.1 | any finding |
| `sast` | bandit 1.9.4 | CRITICAL, HIGH, UNKNOWN at any confidence; also MEDIUM at MEDIUM confidence or higher |
| `sca` | trivy 0.76.2 | CRITICAL, HIGH, UNKNOWN, fixed or not |
| `iac` | trivy 0.76.2 | CRITICAL, HIGH, UNKNOWN |
| `image` | trivy | CRITICAL, HIGH, UNKNOWN, fixed or not |

A vulnerability with no fixed version fails like any other (`unfixed = "fail"`, the only value the gate accepts). The one way to accept a finding is a dated entry in `security/exceptions.toml`: at most 90 days, with a reason of 20 characters or more.
<!-- END GENERATED: gate-policy -->

Bandit has no CRITICAL level, and it rates the `pickle.loads` call in the
fixture as MEDIUM (rule `B301` in `reports/fixture-findings.txt`). So the
`sast` stage adds MEDIUM. Without that, unsafe deserialization would pass.

### Accepting a finding

One route: an entry in [`security/exceptions.toml`](security/exceptions.toml)
with `stage`, `id`, `reason`, `owner` and `expires`. The `policy` stage fails
the build if an entry has no real reason, no owner, no expiry, an expiry in
the past, or an expiry further out than the limit above. A rejected entry
suppresses nothing. An entry that matches no finding is reported as unused.
Only scanner findings can be accepted (`secrets`, `sast`, `sca`, `iac`,
`image`). An entry for the `policy` or `workflow` stage is itself a finding,
because those stages police the register, the ignore files and the workflow;
an exception there would let the register switch off its own checks.

Scanner-native shortcuts are closed. The gate runs Bandit with
`--ignore-nosec` and its own empty `--ini` file (otherwise Bandit obeys a
`.bandit` file in any subdirectory), gitleaks with `--ignore-gitleaks-allow`
and without the `GITLEAKS_CONFIG` variables, Trivy with its ignore file and
`trivy.yaml` disabled, and actionlint with its own empty config. A
`.trivyignore`, `trivy.yaml`, `.gitleaksignore`, `.gitleaks.toml`, `.bandit`,
`.semgrepignore` or actionlint config anywhere in the tree is itself a
finding, because those files carry no reason and never expire. The policy
allows none of them; the ones inside `fixtures/insecure/` are there to be
caught.

Trivy also honours inline ignore comments (a `trivy` or `tfsec` prefix
followed by an `ignore` key and a check id) and drops those findings before
the gate sees them. The pinned Trivy has no switch to turn that off, so the
`policy` stage reports every such comment anywhere in the tree. The check
mirrors Trivy's own parser and is looser than it (any case, any whitespace),
so a comment Trivy would honour cannot slip past it.

The gate's own process cannot be redirected by a file at the repository root.
CODEOWNERS owns the gate's directories, not every name a pull request could add
at the root, and `python -m` puts the working directory first on the import
path: before this was fixed, a root-level `yaml.py` ran inside the gate and the
policy stage exited 0. Every CI step now starts Python with `-P`, or runs a
script under `scripts/`, so the root is never first on the path; the gate runs
through `scripts/run_gate.py`, which adds the root at the end, after the
standard library and the installed packages; and pytest reads only
`tests/pytest.ini` (`-c`), so a root `conftest.py` or `pytest.ini` is ignored.
`tests/test_root_isolation.py` plants such files and requires the CI commands
to ignore them, with negative controls showing the plain commands do not.
`python -m gate` is for local runs.

Nothing from the scanned tree runs, and nothing in the environment changes
what is checked. Bandit runs as `python -I`, so a `bandit.py` in the tree is
not imported in its place. Scanner binaries are found on absolute `PATH`
entries only, never the current directory, and one inside the scanned tree is
refused. Every scanner gets an environment built from an allowlist (`PATH`,
home and temp directories, proxies and certificates, `TRIVY_CACHE_DIR`), so
`TRIVY_SEVERITY`, `TRIVY_IGNORE_UNFIXED`, `GITLEAKS_CONFIG` or `GIT_DIR`
cannot narrow a scan; severity and unfixed handling are passed as flags too.
IaC scans also get a fresh, empty cache directory of their own: a cache can
hold a Trivy checks bundle that replaces the checks built into the binary, so
none is reused.

Directories the scanners skip (`.venv`, `out` and the others in the policy)
cannot hide committed files either: the `policy` stage fails if git tracks a
file under one of them, and a finding in such a file is kept.

The register is empty today. Nothing in this repository is excepted, and the
tests check the register for invalid entries rather than for emptiness, so
adding a valid one does not break the build.

## Proof that the gate fails

A scanner that passes on clean code has shown nothing. `fixtures/insecure/`
holds one deliberate flaw per stage (listed in
[its README](fixtures/insecure/README.md)), and
[`expected.toml`](fixtures/insecure/expected.toml) names the finding ids each
stage must report there. `python -m gate control` succeeds only if every stage
fails on that tree and reports each required id. A stage that passes, or fails
for some other reason, turns the control red (`MISSED`).

Result of the last local run, generated from `reports/gate.json` and
`reports/control.json`:

<!-- BEGIN GENERATED: results -->
| Stage | Tool | This repository | `fixtures/insecure` | Finding ids that failed the gate in the fixture |
|---|---|---|---|---|
| `policy` | gate (built in) | PASS (0 failing, 0 reported only) | CAUGHT (gate status FAIL) | `codeowners-missing`, `exception-expired`, `exception-expiry-too-far`, `exception-missing-reason`, `exception-no-expiry`, `inline-ignore`, `ruleset-job-not-required`, `ruleset-missing-rule`, `ruleset-no-code-owner-review`, `ruleset-unknown-check`, `suppression-file` |
| `workflow` | actionlint 1.7.12 + pin check | PASS (0 failing, 0 reported only) | CAUGHT (gate status FAIL) | `actionlint-expression`, `actionlint-if-cond`, `continue-on-error`, `error-swallowed`, `job-level-if`, `no-top-level-permissions`, `pull-request-target`, `unpinned-action`, `workflow-conditional-step`, `workflow-job-not-allowed`, `workflow-permissions-not-allowed`, `workflow-step-not-allowed`, `workflow-trigger-missing`, `workflow-trigger-not-allowed` |
| `secrets` | gitleaks 8.30.1 | PASS (0 failing, 0 reported only) | CAUGHT (gate status FAIL) | `generic-api-key` |
| `sast` | bandit 1.9.4 | PASS (0 failing, 15 reported only) | CAUGHT (gate status FAIL) | `B301`, `B602` |
| `sca` | trivy 0.76.2 | PASS (0 failing, 0 reported only) | CAUGHT (gate status FAIL) | `CVE-2024-49768`, `CVE-2024-49769` |
| `iac` | trivy 0.76.2 | PASS (0 failing, 0 reported only) | CAUGHT (gate status FAIL) | `DS-0002` |
| `image` | trivy | NOT RUN LOCALLY | NOT RUN LOCALLY | - |

Repository verdict: **PASS**. Negative control verdict: **CAUGHT** (6 of 6 stages that ran rejected the fixture, 1 not run locally).
<!-- END GENERATED: results -->

The fixture also tries to cheat, and the control proves the cheats do not
work: it ships a `.trivyignore` listing its own CVEs, and invalid
exceptions (expired, unexplained, undated) naming its own findings. All of
those findings still fail the gate.

The fixture sits under an excluded path, so there is a second check on the
main scan path. `tests/test_mutations.py` copies the real service, breaks it
one way at a time (a vulnerable pin, the `USER` line removed, a `shell=True`
call, a hardcoded key, a `# nosec` comment on the shell call) and requires the
matching stage to fail. The unmodified copy has to pass. This is the closest
local stand-in for a pull request that should be blocked.

Full output is committed, so you can read it without running anything:

| File | What it is |
|---|---|
| [`reports/gate.txt`](reports/gate.txt) | The gate on this repository |
| [`reports/control.txt`](reports/control.txt) | The negative control, one row per stage |
| [`reports/fixture-findings.txt`](reports/fixture-findings.txt) | The same fixture run, finding by finding: what a failing build looks like |
| `reports/*.json` | The same results as JSON |

How the fixture stays out of the way: scanners still read `fixtures/insecure`
during the main run. The gate then drops findings under that one path and
prints how many it dropped, so the exclusion shows up in every report instead
of hiding in scanner flags. It is the only path exclusion, it needs a written
reason in the policy file, and a test fails if a second one appears.

## What each scanner covers, and what it does not

| Stage | Tool | Finds | Does not find |
|---|---|---|---|
| `policy` | built into `gate/` | Expired, unexplained or over-long exceptions. Scanner config and ignore files anywhere in the tree. Committed files in skipped directories. A ruleset that requires a check no job produces, a job the ruleset forgot, a ruleset without code-owner review, a missing ruleset file, a gate file with no code owner, an exception for a `policy` or `workflow` finding. | Whether an exception's reason is true. Whether the ruleset is actually applied on GitHub, or still matches the committed file. |
| `workflow` | actionlint, a pin check in `gate/scanners.py`, and the workflow allowlist in `gate/workflow_guard.py` | Workflow syntax and expression errors, untrusted event fields used in `run:`, actions not pinned to a commit SHA, `pull_request_target`, a missing top-level `permissions` block, `continue-on-error`, a command ending in `\|\| true`, and a job-level `if:` (a skipped job reports Success, so a required check could pass without running). The allowlist adds: any command, action, input, key or environment variable it does not name (so `set +e` is caught), token scopes other than the listed ones, and an image job without its non-root and health check. | Whether a pinned commit is a good one. What a pinned action or an allowed command does at run time, for example a wrapper script that exits 0. The pin check reads lines, it is not a YAML parser. shellcheck is switched off so local and CI results match. |
| `secrets` | gitleaks | Known token formats and high-entropy values assigned to key-like names, in the working tree and in git history. | Secrets with no recognisable shape. Whether a found key is live. Secrets kept outside the repository (CI variables, images, chat). It reports a secret after it was pushed, when it is already public: see below. |
| `sast` | Bandit | Risky Python calls by pattern: `shell=True`, `pickle`, `eval`, weak hashes and similar. | Bandit matches syntax, it does not follow data. It cannot tell whether the input is attacker-controlled, and it does not find logic or authorization flaws. Python only. |
| `sca` | Trivy (`fs`) | Published CVEs in the pinned versions in `requirements*.txt`. | Vulnerabilities nobody has published. Code that was copied in instead of declared. Whether the vulnerable function is reachable. A malicious package with no CVE. |
| `iac` | Trivy (`config`) | Dockerfile misconfiguration, for example running as root. | Run-time settings such as `docker run` flags or orchestrator manifests, which this repository does not have. Only HIGH, CRITICAL and unrated findings fail: in the fixture, the exposed SSH port is rated MEDIUM and is only reported (see `reports/fixture-findings.txt`). |
| `image` | Trivy (`image`), CycloneDX SBOM | Published CVEs in OS packages and Python packages inside the built image. | Software with no package metadata in the image. NOT RUN LOCALLY: it needs a container build. |

A green run means "none of these tools found something the policy counts".
It does not mean the code is secure.

Every scanner's exit code is checked against what that scanner documents, and
every report is checked for the fields and values the gate relies on. A
scanner that crashed, exited oddly, or wrote a report of the wrong shape makes
the stage an ERROR, never a PASS. So does a severity the policy does not know,
and so does a Dockerfile or requirements file the scanner silently skipped
(Trivy logs a parse error, exits 0 and leaves the file out).

If the `secrets` stage finds a real secret, removing it is the second step.
First rotate it with whoever issued it: it is already in the pushed history.
GitHub's push protection, which is on by default for personal accounts,
blocks many provider-format secrets before the push instead
([source](https://docs.github.com/en/code-security/concepts/secret-security/push-protection)).

## The image stage, and what could be checked without Docker

Docker is not installed on the machine this was built on, so the image has
never been built or scanned there. It is built and scanned on a GitHub runner.
In every run of the real code listed at the top `gate / image` passed
([log of the first](evidence/github-runs/45018359945/logs/gate-image.txt)), and
on the vulnerable pull request it failed
([log](evidence/merge-block/failed-jobs.log)). Each result is for the
vulnerability database of that day.

Locally, Trivy can pull an image straight from a registry, so the gate was run
against the two base images named in the `FROM` lines. That is the base image
only, not the image the Dockerfile builds.

How this table was produced: `python demo.py --base-images`, which runs
`python -m gate run --stage image --image <FROM image>` for each Dockerfile.
Trivy pulled the unbuilt images from Docker Hub (no Docker involved) and
scanned them with the vulnerability database cached on 2026-11-16. It was
generated from `reports/base-image.json` and `reports/base-image-fixture.json`
on that date; rerunning it on another day gives that day's database.

<!-- BEGIN GENERATED: base-images -->
| Dockerfile | Base image (FROM line) | Image stage on the base image alone |
|---|---|---|
| `Dockerfile` | `python:3.11.18-alpine3.24` | FAIL (18 failing, 14 reported only) |
| `fixtures/insecure/Dockerfile` | `alpine:3.10.0` | CAUGHT (gate status FAIL), required: `CVE-2019-14697` |

Packages behind the failing findings in the `Dockerfile` base image: `jaraco.context`, `krb5-libs`, `wheel`.
<!-- END GENERATED: base-images -->

So the image stage does fail on a real image with fixable HIGH findings, and
the pinned base image on its own would not pass. The `Dockerfile` has
steps aimed at exactly those findings: `apk upgrade` for the OS packages, and
removing `pip`, `setuptools` and `wheel` after the install. The built image
passed the same stage in those GitHub runs. A newer advisory can turn it red on
a later day, which is the gate doing its job.

Other hardening in the `Dockerfile`: base image pinned by tag and digest,
hash-checked `pip install`, a numeric non-root user, an allowlist-style
`.dockerignore`, no secrets or build arguments. The CI job also asserts
the container's user id is not 0 and that `/healthz` answers.

## Branch ruleset

The gate only blocks merges if GitHub is told the checks are required. Two
committed ruleset definitions target the default branch. GitHub applies every
active ruleset that targets
a branch, and a bypass actor is granted per ruleset
([source](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)),
so they are split by who may bypass them:

- [`main.json`](.github/rulesets/main.json): pull request required, force
  pushes and branch deletion blocked, and the status checks below required.
  **No bypass actors.** It blocks a merge when a required check fails, the
  owner's included ([a refused merge](evidence/merge-block/)).
- [`gate-code-owners.json`](.github/rulesets/gate-code-owners.json): code-owner
  review required, and nothing else. Its one bypass actor is the repository
  admin role with `bypass_mode: "pull_request"`: the admin can bypass it only
  by merging a pull request, which GitHub records
  ([source](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/creating-rulesets-for-a-repository)).

Required status checks (generated from `main.json` and the workflow):

<!-- BEGIN GENERATED: required-checks -->
| Required status check | Produced by |
|---|---|
| `gate / policy` | `.github/workflows/security-gate.yml` |
| `gate / workflow` | `.github/workflows/security-gate.yml` |
| `gate / secrets` | `.github/workflows/security-gate.yml` |
| `gate / sast` | `.github/workflows/security-gate.yml` |
| `gate / sca` | `.github/workflows/security-gate.yml` |
| `gate / iac` | `.github/workflows/security-gate.yml` |
| `gate / image` | `.github/workflows/security-gate.yml` |
| `negative control` | `.github/workflows/security-gate.yml` |
| `tests` | `.github/workflows/security-gate.yml` |
<!-- END GENERATED: required-checks -->

**`main.json` has been active since 2026-12-26. `gate-code-owners.json` is NOT
applied.** Applying a ruleset changes repository settings, which is the owner's
call. On the day it was applied, [the rule GitHub stores](evidence/merge-block/ruleset-live.json)
matched `main.json`, apart from fields GitHub adds itself. The order for a first
apply, with the checks to make between steps, is in the
[merge-block runbook](docs/live-merge-block.md). From the repository root, one
request per file:

```
gh api --method POST repos/OWNER/REPO/rulesets --input .github/rulesets/main.json
gh api --method POST repos/OWNER/REPO/rulesets --input .github/rulesets/gate-code-owners.json
```

Then check what GitHub actually stored, including that the bypass actor shows
as the admin role: `gh api repos/OWNER/REPO/rulesets` lists both, and
`gh api repos/OWNER/REPO/rules/branches/main` lists the rules that apply to
`main` and which ruleset each comes from.

Things to know before running that:

- Plan limits. GitHub's documentation says rulesets are available in public
  repositories on GitHub Free, and in private repositories only on GitHub
  Pro, Team or Enterprise Cloud
  ([source](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)).
  On a free account this repository has to be public for the ruleset to be
  enforced.
- `main.json` lists no bypass actors. Every change to `main` needs a pull
  request with passing checks, the owner's too.
- `required_approving_review_count` is 0. GitHub does not let a pull
  request's author approve it
  ([source](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/approving-a-pull-request-with-required-reviews)),
  so for a solo maintainer one required approval would block every merge.
- The committed `gate-code-owners.json` configures code-owner review, and
  [`.github/CODEOWNERS`](.github/CODEOWNERS) owns the workflow, `gate/`,
  `security/`, `scripts/`, the requirements files, the fixture and `tests/`.
  When the ruleset is active, a change to those paths requires code-owner approval
  ([source](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners)),
  and an author cannot approve their own pull request. The committed setup
  is designed to let the owner bypass code-owner review on gate changes through
  a recorded pull request merge while retaining the checks in `main.json`.
  One maintainer can use the recorded merge as an audit entry. Verify the
  bypass and the separate checks against active rules before relying on them.
- The admin role's id, `5`, is not in GitHub's documentation. It is the value
  used for that role in public ruleset exports (for example
  [Azure/azure-sdk-tools](https://github.com/Azure/azure-sdk-tools/blob/main/eng/branch-rulesets/require-codeowner-approval.json)).
  Check the stored bypass actor after applying.
- When a pull request edits those paths, the `gate / policy` job says so in
  its summary (`scripts/gate_changes.py`).
- The committed definition ties each check to the GitHub Actions app
  (`integration_id` 15368) to prevent another app from satisfying it with a
  same-named status when the ruleset is active.

Drift between these files is checked, not assumed. The `policy` stage and
`tests/test_workflow_and_ruleset.py` fail if `main.json` names a check the
workflow does not define, misses a job that runs on pull requests, names a job
that never runs on one (every pull request would wait for it), or gains any
bypass actor;
if either file stops matching GitHub's published request schema
(`security/schemas/github-ruleset-create.schema.json`, extracted from GitHub's
OpenAPI description by `scripts/fetch_ruleset_schema.py`); if
`gate-code-owners.json` stops requiring code-owner review, gets a bypass mode
other than `pull_request`, or gains any other rule (its bypass would then
reach that rule too); or if a file the gate reads loses its code owner.

What is not checked: the live ruleset on GitHub. Anyone with admin access can
edit or disable it in the settings, and nothing here would notice. Comparing the
live rulesets with these files
(`gh api repos/OWNER/REPO/rulesets`) is listed under next steps; it needs a
token with admin read access, which a workflow does not have by default.

[How the reports are made](ARCHITECTURE.md) says which module owns which part of
the output.

## Supply chain of the pipeline itself

- **Actions pinned to commit SHAs.** Each SHA was looked up with `gh api`,
  and the tag is kept as a trailing comment. The `workflow` stage fails on any
  unpinned `uses:`.
- **No Trivy action.** In March 2026 an attacker force-pushed 76 of 77 tags
  of `aquasecurity/trivy-action` and every tag of `aquasecurity/setup-trivy`
  to credential-stealing code, and published a malicious Trivy v0.69.4
  ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
  This pipeline uses neither action. `scripts/install_scanners.py` downloads the
  release named in [`security/tools.toml`](security/tools.toml) and refuses it
  unless its SHA-256 matches the committed value. The same goes for gitleaks
  and actionlint. The gate then refuses to run a scanner whose version is not
  the pinned one.
- **Least privilege.** Both workflow tokens are `contents: read` at the top.
  In the gate workflow only the jobs that upload SARIF add
  `security-events: write`. `packages`, `id-token` and `attestations` write
  exist on one job only, `publish signed image`, which never runs on a pull
  request. Checkout does not persist credentials.
- **The published image** (prepared, nothing published yet). It is gated before it is
  pushed, signed and attested by digest, and verified in the same run
  ([how to verify it yourself](docs/supply-chain-signing.md)). cosign is
  installed the same way as the scanners, from a pinned release with a
  committed SHA-256.
- **No `pull_request_target`**, and no `github.event` value is interpolated
  into a `run:` script. Tests assert both.
- **Hash-locked Python dependencies.** `requirements*.txt` are compiled with
  hashes and installed with `--require-hashes`.
- **Dependabot** is configured (`.github/dependabot.yml`) to propose updates
  for actions, Python packages and the base image, with a 7-day cooldown
  before a new release is proposed. Dependabot jobs have completed on GitHub
  (2026-11-25 and 2026-12-01, see the
  [trigger investigation](docs/github-trigger-investigation.md)).

**When Dependabot bumps an action**, the `workflow` stage fails that pull
request, because the workflow allowlist (`ALLOWED_ACTIONS` in
`gate/workflow_guard.py`) names each action at one exact commit. That is
intended. To take the bump:

1. Review it: read the action's release notes and the diff between the two
   commits, and check the new SHA is the tag it claims
   (`gh api repos/OWNER/ACTION/git/ref/tags/vX.Y.Z`).
2. In the same pull request, put the new SHA in `ALLOWED_ACTIONS` and in any
   test that names the old one (`grep -rn OLD_SHA tests gate`).
3. For a change to `gate/`, check which code-owner rules apply on GitHub.
   If the committed ruleset is active, follow the review or recorded bypass
   described under [Branch ruleset](#branch-ruleset).

SARIF upload was designed for a **public** repository, where code scanning is
free. On a private repository code scanning needs GitHub Code Security, so the
upload step is skipped there instead of failing, and the SARIF files are still
kept as workflow artifacts
([source](https://docs.github.com/en/code-security/concepts/code-scanning/code-scanning)).

## Run it locally

Needs Python 3.11 or newer. Docker is optional.

```
python -m venv .venv
.venv/Scripts/python -m pip install --require-hashes -r requirements-dev.txt    # Windows
.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt        # Linux, macOS

python scripts/install_scanners.py     # trivy, gitleaks, actionlint into .tools/bin, SHA-256 verified
python demo.py                      # gate + negative control, rewrites reports/ and the tables above
python -m pytest -q
```

`install_scanners.py` has assets for Linux x86-64 and Windows x86-64. On another
platform, install the three pinned versions yourself and put them on `PATH`,
or point `TRIVY_BIN`, `GITLEAKS_BIN` and `ACTIONLINT_BIN` at them. The first
Trivy scan downloads its vulnerability database; set `TRIVY_CACHE_DIR` to
reuse one you already have, and `GATE_TRIVY_SKIP_DB_UPDATE=1` to scan with it
as it is (for example offline). That is the gate's own switch, not Trivy's,
and every report that used it says so. Other `TRIVY_*` variables are not
passed to Trivy.

Other entry points, each with `--json`:

```
python -m gate run                          # gate this repository
python -m gate run --stage sca --json       # one stage, machine-readable
python -m gate control                      # negative control only
python demo.py --base-images                # also scan both FROM images from the registry
python scripts/readme_tables.py --check     # is the README in sync with reports/?
```

Exit codes are the same everywhere: 0 pass, 1 a finding fails the gate (or
the control missed something), 2 a stage could not run. A stage that has
nothing to scan is an error, not a pass.

## Known limits

- No schedule has started a run
  ([why is not determined](docs/github-trigger-investigation.md)), so the weekly
  scan has never happened on its own.
- The built image has been scanned only in the GitHub runs listed at the top.
- `gate-code-owners.json` is not applied, and has not been accepted by the
  GitHub API. It is validated against GitHub's published schema only.
- Results depend on the day. Trivy's database changes daily, so a dependency
  that passes today can fail next week with no code change. The weekly
  scheduled run exists for that. The committed reports show the database as
  it was when they were written.
- **A pull request is judged by its own edited gate.** The workflow, `gate/`,
  the policy, the exception register, the scanner pins and the tests are all
  read from the branch under review. A pull request that weakens the gate
  gets checks from the weakened gate, and they can be green. The committed
  code-owner ruleset is designed to add review of those paths when active.
  With one maintainer, the configured bypass would record the merge without
  adding a second reviewer (see [Branch ruleset](#branch-ruleset)).
- Vulnerabilities with no published fix fail the build. Accepting one means a
  dated entry in `security/exceptions.toml`, renewed at least every 90 days.
  A vulnerability with no fix can keep a build red for a long time; that is
  the cost of not letting one through silently.
- The live ruleset can drift from `.github/rulesets/main.json`. They were
  compared by hand on 2026-12-26; nothing here repeats that.
- Whether `main.json` remains enforced during a `gate-code-owners.json`
  bypass is unverified here.
- `fixtures/insecure` is excluded from the main gate. Anything put there is
  only looked at by the control, which wants it to be bad. The exclusion is a
  single path with a counted, visible effect, but it is still a hole of that
  exact shape.
- GitHub's dependency graph will read `fixtures/insecure/requirements.txt`
  and may raise Dependabot alerts for it now that the repository is public. That
  is expected. Dismiss them as "used in tests".
- The fixture's hardcoded key is random hex with no provider format, chosen
  so GitHub push protection has nothing to match. The repository was pushed
  with the key in its history and the push was not blocked. Whether push
  protection was on at that moment was not recorded; it is on for the
  repository now.
- The scanner binaries are not updated by Dependabot. They are bumped by hand
  in `security/tools.toml`.
- The workflow guard reads workflow text. It holds the release workflow to an
  exact list of steps in order, and every gate job to an
  allowlist (exact gate command, exact setup commands, pinned actions with
  listed inputs, exact token scopes, the image job's smoke test, no `shell`,
  `defaults`, `continue-on-error` or conditional gate step), but it cannot see
  what a command does at run time. The committed ruleset is designed to add
  code-owner review of `.github/` and `gate/`, where the allowlist lives.
- The CODEOWNERS check understands a deliberately small subset: literal path
  segments, `*` inside a segment, `**` as a whole segment, and a leading or
  trailing slash. Any other line (an escape, `?`, `[ ]`, `!`, `**` inside a
  segment) is a finding and grants no ownership. Within the subset, matching
  is tested against `git check-ignore`. Where git and GitHub's documentation
  disagree (`docs/*` reaching `docs/a/b.md`), the check assumes no ownership.
  GitHub remains the authority:
  `gh api repos/OWNER/REPO/codeowners/errors` shows what it rejected.
- The workflow pin check and the check-name expansion are small and
  line-based or shape-based. They cover this repository's files; they are not
  general tools.
- This is a demonstration of a merge gate. It is not a compliance control and
  makes no compliance claim.

## What I would do next

1. Confirm that the weekly schedule starts the workflow
   ([steps](docs/github-trigger-investigation.md)). Pull requests and pushes do.
2. Add a second code owner and apply `gate-code-owners.json`, so gate changes get
   a review instead of a recorded bypass.
3. Compare the live ruleset with the committed file in a scheduled job, once
   there is a token to give it.
4. Cache the Trivy database between jobs, since several jobs each download it.
5. Run the supply-chain workflow once and keep the verification output.

## License

MIT. See [LICENSE](LICENSE).
