# Live merge block: the owner's runbook

**Status: done on 2026-12-26.** GitHub refused to merge
[pull request #2](https://github.com/Zacharon/secure-pipeline/pull/2), and the
[record](../evidence/merge-block/) is kept here. It was closed without merging.
`main.json` stays active.
`gate-code-owners.json` (step 6) is not applied. The steps below stay as the way
to repeat the test.

The goal is one piece of evidence: a pull request that GitHub refuses to merge
because a required security check **ran and failed**. A required check that
never starts also blocks a pull request, and such a block proves nothing about
the gate. This mattered here, because until that day no `push` or
`pull_request` event had started a run in this repository
([trigger investigation](github-trigger-investigation.md)).

The code under test is the two-route demo service in this repository, not
`secure-app`.

## What is prepared

- [`.github/rulesets/main.json`](../.github/rulesets/main.json): pull request
  required, branch must be up to date, force push and deletion blocked, no
  bypass actors, and these nine required checks, tied to the GitHub Actions
  app. They are the job names of run 45018359945:
  `gate / policy`, `gate / workflow`, `gate / secrets`, `gate / sast`,
  `gate / sca`, `gate / iac`, `gate / image`, `negative control`, `tests`.
  The `supply-chain` jobs are deliberately not in the list: they never run on a
  pull request, and the `policy` stage fails if one is added.
- Branch `pr/vulnerable-pin-demo`: one commit that pins `waitress==2.1.2`
  with that release's hashes. It must never reach `main`. The commit is kept in
  [pull request #2](https://github.com/Zacharon/secure-pipeline/pull/2).
- [`demo-pr-body.md`](demo-pr-body.md): the pull request text.

## Order, and why

1. Merge `feat/merge-block-ready-20261226` into `main` through its own pull request,
   **before** any ruleset exists. That pull request is also the test of whether
   events start runs at all. With a ruleset that has no bypass and checks that
   never start, nothing could be merged until the ruleset was deleted.
2. Apply `main.json`.
3. Open the demo pull request on top of the new `main`, so its diff is the pin
   and nothing else.
4. Apply `gate-code-owners.json` only after the demo. The pin edits
   `requirements.txt`, which has a code owner, so with that ruleset active the
   pull request would be blocked for two reasons and the evidence would be
   muddier.

Run everything in Git Bash from the repository root, logged in to `gh` as the
repository admin.

```
REPO=Zacharon/secure-pipeline
```

## Step 1: merge the upgrade

Read [supply-chain-signing.md](supply-chain-signing.md#before-the-first-run)
first: merging into `main` is a push, and a push to `main` publishes the image
publicly. The merge command below carries `[skip ci]`, which GitHub honours for
`push` runs, so that nothing is published until you start it by hand. Drop it
if you want the merge itself to publish.

```
git fetch origin
git log --oneline origin/main..feat/merge-block-ready-20261226
git push -u origin feat/merge-block-ready-20261226
gh pr create --repo $REPO --base main --head feat/merge-block-ready-20261226 \
  --title "Real system upgrades: run records, live merge block, signed image" \
  --body "Adds the record of run 45018359945, the merge-block runbook and the supply-chain workflow."
gh pr checks feat/merge-block-ready-20261226 --repo $REPO --watch
```

**Stop here if no checks appear after a few minutes.** Follow the next steps in
the [trigger investigation](github-trigger-investigation.md) and do not apply
any ruleset. When all nine are green:

```
gh pr merge feat/merge-block-ready-20261226 --repo $REPO --merge \
  --subject "Merge feat/merge-block-ready-20261226 [skip ci]"
```

## Step 2: apply the ruleset

```
gh api --method POST repos/$REPO/rulesets --input .github/rulesets/main.json
gh api repos/$REPO/rulesets --jq '.[] | [.id, .name, .enforcement] | @tsv'
gh api repos/$REPO/rules/branches/main --jq '.[].type'
gh api repos/$REPO/rules/branches/main \
  --jq '.[] | select(.type=="required_status_checks") | .parameters.required_status_checks[].context'
```

Expect the types `deletion`, `non_fast_forward`, `pull_request` and
`required_status_checks`, and the nine names above. Do not continue otherwise.

## Step 3: open the demo pull request

```
git fetch origin
git switch pr/vulnerable-pin-demo
git rebase origin/main
git diff --stat origin/main          # requirements.in and requirements.txt only
git push -u origin pr/vulnerable-pin-demo
gh pr create --repo $REPO --base main --head pr/vulnerable-pin-demo \
  --title "Demo: downgrade waitress to a vulnerable release (do not merge)" \
  --body-file docs/demo-pr-body.md
gh pr checks pr/vulnerable-pin-demo --repo $REPO --watch
```

## Step 4: what red and blocked looks like

- `gate / sca`, `gate / image` and `tests` fail. The other six pass.
- The `gate / sca` job summary lists the CVE ids for `waitress 2.1.2`.
- The pull request's merge box says merging is blocked and marks the failing
  checks as required. There is no bypass option, because `main.json` has no
  bypass actors.
- `gh pr view` reports `mergeStateStatus: BLOCKED`.

If a required check shows as expected or waiting instead of failed, the block
does not count yet.

## Step 5: capture the evidence

```
OUT=evidence/merge-block
mkdir -p $OUT
PR=$(gh pr view pr/vulnerable-pin-demo --repo $REPO --json number --jq .number)
gh pr view $PR --repo $REPO \
  --json url,number,headRefOid,mergeable,mergeStateStatus,statusCheckRollup > $OUT/pull-request.json
gh pr checks $PR --repo $REPO > $OUT/checks.txt
gh api repos/$REPO/rules/branches/main > $OUT/rules-on-main.json
RUN=$(gh run list --repo $REPO --branch pr/vulnerable-pin-demo --workflow security-gate.yml \
  --limit 1 --json databaseId --jq '.[0].databaseId')
gh run view $RUN --repo $REPO > $OUT/run.txt
gh run view $RUN --repo $REPO --log-failed > $OUT/failed-jobs.log
```

A refused merge command is the strongest record. This only tries it when
GitHub already says blocked and `gate / sca` has failed. Never add `--admin`.

```
state=$(gh pr view $PR --repo $REPO --json mergeStateStatus --jq .mergeStateStatus)
sca=$(gh pr checks $PR --repo $REPO --json name,bucket --jq '.[] | select(.name=="gate / sca") | .bucket')
if [ "$state" = BLOCKED ] && [ "$sca" = fail ]; then
  gh pr merge $PR --repo $REPO --merge 2>&1 | tee $OUT/merge-refused.txt
else
  echo "not blocked by a failed gate: state=$state sca=$sca. Do not merge."
fi
```

If that command ever merges, revert the merge commit at once and treat the
ruleset as not working.

## Step 6: close the demo and finish

```
gh pr close $PR --repo $REPO --delete-branch
gh api --method POST repos/$REPO/rulesets --input .github/rulesets/gate-code-owners.json
gh api repos/$REPO/codeowners/errors
```

Commit `evidence/merge-block/` through a normal pull request (direct pushes to
`main` are now refused), link it from the README, and change the status line at
the top of this file. With the code-owner ruleset active, a solo owner merges
changes to gate files with the recorded bypass.

## Verify and roll back

```
gh api repos/$REPO/rulesets --jq '.[] | [.id, .name, .enforcement] | @tsv'
gh api repos/$REPO/rulesets/RULESET_ID                      # compare with the committed file
gh api --method DELETE repos/$REPO/rulesets/RULESET_ID      # roll back one ruleset
```

Deleting a ruleset takes effect at once and can be redone with the `POST`
commands above.

## Local rehearsal

Run on 2026-12-10 on Windows, on branch `pr/vulnerable-pin-demo`, with the
pinned scanners and that day's vulnerability database. This is not a GitHub
result.

`python -P scripts/run_gate.py run` exited 1:

```
stage     status   tool                           fail build  reported only  excepted  path-excluded
--------  -------  -----------------------------  ----------  -------------  --------  -------------
policy    PASS     gate (built in)                0           0              0         3
workflow  PASS     actionlint 1.7.12 + pin check  0           0              0         0
secrets   PASS     gitleaks 8.30.1                0           0              0         1
sast      PASS     bandit 1.9.4                   0           15             0         4
sca       FAIL     trivy 0.76.2                   2           0              0         2
iac       PASS     trivy 0.76.2                   0           0              0         3
image     NOT RUN  trivy                          -           -              -         -

Verdict: FAIL
[sca] CVE-2024-49768  CRITICAL  requirements.txt: waitress 2.1.2 (fixed in 3.0.1)  waitress: python-waitress: request processing race condition in HTTP pipelining with invalid first request
[sca] CVE-2024-49769  HIGH  requirements.txt: waitress 2.1.2 (fixed in 3.0.1)  waitress: Waitress has a denial of service leading to high CPU usage/resource exhaustion
```

`python -P -m pytest -q -c tests/pytest.ini tests`, the command the `tests` job
runs, ended with `3 failed, 327 passed, 3 warnings in 454.65s (0:07:34)`:

```
FAILED tests/test_mutations.py::test_unmodified_copy_passes
FAILED tests/test_mutations.py::test_downgrading_the_dependency_to_a_vulnerable_release_fails_sca
FAILED tests/test_negative_control.py::test_every_stage_passes_on_this_repository[sca]
```

`gate / image` was not run: there is no Docker on that machine. That it fails
on this branch was an expectation, because the same package goes into the image.
On GitHub it did fail ([record](../evidence/merge-block/)).
