# A merge GitHub refused because security checks failed

On 2026-12-26 GitHub refused to merge
[pull request #2](https://github.com/Zacharon/secure-pipeline/pull/2). It was opened for
this test. It takes the demo service's one dependency, `waitress`, from 3.0.2 back to
2.1.2, a release with two published vulnerabilities.

| Time (UTC) | What happened |
| --- | --- |
| 23:25 | The rule in [`main.json`](../../.github/rulesets/main.json) became active on `main`. |
| 23:27 | The pull request was opened. GitHub started [run 52024848825](https://github.com/Zacharon/secure-pipeline/actions/runs/52024848825) by itself. |
| 23:28 | Three required checks had failed and six had passed. GitHub marked the pull request `BLOCKED`. |
| 23:29 | The repository's owner tried to merge it. GitHub refused. |
| 00:07 | The counter-test: [pull request #3](https://github.com/Zacharon/secure-pipeline/pull/3), with all nine checks green, merged under the same rule. |
| 00:11 | Pull request #2 was closed without merging. |

The refused command, word for word ([`merge-refused.txt`](merge-refused.txt)):

```
$ gh pr merge 2 --repo Zacharon/secure-pipeline --merge
X Pull request Zacharon/secure-pipeline#2 is not mergeable: the base branch policy prohibits the merge.
```

| Required check | Result | Why |
| --- | --- | --- |
| `gate / sca` | failed | CVE-2024-49768 (CRITICAL) and CVE-2024-49769 (HIGH) in `requirements.txt` |
| `gate / image` | failed | the same two vulnerabilities in the built image |
| `tests` | failed | 3 of the 333 tests require the real dependency to scan clean |
| `gate / policy`, `gate / workflow`, `gate / secrets`, `gate / sast`, `gate / iac`, `negative control` | passed | nothing they look at changed |

That is the result the [runbook](../../docs/live-merge-block.md) named before the run.

The rule has no bypass. For the owner's own account GitHub reports
`current_user_can_bypass: never` ([`ruleset-live.json`](ruleset-live.json)).

## Files

| File | What it is |
| --- | --- |
| `merge-refused.txt` | The merge command, GitHub's answer and the exit code |
| `pull-request.json` | The pull request as GitHub reported it: `BLOCKED`, with every check |
| `checks.txt` | The same checks as a list, with links |
| `run.txt` | The run, job by job and step by step |
| `failed-jobs.log` | The full log of the failed steps |
| `rules-on-main.json` | The rules that applied to `main` at that moment |
| `ruleset-live.json` | The rule as GitHub stores it |
| `SHA256SUMS` | Checksums of the files above |

They were captured on 2026-12-26 with the commands in the runbook. The JSON was indented
for reading and line endings are LF. The log is here because GitHub deletes run logs
after about 90 days.

## What this does not show

- The pull request was made for this test. It is not a mistake or an attack that the gate
  happened to catch.
- The second rule, `gate-code-owners.json`, is not applied. A pull request that weakens
  the gate is still judged by its own weakened gate.
- `checks.txt` also lists seven checks named `security-gate/...`. GitHub's code scanning
  adds those. They passed: `security-gate/sca` says "No new alerts in code changed by this
  pull request". They are not required, and the block does not depend on them.
