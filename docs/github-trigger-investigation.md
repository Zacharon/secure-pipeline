# Which events start the pipeline

| Event | What has been seen |
| --- | --- |
| Pull request | Works since 2026-12-26: [run 52023592851](https://github.com/Zacharon/secure-pipeline/actions/runs/52023592851) for pull request #1, [run 52024848825](https://github.com/Zacharon/secure-pipeline/actions/runs/52024848825) for pull request #2. |
| Push to `main` | Works since the same evening: [run 52029353138](https://github.com/Zacharon/secure-pipeline/actions/runs/52029353138) for the merge of pull request #3. The merge of pull request #1 carried `[skip ci]`, so it was no test. |
| Weekly schedule | Not seen. |

What changed is not known. The triggers in the workflow file are the ones it had
on 2026-11-22. The rest of this page is the record of the earlier checks.

## First check, 2026-12-10

Read from the GitHub REST API. Nothing was changed on GitHub.

`security-gate.yml` had run once, [by hand](https://github.com/Zacharon/secure-pipeline/actions/runs/45018359945).
No `push`, `pull_request` or `schedule` run exists. The cause is **not determined**.

Pushes: `main` was pushed on 2026-11-22 08:17 UTC (500daea), after the workflow was registered at 07:31 UTC. No run was created from it.

### Ruled out

| Possible cause | What was seen |
| --- | --- |
| Actions switched off for the repository | `enabled: true`, `allowed_actions: all`. Dependabot dynamic runs completed on 2026-11-25 and 2026-12-01. |
| Workflow not registered or disabled | The workflow is listed with state `active`. |
| Broken workflow file | The same file ran successfully when dispatched. |
| Skip instruction in a commit message | No `[skip ci]` style token or `skip-checks` trailer in the commit history. |
| Account-wide block on event triggers | Other repositories of the same account (for example `civic-ledger` and `live-map`) have push, pull request and scheduled runs from the same weeks. |

The affected repositories are the portfolio set that was made public on 2026-11-22. That is a
correlation, not an explanation.

## Checked again on 2026-12-26

- Still no `push`, `pull_request` or `schedule` run here. The push of `4becb81` to
  `main` on 2026-12-14 17:16 UTC started nothing, and no Monday schedule has fired.
- In the same minute a push to `threat-models`, from the same account, did start its
  workflow. A push to `vuln-fix-log` did not.
- On 2026-12-23 the workflow was started by hand again and passed
  ([run 51274781979](https://github.com/Zacharon/secure-pipeline/actions/runs/51274781979)).
  That day pull requests and pushes started runs in `cloud-baseline`, `secure-app` and
  `soc2-evidence-map`, where earlier pushes had not. Nothing had been pushed here since.
- Later on 2026-12-26 pull request #1 was opened, and its run started three seconds after it.

## Next steps, in order

1. On a Monday after 06:17 UTC, look for a `schedule` run.
2. If there is none, switch the workflow off and on again
   (Actions tab, the workflow, the menu, Disable workflow, then Enable workflow) and wait
   for the next Monday.
3. If there is still none, ask GitHub Support, quoting the runs above.

A ruleset that requires a check which never starts also blocks a pull request. Such a block
proves nothing about the gate. Count a merge block only when the required job ran and failed.
