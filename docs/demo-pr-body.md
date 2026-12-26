**Do not merge. This pull request exists to be refused.**

It downgrades the demo service's one runtime dependency, `waitress`, from
3.0.2 to 2.1.2, a release with published CVEs (CVE-2024-49768 and
CVE-2024-49769 are the two the gate's tests name). The hashes match the 2.1.2
release files, so it installs cleanly, as a real dependency change would.

Expected on this pull request:

| Check | Expected | Why |
|---|---|---|
| `gate / sca` | fail | the pin has known CVEs |
| `gate / image` | fail | the same package is inside the built image |
| `tests` | fail | the tests require the real dependency to scan clean |
| `gate / policy`, `gate / workflow`, `gate / secrets`, `gate / sast`, `gate / iac`, `negative control` | pass | nothing they look at changed |

With the `main` ruleset applied, GitHub should refuse the merge because
required checks ran and failed. It will be closed without merging.
