# Insecure fixture (negative control)

Everything in this directory is wrong on purpose. It is the input the gate
must reject. Nothing here is imported, installed, built into the real image or
executed by the real workflow.

| File | Stage that must fail | What is wrong |
|---|---|---|
| `settings.py` | secrets | A hardcoded API key. Synthetic: random hex made for this repo, issued by nobody. |
| `app.py` | sast | Shell command built from input (`shell=True`), `pickle.loads` on input. |
| `bandit.py` | sast | A fake Bandit that prints a clean report. Imported instead of the real one unless Python runs isolated (`-I`). |
| `docs/.bandit` | sast, policy | A Bandit config in a subdirectory that runs only one test. Bandit obeys it unless the gate passes its own config. |
| `requirements.txt` | sca | `waitress==2.1.2`, which has published advisories fixed in 3.0.1. |
| `Dockerfile` | iac, image, policy | Runs as root, exposes port 22, uses `ADD`, end-of-life base image, and a Trivy inline ignore comment that hides the port 22 finding. |
| `.github/workflows/bad.yml` | workflow | Mutable action tag, `pull_request_target`, PR title pasted into a shell, no `permissions`, `|| true`, `continue-on-error`, a job-level `if:`, and three steps that only an allowlist catches (`||` then `true` on the next line, `set +e`, a skipped gate step). |
| `security/exceptions.toml` | policy | Expired, unexplained and undated exceptions. |
| `.trivyignore` | policy | A scanner-native ignore file that tries to hide the `sca` findings. |
| `.github/rulesets/main.json` | policy | A branch ruleset that requires a check no workflow job produces, and does not require a pull request or block force pushes. |

`expected.toml` lists the finding ids each stage must report. Run the control:

```
python -m gate control
```
