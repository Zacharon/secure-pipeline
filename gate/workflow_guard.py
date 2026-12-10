"""Allowlist for the workflow that runs the gate.

The denylist checks in gate/scanners.py (pins, `continue-on-error`,
`|| true`, job-level `if:`) look for known ways to make a job pass without
the gate failing it. A denylist keeps losing that race (`cmd ||` with `true`
on the next line, `set +e`, `if: ${{ false }}` on one step), so this module
says what the workflow may contain instead, and anything else is a finding:

* known top-level keys and triggers only; no `defaults`, no workflow `env`
* jobs only from GATE_STEPS, each with known keys only, `ubuntu-latest`, no
  `if`, `continue-on-error`, `defaults`, `container` or `services`
* in each job, exactly one step that decides it, and that step's `run:` is
  exactly the expected gate command, with no `if`, `shell`,
  `working-directory`, `continue-on-error` or extra `env`
* every other `run:` block is one of ALLOWED_RUN, character for character
  after trimming, and may carry an `if:` only where ALLOWED_RUN says so
* every `uses:` is one of ALLOWED_ACTIONS at its exact commit, with only the
  listed inputs; only reporting actions (artifact and SARIF upload) may be
  conditional
* environment variables only from ALLOWED_ENV, with the listed values

One other file has its own, stricter contract: RELEASE_WORKFLOW, which
publishes and signs the image and runs Scorecard. It may run only on push to
main and workflow_dispatch, and each of its jobs must be exactly the listed
steps in the listed order, with exactly the listed environment and token
scopes. Its two extra actions are not allowed anywhere else.

This reads the workflow text, like any linter. It cannot see what a step does
at run time. Its backstop is code-owner review of `.github/` and `gate/`,
where this allowlist lives.
"""

from __future__ import annotations

import json
import re
import textwrap

import yaml

from gate import STAGES
from gate.model import Finding

ALLOWED_TOP_LEVEL = {"name", "on", "permissions", "concurrency", "jobs"}
ALLOWED_TRIGGERS = {"pull_request", "push", "schedule", "workflow_dispatch"}
ALLOWED_JOB_KEYS = {"name", "runs-on", "timeout-minutes", "permissions", "strategy", "env", "steps"}
ALLOWED_STEP_KEYS = {"name", "uses", "with", "run", "env", "if", "id"}

# job id -> the one step that decides whether the job passes.
GATE_STEPS = {
    "gate": 'python -P scripts/run_gate.py run --stage "$STAGE" --sarif-dir out/sarif --github-summary',
    "image": 'python -P scripts/run_gate.py run --stage image --image "$IMAGE" --sarif-dir out/sarif --github-summary',
    "negative-control": 'python -P scripts/run_gate.py control --image "$IMAGE" --require-all --github-summary',
    "tests": "python -P -m pytest -q -c tests/pytest.ini tests",
}

NON_ROOT_CHECK = """\
uid="$(docker run --rm --entrypoint id "$IMAGE" -u)"
echo "container uid: $uid"
test "$uid" != "0"
docker run --detach --rm --name demo --publish 127.0.0.1:8080:8080 "$IMAGE"
ok=0
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if curl --fail --silent --show-error http://127.0.0.1:8080/healthz; then
    ok=1
    break
  fi
  echo "attempt $attempt: not answering yet"
  sleep 1
done
docker stop demo
test "$ok" = "1\""""

# Every other run block, mapped to the only `if:` it may have (None: none).
# A skipped setup step makes the gate step error, not pass, but the allowlist
# does not rely on that: conditions are exact.
ANY_CONDITION = object()
ALLOWED_RUN = {
    "python -P -m pip install --require-hashes --no-deps -r requirements-dev.txt": None,
    'python scripts/install_scanners.py "$TOOL"': "matrix.tool != ''",
    "python scripts/install_scanners.py trivy": None,
    "python scripts/install_scanners.py": None,
    'docker build --pull --tag "$IMAGE" .': None,
    'docker build --pull --tag "$IMAGE" fixtures/insecure': None,
    NON_ROOT_CHECK: None,
    'python -P scripts/run_gate.py sbom --image "$IMAGE" --output out/sbom.cdx.json': None,
    # Informational: writes a job-summary line, decides nothing.
    'python scripts/gate_changes.py --base "origin/$BASE_REF" --github-summary': ANY_CONDITION,
}

# Steps a job must keep, besides its gate step: each exactly once. Without this
# the image job could drop its non-root and health check and still match.
REQUIRED_RUN = {
    "image": (NON_ROOT_CHECK, 'python -P scripts/run_gate.py sbom --image "$IMAGE" --output out/sbom.cdx.json'),
}

# Token scopes. The top level is read-only; only the jobs that upload SARIF
# add security-events write. Any other job may restate contents: read or say
# nothing, and inherits the top level.
TOP_PERMISSIONS = {"contents": "read"}
SARIF_PERMISSIONS = {"contents": "read", "security-events": "write"}
JOB_PERMISSIONS = {"gate": SARIF_PERMISSIONS, "image": SARIF_PERMISSIONS}

# action -> (commit, allowed inputs, may be conditional)
ALLOWED_ACTIONS = {
    "actions/checkout": ("3d3c42e5aac5ba805825da76410c181273ba90b1", {"persist-credentials", "fetch-depth"}, False),
    "actions/setup-python": ("6d4fd22b20465ccc0f7354476588e8df7c9ca0e0", {"python-version"}, False),
    "actions/upload-artifact": ("cf430e030ddbb5b0abf93d22962f4752f3646cd9", {"name", "path"}, True),
    "github/codeql-action/upload-sarif": ("33d7b85da1a04171e211befe2c739303b9a4c066", {"sarif_file"}, True),
}

# variable -> exact value, or None for any literal value without an expression.
ALLOWED_ENV = {
    "STAGE": "${{ matrix.stage }}",
    "TOOL": "${{ matrix.tool }}",
    "IMAGE": None,
    "REQUIRE_SCANNERS": "1",
    "BASE_REF": "${{ github.base_ref }}",
}
MATRIX_STAGES = {stage for stage in STAGES if stage != "image"}
MATRIX_TOOLS = {"", "actionlint", "gitleaks", "trivy"}


# --- the release workflow ------------------------------------------------------

RELEASE_WORKFLOW = ".github/workflows/supply-chain.yml"
PUBLISHED_IMAGE = "ghcr.io/zacharon/secure-pipeline"
RELEASE_TRIGGERS = {"push": {"branches": ["main"]}, "workflow_dispatch": None}
RELEASE_JOB_KEYS = {"name", "runs-on", "timeout-minutes", "permissions", "env", "steps"}
RELEASE_ACTIONS = {
    **{name: ALLOWED_ACTIONS[name][0] for name in ALLOWED_ACTIONS},
    "actions/attest-build-provenance": "4d101475d8b20a2381f78447822ac1eab6504dd8",
    "ossf/scorecard-action": "23f22cd43608bae7a1f1fa2603d7314dee9538a5",
}
DIGEST_ENV = {"DIGEST": "${{ steps.push.outputs.digest }}"}


def _uses(action: str, inputs: dict) -> dict:
    """An expected `uses:` step. Input names are spelled as each action spells them."""
    return {"uses": f"{action}@{RELEASE_ACTIONS[action]}", "with": inputs}


def _run(script: str, env: dict | None = None, step_id: str | None = None) -> dict:
    step: dict = {"run": script}
    if env:
        step["env"] = env
    if step_id:
        step["id"] = step_id
    return step


PUSH_SCRIPT = """\
docker push "$IMAGE:$GITHUB_SHA"
reference="$(docker inspect --format '{{index .RepoDigests 0}}' "$IMAGE:$GITHUB_SHA")"
digest="${reference##*@}"
test "${digest#sha256:}" != "$digest"
echo "published $IMAGE@$digest" >> "$GITHUB_STEP_SUMMARY"
echo "digest=$digest" >> "$GITHUB_OUTPUT\""""

VERIFY_SCRIPT = """\
identity="$GITHUB_SERVER_URL/$GITHUB_WORKFLOW_REF"
issuer="https://token.actions.githubusercontent.com"
.tools/bin/cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$IMAGE@$DIGEST"
.tools/bin/cosign verify-attestation --type cyclonedx --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$IMAGE@$DIGEST" > /dev/null"""

RELEASE_JOBS = {
    "publish": {
        "permissions": {"contents": "read", "packages": "write", "id-token": "write", "attestations": "write"},
        "env": {"IMAGE": PUBLISHED_IMAGE},
        "steps": [
            _uses("actions/checkout", {"persist-credentials": False}),
            _uses("actions/setup-python", {"python-version": "3.11"}),
            _run('test "$GITHUB_REF" = "refs/heads/main"'),
            _run("python -P -m pip install --require-hashes --no-deps -r requirements-dev.txt"),
            _run("python scripts/install_scanners.py trivy cosign"),
            _run('docker build --pull --tag "$IMAGE:$GITHUB_SHA" .'),
            # The gate comes before the login and the push: what fails it is not published.
            _run('python -P scripts/run_gate.py run --stage image --image "$IMAGE:$GITHUB_SHA" --github-summary'),
            _run('python -P scripts/run_gate.py sbom --image "$IMAGE:$GITHUB_SHA" --output out/sbom.cdx.json'),
            _run(
                'echo "$REGISTRY_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin',
                env={"REGISTRY_TOKEN": "${{ github.token }}"},
            ),
            _run(PUSH_SCRIPT, step_id="push"),
            _run('.tools/bin/cosign sign --yes "$IMAGE@$DIGEST"', env=DIGEST_ENV),
            _run('.tools/bin/cosign attest --yes --type cyclonedx --predicate out/sbom.cdx.json "$IMAGE@$DIGEST"', env=DIGEST_ENV),
            _uses(
                "actions/attest-build-provenance",
                {
                    "subject-name": PUBLISHED_IMAGE,
                    "subject-digest": "${{ steps.push.outputs.digest }}",
                    "push-to-registry": True,
                    "create-storage-record": False,
                },
            ),
            _run(VERIFY_SCRIPT, env=DIGEST_ENV),
            _uses("actions/upload-artifact", {"name": "published-image-sbom", "path": "out/sbom.cdx.json"}),
        ],
    },
    "scorecard": {
        "permissions": {"contents": "read", "security-events": "write"},
        "env": {},
        "steps": [
            _uses("actions/checkout", {"persist-credentials": False}),
            _uses("ossf/scorecard-action", {"results_file": "scorecard.sarif", "results_format": "sarif", "publish_results": False}),
            _uses("actions/upload-artifact", {"name": "scorecard-sarif", "path": "scorecard.sarif"}),
            _uses("github/codeql-action/upload-sarif", {"sarif_file": "scorecard.sarif"}),
        ],
    },
}


def normalize_run(text: object) -> str:
    """A run block as compared: dedented, trailing spaces and blank edges removed."""
    lines = [line.rstrip() for line in textwrap.dedent(str(text)).splitlines()]
    return "\n".join(lines).strip()


def check_workflow_contract(path: str, text: str) -> list[Finding]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return []  # actionlint reports the syntax error
    if not isinstance(data, dict):
        return []
    lines = text.splitlines()
    findings: list[Finding] = []
    release = path == RELEASE_WORKFLOW

    def add(rule_id: str, title: str, line: int = 1) -> None:
        findings.append(Finding(stage="workflow", rule_id=rule_id, title=title, path=path, line=line))

    def job_line(job_id: str) -> int:
        return next((n for n, raw in enumerate(lines, 1) if re.match(rf"^\s{{2}}{re.escape(job_id)}\s*:", raw)), 1)

    top = {"on" if key is True else key for key in data}  # PyYAML reads `on` as True
    for key in sorted(str(k) for k in top - ALLOWED_TOP_LEVEL):
        add("workflow-key-not-allowed", f"top-level '{key}' is not allowed (it can change how every job runs)")
    triggers = data.get(True, data.get("on"))
    names = set(triggers) if isinstance(triggers, dict) else set(triggers if isinstance(triggers, list) else [triggers])
    allowed_triggers = set(RELEASE_TRIGGERS) if release else ALLOWED_TRIGGERS
    for trigger in sorted(str(t) for t in names - allowed_triggers):
        add("workflow-trigger-not-allowed", f"trigger '{trigger}' is not allowed")
    if release:
        for trigger, expected in RELEASE_TRIGGERS.items():
            if trigger in names and (not isinstance(triggers, dict) or triggers.get(trigger) != expected):
                add("workflow-trigger-not-allowed", f"trigger '{trigger}' must be exactly {expected}")
    else:
        if "pull_request" not in names:
            add("workflow-trigger-missing", "no pull_request trigger: no pull request would run the gate")
        if isinstance(triggers, dict) and triggers.get("pull_request"):
            add("workflow-trigger-not-allowed", "pull_request has filters: some pull requests would not run the gate")
    if data.get("permissions") != TOP_PERMISSIONS:
        add("workflow-permissions-not-allowed", f"top-level permissions must be exactly {TOP_PERMISSIONS}")

    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return findings
    for job_id, job in jobs.items():
        job_id = str(job_id)
        line = job_line(job_id)
        if release:
            _check_release_job(job_id, job, add, line)
            continue
        if job_id not in GATE_STEPS:
            add("workflow-job-not-allowed", f"job '{job_id}' is not one of the gate's jobs ({', '.join(GATE_STEPS)})", line)
            continue
        if not isinstance(job, dict):
            add("workflow-job-not-allowed", f"job '{job_id}' is not a mapping", line)
            continue
        for key in sorted(set(job) - ALLOWED_JOB_KEYS):
            add("workflow-key-not-allowed", f"job '{job_id}' has '{key}', which can let it pass without the gate", line)
        if job.get("runs-on") != "ubuntu-latest":
            add("workflow-key-not-allowed", f"job '{job_id}' runs-on must be ubuntu-latest", line)
        allowed_permissions = JOB_PERMISSIONS.get(job_id)
        if "permissions" in job and job["permissions"] not in (allowed_permissions, TOP_PERMISSIONS):
            add("workflow-permissions-not-allowed", f"job '{job_id}' permissions must be {allowed_permissions or TOP_PERMISSIONS}", line)
        if job_id in JOB_PERMISSIONS and job.get("permissions") != allowed_permissions:
            add("workflow-permissions-not-allowed", f"job '{job_id}' must state exactly {allowed_permissions}", line)
        _check_env(job.get("env"), f"job '{job_id}'", add, line)
        _check_strategy(job_id, job.get("strategy"), add, line)
        gate_steps = 0
        runs: list[str] = []
        for number, step in enumerate(job.get("steps") or [], start=1):
            where = f"job '{job_id}' step {number}"
            if not isinstance(step, dict):
                add("workflow-step-not-allowed", f"{where} is not a mapping", line)
                continue
            for key in sorted(set(step) - ALLOWED_STEP_KEYS):
                add("workflow-key-not-allowed", f"{where} has '{key}' (only the default shell and directory are allowed)", line)
            _check_env(step.get("env"), where, add, line)
            if "uses" in step:
                _check_action(where, step, add, line)
                continue
            run = normalize_run(step.get("run", ""))
            runs.append(run)
            if run == GATE_STEPS[job_id]:
                gate_steps += 1
                if "if" in step:
                    add("workflow-conditional-step", f"{where} runs the gate and has an if: it could be skipped, which reports success", line)
                if step.get("env"):
                    add("workflow-env-not-allowed", f"{where} runs the gate and sets its own env", line)
                continue
            if run not in ALLOWED_RUN:
                first = run.splitlines()[0] if run else "(empty)"
                add("workflow-step-not-allowed", f"{where} runs a command that is not on the allowlist: {first[:80]}", line)
                continue
            allowed_if = ALLOWED_RUN[run]
            if "if" in step and allowed_if is not ANY_CONDITION and str(step["if"]).strip() != allowed_if:
                add("workflow-conditional-step", f"{where} has an if: that is not allowed for this step: {step['if']}", line)
        if gate_steps != 1:
            add("workflow-no-gate-step", f"job '{job_id}' must run `{GATE_STEPS[job_id]}` exactly once; found {gate_steps}", line)
        for required in REQUIRED_RUN.get(job_id, ()):
            if runs.count(normalize_run(required)) != 1:
                first = required.splitlines()[0]
                add("workflow-required-step-missing", f"job '{job_id}' must run `{first[:60]}` exactly once", line)
    return findings


def _same(value: object) -> str:
    """A comparable form that keeps types apart: `false` is not `0`, and key order is ignored."""
    return json.dumps(value, sort_keys=True, default=str)


def _check_release_job(job_id: str, job: object, add, line: int) -> None:
    expected = RELEASE_JOBS.get(job_id)
    if expected is None or not isinstance(job, dict):
        add("workflow-job-not-allowed", f"job '{job_id}' is not one of the release jobs ({', '.join(RELEASE_JOBS)})", line)
        return
    for key in sorted(set(job) - RELEASE_JOB_KEYS):
        add("workflow-key-not-allowed", f"job '{job_id}' has '{key}', which is not allowed in the release workflow", line)
    if job.get("runs-on") != "ubuntu-latest":
        add("workflow-key-not-allowed", f"job '{job_id}' runs-on must be ubuntu-latest", line)
    if job.get("permissions") != expected["permissions"]:
        add("workflow-permissions-not-allowed", f"job '{job_id}' must state exactly {expected['permissions']}", line)
    if _same(job.get("env") or {}) != _same(expected["env"]):
        add("workflow-env-not-allowed", f"job '{job_id}' env must be exactly {expected['env']}", line)
    wanted = [_same(step) for step in expected["steps"]]
    found = []
    for number, step in enumerate(job.get("steps") or [], start=1):
        where = f"job '{job_id}' step {number}"
        if not isinstance(step, dict):
            add("workflow-step-not-allowed", f"{where} is not a mapping", line)
            continue
        seen = {key: value for key, value in step.items() if key != "name"}
        if "run" in seen:
            seen["run"] = normalize_run(seen["run"])
        if "uses" in seen:
            name, _, ref = str(seen["uses"]).partition("@")
            if RELEASE_ACTIONS.get(name) != ref:
                add("workflow-action-not-allowed", f"{where} uses {seen['uses']}, which is not an allowed action at its pinned commit", line)
        found.append(_same(seen))
        if found[-1] not in wanted:
            label = str(seen.get("uses") or seen.get("run") or "(empty)").splitlines()[0]
            add("workflow-step-not-allowed", f"{where} is not one of the allowed steps, character for character: {label[:80]}", line)
    if found != wanted:
        add("workflow-required-step-missing", f"job '{job_id}' must run its {len(wanted)} listed steps once each, in order", line)


def _check_env(env: object, where: str, add, line: int) -> None:
    if env is None:
        return
    if not isinstance(env, dict):
        add("workflow-env-not-allowed", f"{where} env is an expression", line)
        return
    for key, value in env.items():
        expected = ALLOWED_ENV.get(str(key), "missing")
        if expected == "missing":
            add("workflow-env-not-allowed", f"{where} sets {key}, which is not on the allowlist", line)
        elif expected is None:
            if "${{" in str(value):
                add("workflow-env-not-allowed", f"{where} sets {key} from an expression", line)
        elif str(value) != expected:
            add("workflow-env-not-allowed", f"{where} sets {key} to '{value}', expected '{expected}'", line)


def _check_strategy(job_id: str, strategy: object, add, line: int) -> None:
    if strategy is None:
        return
    if job_id != "gate" or not isinstance(strategy, dict) or set(strategy) - {"fail-fast", "matrix"}:
        add("workflow-key-not-allowed", f"job '{job_id}' strategy is not the expected stage matrix", line)
        return
    matrix = strategy.get("matrix")
    entries = matrix.get("include") if isinstance(matrix, dict) and set(matrix) == {"include"} else None
    if not isinstance(entries, list) or not all(isinstance(e, dict) and set(e) == {"stage", "tool"} for e in entries):
        add("workflow-key-not-allowed", "the gate matrix must be a list of {stage, tool} entries", line)
        return
    stages = [str(entry["stage"]) for entry in entries]
    if sorted(stages) != sorted(MATRIX_STAGES):
        add("workflow-key-not-allowed", f"the gate matrix must list each of {', '.join(sorted(MATRIX_STAGES))} once", line)
    if any(str(entry["tool"]) not in MATRIX_TOOLS for entry in entries):
        add("workflow-key-not-allowed", "the gate matrix names an unknown tool", line)


def _check_action(where: str, step: dict, add, line: int) -> None:
    reference = str(step["uses"])
    name, _, ref = reference.partition("@")
    allowed = ALLOWED_ACTIONS.get(name)
    if allowed is None or ref != allowed[0]:
        add("workflow-action-not-allowed", f"{where} uses {reference}, which is not an allowed action at its pinned commit", line)
        return
    commit, inputs, may_be_conditional = allowed
    given = step.get("with") or {}
    extra = sorted(set(given) - inputs) if isinstance(given, dict) else ["(expression)"]
    if extra:
        add("workflow-input-not-allowed", f"{where} passes {', '.join(extra)} to {name}", line)
    if "if" in step and not may_be_conditional:
        add("workflow-conditional-step", f"{where} ({name}) has an if: setup steps always run", line)
    if name == "actions/checkout" and given.get("persist-credentials") is not False:
        add("workflow-input-not-allowed", f"{where} checks out with persist-credentials not false", line)
