"""The release workflow: where its token scopes and actions may appear, and where they may not.

Each case takes the real workflow text, changes one thing, and requires the
guard to say so. Nothing here runs the workflow.
"""

from __future__ import annotations

import json

import pytest
import yaml
from conftest import REPO_ROOT

from gate.ruleset import check_ruleset, runs_on_pull_request, workflow_check_names
from gate.scanners import check_workflow_jobs, check_workflow_text
from gate.workflow_guard import PUBLISHED_IMAGE, RELEASE_WORKFLOW, check_workflow_contract

GATE_WORKFLOW = ".github/workflows/security-gate.yml"
GATE_TEXT = (REPO_ROOT / GATE_WORKFLOW).read_text(encoding="utf-8")
TEXT = (REPO_ROOT / RELEASE_WORKFLOW).read_text(encoding="utf-8")
ATTEST = "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8"
SCORECARD = "ossf/scorecard-action@23f22cd43608bae7a1f1fa2603d7314dee9538a5"
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"


def contract(text: str, path: str = RELEASE_WORKFLOW) -> set[str]:
    return {finding.rule_id for finding in check_workflow_contract(path, text)}


def changed(text: str, old: str, new: str) -> str:
    assert old in text, f"the workflow no longer contains {old!r}; update this test"
    return text.replace(old, new, 1)


def test_the_real_release_workflow_has_no_findings():
    assert check_workflow_contract(RELEASE_WORKFLOW, TEXT) == []
    assert check_workflow_text(RELEASE_WORKFLOW, TEXT) == []
    assert check_workflow_jobs(RELEASE_WORKFLOW, TEXT) == []


def test_it_never_runs_on_a_pull_request_and_only_the_publish_job_can_sign():
    data = yaml.safe_load(TEXT)
    assert set(data[True]) == {"push", "workflow_dispatch"} and data[True]["push"] == {"branches": ["main"]}
    scopes = {job: {k for k, v in body["permissions"].items() if v == "write"} for job, body in data["jobs"].items()}
    assert scopes == {"publish": {"packages", "id-token", "attestations"}, "scorecard": {"security-events"}}
    assert data["jobs"]["publish"]["env"]["IMAGE"] == PUBLISHED_IMAGE


def test_the_image_is_gated_before_it_is_pushed():
    runs = [str(step.get("run", "")) for step in yaml.safe_load(TEXT)["jobs"]["publish"]["steps"]]
    gate = next(i for i, run in enumerate(runs) if "run --stage image" in run)
    push = next(i for i, run in enumerate(runs) if "docker push" in run)
    sign = next(i for i, run in enumerate(runs) if "cosign sign" in run)
    assert gate < push < sign


@pytest.mark.parametrize(
    "old, new, rule",
    [
        ("  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", "workflow-trigger-not-allowed"),
        ("  workflow_dispatch:\n", "  workflow_dispatch:\n  schedule:\n    - cron: \"1 1 * * 1\"\n", "workflow-trigger-not-allowed"),
        ("    branches: [main]\n", "    branches: [main, \"release/**\"]\n", "workflow-trigger-not-allowed"),
        ("permissions:\n  contents: read\n\nconcurrency", "permissions:\n  contents: write\n\nconcurrency", "workflow-permissions-not-allowed"),
        ("      attestations: write # store", "      actions: write\n      attestations: write # store", "workflow-permissions-not-allowed"),
        ("      security-events: write # upload", "      id-token: write\n      security-events: write # upload", "workflow-permissions-not-allowed"),
        ("      security-events: write # upload", "      packages: write\n      security-events: write # upload", "workflow-permissions-not-allowed"),
        (f"uses: {ATTEST}", f"uses: someone/attest-build-provenance@{ATTEST.split('@')[1]}", "workflow-action-not-allowed"),
        (f"uses: {SCORECARD}", f"uses: {SCORECARD.split('@')[0]}@{'0' * 40}", "workflow-action-not-allowed"),
        (f"          subject-name: {PUBLISHED_IMAGE}\n", "          subject-name: ghcr.io/someone/else\n", "workflow-step-not-allowed"),
        ("          publish_results: false", "          publish_results: true", "workflow-step-not-allowed"),
        ("          persist-credentials: false", "          persist-credentials: 0", "workflow-step-not-allowed"),
        ('        run: test "$GITHUB_REF" = "refs/heads/main"\n', "        run: \"true\"\n", "workflow-step-not-allowed"),
        ("cosign sign --yes", "cosign sign --yes --key env://KEY", "workflow-step-not-allowed"),
        ("      - name: Run the gate on the image\n", "      - name: Run the gate on the image\n        if: false\n", "workflow-step-not-allowed"),
        ("      IMAGE: ghcr.io/zacharon/secure-pipeline\n", "      IMAGE: ghcr.io/zacharon/secure-pipeline\n      TRIVY_SEVERITY: CRITICAL\n", "workflow-env-not-allowed"),
        ("  publish:\n    name: publish signed image\n", "  publish:\n    continue-on-error: true\n    name: publish signed image\n", "workflow-key-not-allowed"),
        ("  scorecard:\n", "  extra:\n    runs-on: ubuntu-latest\n    steps: []\n  scorecard:\n", "workflow-job-not-allowed"),
    ],
    ids=[
        "pull-request-trigger", "schedule-trigger", "wider-push", "top-level-write", "publish-extra-scope",
        "scorecard-id-token", "scorecard-packages", "other-publisher", "other-commit", "other-subject",
        "publish-results", "persist-zero", "main-only-check-removed", "key-signing", "gate-skipped",
        "job-env", "continue-on-error", "extra-job",
    ],
)  # fmt: skip
def test_a_weakened_release_workflow_is_a_finding(old, new, rule):
    assert rule in contract(changed(TEXT, old, new))


def test_dropping_or_reordering_the_image_gate_is_a_finding():
    gate_step = TEXT[TEXT.index("      # Before anything leaves") : TEXT.index("      - name: Write the SBOM")]
    dropped = changed(TEXT, gate_step, "")
    assert contract(dropped) == {"workflow-required-step-missing"}
    late = changed(dropped, "      - name: Keep the SBOM as an artifact\n", gate_step + "      - name: Keep the SBOM as an artifact\n")
    assert contract(late) == {"workflow-required-step-missing"}


def test_the_release_contract_belongs_to_one_path():
    """The same text under another name is held to the gate contract and refused."""
    found = contract(TEXT, ".github/workflows/other.yml")
    assert {"workflow-job-not-allowed", "workflow-trigger-missing"} <= found


@pytest.mark.parametrize("scope", ["id-token", "packages", "attestations"])
@pytest.mark.parametrize("job", ["gate", "image", "negative-control", "tests"])
def test_signing_scopes_are_refused_on_every_gate_job(scope, job):
    data = yaml.safe_load(GATE_TEXT)
    permissions = data["jobs"][job].setdefault("permissions", {"contents": "read"})
    permissions[scope] = "write"
    assert "workflow-permissions-not-allowed" in contract(yaml.safe_dump(data), GATE_WORKFLOW)


@pytest.mark.parametrize("action", [ATTEST, SCORECARD])
def test_release_actions_are_refused_in_the_gate_workflow(action):
    text = changed(GATE_TEXT, f"uses: {CHECKOUT}", f"uses: {action}")
    assert "workflow-action-not-allowed" in contract(text, GATE_WORKFLOW)


def test_a_gate_workflow_without_a_pull_request_trigger_is_a_finding():
    text = changed(GATE_TEXT, "  pull_request:\n", "")
    assert "workflow-trigger-missing" in contract(text, GATE_WORKFLOW)


# --- required checks ------------------------------------------------------------


def ruleset_findings(extra: str | None = None) -> list[str]:
    ruleset = json.loads((REPO_ROOT / ".github" / "rulesets" / "main.json").read_text(encoding="utf-8"))
    if extra:
        rule = next(r for r in ruleset["rules"] if r["type"] == "required_status_checks")
        rule["parameters"]["required_status_checks"].append({"context": extra, "integration_id": 15368})
    on_pr = workflow_check_names(REPO_ROOT, on_pull_request=True)
    other = workflow_check_names(REPO_ROOT, on_pull_request=False)
    return [finding.rule_id for finding in check_ruleset("main.json", ruleset, on_pr, other)]


@pytest.mark.parametrize(
    "triggers, on_pull_request",
    [
        ("pull_request", True),
        (["push", "pull_request"], True),
        ({"pull_request_target": None}, True),
        ({"push": {"branches": ["main"]}, "workflow_dispatch": None}, False),
        ("push", False),
        (None, False),
    ],
)
def test_which_workflows_report_on_a_pull_request(triggers, on_pull_request):
    assert runs_on_pull_request({True: triggers}) is on_pull_request


def test_release_jobs_are_not_required_checks():
    assert ruleset_findings() == []


@pytest.mark.parametrize("name", ["publish signed image", "openssf scorecard"])
def test_requiring_a_release_job_is_a_finding(name):
    """It never reports on a pull request, so a ruleset with no bypass would block every merge for good."""
    assert ruleset_findings(name) == ["ruleset-check-not-on-pull-request"]
