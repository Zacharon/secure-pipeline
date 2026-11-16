"""The real workflow's supply-chain hygiene, and the branch ruleset's agreement with it."""

from __future__ import annotations

import copy
import json
import re

import pytest
import yaml
from conftest import REPO_ROOT

from gate.ruleset import (
    RulesetError,
    check_ruleset,
    find_ruleset_problems,
    job_check_names,
    required_contexts,
    schema_errors,
    workflow_check_names,
)
from gate.scanners import check_workflow_text

WORKFLOW = REPO_ROOT / ".github" / "workflows" / "security-gate.yml"
RULESET = REPO_ROOT / ".github" / "rulesets" / "main.json"
GITHUB_ACTIONS_APP_ID = 15368


@pytest.fixture(scope="module")
def workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


@pytest.fixture()
def ruleset() -> dict:
    return json.loads(RULESET.read_text(encoding="utf-8"))


def steps(workflow):
    for job_id, job in workflow["jobs"].items():
        for step in job["steps"]:
            yield job_id, step


def rule_ids(findings):
    return sorted({finding.rule_id for finding in findings})


# --- workflow ------------------------------------------------------------------


def test_real_workflow_passes_the_pin_and_permission_checks():
    assert check_workflow_text("security-gate.yml", WORKFLOW.read_text(encoding="utf-8")) == []


def test_every_action_is_pinned_to_a_commit_sha_with_a_version_comment():
    lines = [line for line in WORKFLOW.read_text(encoding="utf-8").splitlines() if re.search(r"^\s*(- )?uses:", line)]
    assert lines, "no uses: lines found"
    for line in lines:
        assert re.search(r"uses: [\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", line), line


def test_token_is_read_only_by_default_and_only_widened_for_sarif(workflow):
    assert workflow["permissions"] == {"contents": "read"}
    for job_id, job in workflow["jobs"].items():
        extra = {key: value for key, value in job.get("permissions", {}).items() if value != "read"}
        assert extra in ({}, {"security-events": "write"}), job_id


def test_triggers_do_not_include_pull_request_target(workflow):
    triggers = workflow[True]  # PyYAML reads the key `on` as the boolean true
    assert set(triggers) == {"pull_request", "push", "schedule", "workflow_dispatch"}
    assert triggers["push"] == {"branches": ["main"]}


def test_no_event_data_is_interpolated_into_a_run_script(workflow):
    for job_id, step in steps(workflow):
        assert "${{" not in step.get("run", ""), f"{job_id}: expression inside run: {step.get('name')}"


def test_checkout_never_leaves_the_token_in_git_config(workflow):
    checkouts = [step for _, step in steps(workflow) if step.get("uses", "").startswith("actions/checkout@")]
    assert len(checkouts) == len(workflow["jobs"])
    assert all(step["with"]["persist-credentials"] is False for step in checkouts)


def test_every_job_has_a_timeout(workflow):
    assert all("timeout-minutes" in job for job in workflow["jobs"].values())


BAD_WORKFLOW = """\
name: bad
on: [pull_request_target]
permissions: write-all
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker://alpine:3.20
      - uses: ./.github/actions/local
"""


def test_pin_check_flags_tags_images_triggers_and_write_all():
    findings = check_workflow_text("bad.yml", BAD_WORKFLOW)
    assert rule_ids(findings) == ["pull-request-target", "unpinned-action", "write-all-permissions"]
    assert len([f for f in findings if f.rule_id == "unpinned-action"]) == 2  # the local action is not flagged


def test_pin_check_flags_a_missing_permissions_block_and_ignores_comments():
    text = "name: x\non: push  # not pull_request_target\njobs: {}\n"
    assert rule_ids(check_workflow_text("x.yml", text)) == ["no-top-level-permissions"]


# --- check names ---------------------------------------------------------------


def test_check_names_expand_the_matrix():
    job = {"name": "gate / ${{ matrix.stage }}", "strategy": {"matrix": {"include": [{"stage": "sca"}, {"stage": "iac"}]}}}
    assert job_check_names("gate", job) == ["gate / sca", "gate / iac"]
    assert job_check_names("build", {"strategy": {"matrix": {"os": ["a", "b"], "py": ["3.11"]}}}) == ["build (a, 3.11)", "build (b, 3.11)"]
    assert job_check_names("tests", {}) == ["tests"]


def test_check_names_refuse_what_they_cannot_resolve():
    with pytest.raises(RulesetError):
        job_check_names("x", {"name": "run ${{ github.sha }}"})
    with pytest.raises(RulesetError):
        job_check_names("x", {"strategy": {"matrix": "${{ fromJSON(needs.a.outputs.m) }}"}})


def test_real_workflow_check_names():
    assert sorted(workflow_check_names(REPO_ROOT)) == sorted(
        [f"gate / {stage}" for stage in ("policy", "workflow", "secrets", "sast", "sca", "iac", "image")]
        + ["negative control", "tests"]
    )


# --- ruleset -------------------------------------------------------------------


def test_ruleset_matches_githubs_request_schema(ruleset):
    assert schema_errors(ruleset) == []


def test_schema_check_can_fail(ruleset):
    """The schema file is not a rubber stamp: three different mistakes are each refused."""
    wrong_type = copy.deepcopy(ruleset)
    wrong_type["rules"][0]["type"] = "no_such_rule"
    assert schema_errors(wrong_type)
    no_enforcement = {key: value for key, value in ruleset.items() if key != "enforcement"}
    assert schema_errors(no_enforcement)
    bad_parameter = copy.deepcopy(ruleset)
    bad_parameter["rules"][2]["parameters"]["required_approving_review_count"] = "one"
    assert schema_errors(bad_parameter)


def test_ruleset_requires_exactly_the_checks_the_workflow_defines(ruleset):
    assert sorted(required_contexts(ruleset)) == sorted(workflow_check_names(REPO_ROOT))


def test_ruleset_has_no_findings_in_this_repository():
    files, findings = find_ruleset_problems(REPO_ROOT)
    assert files == [".github/rulesets/main.json"] and findings == []


def test_ruleset_blocks_force_push_and_deletion_and_requires_a_pull_request(ruleset):
    assert ruleset["enforcement"] == "active" and ruleset["bypass_actors"] == []
    assert ruleset["conditions"]["ref_name"]["include"] == ["~DEFAULT_BRANCH"]
    assert {"deletion", "non_fast_forward", "pull_request", "required_status_checks"} <= {r["type"] for r in ruleset["rules"]}


def test_required_checks_must_come_from_github_actions(ruleset):
    checks = next(r for r in ruleset["rules"] if r["type"] == "required_status_checks")["parameters"]["required_status_checks"]
    assert all(check["integration_id"] == GITHUB_ACTIONS_APP_ID for check in checks)


def checked(ruleset):
    return rule_ids(check_ruleset("main.json", ruleset, workflow_check_names(REPO_ROOT)))


def test_ruleset_naming_a_check_the_workflow_does_not_define_is_a_finding(ruleset):
    checks = next(r for r in ruleset["rules"] if r["type"] == "required_status_checks")["parameters"]["required_status_checks"]
    checks.append({"context": "gate / dast"})
    assert checked(ruleset) == ["ruleset-unknown-check"]


def test_renaming_a_workflow_job_breaks_the_ruleset_check(ruleset):
    names = dict(workflow_check_names(REPO_ROOT))
    names["security tests"] = names.pop("tests")
    found = check_ruleset("main.json", ruleset, names)
    assert rule_ids(found) == ["ruleset-job-not-required", "ruleset-unknown-check"]


def test_gate_job_that_is_not_required_is_a_finding(ruleset):
    rule = next(r for r in ruleset["rules"] if r["type"] == "required_status_checks")
    rule["parameters"]["required_status_checks"] = rule["parameters"]["required_status_checks"][:-1]
    assert checked(ruleset) == ["ruleset-job-not-required"]


def test_weakened_ruleset_is_a_finding(ruleset):
    disabled = {**copy.deepcopy(ruleset), "enforcement": "disabled"}
    assert checked(disabled) == ["ruleset-not-enforced"]
    force_push = copy.deepcopy(ruleset)
    force_push["rules"] = [r for r in force_push["rules"] if r["type"] != "non_fast_forward"]
    assert checked(force_push) == ["ruleset-missing-rule"]
    bypass = {**copy.deepcopy(ruleset), "bypass_actors": [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]}
    assert checked(bypass) == ["ruleset-bypass-actor"]
    other_branch = copy.deepcopy(ruleset)
    other_branch["conditions"]["ref_name"]["include"] = ["refs/heads/release"]
    assert checked(other_branch) == ["ruleset-not-enforced"]


def test_invalid_json_ruleset_is_a_finding(tmp_path):
    folder = tmp_path / ".github" / "rulesets"
    folder.mkdir(parents=True)
    (folder / "main.json").write_text("{", encoding="utf-8")
    _, findings = find_ruleset_problems(tmp_path)
    assert rule_ids(findings) == ["ruleset-invalid"]
