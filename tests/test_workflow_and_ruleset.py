"""The real workflow's supply-chain hygiene, and the branch ruleset's agreement with it."""

from __future__ import annotations

import copy
import json
import re
import shutil

import pytest
import yaml
from conftest import REPO_ROOT

from gate.ruleset import (
    GATE_PATHS,
    RulesetError,
    check_code_owner_ruleset,
    check_codeowners_file,
    check_ruleset,
    codeowners_patterns,
    owned,
    find_ruleset_problems,
    job_check_names,
    required_contexts,
    schema_errors,
    workflow_check_names,
)
from gate.scanners import check_workflow_jobs, check_workflow_text

WORKFLOW = REPO_ROOT / ".github" / "workflows" / "security-gate.yml"
RULESET = REPO_ROOT / ".github" / "rulesets" / "main.json"
OWNER_RULESET = REPO_ROOT / ".github" / "rulesets" / "gate-code-owners.json"
ADMIN_ROLE_ID = 5  # RepositoryRole id GitHub uses for admin; not in GitHub's docs, see DIRECTION.md
CODEOWNERS = (REPO_ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
GITHUB_ACTIONS_APP_ID = 15368


@pytest.fixture(scope="module")
def workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


@pytest.fixture()
def ruleset() -> dict:
    return json.loads(RULESET.read_text(encoding="utf-8"))


@pytest.fixture()
def owner_ruleset() -> dict:
    return json.loads(OWNER_RULESET.read_text(encoding="utf-8"))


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
    assert files == [".github/rulesets/gate-code-owners.json", ".github/rulesets/main.json"] and findings == []


def test_ruleset_blocks_force_push_and_deletion_and_requires_a_pull_request(ruleset):
    assert ruleset["enforcement"] == "active" and ruleset["bypass_actors"] == []
    assert ruleset["conditions"]["ref_name"]["include"] == ["~DEFAULT_BRANCH"]
    assert {"deletion", "non_fast_forward", "pull_request", "required_status_checks"} <= {r["type"] for r in ruleset["rules"]}


def test_required_checks_must_come_from_github_actions(ruleset):
    checks = next(r for r in ruleset["rules"] if r["type"] == "required_status_checks")["parameters"]["required_status_checks"]
    assert all(check["integration_id"] == GITHUB_ACTIONS_APP_ID for check in checks)


def checked(ruleset):
    return rule_ids(check_ruleset("main.json", ruleset, workflow_check_names(REPO_ROOT)))


def owner_checked(ruleset):
    return rule_ids(check_code_owner_ruleset("gate-code-owners.json", ruleset))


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
    for mode in ("always", "pull_request"):  # main.json takes no bypass actor of any kind
        actor = {"actor_id": ADMIN_ROLE_ID, "actor_type": "RepositoryRole", "bypass_mode": mode}
        assert checked({**copy.deepcopy(ruleset), "bypass_actors": [actor]}) == ["ruleset-bypass-actor"], mode
    other_branch = copy.deepcopy(ruleset)
    other_branch["conditions"]["ref_name"]["include"] = ["refs/heads/release"]
    assert checked(other_branch) == ["ruleset-not-enforced"]


# --- the gate judging its own changes (threat-model F-SP-1) ---------------------


def test_code_owner_review_lives_in_its_own_bypassable_ruleset(ruleset, owner_ruleset):
    """main.json: nobody bypasses. gate-code-owners.json: the admin role, by merging a pull request only."""
    main_params = next(r for r in ruleset["rules"] if r["type"] == "pull_request")["parameters"]
    assert main_params["require_code_owner_review"] is False  # true here would re-lock: main.json has no bypass
    assert schema_errors(owner_ruleset) == []
    assert [r["type"] for r in owner_ruleset["rules"]] == ["pull_request"]
    params = owner_ruleset["rules"][0]["parameters"]
    assert params["require_code_owner_review"] is True
    assert params["required_approving_review_count"] == 0  # a solo maintainer cannot approve their own PR
    assert owner_ruleset["bypass_actors"] == [
        {"actor_id": ADMIN_ROLE_ID, "actor_type": "RepositoryRole", "bypass_mode": "pull_request"}
    ]
    assert owner_checked(owner_ruleset) == []


def test_turning_off_code_owner_review_is_a_finding(owner_ruleset):
    owner_ruleset["rules"][0]["parameters"]["require_code_owner_review"] = False
    assert owner_checked(owner_ruleset) == ["ruleset-no-code-owner-review"]


def test_code_owner_bypass_that_is_not_pull_request_only_is_a_finding(owner_ruleset):
    owner_ruleset["bypass_actors"][0]["bypass_mode"] = "always"
    assert owner_checked(owner_ruleset) == ["ruleset-bypass-not-pull-request"]
    owner_ruleset["bypass_actors"][0]["bypass_mode"] = "exempt"
    assert owner_checked(owner_ruleset) == ["ruleset-bypass-not-pull-request"]
    del owner_ruleset["bypass_actors"][0]["bypass_mode"]  # GitHub's default is "always"
    assert owner_checked(owner_ruleset) == ["ruleset-bypass-not-pull-request"]


def test_status_checks_moved_into_the_bypassable_ruleset_is_a_finding(ruleset, owner_ruleset):
    owner_ruleset["rules"].append(next(r for r in ruleset["rules"] if r["type"] == "required_status_checks"))
    assert owner_checked(owner_ruleset) == ["ruleset-rule-in-bypassable-ruleset"]


def test_missing_code_owner_ruleset_is_a_finding(tmp_path):
    (tmp_path / ".github").mkdir()
    shutil.copytree(REPO_ROOT / ".github" / "workflows", tmp_path / ".github" / "workflows")
    (tmp_path / ".github" / "rulesets").mkdir()
    shutil.copy(RULESET, tmp_path / ".github" / "rulesets" / "main.json")
    shutil.copy(REPO_ROOT / ".github" / "CODEOWNERS", tmp_path / ".github" / "CODEOWNERS")
    _, findings = find_ruleset_problems(tmp_path)
    assert rule_ids(findings) == ["ruleset-no-code-owner-review"]
    (tmp_path / ".github" / "rulesets" / "extra.json").write_text("{}", encoding="utf-8")
    assert "ruleset-unknown-file" in rule_ids(find_ruleset_problems(tmp_path)[1])


def test_every_file_the_gate_reads_has_a_code_owner():
    patterns = codeowners_patterns(CODEOWNERS)
    assert [path for path in GATE_PATHS if not owned(path, patterns)] == []
    assert all((REPO_ROOT / path).is_file() for path in GATE_PATHS), "GATE_PATHS names a file that does not exist"


def test_missing_or_partial_codeowners_is_a_finding():
    assert check_codeowners_file(CODEOWNERS) == []
    assert rule_ids(check_codeowners_file(None)) == ["codeowners-missing"]
    without_gate = "\n".join(line for line in CODEOWNERS.splitlines() if not line.startswith("/gate/"))
    assert rule_ids(check_codeowners_file(without_gate)) == ["codeowners-gap"]


def test_codeowners_matching():
    patterns = ["/gate/", "/requirements*", "/scripts/install_scanners.py", "*.toml"]
    assert owned("gate/engine.py", patterns) and owned("gate/sub/x.py", patterns)
    assert owned("requirements-dev.txt", patterns) and owned("scripts/install_scanners.py", patterns)
    assert owned("deep/dir/policy.toml", patterns)
    assert not owned("app/gate/x.py", patterns) and not owned("gateway/x.py", patterns)
    assert not owned("scripts/readme_tables.py", patterns) and not owned("docs/requirements.md", patterns)
    assert codeowners_patterns("# comment\n/gate/ @owner\n/unowned\n\n") == ["/gate/"]


def test_gate_changes_lists_only_owned_files():
    import gate_changes

    changed = ["app/server.py", "gate/engine.py", "security/policy.toml", "README.md", ".github/workflows/security-gate.yml"]
    assert gate_changes.gate_files(changed, CODEOWNERS) == [".github/workflows/security-gate.yml", "gate/engine.py", "security/policy.toml"]
    assert "edits the gate itself" in gate_changes.summary("origin/main", ["gate/engine.py"])
    assert "none of the gate" in gate_changes.summary("origin/main", [])


def test_gate_changes_runs_on_a_pull_request_policy_job_only(workflow):
    step = next(s for s in workflow["jobs"]["gate"]["steps"] if s.get("name") == "Note changes to the gate itself")
    assert "github.event_name == 'pull_request'" in step["if"] and "matrix.stage == 'policy'" in step["if"]
    assert step["env"] == {"BASE_REF": "${{ github.base_ref }}"} and "${{" not in step["run"]
    checkout = next(s for s in workflow["jobs"]["gate"]["steps"] if s.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 0  # the base branch must be fetched for the diff


# --- steps and jobs that cannot fail (threat-model F-SP-2) ---------------------


@pytest.mark.parametrize(
    "line, rule",
    [
        ("        continue-on-error: true", "continue-on-error"),
        ("    continue-on-error: ${{ matrix.experimental }}", "continue-on-error"),
        ("      - run: ./scan.sh || true", "error-swallowed"),
        ("          python -m gate run || exit 0", "error-swallowed"),
        ("        run: make scan || :", "error-swallowed"),
    ],
)
def test_pin_check_flags_steps_that_cannot_fail(line, rule):
    text = f"permissions: {{}}\njobs:\n  x:\n    steps:\n{line}\n"
    assert rule_ids(check_workflow_text("x.yml", text)) == [rule]


def test_pin_check_allows_continue_on_error_false_and_ordinary_or():
    text = "permissions: {}\njobs:\n  x:\n    continue-on-error: false\n    steps:\n      - run: test -f a || test -f b\n"
    assert check_workflow_text("x.yml", text) == []


def test_job_level_if_is_flagged_and_step_level_if_is_not():
    text = "jobs:\n  a:\n    if: github.actor != 'bot'\n    steps: []\n  b:\n    steps:\n      - if: always()\n        run: echo\n"
    findings = check_workflow_jobs("x.yml", text)
    assert [(f.rule_id, f.line) for f in findings] == [("job-level-if", 2)]


def test_real_workflow_has_no_job_level_if():
    assert check_workflow_jobs("security-gate.yml", WORKFLOW.read_text(encoding="utf-8")) == []


def test_invalid_json_ruleset_is_a_finding(tmp_path):
    folder = tmp_path / ".github" / "rulesets"
    folder.mkdir(parents=True)
    (folder / "main.json").write_text("{", encoding="utf-8")
    _, findings = find_ruleset_problems(tmp_path)
    assert "ruleset-invalid" in rule_ids(findings)
