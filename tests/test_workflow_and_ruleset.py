"""The real workflow's supply-chain hygiene, and the branch ruleset's agreement with it."""

from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess

import pytest
import yaml
from conftest import REPO_ROOT

from gate.ruleset import (
    RulesetError,
    check_code_owner_ruleset,
    check_codeowners_file,
    check_ruleset,
    effective_owners,
    parse_codeowners,
    CodeownersRule,
    repository_files,
    find_ruleset_problems,
    job_check_names,
    required_contexts,
    schema_errors,
    workflow_check_names,
    workflow_files,
)
from gate.scanners import check_workflow_jobs, check_workflow_text
from gate.workflow_guard import check_workflow_contract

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


@pytest.mark.parametrize("path", workflow_files(REPO_ROOT), ids=lambda path: path.name)
def test_every_action_is_pinned_to_a_commit_sha_with_a_version_comment(path):
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if re.search(r"^\s*(- )?uses:", line)]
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
    assert sorted(workflow_check_names(REPO_ROOT, on_pull_request=True)) == sorted(
        [f"gate / {stage}" for stage in ("policy", "workflow", "secrets", "sast", "sca", "iac", "image")]
        + ["negative control", "tests"]
    )
    assert sorted(workflow_check_names(REPO_ROOT, on_pull_request=False)) == ["openssf scorecard", "publish signed image"]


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
    assert sorted(required_contexts(ruleset)) == sorted(workflow_check_names(REPO_ROOT, on_pull_request=True))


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
    return rule_ids(check_ruleset("main.json", ruleset, workflow_check_names(REPO_ROOT, on_pull_request=True)))


def owner_checked(ruleset):
    return rule_ids(check_code_owner_ruleset("gate-code-owners.json", ruleset))


def test_ruleset_naming_a_check_the_workflow_does_not_define_is_a_finding(ruleset):
    checks = next(r for r in ruleset["rules"] if r["type"] == "required_status_checks")["parameters"]["required_status_checks"]
    checks.append({"context": "gate / dast"})
    assert checked(ruleset) == ["ruleset-unknown-check"]


def test_renaming_a_workflow_job_breaks_the_ruleset_check(ruleset):
    names = workflow_check_names(REPO_ROOT, on_pull_request=True)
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


TRACKED = repository_files(REPO_ROOT)


def test_every_tracked_gate_file_has_a_code_owner():
    gate_files = [path for path in TRACKED if check_codeowners_file(CODEOWNERS, [path]) == [] and path]
    assert check_codeowners_file(CODEOWNERS, TRACKED) == []
    assert len([p for p in TRACKED if p.startswith(("gate/", "tests/", ".github/"))]) > 10  # the whole tree, not a sample
    assert gate_files


def test_missing_codeowners_is_a_finding():
    assert rule_ids(check_codeowners_file(None, TRACKED)) == ["codeowners-missing"]


def test_ownerless_line_after_an_owned_one_clears_ownership():
    """Reviewer probe 1: `/gate/engine.py` with no owner, after `/gate/ @owner`, leaves engine.py unowned."""
    text = CODEOWNERS + "/gate/engine.py\n"
    found = check_codeowners_file(text, TRACKED)
    assert rule_ids(found) == ["codeowners-gap"]
    assert [f.title.split(" ")[0] for f in found] == ["gate/engine.py"]


def test_invalid_owner_text_is_skipped_like_github_does():
    """Reviewer probe 2: an owner without @ is invalid; GitHub skips the line, so its files are unowned."""
    text = CODEOWNERS.replace("/gate/               @Zacharon", "/gate/               Zacharon")
    found = check_codeowners_file(text, TRACKED)
    assert "codeowners-invalid-line" in rule_ids(found)
    assert any(f.rule_id == "codeowners-gap" and f.title.startswith("gate/") for f in found)


def test_every_file_is_checked_not_a_sample():
    """Reviewer probe 3: owning only engine.py and scanners.py used to pass; every other gate/ file is now a gap."""
    text = CODEOWNERS.replace("/gate/               @Zacharon", "/gate/engine.py @Zacharon\n/gate/scanners.py @Zacharon")
    gaps = {f.title.split(" ")[0] for f in check_codeowners_file(text, TRACKED) if f.rule_id == "codeowners-gap"}
    assert "gate/model.py" in gaps and "gate/policy.py" in gaps
    assert "gate/engine.py" not in gaps and "gate/scanners.py" not in gaps


@pytest.mark.parametrize(
    "pattern, path, matches",
    [
        ("/gate/", "gate/engine.py", True),
        ("/gate/", "gate/sub/x.py", True),
        ("/gate/", "app/gate/x.py", False),
        ("/gate/", "gateway/x.py", False),
        ("/requirements*", "requirements-dev.txt", True),
        ("/requirements*", "docs/requirements.md", False),
        ("docs/*", "docs/a.md", True),
        ("docs/*", "docs/a/b.md", True),  # git: yes, via the directory; only "possible" for ownership
        ("apps/", "deep/apps/x.py", True),
        ("**/logs", "a/b/logs/c.txt", True),
        ("*.toml", "deep/policy.toml", True),
    ],
)
def test_codeowners_pattern_matching(pattern, path, matches):
    assert (CodeownersRule(pattern, ("@a",)).match(path) is not None) is matches


def test_codeowners_last_match_wins_and_owner_syntax():
    rules, invalid = parse_codeowners(
        "# c\n* @a\n/x/ @b\n/x/y @org/team 113211893+Zacharon@users.noreply.github.com\n/x/z\n/v/ owner\n!/n @a\n[ab] @a\n"
    )
    assert effective_owners("x/q", rules) == ("@b",)
    assert effective_owners("x/y", rules) == ("@org/team", "113211893+Zacharon@users.noreply.github.com")
    assert effective_owners("x/z", rules) == ()
    assert effective_owners("other", rules) == ("@a",)
    assert [(number, rule_id) for number, rule_id, _ in invalid] == [
        (6, "codeowners-invalid-line"),
        (7, "codeowners-unsupported-pattern"),
        (8, "codeowners-unsupported-pattern"),
    ]


def test_escaped_ownerless_line_is_unsupported_and_fails_closed():
    """Reviewer probe: an appended ownerless `/gate/engine\\.py` used to leave the check passing.
    git honours the escape and would clear ownership; this subset rejects the line and treats
    the file as unowned."""
    found = check_codeowners_file(CODEOWNERS + "/gate/engine\\.py\n", TRACKED)
    assert rule_ids(found) == ["codeowners-unsupported-pattern"]
    found = check_codeowners_file(CODEOWNERS + "/gate/engine\\.py @Zacharon\n", TRACKED)
    assert rule_ids(found) == ["codeowners-unsupported-pattern"]  # rejected even with owners


def test_embedded_double_star_is_unsupported():
    """Reviewer probe: `/g**.py` crossed directories here but not in git."""
    rules, problems = parse_codeowners("/g**.py @a\n")
    assert rules == [] and [rule_id for _, rule_id, _ in problems] == ["codeowners-unsupported-pattern"]


def test_wildcard_file_pattern_does_not_own_subdirectories():
    """git lets `/docs/*` reach docs/a/b.md through the directory; GitHub documents it does not. Fail closed."""
    rules, _ = parse_codeowners("/docs/* @a\n")
    assert effective_owners("docs/a.md", rules) == ("@a",)
    assert effective_owners("docs/a/b.md", rules) == ()
    rules, _ = parse_codeowners("/docs/ @a\n/docs/* \n")  # an ownerless line that might match still clears
    assert effective_owners("docs/a/b.md", rules) == ()


GIT_TABLE_PATTERNS = [
    "/gate/", "gate/", "/gate", "gate", "*", "*.py", "/requirements*", "/docs/*", "**/logs",
    "/docs/**", "/a/**/b", "logs/", "/fixtures/insecure/", "a/*/c", "/x*y/",
]  # fmt: skip
GIT_TABLE_PATHS = [
    "gate/engine.py", "app/gate/x.py", "gateway/x.py", "x.py", "deep/y.py", "requirements-dev.txt",
    "docs/a.md", "docs/a/b.md", "a/b/logs/c", "logs", "a/x/y/b/c", "a/q/c/d", "fixtures/insecure/app.py",
    "xzy/f", "xy", "deep/a/q/c",
]  # fmt: skip


def test_codeowners_matching_agrees_with_git(tmp_path):
    """For every pattern in the supported subset, a 'possible' match is exactly git's match."""
    git = shutil.which("git")
    if not git:
        pytest.skip("git not installed")
    subprocess.run([git, "init", "-q"], cwd=tmp_path, check=True)
    for path in GIT_TABLE_PATHS:
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text("", encoding="utf-8")
    disagreements = []
    for pattern in GIT_TABLE_PATTERNS:
        assert parse_codeowners(f"{pattern} @a\n")[1] == [], pattern
        (tmp_path / ".gitignore").write_text(pattern + "\n", encoding="utf-8")
        result = subprocess.run(
            [git, "check-ignore", "--no-index", "-v", "-n", "-z", "--stdin"],
            cwd=tmp_path, input=b"\0".join(p.encode() for p in GIT_TABLE_PATHS) + b"\0", capture_output=True,
        )
        fields = result.stdout.decode().split("\0")
        # -z -v -n: source, line number, pattern, path for every path; an empty source means no match
        git_says = {fields[i + 3]: fields[i] != "" for i in range(0, len(fields) - 3, 4)}
        assert set(git_says) == set(GIT_TABLE_PATHS), result.stderr
        rule = CodeownersRule(pattern, ("@a",))
        for path in GIT_TABLE_PATHS:
            if (rule.match(path) is not None) != git_says[path]:
                disagreements.append((pattern, path, git_says[path]))
    assert disagreements == []


def test_gate_changes_lists_only_gate_files():
    import gate_changes

    changed = ["app/server.py", "gate/engine.py", "security/policy.toml", "README.md", ".github/workflows/security-gate.yml"]
    assert gate_changes.gate_files(changed) == [".github/workflows/security-gate.yml", "gate/engine.py", "security/policy.toml"]
    assert "edits the gate itself" in gate_changes.summary("origin/main", ["gate/engine.py"])
    assert "none of the gate" in gate_changes.summary("origin/main", [])


# --- branch conditions (round-3 review) ------------------------------------------


@pytest.mark.parametrize("which", ["main", "owners"])
def test_ruleset_exclude_list_must_be_empty(ruleset, owner_ruleset, which):
    """Before: adding refs/heads/main to exclude produced no finding."""
    data = ruleset if which == "main" else owner_ruleset
    data["conditions"]["ref_name"]["exclude"] = ["refs/heads/main"]
    found = checked(data) if which == "main" else owner_checked(data)
    assert found == ["ruleset-branch-excluded"]


@pytest.mark.parametrize("which", ["main", "owners"])
def test_ruleset_include_must_cover_the_default_branch(ruleset, owner_ruleset, which):
    data = ruleset if which == "main" else owner_ruleset
    data["conditions"]["ref_name"]["include"] = ["refs/heads/release/*"]
    found = checked(data) if which == "main" else owner_checked(data)
    assert found == ["ruleset-not-enforced"]
    data["conditions"]["ref_name"]["include"] = ["~ALL"]
    assert (checked(data) if which == "main" else owner_checked(data)) == []


def test_two_jobs_producing_the_same_check_name_is_an_error(tmp_path):
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    shutil.copy(WORKFLOW, folder / "security-gate.yml")
    (folder / "fake.yml").write_text("on: push\njobs:\n  x:\n    name: tests\n    runs-on: ubuntu-latest\n    steps: []\n", encoding="utf-8")
    with pytest.raises(RulesetError, match="produced twice"):
        workflow_check_names(tmp_path)


# --- workflow allowlist (round-3 review) ------------------------------------------

WORKFLOW_TEXT = WORKFLOW.read_text(encoding="utf-8")
GATE_STEP = '        run: python -P scripts/run_gate.py run --stage "$STAGE" --sarif-dir out/sarif --github-summary\n'


def contract(text):
    return rule_ids(check_workflow_contract("security-gate.yml", text))


def test_real_workflow_matches_the_allowlist():
    assert check_workflow_contract("security-gate.yml", WORKFLOW_TEXT) == []


@pytest.mark.parametrize(
    "replacement, rule",
    [
        # reviewer case 1: `||` at the end of a line, `true` on the next
        (
            '        run: |\n          python -P scripts/run_gate.py run --stage "$STAGE" --sarif-dir out/sarif --github-summary ||\n          true\n',
            "workflow-step-not-allowed",
        ),
        # reviewer case 2: errors switched off, a harmless command last
        (
            '        run: set +e; python -P scripts/run_gate.py run --stage "$STAGE" --sarif-dir out/sarif --github-summary; echo done\n',
            "workflow-step-not-allowed",
        ),
        # reviewer case 3: the gate step skipped
        ("        if: ${{ false }}\n" + GATE_STEP, "workflow-conditional-step"),
        ("        shell: bash {0} || true\n" + GATE_STEP, "workflow-key-not-allowed"),
        ("        working-directory: docs\n" + GATE_STEP, "workflow-key-not-allowed"),
        ("        env:\n          TRIVY_SEVERITY: CRITICAL\n" + GATE_STEP, "workflow-env-not-allowed"),
    ],
    ids=["or-then-true", "set-plus-e", "if-false", "shell", "working-directory", "step-env"],
)
def test_weakened_gate_step_is_a_finding(replacement, rule):
    assert GATE_STEP in WORKFLOW_TEXT
    text = WORKFLOW_TEXT.replace(GATE_STEP, replacement, 1)
    assert rule in contract(text)
    if rule == "workflow-step-not-allowed":
        assert "workflow-no-gate-step" in contract(text)  # the job no longer runs the expected gate step


@pytest.mark.parametrize(
    "old, new, rule",
    [
        ("      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0\n        with:\n          python-version: \"3.11\"\n      - name: Install Python dependencies (hash-checked)\n        run: python -P -m pip install --require-hashes --no-deps -r requirements-dev.txt\n      - name: Install the pinned scanner (SHA-256 verified)\n        if: matrix.tool != ''",
         "      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0\n        with:\n          python-version: \"3.11\"\n      - name: Install Python dependencies (hash-checked)\n        run: python -P -m pip install --require-hashes --no-deps -r requirements-dev.txt\n      - name: Install the pinned scanner (SHA-256 verified)\n        if: false",
         "workflow-conditional-step"),
        ("          persist-credentials: false\n          fetch-depth: 0", "          persist-credentials: false\n          fetch-depth: 0\n          ref: some-other-branch", "workflow-input-not-allowed"),
        ("    runs-on: ubuntu-latest\n    timeout-minutes: 15", "    runs-on: ubuntu-latest\n    continue-on-error: true\n    timeout-minutes: 15", "workflow-key-not-allowed"),
        ("permissions:\n  contents: read\n\nconcurrency", "permissions:\n  contents: read\n\ndefaults:\n  run:\n    shell: bash {0} || true\n\nconcurrency", "workflow-key-not-allowed"),
        ("uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "uses: someone/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "workflow-action-not-allowed"),
    ],
    ids=["setup-step-if", "checkout-ref", "job-continue-on-error", "workflow-defaults", "unknown-action"],
)
def test_weakened_setup_is_a_finding(old, new, rule):
    assert old in WORKFLOW_TEXT, old[:60]
    assert rule in contract(WORKFLOW_TEXT.replace(old, new, 1))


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


def test_missing_ruleset_files_are_findings_and_codeowners_is_still_checked(tmp_path):
    """Deleting .github/rulesets used to silence the ruleset and CODEOWNERS checks (sprint review, 2026-11-21)."""
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    shutil.copy(WORKFLOW, folder / "security-gate.yml")
    _, findings = find_ruleset_problems(tmp_path)
    ids = set(rule_ids(findings))
    assert {"ruleset-missing-file", "ruleset-no-code-owner-review", "codeowners-missing"} <= ids


SMOKE_TEST = re.compile(r"      - name: Check the container runs as a non-root user and answers /healthz\n.*?(?=      - name: )", re.S)


def test_the_image_job_must_keep_its_smoke_test():
    assert SMOKE_TEST.search(WORKFLOW_TEXT)
    assert "workflow-required-step-missing" in contract(SMOKE_TEST.sub("", WORKFLOW_TEXT, count=1))


@pytest.mark.parametrize(
    "old, new",
    [
        ("permissions:\n  contents: read\n\nconcurrency", "permissions:\n  contents: write\n\nconcurrency"),
        (
            "      security-events: write # upload SARIF to code scanning\n",
            "      security-events: write # upload SARIF to code scanning\n      pull-requests: write\n",
        ),
        ("  tests:\n    name: tests\n", "  tests:\n    name: tests\n    permissions:\n      contents: write\n"),
    ],
    ids=["top-level-write", "gate-job-extra-scope", "tests-job-write"],
)
def test_token_permissions_are_held_to_the_allowlist(old, new):
    assert old in WORKFLOW_TEXT, old[:60]
    assert "workflow-permissions-not-allowed" in contract(WORKFLOW_TEXT.replace(old, new, 1))


def test_a_workflows_folder_with_no_workflow_file_requires_no_rulesets(tmp_path):
    """The rule follows workflow files, as workflow discovery does, not the folder (repair review, 2026-11-22)."""
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    (folder / "README.md").write_text("Notes, not a workflow.\n", encoding="utf-8")
    # Matches the glob *.y*ml but is not a workflow, and the scanner skips it (second repair review).
    (folder / "notes.yhtml").write_text("not: yaml\n", encoding="utf-8")
    (folder / "old.yml").mkdir()  # a folder named like a workflow is not one either
    assert find_ruleset_problems(tmp_path) == ([], [])
