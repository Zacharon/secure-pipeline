"""security/exceptions.toml: an entry needs a reason, an owner and a near expiry, or it suppresses nothing."""

from __future__ import annotations

import datetime as dt
import tomllib

from conftest import FIXTURE, REPO_ROOT, TODAY

from gate.engine import evaluate
from gate.exceptions import find_suppression_files, load_exceptions, parse_exceptions
from gate.model import EXCEPTED, GATING, Finding

GOOD = {
    "stage": "sca",
    "id": "CVE-2024-49768",
    "reason": "The vulnerable code path is not reachable in this service.",
    "owner": "service owner",
    "expires": TODAY + dt.timedelta(days=30),
}


def parse(policy, *entries):
    return parse_exceptions({"exception": list(entries)}, policy, TODAY)


def rule_ids(problems):
    return sorted(problem.rule_id for problem in problems)


def finding():
    return Finding(stage="sca", rule_id="CVE-2024-49768", title="x", severity="CRITICAL", path="requirements.txt", fixed_version="3.0.1")


def test_valid_entry_is_accepted_and_suppresses_its_finding(policy):
    valid, problems = parse(policy, GOOD)
    assert problems == [] and len(valid) == 1
    kept, unused = evaluate("sca", [finding()], policy, valid)
    assert kept[0].disposition == EXCEPTED
    assert "service owner" in kept[0].note and "expires" in kept[0].note
    assert unused == []


def test_expired_entry_is_a_finding_and_suppresses_nothing(policy):
    valid, problems = parse(policy, {**GOOD, "expires": TODAY - dt.timedelta(days=1)})
    assert valid == [] and rule_ids(problems) == ["exception-expired"]
    kept, _ = evaluate("sca", [finding()], policy, valid)
    assert kept[0].disposition == GATING


def test_entry_expiring_today_is_still_valid(policy):
    valid, problems = parse(policy, {**GOOD, "expires": TODAY})
    assert problems == [] and len(valid) == 1


def test_missing_or_token_reason_is_rejected(policy):
    for reason in (None, "", "ok", "accepted risk"):
        entry = {**GOOD, "reason": reason}
        if reason is None:
            del entry["reason"]
        valid, problems = parse(policy, entry)
        assert valid == [] and rule_ids(problems) == ["exception-missing-reason"], reason


def test_missing_expiry_is_rejected(policy):
    entry = {key: value for key, value in GOOD.items() if key != "expires"}
    valid, problems = parse(policy, entry)
    assert valid == [] and rule_ids(problems) == ["exception-no-expiry"]


def test_expiry_as_text_is_rejected(policy):
    valid, problems = parse(policy, {**GOOD, "expires": "2026-12-31"})
    assert valid == [] and rule_ids(problems) == ["exception-no-expiry"]


def test_expiry_beyond_the_policy_limit_is_rejected(policy):
    too_far = TODAY + dt.timedelta(days=policy.max_exception_days + 1)
    valid, problems = parse(policy, {**GOOD, "expires": too_far})
    assert valid == [] and rule_ids(problems) == ["exception-expiry-too-far"]


def test_missing_owner_unknown_stage_and_unknown_key_are_rejected(policy):
    _, problems = parse(policy, {**GOOD, "owner": " "})
    assert rule_ids(problems) == ["exception-missing-field"]
    _, problems = parse(policy, {**GOOD, "stage": "everything"})
    assert rule_ids(problems) == ["exception-unknown-stage"]
    _, problems = parse(policy, {**GOOD, "severity": "LOW"})
    assert rule_ids(problems) == ["exception-unknown-key"]


def test_exception_only_matches_its_own_stage_id_and_path(policy):
    valid, _ = parse(policy, {**GOOD, "path": "requirements.txt"})
    other_file = finding()
    other_file.path = "requirements-dev.txt"
    other_id = finding()
    other_id.rule_id = "CVE-2024-49769"
    kept, unused = evaluate("sca", [other_file, other_id], policy, valid)
    assert [f.disposition for f in kept] == [GATING, GATING]
    assert unused == ["sca/CVE-2024-49768 in requirements.txt"]


def test_unparseable_file_is_a_finding(policy, tmp_path):
    (tmp_path / "security").mkdir()
    (tmp_path / "security" / "exceptions.toml").write_text("[[exception]\n", encoding="utf-8")
    valid, problems = load_exceptions(tmp_path, policy, TODAY)
    assert valid == [] and rule_ids(problems) == ["exception-file-invalid"]


def test_scanner_native_ignore_files_are_findings(tmp_path):
    for name in (".trivyignore", ".gitleaksignore", ".bandit"):
        (tmp_path / name).write_text("x\n", encoding="utf-8")
    found = find_suppression_files(tmp_path)
    assert sorted(f.path for f in found) == [".bandit", ".gitleaksignore", ".trivyignore"]
    assert {f.rule_id for f in found} == {"suppression-file"}


def test_scanner_config_files_in_subdirectories_are_findings(tmp_path):
    """Round-2 review: only root-level files were checked, and Bandit reads a nested .bandit."""
    nested = ["docs/.bandit", "a/b/trivy.yaml", "a/.gitleaks.toml", "web/.semgrepignore", "sub/.github/actionlint.yml"]
    for relative in [*nested, "notes/actionlint.yml", ".venv/lib/.bandit"]:
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative).write_text("x\n", encoding="utf-8")
    found = find_suppression_files(tmp_path, (".venv", ".git"))
    # actionlint only reads its config from a .github directory; .venv is local-only and not walked
    assert [f.path for f in found] == sorted(nested)


def test_real_exception_register_has_no_invalid_entries(policy):
    """The register may hold entries; it may not hold invalid ones."""
    valid, problems = load_exceptions(REPO_ROOT, policy, TODAY)
    assert problems == [], [p.title for p in problems]
    assert all(entry.reason and entry.owner for entry in valid)


def test_register_with_only_comments_is_valid_and_empty(policy, tmp_path):
    (tmp_path / "security").mkdir()
    (tmp_path / "security" / "exceptions.toml").write_text("# nothing accepted\n", encoding="utf-8")
    assert load_exceptions(tmp_path, policy, TODAY) == ([], [])
    assert tomllib.loads((tmp_path / "security" / "exceptions.toml").read_text(encoding="utf-8")) == {}


def test_only_ignore_files_in_this_repository_are_in_the_excluded_fixture(policy):
    found = find_suppression_files(REPO_ROOT, policy.local_only_dirs)
    assert found, "the fixture ships ignore files; the walk should see them"
    assert all(policy.excluded_by(f.path) for f in found), [f.path for f in found]


def test_every_fixture_exception_is_rejected(policy):
    valid, problems = load_exceptions(FIXTURE, policy, TODAY)
    assert valid == []
    assert set(rule_ids(problems)) == {
        "exception-expired",
        "exception-expiry-too-far",
        "exception-missing-reason",
        "exception-no-expiry",
    }


def test_policy_and_workflow_findings_cannot_be_excepted(policy):
    """Those stages police the register, the scanner ignore files and the workflow itself.

    Before the sprint review (2026-11-21) a valid entry for either stage was
    accepted and suppressed its finding.
    """
    for stage, rule in (("policy", "suppression-file"), ("workflow", "continue-on-error")):
        valid, problems = parse(policy, {**GOOD, "stage": stage, "id": rule})
        assert valid == [] and rule_ids(problems) == ["exception-stage-not-allowed"]
        kept, _ = evaluate(stage, [Finding(stage=stage, rule_id=rule, title="x", path=".trivyignore")], policy, valid)
        assert kept[0].disposition == GATING
