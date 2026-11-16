"""security/policy.toml: what it says, and that a weaker policy is refused."""

from __future__ import annotations

import copy
import tomllib

import pytest
from conftest import REPO_ROOT

from gate.policy import PolicyError, load_policy, normalize_path, parse_policy

POLICY_FILE = REPO_ROOT / "security" / "policy.toml"


@pytest.fixture()
def raw() -> dict:
    return copy.deepcopy(tomllib.loads(POLICY_FILE.read_text(encoding="utf-8")))


def test_default_gate_fails_on_high_critical_and_unrated(policy):
    assert policy.fail_on == ("CRITICAL", "HIGH", "UNKNOWN")
    assert policy.unfixed == "fail"
    for stage in ("sast", "sca", "iac", "image"):
        assert {"CRITICAL", "HIGH"} <= set(policy.stages[stage].fail_on)


def test_stages_without_a_severity_scale_fail_on_any_finding(policy):
    for stage in ("policy", "workflow", "secrets"):
        assert policy.stages[stage].mode == "any-finding"


def test_sast_also_fails_on_medium(policy):
    assert policy.stages["sast"].fail_on == ("CRITICAL", "HIGH", "MEDIUM", "UNKNOWN")
    assert policy.stages["sast"].min_confidence == "MEDIUM"


@pytest.mark.parametrize("fail_on", [["CRITICAL"], ["HIGH"], ["MEDIUM", "LOW"], ["CRITICAL", "HIGH"]])
def test_policy_that_drops_high_critical_or_unknown_is_refused(raw, fail_on):
    raw["gate"]["fail_on"] = fail_on
    with pytest.raises(PolicyError, match="must include CRITICAL, HIGH, UNKNOWN"):
        parse_policy(raw)


def test_unknown_key_is_refused(raw):
    raw["gate"]["fail_on_severity"] = ["LOW"]  # a typo must not silently do nothing
    with pytest.raises(PolicyError, match="unknown key"):
        parse_policy(raw)


def test_unknown_severity_is_refused(raw):
    raw["stages"]["sca"]["also_fail_on"] = ["SEVERE"]
    with pytest.raises(PolicyError, match="unknown severity"):
        parse_policy(raw)


def test_any_finding_stage_cannot_be_given_a_threshold(raw):
    raw["stages"]["secrets"] = {"mode": "severity"}
    with pytest.raises(PolicyError, match="any-finding"):
        parse_policy(raw)


def test_a_stage_cannot_be_removed(raw):
    del raw["stages"]["iac"]
    with pytest.raises(PolicyError, match="missing key"):
        parse_policy(raw)


@pytest.mark.parametrize("value", ["report", "ignore"])
def test_unfixed_must_be_fail(raw, value):
    """Round-2 review: `report` let an unfixed CRITICAL through with no exception."""
    raw["gate"]["unfixed"] = value
    with pytest.raises(PolicyError, match="exceptions.toml"):
        parse_policy(raw)


def test_skip_rules_must_be_bandit_ids(raw):
    raw["stages"]["sast"]["skip_rules"] = ["all"]
    with pytest.raises(PolicyError, match="skip_rules"):
        parse_policy(raw)


@pytest.mark.parametrize("path", ["../elsewhere", "/abs", "fixtures/*", "."])
def test_path_exclusion_must_be_a_plain_relative_directory(raw, path):
    raw["scan"]["path_exclusions"][0]["path"] = path
    with pytest.raises(PolicyError):
        parse_policy(raw)


def test_path_exclusion_needs_a_reason(raw):
    raw["scan"]["path_exclusions"][0]["reason"] = "tests"
    with pytest.raises(PolicyError, match="reason"):
        parse_policy(raw)


def test_the_only_path_exclusion_is_the_insecure_fixture(policy):
    assert [exclusion.path for exclusion in policy.path_exclusions] == ["fixtures/insecure"]


def test_path_exclusion_matches_whole_segments_only(policy):
    assert policy.excluded_by("fixtures/insecure/app.py")
    assert policy.excluded_by(".\\fixtures\\insecure\\app.py")
    assert policy.excluded_by("fixtures/insecure-but-real/app.py") is None
    assert policy.excluded_by("app/fixtures/insecure/app.py") is None
    assert policy.excluded_by("fixtures/app.py") is None


def test_local_only_dirs_are_all_git_ignored(policy):
    """[scan] local_only_dirs must not be able to hide a committed file."""
    ignored = {line.strip().rstrip("/") for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()}
    for name in policy.local_only_dirs:
        assert name == ".git" or name in ignored, f"{name} is skipped by scanners but not git-ignored"


def test_normalize_path():
    assert normalize_path(".\\a\\b.py") == "a/b.py"
    assert normalize_path("././a/b.py") == "a/b.py"


def test_missing_policy_file_is_an_error(tmp_path):
    with pytest.raises(PolicyError, match="not found"):
        load_policy(tmp_path / "policy.toml")
