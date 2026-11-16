"""The gate decision: which findings fail the build, and when the negative control counts as caught."""

from __future__ import annotations

import pytest
from conftest import FIXTURE, REPO_ROOT, TODAY

import gate.engine as engine
from gate.engine import evaluate, run_control, run_gate, run_stage
from gate.exceptions import ExceptionEntry
from gate.model import BELOW_THRESHOLD, ERROR, EXCEPTED, FAIL, GATING, NOT_RUN, PASS, PATH_EXCLUDED, Finding
from gate.scanners import ScanError, ScanOutput


def vuln(severity: str, fixed: str = "1.0.1", path: str = "requirements.txt", stage: str = "sca") -> Finding:
    return Finding(stage=stage, rule_id=f"CVE-{severity}", title="x", severity=severity, path=path, package="pkg", fixed_version=fixed)


def dispositions(stage, findings, policy):
    kept, _ = evaluate(stage, findings, policy, [])
    return [finding.disposition for finding in kept]


def test_high_critical_and_unrated_fail_the_build_and_lower_severities_do_not(policy):
    findings = [vuln("CRITICAL"), vuln("HIGH"), vuln("UNKNOWN"), vuln("MEDIUM"), vuln("LOW")]
    assert dispositions("sca", findings, policy) == [GATING, GATING, GATING, BELOW_THRESHOLD, BELOW_THRESHOLD]


def test_unfixed_vulnerability_fails_the_build(policy):
    """Round-2 review: unfixed HIGH and CRITICAL used to be reported only."""
    kept, _ = evaluate("sca", [vuln("CRITICAL", fixed="")], policy, [])
    assert kept[0].disposition == GATING and kept[0].note == "no fixed version published"
    assert dispositions("image", [vuln("HIGH", fixed="", stage="image")], policy) == [GATING]


def test_unfixed_vulnerability_can_be_accepted_only_by_a_dated_exception(policy):
    entry = ExceptionEntry(
        stage="sca", id="CVE-CRITICAL", reason="No fix exists; the parser is never fed untrusted input.",
        owner="service owner", expires=TODAY,
    )
    assert dispositions("sca", [vuln("CRITICAL", fixed="")], policy) == [GATING]
    kept, _ = evaluate("sca", [vuln("CRITICAL", fixed="")], policy, [entry])
    assert kept[0].disposition == EXCEPTED


def test_unfixed_rule_does_not_apply_to_misconfigurations(policy):
    finding = Finding(stage="iac", rule_id="DS-0002", title="root", severity="HIGH", path="Dockerfile")
    assert dispositions("iac", [finding], policy) == [GATING]


def test_sast_high_fails_at_any_confidence_and_medium_needs_medium_confidence(policy):
    """Round-2 review: a HIGH at LOW confidence used to be reported only."""

    def bandit(severity, confidence):
        return Finding(stage="sast", rule_id="B301", title="x", severity=severity, confidence=confidence, path="app/x.py", line=1)

    findings = [
        bandit("HIGH", "LOW"),
        bandit("HIGH", "HIGH"),
        bandit("MEDIUM", "HIGH"),
        bandit("MEDIUM", "MEDIUM"),
        bandit("MEDIUM", "LOW"),
        bandit("LOW", "HIGH"),
    ]
    assert dispositions("sast", findings, policy) == [GATING, GATING, GATING, GATING, BELOW_THRESHOLD, BELOW_THRESHOLD]


def test_any_finding_stage_fails_on_everything(policy):
    finding = Finding(stage="secrets", rule_id="generic-api-key", title="x", path="app/settings.py", line=3)
    assert dispositions("secrets", [finding], policy) == [GATING]


def test_path_excluded_finding_is_counted_but_does_not_fail(policy):
    kept, _ = evaluate("sca", [vuln("CRITICAL", path="fixtures/insecure/requirements.txt")], policy, [])
    assert kept[0].disposition == PATH_EXCLUDED and kept[0].note == "fixtures/insecure"


def test_finding_in_a_local_only_directory_is_dropped(policy):
    kept, _ = evaluate("secrets", [Finding(stage="secrets", rule_id="k", title="x", path=".venv/lib/x.py")], policy, [])
    assert kept == []


def test_finding_in_a_tracked_file_under_a_local_only_directory_is_kept(policy):
    finding = Finding(stage="secrets", rule_id="k", title="x", path="out/tracked_secret.py", line=8)
    kept, _ = evaluate("secrets", [finding], policy, [], frozenset({"out/tracked_secret.py"}))
    assert [f.disposition for f in kept] == [GATING]


@pytest.mark.parametrize("severity", ["SEVERE", "", "N/A"])
def test_finding_with_a_severity_the_policy_cannot_judge_is_an_error(policy, monkeypatch, severity):
    monkeypatch.setattr(engine, "_scan", fake_scan({"sca": [vuln(severity)]}))
    result = run_stage("sca", REPO_ROOT, policy, [], [])
    assert result.status == ERROR and "cannot judge" in result.detail


def fake_scan(findings_by_stage):
    def _scan(stage, target, policy, image):
        return ScanOutput(tool="fake", inputs=["fake input"], findings=list(findings_by_stage.get(stage, [])))

    return _scan


def test_stage_status_follows_gating_findings(policy, monkeypatch):
    monkeypatch.setattr(engine, "_scan", fake_scan({"sca": [vuln("MEDIUM")]}))
    assert run_stage("sca", REPO_ROOT, policy, [], []).status == PASS
    monkeypatch.setattr(engine, "_scan", fake_scan({"sca": [vuln("HIGH")]}))
    assert run_stage("sca", REPO_ROOT, policy, [], []).status == FAIL


def test_scanner_that_cannot_run_is_an_error_not_a_pass(policy, monkeypatch):
    def broken(stage, target, policy, image):
        raise ScanError("no dependency manifest found: nothing to scan")

    monkeypatch.setattr(engine, "_scan", broken)
    result = run_stage("sca", REPO_ROOT, policy, [], [])
    assert result.status == ERROR and "nothing to scan" in result.detail
    assert run_gate(REPO_ROOT, ("sca",), today=TODAY)["verdict"] == ERROR


def test_image_stage_without_an_image_is_not_run(policy):
    result = run_stage("image", REPO_ROOT, policy, [], [])
    assert result.status == NOT_RUN and "NOT RUN LOCALLY" in result.detail


# --- the negative control has its own negative control ------------------------


def required(stage_ids):
    return [Finding(stage="sast", rule_id=rule, title="x", severity="HIGH", confidence="HIGH", path="app.py", line=1) for rule in stage_ids]


def test_control_is_caught_when_every_required_finding_fails_the_gate(monkeypatch):
    monkeypatch.setattr(engine, "_scan", fake_scan({"sast": required(["B602", "B301"])}))
    result = run_control(FIXTURE, ("sast",), today=TODAY)
    assert result["verdict"] == "CAUGHT"


def test_control_is_missed_when_the_gate_passes_the_bad_tree(monkeypatch):
    """A scanner that silently finds nothing must turn the control red."""
    monkeypatch.setattr(engine, "_scan", fake_scan({}))
    result = run_control(FIXTURE, ("sast",), today=TODAY)
    assert result["verdict"] == "MISSED"
    assert "passed a tree that is known to be bad" in result["stages"][0]["detail"]


def test_control_is_missed_when_the_gate_fails_for_the_wrong_reason(monkeypatch):
    monkeypatch.setattr(engine, "_scan", fake_scan({"sast": required(["B602"])}))
    result = run_control(FIXTURE, ("sast",), today=TODAY)
    assert result["verdict"] == "MISSED"
    assert "did not flag B301" in result["stages"][0]["detail"]


def test_control_is_missed_when_the_required_finding_is_only_reported(monkeypatch):
    low = required(["B602", "B301"])
    for finding in low:
        finding.severity = "LOW"
    monkeypatch.setattr(engine, "_scan", fake_scan({"sast": low}))
    assert run_control(FIXTURE, ("sast",), today=TODAY)["verdict"] == "MISSED"


def test_control_needs_expected_findings_for_every_stage(tmp_path):
    with pytest.raises(engine.PolicyError, match="expected.toml"):
        run_control(tmp_path, ("sast",), today=TODAY)
