"""Scanner output parsing and SARIF writing, without running a scanner.

The valid examples copy the field names of real reports from the pinned
versions. Every malformed case must raise ScanError, which makes the stage
an ERROR. None of them may come back as an empty, passing list.
"""

from __future__ import annotations

import copy

import pytest

from gate.model import BELOW_THRESHOLD, EXCEPTED, GATING, PATH_EXCLUDED, Finding, StageResult
from gate.sarif import build_sarif
from gate.scanners import (
    ScanError,
    actionlint_findings,
    parse_actionlint,
    parse_bandit,
    parse_gitleaks,
    parse_trivy_misconfigurations,
    parse_trivy_vulnerabilities,
)

GITLEAKS = [{"RuleID": "generic-api-key", "Description": "Detected a Generic API Key.", "File": "a\\settings.py", "StartLine": 8, "Secret": "REDACTED", "Commit": ""}]
METRIC = {
    "loc": 12, "nosec": 0, "skipped_tests": 0,
    "SEVERITY.HIGH": 1, "SEVERITY.MEDIUM": 0, "SEVERITY.LOW": 0, "SEVERITY.UNDEFINED": 0,
    "CONFIDENCE.HIGH": 1, "CONFIDENCE.MEDIUM": 0, "CONFIDENCE.LOW": 0, "CONFIDENCE.UNDEFINED": 0,
}  # fmt: skip
BANDIT = {
    "errors": [],
    "metrics": {"_totals": dict(METRIC), ".\\app.py": dict(METRIC)},
    "results": [{"test_id": "B602", "issue_text": " shell=True ", "issue_severity": "HIGH", "issue_confidence": "HIGH", "filename": ".\\app.py", "line_number": 13}],
}
TRIVY_VULN = {
    "SchemaVersion": 2,
    "Results": [
        {"Target": "requirements.txt", "Class": "lang-pkgs", "Type": "pip", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "PkgName": "waitress", "InstalledVersion": "2.1.2", "FixedVersion": "3.0.1", "Title": "t"},
            {"VulnerabilityID": "CVE-2", "Severity": "HIGH", "PkgName": "waitress", "InstalledVersion": "2.1.2"},
        ]},
        {"Target": "Dockerfile", "Class": "config", "Type": "dockerfile", "Misconfigurations": [{"ID": "DS-0002", "Status": "FAIL", "Severity": "HIGH"}]},
        {"Target": "requirements-dev.txt", "Class": "lang-pkgs", "Type": "pip"},
    ],
}
TRIVY_CONFIG = {
    "SchemaVersion": 2,
    "Results": [{"Target": "Dockerfile", "Class": "config", "Type": "dockerfile", "Misconfigurations": [
        {"ID": "DS-0002", "Status": "FAIL", "Severity": "HIGH", "Title": "root", "CauseMetadata": {"StartLine": 0}},
        {"ID": "DS-0001", "Status": "PASS", "Severity": "MEDIUM", "Title": "latest tag"},
    ]}],
}
ACTIONLINT = [{"message": "bad thing. see https://example.invalid/docs for more", "filepath": ".github\\workflows\\x.yml", "line": 17, "column": 3, "kind": "expression"}]


# --- valid reports -----------------------------------------------------------


def test_parse_gitleaks_keeps_rule_file_and_line_but_no_secret_value():
    (finding,) = parse_gitleaks(GITLEAKS, "working tree")
    assert (finding.rule_id, finding.path, finding.line) == ("generic-api-key", "a/settings.py", 8)
    assert "REDACTED" not in str(finding.to_dict())
    assert parse_gitleaks([], "working tree") == []


def test_parse_gitleaks_names_the_commit_for_history_findings():
    data = [{"RuleID": "r", "File": "x.py", "StartLine": 1, "Commit": "0123456789abcdef"}]
    assert "commit 01234567" in parse_gitleaks(data, "git history")[0].title


def test_parse_bandit():
    files, (finding,) = parse_bandit(BANDIT)
    assert files == ["app.py"]
    assert (finding.rule_id, finding.severity, finding.confidence, finding.path, finding.line) == ("B602", "HIGH", "HIGH", "app.py", 13)


def test_parse_trivy_vulnerabilities_reads_fixed_version_and_skips_other_classes():
    targets, findings = parse_trivy_vulnerabilities(TRIVY_VULN, "sca")
    assert targets == ["requirements.txt", "requirements-dev.txt"]
    assert [(f.rule_id, f.fixed_version) for f in findings] == [("CVE-1", "3.0.1"), ("CVE-2", "")]
    assert parse_trivy_vulnerabilities({"SchemaVersion": 2, "Results": None}, "sca") == ([], [])


def test_parse_trivy_misconfigurations_keeps_failures_only():
    targets, findings = parse_trivy_misconfigurations(TRIVY_CONFIG)
    assert targets == ["Dockerfile"] and [f.rule_id for f in findings] == ["DS-0002"]


def test_trivy_exception_status_is_kept_as_a_finding():
    data = copy.deepcopy(TRIVY_CONFIG)
    data["Results"][0]["Misconfigurations"][0]["Status"] = "EXCEPTION"
    assert [f.rule_id for f in parse_trivy_misconfigurations(data)[1]] == ["DS-0002"]


def test_parse_actionlint():
    (finding,) = parse_actionlint(ACTIONLINT)
    assert (finding.rule_id, finding.path, finding.line, finding.title) == ("actionlint-expression", ".github/workflows/x.yml", 17, "bad thing.")


# --- malformed reports (round-2 review: these used to pass) ------------------


def broken(base, change):
    data = copy.deepcopy(base)
    change(data)
    return data


@pytest.mark.parametrize(
    "data",
    [
        {},  # an object instead of the documented array
        None,
        [{"File": "x.py", "StartLine": 1}],  # no RuleID
        [{"RuleID": "r", "File": "x.py", "StartLine": "1"}],  # line as text
        [{"RuleID": "r", "File": "", "StartLine": 1}],
    ],
    ids=["object", "null", "no-rule", "line-as-text", "empty-file"],
)
def test_malformed_gitleaks_report_is_an_error(data):
    with pytest.raises(ScanError):
        parse_gitleaks(data, "working tree")


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.pop("results"),
        lambda d: d.pop("metrics"),
        lambda d: d["metrics"].pop("_totals"),
        lambda d: d["results"][0].update(issue_severity="CRITICAL"),  # Bandit has no CRITICAL
        lambda d: d["results"][0].update(issue_severity="UNDEFINED"),
        lambda d: d["results"][0].pop("issue_severity"),
        lambda d: d["results"][0].update(issue_confidence=""),
        lambda d: d["results"][0].update(test_id="nosec"),
        lambda d: d["results"][0].update(line_number=None),
        lambda d: d["errors"].append({"filename": "./bad.py", "reason": "syntax error"}),
        lambda d: d["metrics"].update({"_totals": None}),
        lambda d: d["metrics"][".\\app.py"].pop("loc"),
        lambda d: d["metrics"][".\\app.py"].update({"SEVERITY.HIGH": "1"}),
        lambda d: d["metrics"][".\\app.py"].update({"nosec": True}),
        lambda d: d["metrics"][".\\app.py"].update({"loc": -1}),
    ],
    ids=[
        "no-results", "no-metrics", "no-totals", "critical", "undefined", "no-severity", "no-confidence",
        "bad-id", "no-line", "parse-error", "totals-null", "no-loc", "count-as-text", "count-as-bool", "negative",
    ],
)
def test_malformed_bandit_report_is_an_error(change):
    with pytest.raises(ScanError):
        parse_bandit(broken(BANDIT, change))


def test_reviewer_bandit_metrics_payload_is_an_error():
    """Round-3 review: this exact report used to pass."""
    with pytest.raises(ScanError, match="metrics"):
        parse_bandit({"errors": [], "metrics": {"_totals": None, "./app.py": None}, "results": []})


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d.pop("SchemaVersion"),
        lambda d: d.update(SchemaVersion=1),
        lambda d: d.update(Results={}),
        lambda d: d["Results"].__setitem__(0, {"Class": "lang-pkgs"}),  # only a Class: no Target, no Type
        lambda d: d["Results"][0].update(Target=""),
        lambda d: d["Results"][0].update(Vulnerabilities={}),
        lambda d: d["Results"][0]["Vulnerabilities"][0].update(Severity="SEVERE"),
        lambda d: d["Results"][0]["Vulnerabilities"][0].pop("Severity"),
        lambda d: d["Results"][0]["Vulnerabilities"][0].pop("VulnerabilityID"),
        lambda d: d["Results"][0]["Vulnerabilities"][0].update(FixedVersion=3),
    ],
    ids=["no-schema", "old-schema", "results-object", "class-only", "empty-target", "vulns-object", "bad-severity", "no-severity", "no-id", "fixed-as-number"],
)
def test_malformed_trivy_vulnerability_report_is_an_error(change):
    with pytest.raises(ScanError):
        parse_trivy_vulnerabilities(broken(TRIVY_VULN, change), "sca")


@pytest.mark.parametrize(
    "change",
    [
        lambda d: d["Results"][0]["Misconfigurations"][0].update(Status="SKIPPED"),
        lambda d: d["Results"][0]["Misconfigurations"][0].pop("Status"),
        lambda d: d["Results"][0]["Misconfigurations"][0].update(Severity="severe"),
        lambda d: d["Results"][0]["Misconfigurations"][0].pop("ID"),
    ],
    ids=["unknown-status", "no-status", "bad-severity", "no-id"],
)
def test_malformed_trivy_config_report_is_an_error(change):
    with pytest.raises(ScanError):
        parse_trivy_misconfigurations(broken(TRIVY_CONFIG, change))


@pytest.mark.parametrize("data", [{}, [{"message": "m", "filepath": "x.yml", "kind": "k"}], [{"message": "m", "filepath": "x.yml", "line": "1", "kind": "k"}]], ids=["object", "no-line", "line-as-text"])
def test_malformed_actionlint_report_is_an_error(data):
    with pytest.raises(ScanError):
        parse_actionlint(data)


def test_actionlint_exit_codes_are_checked_against_the_report():
    import json

    assert actionlint_findings(0, "[]") == []
    assert len(actionlint_findings(1, json.dumps(ACTIONLINT))) == 1
    for code, stdout, message in [
        (1, "", "without a JSON report"),  # problems found, but nothing printed
        (1, "[]", "reported none"),
        (0, json.dumps(ACTIONLINT), "reported some"),
        (2, "[]", "exit 2"),  # invalid command line
        (3, "[]", "exit 3"),  # fatal error
    ]:
        with pytest.raises(ScanError, match=message):
            actionlint_findings(code, stdout)


# --- SARIF ---------------------------------------------------------------------


def test_sarif_levels_follow_the_gate_decision():
    def finding(rule, disposition, note=""):
        return Finding(stage="sca", rule_id=rule, title="t", severity="HIGH", path="requirements.txt", package="p", installed_version="1", fixed_version="2", disposition=disposition, note=note)

    result = StageResult(stage="sca", tool="trivy", findings=[
        finding("CVE-GATE", GATING),
        finding("CVE-LOW", BELOW_THRESHOLD),
        finding("CVE-OK", EXCEPTED, "reason (owner x, expires 2026-12-01)"),
        finding("CVE-FIXTURE", PATH_EXCLUDED),
    ])
    sarif = build_sarif(result)
    assert sarif["version"] == "2.1.0"
    results = {entry["ruleId"]: entry for entry in sarif["runs"][0]["results"]}
    assert set(results) == {"CVE-GATE", "CVE-LOW", "CVE-OK"}  # path-excluded findings are left out
    assert results["CVE-GATE"]["level"] == "error" and results["CVE-LOW"]["level"] == "warning"
    assert results["CVE-OK"]["suppressions"][0]["justification"].startswith("reason")
    assert "suppressions" not in results["CVE-GATE"]
    assert results["CVE-GATE"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "requirements.txt"
