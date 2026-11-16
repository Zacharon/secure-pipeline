"""Scanner output parsing and SARIF writing, without running a scanner."""

from __future__ import annotations

from gate.model import BELOW_THRESHOLD, EXCEPTED, GATING, PATH_EXCLUDED, Finding, StageResult
from gate.sarif import build_sarif
from gate.scanners import (
    parse_actionlint,
    parse_bandit,
    parse_gitleaks,
    parse_trivy_misconfigurations,
    parse_trivy_vulnerabilities,
)


def test_parse_gitleaks_keeps_rule_file_and_line_but_no_secret_value():
    data = [{"RuleID": "generic-api-key", "Description": "Detected a Generic API Key.", "File": "a\\settings.py", "StartLine": 8, "Secret": "REDACTED", "Commit": ""}]
    (finding,) = parse_gitleaks(data, "working tree")
    assert (finding.rule_id, finding.path, finding.line) == ("generic-api-key", "a/settings.py", 8)
    assert "REDACTED" not in str(finding.to_dict())
    assert parse_gitleaks(None, "working tree") == []


def test_parse_gitleaks_names_the_commit_for_history_findings():
    data = [{"RuleID": "r", "File": "x.py", "StartLine": 1, "Commit": "0123456789abcdef"}]
    assert "commit 01234567" in parse_gitleaks(data, "git history")[0].title


def test_parse_bandit():
    data = {"results": [{"test_id": "B602", "issue_text": " shell=True ", "issue_severity": "high", "issue_confidence": "High", "filename": ".\\app.py", "line_number": 13}]}
    (finding,) = parse_bandit(data)
    assert (finding.rule_id, finding.severity, finding.confidence, finding.path, finding.line) == ("B602", "HIGH", "HIGH", "app.py", 13)


def test_parse_trivy_vulnerabilities_reads_fixed_version_and_skips_other_classes():
    data = {
        "Results": [
            {"Target": "requirements.txt", "Class": "lang-pkgs", "Vulnerabilities": [
                {"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "PkgName": "waitress", "InstalledVersion": "2.1.2", "FixedVersion": "3.0.1", "Title": "t"},
                {"VulnerabilityID": "CVE-2", "Severity": "HIGH", "PkgName": "waitress", "InstalledVersion": "2.1.2"},
            ]},
            {"Target": "Dockerfile", "Class": "config", "Misconfigurations": [{"ID": "DS-0002", "Status": "FAIL"}]},
            {"Target": "requirements-dev.txt", "Class": "lang-pkgs"},
        ]
    }
    targets, findings = parse_trivy_vulnerabilities(data, "sca")
    assert targets == ["requirements.txt", "requirements-dev.txt"]
    assert [(f.rule_id, f.fixed_version) for f in findings] == [("CVE-1", "3.0.1"), ("CVE-2", "")]
    assert parse_trivy_vulnerabilities({"Results": None}, "sca") == ([], [])


def test_parse_trivy_misconfigurations_keeps_failures_only():
    data = {"Results": [{"Target": "Dockerfile", "Class": "config", "Misconfigurations": [
        {"ID": "DS-0002", "Status": "FAIL", "Severity": "HIGH", "Title": "root", "CauseMetadata": {"StartLine": 0}},
        {"ID": "DS-0001", "Status": "PASS", "Severity": "MEDIUM", "Title": "latest tag"},
    ]}]}
    targets, findings = parse_trivy_misconfigurations(data)
    assert targets == ["Dockerfile"] and [f.rule_id for f in findings] == ["DS-0002"]


def test_parse_actionlint():
    data = [{"message": "bad thing. see https://example.invalid/docs for more", "filepath": ".github\\workflows\\x.yml", "line": 17, "kind": "expression"}]
    (finding,) = parse_actionlint(data)
    assert (finding.rule_id, finding.path, finding.line, finding.title) == ("actionlint-expression", ".github/workflows/x.yml", 17, "bad thing.")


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
