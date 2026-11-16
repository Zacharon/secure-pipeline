"""Write one stage's findings as SARIF 2.1.0 for GitHub code scanning.

The gate writes SARIF itself instead of asking each scanner for it, so code
scanning shows the gate's decision: findings that fail the build are errors,
reported-only findings are warnings, and an accepted finding carries its
exception reason as a suppression. Path-excluded findings are left out.
"""

from __future__ import annotations

import json
from pathlib import Path

from gate.model import BELOW_THRESHOLD, EXCEPTED, GATING, PATH_EXCLUDED, UNFIXED, Finding, StageResult

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
# GitHub sorts alerts into critical/high/medium/low from this number.
SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "2.0"}
LEVELS = {GATING: "error", EXCEPTED: "error", BELOW_THRESHOLD: "warning", UNFIXED: "warning"}
# Findings with no file of their own are attached to the file that causes them.
FALLBACK_FILE = {"image": "Dockerfile", "policy": "security/policy.toml"}


def _location(finding: Finding) -> dict:
    path = finding.path
    if finding.stage == "image" or not path:
        path = FALLBACK_FILE.get(finding.stage, "README.md")
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": max(finding.line, 1)},
        }
    }


def _message(finding: Finding) -> str:
    text = finding.title or finding.rule_id
    if finding.package:
        fix = f"fixed in {finding.fixed_version}" if finding.fixed_version else "no fix published"
        text = f"{finding.package} {finding.installed_version}: {text} ({fix})"
    if finding.disposition in (BELOW_THRESHOLD, UNFIXED):
        text += " [reported only, does not fail the build]"
    return text


def build_sarif(result: StageResult) -> dict:
    findings = [finding for finding in result.findings if finding.disposition != PATH_EXCLUDED]
    rules: dict[str, dict] = {}
    results = []
    for finding in findings:
        if finding.rule_id not in rules:
            rule: dict = {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": (finding.title or finding.rule_id)[:200]},
                "properties": {"tags": ["security", result.stage]},
            }
            severity = SECURITY_SEVERITY.get(finding.severity) or ("8.0" if finding.severity == "N/A" else None)
            if severity:
                rule["properties"]["security-severity"] = severity
            rules[finding.rule_id] = rule
        entry: dict = {
            "ruleId": finding.rule_id,
            "level": LEVELS.get(finding.disposition, "warning"),
            "message": {"text": _message(finding)},
            "locations": [_location(finding)],
        }
        if finding.disposition == EXCEPTED:
            entry["suppressions"] = [{"kind": "external", "justification": finding.note}]
        results.append(entry)
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": f"security-gate/{result.stage}",
                        "semanticVersion": "1.0.0",
                        "rules": list(rules.values()),
                    }
                },
                "automationDetails": {"id": f"security-gate/{result.stage}/"},
                "results": results,
            }
        ],
    }


def write_sarif(result: StageResult, directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{result.stage}.sarif"
    path.write_text(json.dumps(build_sarif(result), indent=2) + "\n", encoding="utf-8")
    return path
