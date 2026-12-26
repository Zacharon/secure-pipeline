"""Render gate and control results as text, Markdown and JSON.

All three come from the same result dictionary. Nothing here reads a clock, so
the same findings always render to the same bytes.
"""

from __future__ import annotations

import json

from gate.model import BELOW_THRESHOLD, EXCEPTED, FAIL, GATING, NOT_RUN, PASS, public

DISPOSITION_LABELS = {
    GATING: "fails the build",
    BELOW_THRESHOLD: "reported only (below threshold)",
    EXCEPTED: "accepted by exception",
}


def to_json(result: dict) -> str:
    return json.dumps(public(result), indent=2, sort_keys=False) + "\n"


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    widths = [max(len(str(cell)) for cell in column) for column in zip(headers, *rows)]
    lines = ["  ".join(str(cell).ljust(width) for cell, width in zip(headers, widths)).rstrip()]
    lines.append("  ".join("-" * width for width in widths))
    lines += ["  ".join(str(cell).ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows]
    return lines


def markdown_table(headers: list[str], rows: list[list[str]]) -> list[str]:
    def clean(cell: object) -> str:
        return str(cell).replace("|", "\\|")

    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(clean(cell) for cell in row) + " |" for row in rows]
    return lines


def evaluated_counts(stage: dict) -> dict | None:
    """Expose counts only when the stage finished evaluating findings."""
    return stage["counts"] if stage["status"] in (PASS, FAIL) else None


def _gate_rows(result: dict) -> list[list[str]]:
    rows = []
    for stage in result["stages"]:
        counts = evaluated_counts(stage)
        numbers = (
            [counts["gating"], counts["reported_only"], counts["excepted"], counts["path_excluded"]]
            if counts is not None and stage["tool"] and stage["inputs"]
            else ["-", "-", "-", "-"]
        )
        rows.append([stage["stage"], stage["status"], stage["tool"], *[str(n) for n in numbers]])
    return rows


GATE_HEADERS = ["stage", "status", "tool", "fail build", "reported only", "excepted", "path-excluded"]


def _finding_line(stage: str, finding: dict) -> str:
    severity = finding.get("severity", "N/A")
    if finding.get("confidence"):
        severity += f"/{finding['confidence']} confidence"
    if finding.get("package"):
        where = f"{finding.get('path', '')}: {finding['package']} {finding.get('installed_version', '')}".strip(": ")
        fix = f" (fixed in {finding['fixed_version']})" if finding.get("fixed_version") else " (no fix published)"
    else:
        where = finding.get("path", "")
        if finding.get("line"):
            where += f":{finding['line']}"
        fix = ""
    return f"[{stage}] {finding['rule_id']}  {severity}  {where}{fix}  {finding.get('title', '')}".rstrip()


def _policy_line(result: dict) -> str:
    policy = result["policy"]
    return (
        f"Policy: fail on {', '.join(policy['fail_on'])}, fixed or not."
        " Only a dated entry in security/exceptions.toml can accept one."
    )


def gate_text(result: dict) -> str:
    lines = [f"Security gate. Target: {result['target']}", _policy_line(result), ""]
    lines += _table(GATE_HEADERS, _gate_rows(result))
    lines += ["", f"Verdict: {result['verdict']}", ""]
    for stage in result["stages"]:
        if stage["inputs"]:
            lines.append(f"[{stage['stage']}] scanned: {', '.join(stage['inputs'])}")
        if stage["status"] not in (PASS, FAIL):
            lines.append(f"[{stage['stage']}] {stage['detail']}")
        for label in stage.get("unused_exceptions", []):
            lines.append(f"[{stage['stage']}] unused exception, remove it: {label}")
    for disposition, label in DISPOSITION_LABELS.items():
        matching = [
            _finding_line(stage["stage"], finding)
            for stage in result["stages"]
            for finding in stage["findings"]
            if finding.get("disposition") == disposition
        ]
        lines += ["", f"Findings: {label}: {len(matching)}"]
        lines += [f"  {line}" for line in matching]
        if disposition == EXCEPTED:
            lines += [
                f"    reason: {finding['note']}"
                for stage in result["stages"]
                for finding in stage["findings"]
                if finding.get("disposition") == EXCEPTED
            ]
    excluded = sum(stage["counts"]["path_excluded"] for stage in result["stages"])
    paths = ", ".join(result["policy"]["path_exclusions"]) or "none configured"
    lines += ["", f"Findings dropped by path exclusion ({paths}): {excluded}"]
    return "\n".join(lines) + "\n"


def gate_markdown(result: dict, title: str = "Security gate") -> str:
    lines = [f"### {title}: {result['verdict']}", "", f"Target `{result['target']}`. {_policy_line(result)}", ""]
    lines += markdown_table(GATE_HEADERS, _gate_rows(result))
    failing = [
        _finding_line(stage["stage"], finding)
        for stage in result["stages"]
        for finding in stage["findings"]
        if finding.get("disposition") == GATING
    ]
    if failing:
        lines += ["", "Findings that fail the build:", ""] + [f"- `{line}`" for line in failing]
    notes = [f"- `{s['stage']}`: {s['detail']}" for s in result["stages"] if s["status"] not in (PASS, FAIL)]
    if notes:
        lines += ["", *notes]
    return "\n".join(lines) + "\n"


CONTROL_HEADERS = ["stage", "control", "gate status", "tool", "required findings", "all findings that failed the gate"]


def _control_rows(result: dict) -> list[list[str]]:
    rows = []
    for stage in result["stages"]:
        ran = stage["control"] != NOT_RUN
        rows.append(
            [
                stage["stage"],
                stage["control"],
                stage["gate_status"],
                stage["tool"],
                ", ".join(stage["must_flag"]),
                ", ".join(stage["flagged"]) if ran else "-",
            ]
        )
    return rows


def _control_summary(result: dict) -> str:
    caught = sum(1 for stage in result["stages"] if stage["control"] == "CAUGHT")
    not_run = sum(1 for stage in result["stages"] if stage["control"] == NOT_RUN)
    ran = len(result["stages"]) - not_run
    summary = f"{caught} of {ran} stages that ran rejected the insecure tree"
    if not_run:
        summary += f"; {not_run} not run"
    return summary


def control_text(result: dict) -> str:
    lines = [
        f"Negative control. Target: {result['target']}",
        "This tree is insecure on purpose. Every stage must FAIL here and report each required finding.",
        "CAUGHT = the gate rejected it for the right reason. MISSED = the gate is broken.",
        "",
    ]
    lines += _table(CONTROL_HEADERS, _control_rows(result))
    lines += ["", f"Verdict: {result['verdict']} ({_control_summary(result)})", ""]
    lines += [f"[{stage['stage']}] {stage['detail']}" for stage in result["stages"]]
    return "\n".join(lines) + "\n"


def control_markdown(result: dict, title: str = "Negative control") -> str:
    lines = [f"### {title}: {result['verdict']}", "", f"Target `{result['target']}`. {_control_summary(result)}.", ""]
    lines += markdown_table(CONTROL_HEADERS, _control_rows(result))
    notes = [f"- `{s['stage']}`: {s['detail']}" for s in result["stages"] if s["control"] != "CAUGHT"]
    if notes:
        lines += ["", *notes]
    return "\n".join(lines) + "\n"
