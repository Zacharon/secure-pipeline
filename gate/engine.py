"""Apply the policy to scanner findings and decide pass or fail.

Two entry points:

* run_gate: the tree must be clean. Used on the repository itself.
* run_control: the tree is known to be bad, so every stage must fail and must
  flag the specific findings listed in the fixture's expected.toml. A stage
  that passes there is broken, whatever it says about the real code.
"""

from __future__ import annotations

import datetime as dt
import tomllib
from pathlib import Path

from gate import STAGES
from gate.exceptions import (
    EXCEPTIONS_FILE,
    ExceptionEntry,
    UnreadableFile,
    find_inline_ignores,
    find_suppression_files,
    load_exceptions,
    tracked_local_only_files,
)
from gate.model import (
    BELOW_THRESHOLD,
    ERROR,
    EXCEPTED,
    FAIL,
    GATING,
    NOT_RUN,
    PASS,
    PATH_EXCLUDED,
    Finding,
    StageResult,
)
from gate.policy import CONFIDENCES, SEVERITIES, Policy, PolicyError, load_policy, normalize_path
from gate.ruleset import find_ruleset_problems
from gate.scanners import ScanError, ScanOutput, scan_iac, scan_image, scan_sast, scan_sca, scan_secrets, scan_workflow
from gate.tools import REPO_ROOT, ToolError

POLICY_FILE = REPO_ROOT / "security" / "policy.toml"
EXPECTED_FILE = "expected.toml"
IMAGE_NOT_RUN = "NOT RUN LOCALLY: needs a built container image. CI builds one and passes it with --image."

# Control outcomes.
CAUGHT = "CAUGHT"
MISSED = "MISSED"


def evaluate(
    stage: str,
    findings: list[Finding],
    policy: Policy,
    exceptions: list[ExceptionEntry],
    tracked_local: frozenset[str] = frozenset(),
) -> tuple[list[Finding], list[str]]:
    """Set a disposition on every finding. Return (kept findings, unused exceptions).

    A finding in a local-only directory is dropped, unless git tracks that
    file (`tracked_local`): a committed file is judged like any other.
    """
    rules = policy.stages[stage]
    kept: list[Finding] = []
    used: set[ExceptionEntry] = set()
    for finding in findings:
        if finding.path and policy.is_local_only(finding.path) and normalize_path(finding.path) not in tracked_local:
            continue
        exclusion = policy.excluded_by(finding.path) if finding.path else None
        if exclusion:
            finding.disposition, finding.note = PATH_EXCLUDED, exclusion.path
            kept.append(finding)
            continue
        kept.append(finding)
        if rules.mode == "severity":
            if finding.severity not in rules.fail_on:
                finding.disposition = BELOW_THRESHOLD
                continue
            # The confidence floor only applies to severities a stage added
            # with also_fail_on. CRITICAL, HIGH and UNKNOWN fail at any confidence.
            if (
                rules.min_confidence
                and finding.severity not in policy.fail_on
                and (
                    finding.confidence not in CONFIDENCES
                    or CONFIDENCES.index(finding.confidence) < CONFIDENCES.index(rules.min_confidence)
                )
            ):
                finding.disposition = BELOW_THRESHOLD
                finding.note = f"confidence {finding.confidence or 'unknown'} is below {rules.min_confidence}"
                continue
            if stage in ("sca", "image") and not finding.fixed_version:
                finding.note = "no fixed version published"
        match = next((entry for entry in exceptions if entry.matches(finding)), None)
        if match:
            used.add(match)
            finding.disposition = EXCEPTED
            finding.note = f"{match.reason} (owner {match.owner}, expires {match.expires.isoformat()})"
        else:
            finding.disposition = GATING
    unused = sorted(entry.label() for entry in exceptions if entry.stage == stage and entry not in used)
    return kept, unused


def _scan(stage: str, target: Path, policy: Policy, image: str | None) -> ScanOutput:
    if stage == "secrets":
        return scan_secrets(target, policy)
    if stage == "sast":
        return scan_sast(target, policy)
    if stage == "sca":
        return scan_sca(target, policy)
    if stage == "iac":
        return scan_iac(target, policy)
    if stage == "workflow":
        return scan_workflow(target, policy)
    if stage == "image":
        return scan_image(target, policy, image or "")
    raise ValueError(f"unknown stage {stage}")


def run_stage(
    stage: str,
    target: Path,
    policy: Policy,
    exceptions: list[ExceptionEntry],
    policy_problems: list[Finding],
    image: str | None = None,
    tracked_local: frozenset[str] = frozenset(),
) -> StageResult:
    """Run one stage. `policy_problems` are findings computed once for the policy stage."""
    result = StageResult(stage=stage)
    if stage == "policy":
        has_file = (target / EXCEPTIONS_FILE).is_file()
        rulesets, ruleset_problems = find_ruleset_problems(target)
        try:
            inline = find_inline_ignores(target, policy.local_only_dirs)
        except UnreadableFile as error:
            result.tool, result.status, result.detail = "gate (built in)", ERROR, str(error)
            return result
        output = ScanOutput(
            tool="gate (built in)",
            inputs=[
                "security/policy.toml",
                EXCEPTIONS_FILE if has_file else f"{EXCEPTIONS_FILE} (absent)",
                *(rulesets or [".github/rulesets (absent)"]),
            ],
            findings=[
                *policy_problems,
                *find_suppression_files(target, policy.local_only_dirs),
                *inline,
                *ruleset_problems,
            ],
        )
    elif stage == "image" and not image:
        result.tool = "trivy"
        result.detail = IMAGE_NOT_RUN
        return result
    else:
        try:
            output = _scan(stage, target, policy, image)
        except (ScanError, ToolError) as error:
            result.status, result.detail = ERROR, str(error)
            return result
    result.tool, result.inputs = output.tool, output.inputs
    if policy.stages[stage].mode == "severity":
        unrated = sorted({f.severity for f in output.findings if f.severity not in SEVERITIES})
        if unrated:
            # The parsers already reject these. This is the second line of defence.
            result.status = ERROR
            result.detail = f"finding(s) with severity {', '.join(unrated)}, which the policy cannot judge"
            return result
    result.findings, result.unused_exceptions = evaluate(stage, output.findings, policy, exceptions, tracked_local)
    result.findings.sort(key=lambda f: (f.path, f.line, f.rule_id, f.package))
    gating = result.count(GATING)
    if gating:
        result.status = FAIL
        result.detail = f"{gating} finding(s) fail the build"
    else:
        result.status = PASS
        result.detail = "no finding fails the build"
    return result


def _verdict(statuses: list[str]) -> str:
    if ERROR in statuses:
        return ERROR
    if FAIL in statuses:
        return FAIL
    return PASS


def display_path(target: Path) -> str:
    try:
        relative = target.resolve().relative_to(REPO_ROOT)
    except ValueError:
        return target.name
    return relative.as_posix()


def run_gate(
    target: Path,
    stages: tuple[str, ...] = STAGES,
    image: str | None = None,
    policy_file: Path = POLICY_FILE,
    today: dt.date | None = None,
) -> dict:
    """Run the selected stages against `target`. Raises PolicyError on a bad policy."""
    if not target.is_dir():
        raise PolicyError(f"target directory not found: {target.as_posix()}")
    policy = load_policy(policy_file)
    today = today or dt.datetime.now(dt.timezone.utc).date()
    exceptions, problems = load_exceptions(target, policy, today)
    tracked_local, local_problems = tracked_local_only_files(target, policy)
    results = [
        run_stage(stage, target, policy, exceptions, [*problems, *local_problems], image, tracked_local)
        for stage in stages
    ]
    return {
        "kind": "gate",
        "target": display_path(target),
        "policy": {
            "fail_on": list(policy.fail_on),
            "path_exclusions": [exclusion.path for exclusion in policy.path_exclusions],
        },
        "verdict": _verdict([result.status for result in results]),
        "stages": [result.to_dict() for result in results],
        "_results": results,
    }


def load_expected(target: Path, stages: tuple[str, ...]) -> dict[str, list[str]]:
    path = target / EXPECTED_FILE
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        raise PolicyError(f"{EXPECTED_FILE} not found in the control target") from None
    except tomllib.TOMLDecodeError as error:
        raise PolicyError(f"{EXPECTED_FILE} is not valid TOML: {error}") from None
    expected = {}
    for stage in stages:
        ids = (data.get(stage) or {}).get("must_flag")
        if not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
            raise PolicyError(f"{EXPECTED_FILE}: [{stage}] needs a non-empty must_flag list")
        expected[stage] = ids
    return expected


def run_control(
    target: Path,
    stages: tuple[str, ...] = STAGES,
    image: str | None = None,
    policy_file: Path = POLICY_FILE,
    today: dt.date | None = None,
) -> dict:
    """Run the gate against a known-bad tree. Every stage must fail for the right reason."""
    if not target.is_dir():
        raise PolicyError(f"target directory not found: {target.as_posix()}")
    expected = load_expected(target, stages)
    gate = run_gate(target, stages, image, policy_file, today)
    rows = []
    for result in gate["_results"]:
        flagged = sorted({finding.rule_id for finding in result.gating()})
        missing = [rule for rule in expected[result.stage] if rule not in flagged]
        if result.status == NOT_RUN:
            outcome, detail = NOT_RUN, result.detail
        elif result.status == ERROR:
            outcome, detail = ERROR, result.detail
        elif result.status == PASS:
            outcome, detail = MISSED, "the gate passed a tree that is known to be bad"
        elif missing:
            outcome, detail = MISSED, f"the gate failed, but did not flag {', '.join(missing)}"
        else:
            outcome, detail = CAUGHT, f"gate failed on {len(result.gating())} finding(s), including every required one"
        rows.append(
            {
                "stage": result.stage,
                "tool": result.tool,
                "gate_status": result.status,
                "control": outcome,
                "detail": detail,
                "must_flag": expected[result.stage],
                "flagged": flagged,
            }
        )
    outcomes = [row["control"] for row in rows]
    if ERROR in outcomes:
        verdict = ERROR
    elif MISSED in outcomes:
        verdict = MISSED
    else:
        verdict = CAUGHT
    return {"kind": "control", "target": gate["target"], "verdict": verdict, "stages": rows, "_gate": gate}


def public(result: dict) -> dict:
    """Drop the in-memory objects so the result can be written as JSON."""
    return {key: value for key, value in result.items() if not key.startswith("_")}
