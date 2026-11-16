"""Check the committed branch ruleset against the workflow it depends on.

A ruleset that requires a status check nobody produces blocks every merge, and
a gate job the ruleset does not require can fail without blocking anything.
Both are drift between two files, so the policy stage compares them:

* the ruleset is valid against GitHub's published request schema
  (security/schemas/github-ruleset-create.schema.json)
* it is active, targets the default branch and has no bypass actors
* it requires a pull request, required status checks, and blocks deletion and
  force pushes
* every required check is the name of a job in .github/workflows
* every job in .github/workflows is a required check
"""

from __future__ import annotations

import itertools
import json
import re
from pathlib import Path

import jsonschema
import yaml

from gate.model import Finding
from gate.tools import REPO_ROOT

RULESET_DIR = ".github/rulesets"
WORKFLOW_DIR = ".github/workflows"
SCHEMA_FILE = REPO_ROOT / "security" / "schemas" / "github-ruleset-create.schema.json"
REQUIRED_RULES = ("pull_request", "required_status_checks", "deletion", "non_fast_forward")
MATRIX_VALUE = re.compile(r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}")
EXPRESSION = re.compile(r"\$\{\{")


class RulesetError(Exception):
    """A workflow could not be read well enough to know its check names."""


def _matrix_rows(matrix: object) -> list[dict]:
    """Expand a job matrix into one dict per job. Supports lists of values and `include`."""
    if not isinstance(matrix, dict):
        raise RulesetError("matrix is an expression, so its jobs cannot be listed")
    axes = {key: value for key, value in matrix.items() if key not in ("include", "exclude")}
    if "exclude" in matrix or not all(isinstance(value, list) for value in axes.values()):
        raise RulesetError("matrix uses `exclude` or an expression, which this check does not expand")
    rows = [dict(zip(axes, combo)) for combo in itertools.product(*axes.values())] if axes else []
    include = matrix.get("include", [])
    if not isinstance(include, list) or not all(isinstance(entry, dict) for entry in include):
        raise RulesetError("matrix `include` is not a list of mappings")
    if axes and include:
        raise RulesetError("matrix mixes value lists with `include`, which this check does not expand")
    return rows or [dict(entry) for entry in include]


def job_check_names(job_id: str, job: dict) -> list[str]:
    """The check-run names GitHub reports for one workflow job."""
    name = job.get("name", job_id)
    matrix = (job.get("strategy") or {}).get("matrix")
    if matrix is None:
        if EXPRESSION.search(str(name)):
            raise RulesetError(f"job '{job_id}' has an expression in its name that this check cannot resolve")
        return [str(name)]
    names = []
    for row in _matrix_rows(matrix):
        if MATRIX_VALUE.search(str(name)):
            resolved = MATRIX_VALUE.sub(lambda match: str(row.get(match.group(1), "")), str(name))
        else:
            resolved = f"{name} ({', '.join(str(value) for value in row.values())})"
        if EXPRESSION.search(resolved):
            raise RulesetError(f"job '{job_id}' has an expression in its name that this check cannot resolve")
        names.append(resolved)
    return names


def workflow_check_names(target: Path) -> dict[str, str]:
    """Map every check name produced under .github/workflows to the file that defines it."""
    names: dict[str, str] = {}
    folder = target / WORKFLOW_DIR
    for path in sorted(folder.glob("*.y*ml")) if folder.is_dir() else []:
        relative = path.relative_to(target).as_posix()
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            raise RulesetError(f"{relative} is not valid YAML") from None
        jobs = data.get("jobs") if isinstance(data, dict) else None
        if not isinstance(jobs, dict):
            raise RulesetError(f"{relative} has no jobs")
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                raise RulesetError(f"{relative}: job '{job_id}' is not a mapping")
            try:
                for name in job_check_names(str(job_id), job):
                    names[name] = relative
            except RulesetError as error:
                raise RulesetError(f"{relative}: {error}") from None
    return names


def required_contexts(ruleset: dict) -> list[str]:
    contexts = []
    for rule in ruleset.get("rules") or []:
        if isinstance(rule, dict) and rule.get("type") == "required_status_checks":
            for check in (rule.get("parameters") or {}).get("required_status_checks") or []:
                if isinstance(check, dict) and isinstance(check.get("context"), str):
                    contexts.append(check["context"])
    return contexts


def schema_errors(ruleset: object) -> list[str]:
    """Validation errors against GitHub's request schema, most specific message first."""
    schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    messages = []
    for error in sorted(validator.iter_errors(ruleset), key=lambda e: list(e.absolute_path)):
        best = jsonschema.exceptions.best_match([error])
        where = "/".join(str(part) for part in best.absolute_path) or "(root)"
        messages.append(f"{where}: {best.message[:200]}")
    return messages


def check_ruleset(path: str, ruleset: object, check_names: dict[str, str]) -> list[Finding]:
    """Pure comparison of one parsed ruleset with the workflow check names."""

    def finding(rule_id: str, title: str) -> Finding:
        return Finding(stage="policy", rule_id=rule_id, title=title, path=path, line=1)

    errors = schema_errors(ruleset)
    if errors:
        return [finding("ruleset-invalid", f"does not match GitHub's ruleset schema: {message}") for message in errors]
    assert isinstance(ruleset, dict)  # the schema requires an object
    findings = []
    if ruleset["enforcement"] != "active":
        findings.append(finding("ruleset-not-enforced", f"enforcement is '{ruleset['enforcement']}', not 'active'"))
    if ruleset.get("target", "branch") != "branch":
        findings.append(finding("ruleset-not-enforced", "target is not 'branch'"))
    include = ((ruleset.get("conditions") or {}).get("ref_name") or {}).get("include") or []
    if "~DEFAULT_BRANCH" not in include:
        findings.append(finding("ruleset-not-enforced", "conditions do not include ~DEFAULT_BRANCH"))
    if ruleset.get("bypass_actors"):
        findings.append(finding("ruleset-bypass-actor", "bypass_actors is not empty: someone can skip these rules"))
    present = {rule.get("type") for rule in ruleset.get("rules") or []}
    for rule_type in REQUIRED_RULES:
        if rule_type not in present:
            findings.append(finding("ruleset-missing-rule", f"no '{rule_type}' rule"))
    required = required_contexts(ruleset)
    for context in required:
        if context not in check_names:
            findings.append(
                finding("ruleset-unknown-check", f"requires the check '{context}', which no workflow job produces")
            )
    for name, workflow in sorted(check_names.items()):
        if name not in required:
            findings.append(
                finding("ruleset-job-not-required", f"job '{name}' in {workflow} is not a required check")
            )
    return findings


def find_ruleset_problems(target: Path) -> tuple[list[str], list[Finding]]:
    """Return (ruleset files read, findings) for every ruleset under .github/rulesets."""
    folder = target / RULESET_DIR
    files = sorted(folder.glob("*.json")) if folder.is_dir() else []
    if not files:
        return [], []
    relatives = [path.relative_to(target).as_posix() for path in files]
    try:
        check_names = workflow_check_names(target)
    except RulesetError as error:
        return relatives, [
            Finding(stage="policy", rule_id="ruleset-unverifiable", title=str(error), path=relatives[0], line=1)
        ]
    findings: list[Finding] = []
    for path, relative in zip(files, relatives):
        try:
            ruleset = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            findings.append(Finding(stage="policy", rule_id="ruleset-invalid", title="not valid JSON", path=relative, line=1))
            continue
        findings += check_ruleset(relative, ruleset, check_names)
    return relatives, findings
