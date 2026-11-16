"""Check the committed branch rulesets against the workflow they depend on.

There are two rulesets for the default branch, because they need different
bypass lists. GitHub aggregates every ruleset that targets a branch, and a
bypass actor is granted per ruleset.

main.json, which nobody can bypass:

* valid against GitHub's published request schema
  (security/schemas/github-ruleset-create.schema.json)
* active, targets the default branch, no bypass actors
* requires a pull request and the status checks, blocks deletion and force
  pushes
* every required check is the name of a job in .github/workflows, and every
  job there is a required check

gate-code-owners.json, which the owner can bypass only by merging a pull
request (a recorded bypass):

* valid against the same schema, active, targets the default branch
* one pull_request rule with require_code_owner_review, and no other rule,
  so its bypass cannot reach the status checks
* every bypass actor has bypass_mode "pull_request"
* .github/CODEOWNERS names an owner for every file the gate reads
  (GATE_PATHS), because a pull request is judged by the gate code on its own
  branch
"""

from __future__ import annotations

import fnmatch
import itertools
import json
import re
from pathlib import Path, PurePosixPath

import jsonschema
import yaml

from gate.model import Finding
from gate.tools import REPO_ROOT

RULESET_DIR = ".github/rulesets"
WORKFLOW_DIR = ".github/workflows"
SCHEMA_FILE = REPO_ROOT / "security" / "schemas" / "github-ruleset-create.schema.json"
REQUIRED_RULES = ("pull_request", "required_status_checks", "deletion", "non_fast_forward")
CODEOWNERS_FILE = ".github/CODEOWNERS"
MAIN_RULESET = ".github/rulesets/main.json"
CODE_OWNER_RULESET = ".github/rulesets/gate-code-owners.json"
# Files a pull request can edit to change how it is itself judged. Each must
# have a code owner. One representative file per directory is enough, because
# the check is that some CODEOWNERS pattern covers it.
GATE_PATHS = (
    ".github/workflows/security-gate.yml",
    ".github/rulesets/main.json",
    ".github/CODEOWNERS",
    ".github/dependabot.yml",
    "gate/engine.py",
    "gate/scanners.py",
    "security/policy.toml",
    "security/exceptions.toml",
    "security/tools.toml",
    "scripts/install_scanners.py",
    "requirements.txt",
    "requirements-dev.txt",
    "fixtures/insecure/expected.toml",
    "tests/conftest.py",
)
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


def codeowners_patterns(text: str) -> list[str]:
    """The path patterns of a CODEOWNERS file, in order. Lines with no owner are skipped."""
    patterns = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2:
            patterns.append(parts[0])
    return patterns


def owned(path: str, patterns: list[str]) -> bool:
    """Whether a CODEOWNERS pattern covers `path`.

    A subset of the gitignore-style syntax, enough for this repository:
    `/dir/` (a directory and everything under it), `/file`, `/name*`, and
    unanchored `name` or `*.ext`, which match at any depth.
    """
    for pattern in patterns:
        anchored = pattern.startswith("/")
        body = pattern.lstrip("/")
        if body.endswith("/"):
            prefix = body.rstrip("/")
            hit = path == prefix or path.startswith(prefix + "/") or (not anchored and f"/{prefix}/" in f"/{path}")
        elif anchored or "/" in body:
            hit = fnmatch.fnmatchcase(path, body) and "/" not in path[len(body.split("*")[0]):]
            hit = hit or path.startswith(body + "/")
        else:
            hit = fnmatch.fnmatchcase(PurePosixPath(path).name, body)
        if hit:
            return True
    return False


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


def _finding(rule_id: str, title: str, path: str) -> Finding:
    return Finding(stage="policy", rule_id=rule_id, title=title, path=path, line=1)


def _common(path: str, ruleset: object) -> list[Finding] | None:
    """Schema, enforcement and target checks shared by both rulesets. None means the schema failed."""
    errors = schema_errors(ruleset)
    if errors:
        return None
    assert isinstance(ruleset, dict)  # the schema requires an object
    findings = []
    if ruleset["enforcement"] != "active":
        findings.append(_finding("ruleset-not-enforced", f"enforcement is '{ruleset['enforcement']}', not 'active'", path))
    if ruleset.get("target", "branch") != "branch":
        findings.append(_finding("ruleset-not-enforced", "target is not 'branch'", path))
    include = ((ruleset.get("conditions") or {}).get("ref_name") or {}).get("include") or []
    if "~DEFAULT_BRANCH" not in include:
        findings.append(_finding("ruleset-not-enforced", "conditions do not include ~DEFAULT_BRANCH", path))
    return findings


def _schema_findings(path: str, ruleset: object) -> list[Finding]:
    return [_finding("ruleset-invalid", f"does not match GitHub's ruleset schema: {m}", path) for m in schema_errors(ruleset)]


def check_ruleset(path: str, ruleset: object, check_names: dict[str, str]) -> list[Finding]:
    """main.json: required checks, pull request, no force push or deletion, nobody can bypass."""
    findings = _common(path, ruleset)
    if findings is None:
        return _schema_findings(path, ruleset)
    assert isinstance(ruleset, dict)
    if ruleset.get("bypass_actors"):
        findings.append(_finding("ruleset-bypass-actor", "bypass_actors is not empty: someone can skip the gate's checks", path))
    present = {rule.get("type") for rule in ruleset.get("rules") or []}
    for rule_type in REQUIRED_RULES:
        if rule_type not in present:
            findings.append(_finding("ruleset-missing-rule", f"no '{rule_type}' rule", path))
    required = required_contexts(ruleset)
    for context in required:
        if context not in check_names:
            findings.append(_finding("ruleset-unknown-check", f"requires the check '{context}', which no workflow job produces", path))
    for name, workflow in sorted(check_names.items()):
        if name not in required:
            findings.append(_finding("ruleset-job-not-required", f"job '{name}' in {workflow} is not a required check", path))
    return findings


def check_code_owner_ruleset(path: str, ruleset: object) -> list[Finding]:
    """gate-code-owners.json: code-owner review, bypassable only through a recorded pull request merge."""
    findings = _common(path, ruleset)
    if findings is None:
        return _schema_findings(path, ruleset)
    assert isinstance(ruleset, dict)
    rules = ruleset.get("rules") or []
    others = sorted({rule.get("type") for rule in rules} - {"pull_request"})
    if others:
        findings.append(
            _finding(
                "ruleset-rule-in-bypassable-ruleset",
                f"holds {', '.join(others)}, which the bypass actor could then skip; put it in {MAIN_RULESET}",
                path,
            )
        )
    pull_request = next((rule for rule in rules if rule.get("type") == "pull_request"), None)
    if pull_request is None or not (pull_request.get("parameters") or {}).get("require_code_owner_review"):
        findings.append(
            _finding(
                "ruleset-no-code-owner-review",
                "require_code_owner_review is not true: a pull request can change the gate that judges it, with no review",
                path,
            )
        )
    for actor in ruleset.get("bypass_actors") or []:
        if actor.get("bypass_mode") != "pull_request":
            findings.append(
                _finding(
                    "ruleset-bypass-not-pull-request",
                    f"bypass actor {actor.get('actor_type')} {actor.get('actor_id')} has bypass_mode "
                    f"'{actor.get('bypass_mode', 'always')}': it could push without a pull request",
                    path,
                )
            )
    return findings


def check_codeowners_file(codeowners: str | None) -> list[Finding]:
    if codeowners is None:
        return [_finding("codeowners-missing", f"no {CODEOWNERS_FILE}: nobody owns the gate's own files", CODEOWNERS_FILE)]
    patterns = codeowners_patterns(codeowners)
    return [
        _finding("codeowners-gap", f"{gate_path} has no code owner, so a change to it needs no review", CODEOWNERS_FILE)
        for gate_path in GATE_PATHS
        if not owned(gate_path, patterns)
    ]


def _load(path: Path, relative: str) -> tuple[object, list[Finding]]:
    try:
        return json.loads(path.read_text(encoding="utf-8")), []
    except ValueError:
        return None, [_finding("ruleset-invalid", "not valid JSON", relative)]


def find_ruleset_problems(target: Path) -> tuple[list[str], list[Finding]]:
    """Return (ruleset files read, findings) for the rulesets under .github/rulesets."""
    folder = target / RULESET_DIR
    files = sorted(folder.glob("*.json")) if folder.is_dir() else []
    if not files:
        return [], []
    relatives = [path.relative_to(target).as_posix() for path in files]
    try:
        check_names = workflow_check_names(target)
    except RulesetError as error:
        return relatives, [_finding("ruleset-unverifiable", str(error), relatives[0])]
    findings: list[Finding] = []
    for path, relative in zip(files, relatives):
        if relative not in (MAIN_RULESET, CODE_OWNER_RULESET):
            findings.append(
                _finding("ruleset-unknown-file", f"only {MAIN_RULESET} and {CODE_OWNER_RULESET} are checked", relative)
            )
            continue
        ruleset, problems = _load(path, relative)
        if problems:
            findings += problems
        elif relative == MAIN_RULESET:
            findings += check_ruleset(relative, ruleset, check_names)
        else:
            findings += check_code_owner_ruleset(relative, ruleset)
    if MAIN_RULESET not in relatives:
        findings.append(_finding("ruleset-missing-file", f"no {MAIN_RULESET}: the checks are not required", RULESET_DIR))
    if CODE_OWNER_RULESET not in relatives:
        findings.append(
            _finding("ruleset-no-code-owner-review", f"no {CODE_OWNER_RULESET}: changes to the gate need no review", RULESET_DIR)
        )
    owners_file = target / CODEOWNERS_FILE
    findings += check_codeowners_file(owners_file.read_text(encoding="utf-8") if owners_file.is_file() else None)
    return relatives, findings
