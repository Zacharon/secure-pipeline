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
* every required check is the name of a job in a workflow that runs on
  pull_request, and every such job is a required check. A job from a workflow
  that does not run on pull requests must not be required: it would never
  report, and every pull request would wait for it

gate-code-owners.json, which the owner can bypass only by merging a pull
request (a recorded bypass):

* valid against the same schema, active, targets the default branch
* one pull_request rule with require_code_owner_review, and no other rule,
  so its bypass cannot reach the status checks
* every bypass actor has bypass_mode "pull_request"
* .github/CODEOWNERS gives an owner to every tracked file the gate reads
  (GATE_PATH_PATTERNS), evaluated as GitHub does: last match wins, an
  ownerless line clears ownership, an invalid line is skipped. A pull request
  is judged by the gate code on its own branch, so these files need review.

Both: conditions.ref_name.include covers the default branch and exclude is
empty, since an exclude can quietly take the default branch out.
"""

from __future__ import annotations

import itertools
import json
import os
import re
from pathlib import Path

import jsonschema
import yaml

from gate.model import Finding
from gate.tools import REPO_ROOT, find_git, run

RULESET_DIR = ".github/rulesets"
WORKFLOW_DIR = ".github/workflows"
SCHEMA_FILE = REPO_ROOT / "security" / "schemas" / "github-ruleset-create.schema.json"
REQUIRED_RULES = ("pull_request", "required_status_checks", "deletion", "non_fast_forward")
CODEOWNERS_FILE = ".github/CODEOWNERS"
MAIN_RULESET = ".github/rulesets/main.json"
CODE_OWNER_RULESET = ".github/rulesets/gate-code-owners.json"
# Files a pull request can edit to change how it is itself judged: everything
# a required check reads. CODEOWNERS syntax. Every tracked file matching one of
# these must have a code owner under CODEOWNERS' own last-match-wins rules.
GATE_PATH_PATTERNS = (
    "/.github/",
    "/gate/",
    "/security/",
    "/scripts/",
    "/requirements*",
    "/fixtures/insecure/",
    "/tests/",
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


def workflow_files(target: Path) -> list[Path]:
    """The workflow files GitHub would run: regular .yml or .yaml files directly under .github/workflows.

    The one definition the workflow scanner, the check-name map and the
    missing-ruleset rule all use, so they cannot disagree about what a
    workflow is.
    """
    folder = target / WORKFLOW_DIR
    if not folder.is_dir():
        return []
    return sorted(path for path in folder.iterdir() if path.is_file() and path.suffix in (".yml", ".yaml"))


def runs_on_pull_request(workflow: dict) -> bool:
    """Whether the workflow's jobs report on pull requests (PyYAML reads `on` as True).

    pull_request_target counts: the gate refuses that trigger elsewhere, but its
    jobs do appear on pull requests, so they are not "never reported".
    """
    triggers = workflow.get(True, workflow.get("on"))
    names = {triggers} if isinstance(triggers, str) else set(triggers) if isinstance(triggers, (dict, list)) else set()
    return bool(names & {"pull_request", "pull_request_target"})


def workflow_check_names(target: Path, on_pull_request: bool | None = None) -> dict[str, str]:
    """Map every check name produced under .github/workflows to the file that defines it.

    `on_pull_request` True or False keeps only the names from workflows that do,
    or do not, run on pull requests. Duplicate names are refused across all
    files either way.
    """
    names: dict[str, str] = {}
    from_pull_request: set[str] = set()
    for path in workflow_files(target):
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
                    if name in names:
                        raise RulesetError(f"check name '{name}' is produced twice ({names[name]}), so one job can stand in for another")
                    names[name] = relative
                    if runs_on_pull_request(data):
                        from_pull_request.add(name)
            except RulesetError as error:
                raise RulesetError(f"{relative}: {error}") from None
    if on_pull_request is None:
        return names
    return {name: file for name, file in names.items() if (name in from_pull_request) is on_pull_request}


# The CODEOWNERS patterns this check understands. A line outside this subset is
# a finding (codeowners-unsupported-pattern), with or without owners, and gives
# no ownership. Inside it, matching follows git exactly (tests compare it with
# `git check-ignore`): literal segments of letters, digits, `.`, `_` and `-`,
# `*` inside a segment, `**` only as a whole segment, and an optional leading
# or trailing slash.
SEGMENT = re.compile(r"\*\*|[A-Za-z0-9._*-]+")


def unsupported_reason(pattern: str) -> str | None:
    body = pattern[1:] if pattern.startswith("/") else pattern
    body = body[:-1] if body.endswith("/") else body
    if not body:
        return "an empty pattern"
    for segment in body.split("/"):
        if not SEGMENT.fullmatch(segment) or (segment != "**" and "**" in segment):
            return f"segment '{segment}' is outside the supported subset (letters, digits, . _ -, * within a segment, ** as a whole segment)"
    return None


class CodeownersRule:
    """One supported CODEOWNERS line, matched as git matches a .gitignore line."""

    def __init__(self, pattern: str, owners: tuple[str, ...]):
        self.owners = owners
        self.directory_only = pattern.endswith("/")
        body = pattern.strip("/")
        anchored = pattern.startswith("/") or "/" in body
        segments = body.split("/")
        parts = []
        for index, segment in enumerate(segments):
            last = index == len(segments) - 1
            if segment == "**":
                parts.append(".*" if last else "(?:[^/]+/)*")
            else:
                parts.append("[^/]*".join(re.escape(piece) for piece in segment.split("*")) + ("" if last else "/"))
        regex = "".join(parts)
        self.regex = re.compile(("" if anchored else "(?:[^/]+/)*") + regex)
        # git lets a match on a parent directory cover everything below it. For a
        # wildcard in the last segment of a file pattern, GitHub documents that it
        # does not (`docs/*` does not own `docs/a/b.md`), so such a match is only
        # "possible", never "certain".
        self.wild_file_pattern = not self.directory_only and "*" in segments[-1] and segments[-1] != "**"

    def match(self, path: str) -> str | None:
        """'certain', 'possible' or None for a file path."""
        parts = path.split("/")
        if not self.directory_only and self.regex.fullmatch(path):
            return "certain"
        for depth in range(len(parts) - 1, 0, -1):  # ancestor directories, nearest first
            if self.regex.fullmatch("/".join(parts[:depth])):
                return "possible" if self.wild_file_pattern else "certain"
        return None


# `@user` (GitHub logins: letters, digits, single hyphens, 39 characters),
# `@org/team`, or an email address.
OWNER = re.compile(
    r"@[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}(?:/[A-Za-z0-9][A-Za-z0-9._-]*)?"
    r"|[^@\s]+@[^@\s]+\.[^@\s]+"
)


def parse_codeowners(text: str) -> tuple[list[CodeownersRule], list[tuple[int, str, str]]]:
    """Return (supported rules in file order, problems as (line, rule id, reason))."""
    rules, problems = [], []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split(" #", 1)[0].strip()
        pattern, *owners = line.split()
        reason = unsupported_reason(pattern)
        if reason:
            problems.append((number, "codeowners-unsupported-pattern", f"pattern '{pattern}': {reason}"))
            continue
        bad = [owner for owner in owners if not OWNER.fullmatch(owner)]
        if bad:
            problems.append((number, "codeowners-invalid-line", f"owner {', '.join(bad)} is not @user, @org/team or an email address"))
            continue
        rules.append(CodeownersRule(pattern, tuple(owners)))
    return rules, problems


def effective_owners(path: str, rules: list[CodeownersRule]) -> tuple[str, ...]:
    """Owners of `path`, failing closed: the last rule that might match decides, and
    it only grants ownership if it certainly matches and lists owners."""
    for rule in reversed(rules):
        kind = rule.match(path)
        if kind is not None:
            return rule.owners if kind == "certain" else ()
    return ()


GATE_PATH_RULES = tuple(CodeownersRule(pattern, ("gate",)) for pattern in GATE_PATH_PATTERNS)


def is_gate_file(path: str) -> bool:
    return any(rule.match(path) for rule in GATE_PATH_RULES)


def repository_files(target: Path) -> list[str]:
    """Tracked files when `target` is in a git checkout, otherwise every file on disk (skipping .git)."""
    git = find_git()
    if git:
        result = run([git, "-C", str(target), "ls-files", "-z"], cwd=target, timeout=60)
        if result.returncode == 0:
            return sorted(path for path in result.stdout.split("\0") if path)
    files = []
    for root, dirs, names in os.walk(target):
        dirs[:] = [name for name in dirs if name != ".git"]
        files += [(Path(root) / name).relative_to(target).as_posix() for name in names]
    return sorted(files)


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
    ref_name = (ruleset.get("conditions") or {}).get("ref_name") or {}
    include = ref_name.get("include") or []
    if not {"~DEFAULT_BRANCH", "~ALL"} & set(include):
        findings.append(_finding("ruleset-not-enforced", "conditions.ref_name.include does not cover the default branch", path))
    if ref_name.get("exclude"):
        findings.append(
            _finding(
                "ruleset-branch-excluded",
                f"conditions.ref_name.exclude is not empty ({', '.join(map(str, ref_name['exclude']))}): it can take the default branch out",
                path,
            )
        )
    return findings


def _schema_findings(path: str, ruleset: object) -> list[Finding]:
    return [_finding("ruleset-invalid", f"does not match GitHub's ruleset schema: {m}", path) for m in schema_errors(ruleset)]


def check_ruleset(
    path: str, ruleset: object, check_names: dict[str, str], never_on_pull_request: dict[str, str] | None = None
) -> list[Finding]:
    """main.json: required checks, pull request, no force push or deletion, nobody can bypass.

    `check_names` are the checks a pull request reports; `never_on_pull_request`
    are job names from the other workflows.
    """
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
        if context in (never_on_pull_request or {}):
            findings.append(
                _finding(
                    "ruleset-check-not-on-pull-request",
                    f"requires the check '{context}', which {never_on_pull_request[context]} never reports on a pull request: "
                    "every pull request would wait for it",
                    path,
                )
            )
        elif context not in check_names:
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


def check_codeowners_file(codeowners: str | None, files: list[str]) -> list[Finding]:
    """Every gate file in `files` must have an owner, evaluated the way GitHub does."""
    if codeowners is None:
        return [_finding("codeowners-missing", f"no {CODEOWNERS_FILE}: nobody owns the gate's own files", CODEOWNERS_FILE)]
    rules, problems = parse_codeowners(codeowners)
    findings = [
        Finding(stage="policy", rule_id=rule_id, title=f"{why}; this line grants no ownership", path=CODEOWNERS_FILE, line=number)
        for number, rule_id, why in problems
    ]
    findings += [
        _finding("codeowners-gap", f"{path} has no code owner, so a change to it needs no review", CODEOWNERS_FILE)
        for path in files
        if is_gate_file(path) and not effective_owners(path, rules)
    ]
    return findings


def _load(path: Path, relative: str) -> tuple[object, list[Finding]]:
    try:
        return json.loads(path.read_text(encoding="utf-8")), []
    except ValueError:
        return None, [_finding("ruleset-invalid", "not valid JSON", relative)]


def find_ruleset_problems(target: Path) -> tuple[list[str], list[Finding]]:
    """Return (ruleset files read, findings) for the rulesets under .github/rulesets."""
    folder = target / RULESET_DIR
    files = sorted(folder.glob("*.json")) if folder.is_dir() else []
    relatives = [path.relative_to(target).as_posix() for path in files]
    # A tree with CI workflows must carry its rulesets: deleting the folder must
    # not silence the missing-file and CODEOWNERS findings below (sprint review,
    # 2026-11-21). A tree with no workflows has no checks to require.
    if not files and not workflow_files(target):
        return [], []
    check_names: dict[str, str] = {}
    other_names: dict[str, str] = {}
    if files:
        try:
            check_names = workflow_check_names(target, on_pull_request=True)
            other_names = workflow_check_names(target, on_pull_request=False)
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
            findings += check_ruleset(relative, ruleset, check_names, other_names)
        else:
            findings += check_code_owner_ruleset(relative, ruleset)
    if MAIN_RULESET not in relatives:
        findings.append(_finding("ruleset-missing-file", f"no {MAIN_RULESET}: the checks are not required", RULESET_DIR))
    if CODE_OWNER_RULESET not in relatives:
        findings.append(
            _finding("ruleset-no-code-owner-review", f"no {CODE_OWNER_RULESET}: changes to the gate need no review", RULESET_DIR)
        )
    owners_file = target / CODEOWNERS_FILE
    codeowners = owners_file.read_text(encoding="utf-8") if owners_file.is_file() else None
    findings += check_codeowners_file(codeowners, repository_files(target) if codeowners is not None else [])
    return relatives, findings
