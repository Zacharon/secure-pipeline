"""Run each scanner and turn its output into Finding objects.

Every `scan_*` function has a pure `parse_*` twin so the parsing is testable
without the scanner installed. Anything the gate cannot trust raises
ScanError, which makes the stage an ERROR, never a PASS:

* a scan that had nothing to look at
* an exit code the scanner does not document for a successful run
* a report that is not the documented shape: a missing or wrongly typed
  field, or a severity or confidence outside the scanner's documented values

Each scanner is also run with its in-tree configuration switched off, so a
config file committed anywhere in the tree cannot change what it checks; with
an allowlisted environment (gate/tools.py), so a variable cannot either; and
never from the scanned tree: Bandit runs as `python -I`, so a `bandit.py`
there is not imported, and binaries inside the tree are refused.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from gate.model import Finding
from gate.policy import SEVERITIES, Policy, normalize_path
from gate.tools import ToolError, require_tool, run, scanner_env, tail
from gate.workflow_guard import check_workflow_contract

BANDIT_LEVELS = ("LOW", "MEDIUM", "HIGH")
TRIVY_SCHEMA_VERSION = 2
TRIVY_MISCONFIG_STATUSES = ("PASS", "FAIL", "EXCEPTION")


class ScanError(Exception):
    """The stage could not produce a trustworthy result."""


@dataclass
class ScanOutput:
    tool: str
    inputs: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


def _load_json(path: Path, tool: str) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ScanError(f"{tool} did not write a readable JSON report") from None


def _malformed(tool: str, what: str) -> ScanError:
    return ScanError(f"{tool} report is not in the expected shape: {what}")


def _field(item: object, key: str, kind, tool: str, where: str, optional: bool = False):
    """Return item[key] if it has the expected type. A missing optional field returns None."""
    if not isinstance(item, dict):
        raise _malformed(tool, f"{where} is not an object")
    if key not in item or item[key] is None:
        if optional:
            return None
        raise _malformed(tool, f"{where} has no '{key}'")
    value = item[key]
    if kind is int and isinstance(value, bool) or not isinstance(value, kind):
        label = kind.__name__ if isinstance(kind, type) else " or ".join(k.__name__ for k in kind)
        raise _malformed(tool, f"{where} '{key}' is not a {label}")
    return value


def _level(value: str, allowed: tuple[str, ...], tool: str, where: str) -> str:
    level = value.upper()
    if level not in allowed:
        raise _malformed(tool, f"{where} has the value '{value}', expected one of {', '.join(allowed)}")
    return level


def _mark_excluded(paths: list[str], policy: Policy) -> list[str]:
    return [f"{p} (findings excluded by policy)" if policy.excluded_by(p) else p for p in paths]


# --- secrets: gitleaks -------------------------------------------------------


def parse_gitleaks(data: object, source: str) -> list[Finding]:
    """gitleaks writes a JSON array, `[]` when it finds nothing. Anything else is malformed."""
    if not isinstance(data, list):
        raise _malformed("gitleaks", "the report is not a JSON array")
    findings = []
    for index, item in enumerate(data):
        where = f"finding {index}"
        rule = _field(item, "RuleID", str, "gitleaks", where)
        path = _field(item, "File", str, "gitleaks", where)
        line = _field(item, "StartLine", int, "gitleaks", where)
        if not rule.strip() or not path.strip():
            raise _malformed("gitleaks", f"{where} has an empty RuleID or File")
        commit = _field(item, "Commit", str, "gitleaks", where, optional=True) or ""
        label = f"git history, commit {commit[:8]}" if commit else source
        description = _field(item, "Description", str, "gitleaks", where, optional=True) or "secret detected"
        findings.append(
            Finding(
                stage="secrets",
                rule_id=rule,
                title=f"{description.rstrip('.')} ({label})",
                path=normalize_path(path),
                line=line,
            )
        )
    return findings


def scan_secrets(target: Path, policy: Policy) -> ScanOutput:
    binary, version = require_tool("gitleaks", untrusted=target)
    modes = [("dir", "working tree")]
    if (target / ".git").exists():
        modes.append(("git", "git history"))
    findings: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()
    environment = scanner_env()  # drops GITLEAKS_CONFIG, GITLEAKS_CONFIG_TOML and GIT_* variables
    with tempfile.TemporaryDirectory() as scratch:
        # gitleaks has no switch to turn off a .gitleaks.toml or .gitleaksignore at
        # the root of the scanned tree. The policy stage fails the build when one
        # exists anywhere in the tree (see gate/exceptions.py).
        for mode, label in modes:
            report = Path(scratch) / f"gitleaks-{mode}.json"
            result = run(
                [
                    binary, mode, ".",
                    "--no-banner",
                    "--redact",  # the secret value never reaches a report or a log
                    "--ignore-gitleaks-allow",  # inline `gitleaks:allow` comments do not count
                    "--report-format", "json",
                    "--report-path", str(report),
                    "--exit-code", "0",  # findings are judged by the gate, not by the exit code
                ],
                cwd=target,
                env=environment,
            )  # fmt: skip
            # With --exit-code 0, gitleaks exits 0 whether or not it found anything.
            # Any other code means the scan itself failed.
            if result.returncode != 0:
                raise ScanError(f"gitleaks {mode} failed (exit {result.returncode}): {tail(result.stderr)}")
            for finding in parse_gitleaks(_load_json(report, "gitleaks"), label):
                key = (finding.rule_id, finding.path, finding.line)
                if key not in seen:
                    seen.add(key)
                    findings.append(finding)
    return ScanOutput(tool=f"gitleaks {version}", inputs=[label for _, label in modes], findings=findings)


# --- sast: Bandit ------------------------------------------------------------

BANDIT_TEST_ID = re.compile(r"B\d{3}")
BANDIT_METRIC_FIELDS = (
    "loc", "nosec",
    "SEVERITY.HIGH", "SEVERITY.MEDIUM", "SEVERITY.LOW",
    "CONFIDENCE.HIGH", "CONFIDENCE.MEDIUM", "CONFIDENCE.LOW",
)  # fmt: skip


def parse_bandit(data: object) -> tuple[list[str], list[Finding]]:
    """Return (files scanned, findings). Validates the report before trusting it."""
    if not isinstance(data, dict):
        raise _malformed("bandit", "the report is not a JSON object")
    results = _field(data, "results", list, "bandit", "the report")
    metrics = _field(data, "metrics", dict, "bandit", "the report")
    errors = _field(data, "errors", list, "bandit", "the report")
    if "_totals" not in metrics:
        raise _malformed("bandit", "metrics has no _totals entry")
    for name, entry in metrics.items():
        for key in BANDIT_METRIC_FIELDS:
            value = _field(entry, key, (int, float), "bandit", f"metrics for {name}")
            if isinstance(value, bool) or value < 0:
                raise _malformed("bandit", f"metrics for {name} '{key}' is not a count")
    if errors:
        broken = ", ".join(normalize_path(str(e.get("filename", "?"))) if isinstance(e, dict) else "?" for e in errors)
        raise ScanError(f"bandit could not parse: {broken}")
    findings = []
    for index, item in enumerate(results):
        where = f"result {index}"
        test_id = _field(item, "test_id", str, "bandit", where)
        if not BANDIT_TEST_ID.fullmatch(test_id):
            raise _malformed("bandit", f"{where} test_id '{test_id}' is not a Bandit test id")
        severity = _level(_field(item, "issue_severity", str, "bandit", where), BANDIT_LEVELS, "bandit", f"{where} issue_severity")
        confidence = _level(_field(item, "issue_confidence", str, "bandit", where), BANDIT_LEVELS, "bandit", f"{where} issue_confidence")
        findings.append(
            Finding(
                stage="sast",
                rule_id=test_id,
                title=(_field(item, "issue_text", str, "bandit", where, optional=True) or "").strip(),
                severity=severity,
                confidence=confidence,
                path=normalize_path(_field(item, "filename", str, "bandit", where)),
                line=_field(item, "line_number", int, "bandit", where),
            )
        )
    files = sorted(normalize_path(name) for name in metrics if name != "_totals")
    return files, findings


def bandit_exclusions(policy: Policy) -> str:
    """The -x value for Bandit: one `./NAME/*` glob per local-only directory.

    Bandit matches -x entries two ways: as a glob, and as a plain substring of
    the path. It only turns `./out` into `./out/*` when `out` exists, so a bare
    name for a missing directory is a substring that also matches
    `./outside.py`. A glob with a trailing `/*` never appears in a real path,
    so the substring test cannot fire, and the glob stops at the directory
    boundary whether or not the directory exists.
    """
    return ",".join(f"./{name}/*" for name in policy.local_only_dirs)


def scan_sast(target: Path, policy: Policy) -> ScanOutput:
    try:
        version = importlib.metadata.version("bandit")
    except importlib.metadata.PackageNotFoundError:
        raise ScanError("bandit is not installed here. Run: pip install -r requirements-dev.txt") from None
    skipped = policy.stages["sast"].skip_rules
    with tempfile.TemporaryDirectory() as scratch:
        # Without --ini, Bandit walks the whole tree for a `.bandit` file and
        # obeys it, so a `.bandit` in any subdirectory could switch tests off.
        # An explicit, empty ini file stops that search.
        trusted_ini = Path(scratch) / "trusted.bandit"
        trusted_ini.write_text("[bandit]\n", encoding="utf-8")
        # -I: isolated mode. The scanned tree is the working directory, and
        # without -I a `bandit.py` (or `json.py`) there would be imported instead
        # of the real one. -I also ignores PYTHON* variables and user site-packages.
        command = [sys.executable, "-I", "-m", "bandit", "-r", ".", "-f", "json", "-q", "--exit-zero"]
        command += ["--ini", str(trusted_ini)]
        command.append("--ignore-nosec")  # inline `# nosec` comments do not count
        if skipped:
            command += ["--skip", ",".join(skipped)]
        if policy.local_only_dirs:
            command += ["-x", bandit_exclusions(policy)]
        result = run(command, cwd=target)
    # With --exit-zero Bandit exits 0 whether or not it found anything.
    # Any other code is a failed run, even if it printed some JSON.
    if result.returncode != 0:
        raise ScanError(f"bandit failed (exit {result.returncode}): {tail(result.stderr or result.stdout)}")
    try:
        data = json.loads(result.stdout)
    except ValueError:
        raise ScanError(f"bandit did not return JSON: {tail(result.stderr or result.stdout)}") from None
    files, findings = parse_bandit(data)
    files = [name for name in files if not policy.is_local_only(name)]
    if not files:
        raise ScanError("no Python files found: nothing to scan")
    inputs = [f"{len(files)} Python files"]
    if skipped:
        inputs.append(f"rule(s) {', '.join(skipped)} skipped by policy")
    return ScanOutput(tool=f"bandit {version}", inputs=inputs, findings=findings)


# --- sca, iac, image: Trivy --------------------------------------------------


def _trivy_results(data: object) -> list[dict]:
    if not isinstance(data, dict):
        raise _malformed("trivy", "the report is not a JSON object")
    if data.get("SchemaVersion") != TRIVY_SCHEMA_VERSION:
        raise _malformed("trivy", f"SchemaVersion is {data.get('SchemaVersion')!r}, expected {TRIVY_SCHEMA_VERSION}")
    results = _field(data, "Results", list, "trivy", "the report", optional=True) or []
    for index, result in enumerate(results):
        for key in ("Target", "Class", "Type"):
            value = _field(result, key, str, "trivy", f"result {index}")
            if not value.strip():
                raise _malformed("trivy", f"result {index} has an empty {key}")
    return results


def parse_trivy_vulnerabilities(data: object, stage: str) -> tuple[list[str], list[Finding]]:
    targets, findings = [], []
    for index, result in enumerate(_trivy_results(data)):
        if result["Class"] not in ("lang-pkgs", "os-pkgs"):
            continue
        target = normalize_path(result["Target"])
        targets.append(target)
        items = _field(result, "Vulnerabilities", list, "trivy", f"result {index}", optional=True) or []
        for number, item in enumerate(items):
            where = f"result {index} vulnerability {number}"
            findings.append(
                Finding(
                    stage=stage,
                    rule_id=_field(item, "VulnerabilityID", str, "trivy", where),
                    title=(item.get("Title") or item.get("Description") or "").strip()[:160],
                    severity=_level(_field(item, "Severity", str, "trivy", where), SEVERITIES, "trivy", f"{where} Severity"),
                    path=target,
                    package=_field(item, "PkgName", str, "trivy", where),
                    installed_version=_field(item, "InstalledVersion", str, "trivy", where),
                    fixed_version=_field(item, "FixedVersion", str, "trivy", where, optional=True) or "",
                )
            )
    return targets, findings


def parse_trivy_misconfigurations(data: object) -> tuple[list[str], list[Finding]]:
    targets, findings = [], []
    for index, result in enumerate(_trivy_results(data)):
        if result["Class"] != "config":
            continue
        target = normalize_path(result["Target"])
        targets.append(target)
        items = _field(result, "Misconfigurations", list, "trivy", f"result {index}", optional=True) or []
        for number, item in enumerate(items):
            where = f"result {index} misconfiguration {number}"
            status = _level(_field(item, "Status", str, "trivy", where), TRIVY_MISCONFIG_STATUSES, "trivy", f"{where} Status")
            if status == "PASS":
                continue
            # EXCEPTION means a Rego exception switched the check off. The gate
            # loads none, so one appearing is treated as the failure it hides.
            cause = _field(item, "CauseMetadata", dict, "trivy", where, optional=True) or {}
            findings.append(
                Finding(
                    stage="iac",
                    rule_id=_field(item, "ID", str, "trivy", where),
                    title=(item.get("Title") or item.get("Message") or "").strip(),
                    severity=_level(_field(item, "Severity", str, "trivy", where), SEVERITIES, "trivy", f"{where} Severity"),
                    path=target,
                    line=int(cause.get("StartLine") or 0),
                )
            )
    return targets, findings


TRIVY_COMMON = [
    "--quiet",
    "--skip-version-check",
    "--disable-telemetry",
    "--config", "",  # an in-tree trivy.yaml does not count
    # Every severity is reported; the gate decides. Passed explicitly so that a
    # TRIVY_SEVERITY variable could not narrow it even if one got through.
    "--severity", "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL",
    "--timeout", "20m",
]  # fmt: skip
# Vulnerability scans only: unfixed vulnerabilities are reported (the policy fails them).
TRIVY_VULN = ["--ignore-unfixed=false"]
# Set GATE_TRIVY_SKIP_DB_UPDATE=1 to scan with the cached database, for example
# offline. It is the gate's own switch, so it shows in the report.
OFFLINE_VARIABLE = "GATE_TRIVY_SKIP_DB_UPDATE"


def _offline() -> bool:
    return os.environ.get(OFFLINE_VARIABLE, "") == "1"


def _vuln_flags() -> list[str]:
    return TRIVY_VULN + (["--skip-db-update"] if _offline() else [])


def _db_note() -> list[str]:
    return [f"vulnerability database not updated ({OFFLINE_VARIABLE}=1)"] if _offline() else []


def _trivy(arguments: list[str], cwd: Path, env: dict | None = None) -> tuple[dict, str]:
    binary, version = require_tool("trivy", untrusted=cwd)
    with tempfile.TemporaryDirectory() as scratch:
        report = Path(scratch) / "trivy.json"
        command = [
            binary, *arguments,
            "--format", "json",
            "--output", str(report),
            "--ignorefile", "",  # a .trivyignore in the tree does not count
            *TRIVY_COMMON,
        ]  # fmt: skip
        result = run(command, cwd=cwd, env=env)
        # No --exit-code is passed, so Trivy exits 0 on a completed scan
        # whatever it found. Any other code is a failed scan.
        if result.returncode != 0:
            raise ScanError(f"trivy {arguments[0]} failed (exit {result.returncode}): {tail(result.stderr)}")
        data = _load_json(report, "trivy")
    if not isinstance(data, dict):
        raise _malformed("trivy", "the report is not a JSON object")
    return data, version


def _skip_dirs(policy: Policy) -> list[str]:
    arguments: list[str] = []
    for name in policy.local_only_dirs:
        arguments += ["--skip-dirs", name]
    return arguments


# Trivy's pip analyzer only reads a file named exactly requirements.txt. This
# pattern adds requirements-dev.txt and any other requirements*.txt.
PIP_MANIFESTS = r"pip:requirements.*\.txt$"


def expected_files(target: Path, policy: Policy, matches) -> list[str]:
    """Files in the tree (outside local-only directories) that a stage must have scanned."""
    found = []
    for root, dirs, files in os.walk(target):
        here = Path(root)
        if here == target:
            dirs[:] = [name for name in dirs if name not in policy.local_only_dirs]
        dirs[:] = [name for name in dirs if name != ".git"]
        found += [(here / name).relative_to(target).as_posix() for name in files if matches(name)]
    return sorted(found)


def _require_scanned(expected: list[str], targets: list[str], what: str) -> None:
    """Trivy skips a file it cannot parse, logs it, and exits 0. The file must not just vanish."""
    missing = sorted(set(expected) - set(targets))
    if missing:
        raise ScanError(f"trivy did not scan {', '.join(missing)} (it may not parse as a {what})")


def is_pip_manifest(name: str) -> bool:
    return re.fullmatch(r"requirements.*\.txt", name) is not None


def is_dockerfile(name: str) -> bool:
    return name in ("Dockerfile", "Containerfile") or name.startswith("Dockerfile.") or name.endswith(".dockerfile")


def scan_sca(target: Path, policy: Policy) -> ScanOutput:
    arguments = ["fs", "--scanners", "vuln", *_vuln_flags(), "--file-patterns", PIP_MANIFESTS, *_skip_dirs(policy), "."]
    data, version = _trivy(arguments, cwd=target)
    targets, findings = parse_trivy_vulnerabilities(data, "sca")
    if not targets:
        raise ScanError("no dependency manifest found: nothing to scan")
    _require_scanned(expected_files(target, policy, is_pip_manifest), targets, "pip requirements file")
    return ScanOutput(tool=f"trivy {version}", inputs=_mark_excluded(targets, policy) + _db_note(), findings=findings)


# Variables that point Trivy at a cache. A cache can hold a checks bundle
# (policy/content), and with --skip-check-update Trivy loads that instead of
# the checks built into the binary. IaC scans get none of these.
CACHE_VARIABLES = ("TRIVY_CACHE_DIR", "XDG_CACHE_HOME")


def scan_iac(target: Path, policy: Policy) -> ScanOutput:
    # --skip-check-update plus a fresh, empty, gate-owned cache directory: Trivy
    # finds no cached checks bundle and uses the checks embedded in the pinned
    # binary, so the same Trivy version always applies the same rules, and no
    # cache on the machine can replace them.
    environment = {key: value for key, value in scanner_env().items() if key.upper() not in CACHE_VARIABLES}
    with tempfile.TemporaryDirectory(prefix="gate-iac-cache-") as cache:
        arguments = ["config", "--skip-check-update", "--cache-dir", cache, *_skip_dirs(policy), "."]
        data, version = _trivy(arguments, cwd=target, env=environment)
    targets, findings = parse_trivy_misconfigurations(data)
    if not targets:
        raise ScanError("no Dockerfile or other IaC file found: nothing to scan")
    _require_scanned(expected_files(target, policy, is_dockerfile), targets, "Dockerfile")
    return ScanOutput(tool=f"trivy {version}", inputs=_mark_excluded(targets, policy), findings=findings)


def write_sbom(image: str, output: Path) -> str:
    """Write a CycloneDX SBOM for a container image. Returns the Trivy version used."""
    binary, version = require_tool("trivy")
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [binary, "image", "--format", "cyclonedx", "--output", str(output), *TRIVY_COMMON, *_vuln_flags(), image]
    result = run(command, cwd=output.parent)
    if result.returncode != 0 or not output.is_file():
        raise ScanError(f"trivy could not write an SBOM for {image}: {tail(result.stderr)}")
    return version


def scan_image(target: Path, policy: Policy, image: str) -> ScanOutput:
    data, version = _trivy(["image", "--scanners", "vuln", *_vuln_flags(), image], cwd=target)
    targets, findings = parse_trivy_vulnerabilities(data, "image")
    if not targets:
        raise ScanError(f"trivy found no packages in {image}: nothing to scan")
    return ScanOutput(tool=f"trivy {version}", inputs=targets + _db_note(), findings=findings)


# --- workflow: actionlint plus pinning checks --------------------------------

USES = re.compile(r"""^\s*(?:-\s*)?uses\s*:\s*['"]?([^'"\s]+)""")
COMMIT_SHA = re.compile(r"@[0-9a-f]{40}$")
IMAGE_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
PR_TARGET = re.compile(r"""(^|[\s\[,'"])pull_request_target\s*($|[:,\]'"])""")
COMMENT = re.compile(r"(^|\s)#.*$")
CONTINUE_ON_ERROR = re.compile(r"^\s*(?:-\s*)?continue-on-error\s*:\s*(?!false\s*$)\S")
# A command whose failure is thrown away: `cmd || true`, `cmd || :`, `cmd || exit 0`.
ERROR_SWALLOWED = re.compile(r"\|\|\s*(?:true|:|exit\s+0)\s*;?\s*$")


def check_workflow_text(path: str, text: str) -> list[Finding]:
    """Line-based supply-chain checks actionlint does not make.

    This is not a YAML parser. It reads `uses:` lines, the trigger name
    `pull_request_target`, a top-level `permissions:` key, `continue-on-error`
    and commands ending in `|| true`. Job-level `if:` needs the YAML structure
    and is checked by check_workflow_jobs.
    """
    findings = []
    has_permissions = False

    def add(rule_id: str, title: str, line: int) -> None:
        findings.append(Finding(stage="workflow", rule_id=rule_id, title=title, path=path, line=line))

    for number, raw in enumerate(text.splitlines(), start=1):
        line = COMMENT.sub("", raw)
        if re.match(r"permissions\s*:", line):
            has_permissions = True
            if re.match(r"permissions\s*:\s*write-all\s*$", line):
                add("write-all-permissions", "top-level permissions grant write access to everything", number)
        if PR_TARGET.search(line):
            add("pull-request-target", "pull_request_target runs with secrets on code from a fork", number)
        if CONTINUE_ON_ERROR.match(line):
            add("continue-on-error", "continue-on-error lets a failing step or job report success", number)
        if ERROR_SWALLOWED.search(line):
            add("error-swallowed", "a command's failure is discarded (`|| true` or similar), so the step cannot fail", number)
        match = USES.match(line)
        if not match:
            continue
        reference = match.group(1)
        if reference.startswith("./"):
            continue
        if reference.startswith("docker://"):
            if not IMAGE_DIGEST.search(reference):
                add("unpinned-action", f"{reference} is not pinned to an image digest", number)
        elif not COMMIT_SHA.search(reference):
            add("unpinned-action", f"{reference} is not pinned to a full commit SHA", number)
    if not has_permissions:
        add("no-top-level-permissions", "no top-level permissions block: jobs get the repository default token scope", 1)
    return findings


def check_workflow_jobs(path: str, text: str) -> list[Finding]:
    """Job-level `if:`. A job skipped by its condition reports Success, and a
    skipped required check does not block a merge. Every job here is a
    required check (the policy stage enforces that), so none may have one.
    """
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return []  # actionlint reports the syntax error
    jobs = data.get("jobs") if isinstance(data, dict) else None
    if not isinstance(jobs, dict):
        return []
    lines = text.splitlines()
    findings = []
    for job_id, job in jobs.items():
        if isinstance(job, dict) and "if" in job:
            line = next((n for n, raw in enumerate(lines, start=1) if re.match(rf"^\s{{2}}{re.escape(str(job_id))}\s*:", raw)), 1)
            findings.append(
                Finding(
                    stage="workflow",
                    rule_id="job-level-if",
                    title=f"job '{job_id}' has a job-level if: when skipped it reports Success and does not block a merge",
                    path=path,
                    line=line,
                )
            )
    return findings


def parse_actionlint(data: object) -> list[Finding]:
    if not isinstance(data, list):
        raise _malformed("actionlint", "the output is not a JSON array")
    findings = []
    for index, item in enumerate(data):
        where = f"error {index}"
        findings.append(
            Finding(
                stage="workflow",
                rule_id=f"actionlint-{_field(item, 'kind', str, 'actionlint', where)}",
                title=_field(item, "message", str, "actionlint", where).split(" see https://")[0].strip(),
                path=normalize_path(_field(item, "filepath", str, "actionlint", where)),
                line=_field(item, "line", int, "actionlint", where),
            )
        )
    return findings


def actionlint_findings(returncode: int, stdout: str, stderr: str = "") -> list[Finding]:
    """Apply actionlint's documented exit codes: 0 no problems, 1 problems found, 2 and 3 failures."""
    if returncode not in (0, 1):
        raise ScanError(f"actionlint failed (exit {returncode}): {tail(stderr or stdout)}")
    try:
        findings = parse_actionlint(json.loads(stdout))
    except ValueError:
        raise ScanError(f"actionlint exited {returncode} without a JSON report") from None
    if returncode == 1 and not findings:
        raise ScanError("actionlint exited 1 (problems found) but reported none")
    if returncode == 0 and findings:
        raise ScanError("actionlint exited 0 (no problems) but reported some")
    return findings


def scan_workflow(target: Path, policy: Policy) -> ScanOutput:
    folder = target / ".github" / "workflows"
    files = sorted(p for p in folder.glob("*") if p.suffix in (".yml", ".yaml")) if folder.is_dir() else []
    if not files:
        raise ScanError("no workflow files under .github/workflows: nothing to lint")
    names = [p.relative_to(target).as_posix() for p in files]
    binary, version = require_tool("actionlint", untrusted=target)
    with tempfile.TemporaryDirectory() as scratch:
        # An empty config file passed explicitly, so a .github/actionlint.yaml
        # in the tree cannot tell actionlint to ignore errors.
        trusted = Path(scratch) / "actionlint.yaml"
        trusted.write_text("{}\n", encoding="utf-8")
        # shellcheck and pyflakes are switched off so a runner that has them and a
        # laptop that does not report the same findings.
        command = [binary, "-config-file", str(trusted), "-shellcheck=", "-pyflakes=", "-format", "{{json .}}", *names]
        result = run(command, cwd=target)
    findings = actionlint_findings(result.returncode, result.stdout, result.stderr)
    for path, name in zip(files, names):
        text = path.read_text(encoding="utf-8")
        findings += check_workflow_text(name, text) + check_workflow_jobs(name, text) + check_workflow_contract(name, text)
    return ScanOutput(tool=f"actionlint {version} + pin check", inputs=names, findings=findings)


__all__ = [
    "ScanError",
    "ScanOutput",
    "ToolError",
    "actionlint_findings",
    "bandit_exclusions",
    "check_workflow_jobs",
    "check_workflow_text",
    "parse_actionlint",
    "parse_bandit",
    "parse_gitleaks",
    "parse_trivy_misconfigurations",
    "parse_trivy_vulnerabilities",
    "scan_iac",
    "scan_image",
    "scan_sast",
    "scan_sca",
    "scan_secrets",
    "scan_workflow",
    "write_sbom",
]
