"""Run each scanner and turn its output into Finding objects.

Every `scan_*` function has a pure `parse_*` twin so the parsing is testable
without the scanner installed. A scan that had nothing to look at raises
ScanError: an empty scan is not a pass.
"""

from __future__ import annotations

import importlib.metadata
import json
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from gate.model import Finding
from gate.policy import Policy, normalize_path
from gate.tools import ToolError, require_tool, run, tail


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


def _mark_excluded(paths: list[str], policy: Policy) -> list[str]:
    return [f"{p} (findings excluded by policy)" if policy.excluded_by(p) else p for p in paths]


# --- secrets: gitleaks -------------------------------------------------------


def parse_gitleaks(data: object, source: str) -> list[Finding]:
    findings = []
    for item in data or []:
        commit = item.get("Commit") or ""
        where = f"git history, commit {commit[:8]}" if commit else source
        findings.append(
            Finding(
                stage="secrets",
                rule_id=item["RuleID"],
                title=f"{item.get('Description', 'secret detected').rstrip('.')} ({where})",
                path=normalize_path(item.get("File", "")),
                line=int(item.get("StartLine") or 0),
            )
        )
    return findings


def scan_secrets(target: Path, policy: Policy) -> ScanOutput:
    binary, version = require_tool("gitleaks")
    modes = [("dir", "working tree")]
    if (target / ".git").exists():
        modes.append(("git", "git history"))
    findings: list[Finding] = []
    seen: set[tuple[str, str, int]] = set()
    with tempfile.TemporaryDirectory() as scratch:
        # gitleaks has no switch to turn off a .gitleaksignore in the scanned tree.
        # The policy stage fails the build when that file exists (see gate/exceptions.py).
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
            )  # fmt: skip
            if result.returncode != 0:
                raise ScanError(f"gitleaks {mode} failed: {tail(result.stderr)}")
            for finding in parse_gitleaks(_load_json(report, "gitleaks"), label):
                key = (finding.rule_id, finding.path, finding.line)
                if key not in seen:
                    seen.add(key)
                    findings.append(finding)
    return ScanOutput(tool=f"gitleaks {version}", inputs=[label for _, label in modes], findings=findings)


# --- sast: Bandit ------------------------------------------------------------


def parse_bandit(data: dict) -> list[Finding]:
    return [
        Finding(
            stage="sast",
            rule_id=item["test_id"],
            title=item.get("issue_text", "").strip(),
            severity=item.get("issue_severity", "UNKNOWN").upper(),
            confidence=item.get("issue_confidence", "").upper(),
            path=normalize_path(item.get("filename", "")),
            line=int(item.get("line_number") or 0),
        )
        for item in data.get("results", [])
    ]


def scan_sast(target: Path, policy: Policy) -> ScanOutput:
    try:
        version = importlib.metadata.version("bandit")
    except importlib.metadata.PackageNotFoundError:
        raise ScanError("bandit is not installed here. Run: pip install -r requirements-dev.txt") from None
    command = [sys.executable, "-m", "bandit", "-r", ".", "-f", "json", "-q", "--exit-zero"]
    command.append("--ignore-nosec")  # inline `# nosec` comments do not count
    skipped = policy.stages["sast"].skip_rules
    if skipped:
        command += ["--skip", ",".join(skipped)]
    if policy.local_only_dirs:
        command += ["-x", ",".join(f"./{name}" for name in policy.local_only_dirs)]
    result = run(command, cwd=target)
    try:
        data = json.loads(result.stdout)
    except ValueError:
        raise ScanError(f"bandit did not return JSON: {tail(result.stderr or result.stdout)}") from None
    if data.get("errors"):
        broken = ", ".join(normalize_path(e.get("filename", "?")) for e in data["errors"])
        raise ScanError(f"bandit could not parse: {broken}")
    files = [normalize_path(name) for name in data.get("metrics", {}) if name != "_totals"]
    files = [name for name in files if not policy.is_local_only(name)]
    if not files:
        raise ScanError("no Python files found: nothing to scan")
    inputs = [f"{len(files)} Python files"]
    if skipped:
        inputs.append(f"rule(s) {', '.join(skipped)} skipped by policy")
    return ScanOutput(tool=f"bandit {version}", inputs=inputs, findings=parse_bandit(data))


# --- sca, iac, image: Trivy --------------------------------------------------


def parse_trivy_vulnerabilities(data: dict, stage: str) -> tuple[list[str], list[Finding]]:
    targets, findings = [], []
    for result in data.get("Results") or []:
        if result.get("Class") not in ("lang-pkgs", "os-pkgs"):
            continue
        target = normalize_path(result.get("Target", ""))
        targets.append(target)
        for item in result.get("Vulnerabilities") or []:
            findings.append(
                Finding(
                    stage=stage,
                    rule_id=item["VulnerabilityID"],
                    title=(item.get("Title") or item.get("Description") or "").strip()[:160],
                    severity=item.get("Severity", "UNKNOWN").upper(),
                    path=target,
                    package=item.get("PkgName", ""),
                    installed_version=item.get("InstalledVersion", ""),
                    fixed_version=item.get("FixedVersion", "") or "",
                )
            )
    return targets, findings


def parse_trivy_misconfigurations(data: dict) -> tuple[list[str], list[Finding]]:
    targets, findings = [], []
    for result in data.get("Results") or []:
        if result.get("Class") != "config":
            continue
        target = normalize_path(result.get("Target", ""))
        targets.append(target)
        for item in result.get("Misconfigurations") or []:
            if item.get("Status") != "FAIL":
                continue
            findings.append(
                Finding(
                    stage="iac",
                    rule_id=item["ID"],
                    title=(item.get("Title") or item.get("Message") or "").strip(),
                    severity=item.get("Severity", "UNKNOWN").upper(),
                    path=target,
                    line=int((item.get("CauseMetadata") or {}).get("StartLine") or 0),
                )
            )
    return targets, findings


def _trivy(arguments: list[str], cwd: Path) -> tuple[dict, str]:
    binary, version = require_tool("trivy")
    with tempfile.TemporaryDirectory() as scratch:
        report = Path(scratch) / "trivy.json"
        command = [
            binary, *arguments,
            "--format", "json",
            "--output", str(report),
            "--quiet",
            "--skip-version-check",
            "--disable-telemetry",
            "--ignorefile", "",  # a .trivyignore in the tree does not count
            "--timeout", "20m",
        ]  # fmt: skip
        result = run(command, cwd=cwd)
        if result.returncode != 0:
            raise ScanError(f"trivy {arguments[0]} failed: {tail(result.stderr)}")
        data = _load_json(report, "trivy")
    if not isinstance(data, dict):
        raise ScanError("trivy report has an unexpected shape")
    return data, version


def _skip_dirs(policy: Policy) -> list[str]:
    arguments: list[str] = []
    for name in policy.local_only_dirs:
        arguments += ["--skip-dirs", name]
    return arguments


# Trivy's pip analyzer only reads a file named exactly requirements.txt. This
# pattern adds requirements-dev.txt and any other requirements*.txt.
PIP_MANIFESTS = r"pip:requirements.*\.txt$"


def scan_sca(target: Path, policy: Policy) -> ScanOutput:
    arguments = ["fs", "--scanners", "vuln", "--file-patterns", PIP_MANIFESTS, *_skip_dirs(policy), "."]
    data, version = _trivy(arguments, cwd=target)
    targets, findings = parse_trivy_vulnerabilities(data, "sca")
    if not targets:
        raise ScanError("no dependency manifest found: nothing to scan")
    return ScanOutput(tool=f"trivy {version}", inputs=_mark_excluded(targets, policy), findings=findings)


def scan_iac(target: Path, policy: Policy) -> ScanOutput:
    # --skip-check-update keeps the checks that ship inside the pinned binary,
    # so the same Trivy version always applies the same rules.
    data, version = _trivy(["config", "--skip-check-update", *_skip_dirs(policy), "."], cwd=target)
    targets, findings = parse_trivy_misconfigurations(data)
    if not targets:
        raise ScanError("no Dockerfile or other IaC file found: nothing to scan")
    return ScanOutput(tool=f"trivy {version}", inputs=_mark_excluded(targets, policy), findings=findings)


def write_sbom(image: str, output: Path) -> str:
    """Write a CycloneDX SBOM for a container image. Returns the Trivy version used."""
    binary, version = require_tool("trivy")
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        binary, "image",
        "--format", "cyclonedx",
        "--output", str(output),
        "--quiet",
        "--skip-version-check",
        "--disable-telemetry",
        "--timeout", "20m",
        image,
    ]  # fmt: skip
    result = run(command, cwd=output.parent)
    if result.returncode != 0 or not output.is_file():
        raise ScanError(f"trivy could not write an SBOM for {image}: {tail(result.stderr)}")
    return version


def scan_image(target: Path, policy: Policy, image: str) -> ScanOutput:
    data, version = _trivy(["image", "--scanners", "vuln", image], cwd=target)
    targets, findings = parse_trivy_vulnerabilities(data, "image")
    if not targets:
        raise ScanError(f"trivy found no packages in {image}: nothing to scan")
    return ScanOutput(tool=f"trivy {version}", inputs=targets, findings=findings)


# --- workflow: actionlint plus pinning checks --------------------------------

USES = re.compile(r"""^\s*(?:-\s*)?uses\s*:\s*['"]?([^'"\s]+)""")
COMMIT_SHA = re.compile(r"@[0-9a-f]{40}$")
IMAGE_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
PR_TARGET = re.compile(r"""(^|[\s\[,'"])pull_request_target\s*($|[:,\]'"])""")
COMMENT = re.compile(r"(^|\s)#.*$")


def check_workflow_text(path: str, text: str) -> list[Finding]:
    """Line-based supply-chain checks actionlint does not make.

    This is not a YAML parser. It reads `uses:` lines, the trigger name
    `pull_request_target` and a top-level `permissions:` key.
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


def parse_actionlint(data: object) -> list[Finding]:
    return [
        Finding(
            stage="workflow",
            rule_id=f"actionlint-{item.get('kind', 'error')}",
            title=item.get("message", "").split(" see https://")[0].strip(),
            path=normalize_path(item.get("filepath", "")),
            line=int(item.get("line") or 0),
        )
        for item in data or []
    ]


def scan_workflow(target: Path, policy: Policy) -> ScanOutput:
    folder = target / ".github" / "workflows"
    files = sorted(p for p in folder.glob("*") if p.suffix in (".yml", ".yaml")) if folder.is_dir() else []
    if not files:
        raise ScanError("no workflow files under .github/workflows: nothing to lint")
    names = [p.relative_to(target).as_posix() for p in files]
    binary, version = require_tool("actionlint")
    # shellcheck and pyflakes are switched off so a runner that has them and a
    # laptop that does not report the same findings.
    result = run([binary, "-shellcheck=", "-pyflakes=", "-format", "{{json .}}", *names], cwd=target)
    if result.returncode not in (0, 1):
        raise ScanError(f"actionlint failed: {tail(result.stderr or result.stdout)}")
    try:
        findings = parse_actionlint(json.loads(result.stdout or "[]"))
    except ValueError:
        raise ScanError("actionlint did not return JSON") from None
    for path, name in zip(files, names):
        findings += check_workflow_text(name, path.read_text(encoding="utf-8"))
    return ScanOutput(tool=f"actionlint {version} + pin check", inputs=names, findings=findings)


__all__ = [
    "ScanError",
    "ScanOutput",
    "ToolError",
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
