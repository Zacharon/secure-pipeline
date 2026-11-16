"""Accepted findings: one file, one format, every entry dated and explained.

Each scanner has its own way to silence a finding (`# nosec`, `.trivyignore`,
`gitleaks:allow`, `.gitleaksignore`). Those leave no reason and never expire,
so the gate turns them off where the tool allows it and reports their config
files as findings, wherever they are in the tree. The only supported route is
`security/exceptions.toml`.

This module also holds the other check on things that can hide findings:
no committed file may sit in a directory the scanners skip.
"""

from __future__ import annotations

import datetime as dt
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from gate import STAGES
from gate.model import Finding
from gate.policy import Policy, normalize_path
from gate.tools import ToolError, find_git, run

EXCEPTIONS_FILE = "security/exceptions.toml"

# Scanner config and ignore files, by file name. The policy names none as
# allowed, so one anywhere in the tree is a finding. The gate also runs each
# scanner with its in-tree config switched off where the scanner allows it
# (see gate/scanners.py); this check covers the cases where it does not.
SUPPRESSION_FILES = {
    ".trivyignore": "Trivy ignore list",
    ".trivyignore.yaml": "Trivy ignore list",
    "trivy.yaml": "Trivy config file, which can change severities and skipped paths",
    "trivy.yml": "Trivy config file, which can change severities and skipped paths",
    ".gitleaksignore": "gitleaks ignore list",
    ".gitleaks.toml": "gitleaks config file, which can allowlist paths and rules",
    ".bandit": "Bandit config file, which can skip tests and paths",
    ".semgrepignore": "Semgrep ignore list",
}
# actionlint reads its config from a .github directory.
ACTIONLINT_CONFIGS = ("actionlint.yaml", "actionlint.yml")

ALLOWED_KEYS = {"stage", "id", "path", "reason", "owner", "expires"}


@dataclass(frozen=True)
class ExceptionEntry:
    stage: str
    id: str
    reason: str
    owner: str
    expires: dt.date
    path: str = ""

    def label(self) -> str:
        scope = f" in {self.path}" if self.path else ""
        return f"{self.stage}/{self.id}{scope}"

    def matches(self, finding: Finding) -> bool:
        if finding.stage != self.stage or finding.rule_id != self.id:
            return False
        return not self.path or normalize_path(finding.path) == self.path


def _problem(rule_id: str, title: str, index: int = 0) -> Finding:
    return Finding(stage="policy", rule_id=rule_id, title=title, path=EXCEPTIONS_FILE, line=index)


def parse_exceptions(data: dict, policy: Policy, today: dt.date) -> tuple[list[ExceptionEntry], list[Finding]]:
    """Return (entries that may suppress findings, problems found in the file)."""
    valid: list[ExceptionEntry] = []
    problems: list[Finding] = []
    unknown_top = sorted(set(data) - {"exception"})
    if unknown_top:
        problems.append(_problem("exception-file-invalid", f"unknown top-level key(s): {', '.join(unknown_top)}"))
    entries = data.get("exception", [])
    if not isinstance(entries, list):
        problems.append(_problem("exception-file-invalid", "'exception' must be an array of tables ([[exception]])"))
        return valid, problems

    for number, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            problems.append(_problem("exception-file-invalid", f"entry {number} is not a table", number))
            continue
        name = f"entry {number} ({entry.get('stage', '?')}/{entry.get('id', '?')})"
        found: list[Finding] = []
        unknown = sorted(set(entry) - ALLOWED_KEYS)
        if unknown:
            found.append(_problem("exception-unknown-key", f"{name}: unknown key(s) {', '.join(unknown)}", number))
        for key in ("stage", "id", "owner"):
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                found.append(_problem("exception-missing-field", f"{name}: '{key}' is required", number))
        if isinstance(entry.get("stage"), str) and entry["stage"] not in STAGES:
            found.append(_problem("exception-unknown-stage", f"{name}: stage must be one of {', '.join(STAGES)}", number))
        if "path" in entry and (not isinstance(entry["path"], str) or not entry["path"].strip()):
            found.append(_problem("exception-missing-field", f"{name}: 'path' must be a file path when present", number))
        reason = entry.get("reason")
        if not isinstance(reason, str) or len(reason.strip()) < policy.min_reason_chars:
            found.append(
                _problem(
                    "exception-missing-reason",
                    f"{name}: a reason of {policy.min_reason_chars} characters or more is required",
                    number,
                )
            )
        expires = entry.get("expires")
        if not isinstance(expires, dt.date) or isinstance(expires, dt.datetime):
            found.append(_problem("exception-no-expiry", f"{name}: 'expires' must be a date such as 2026-12-31", number))
        elif expires < today:
            found.append(_problem("exception-expired", f"{name}: expired on {expires.isoformat()}", number))
        elif expires > today + dt.timedelta(days=policy.max_exception_days):
            found.append(
                _problem(
                    "exception-expiry-too-far",
                    f"{name}: expires {expires.isoformat()}, more than {policy.max_exception_days} days ahead",
                    number,
                )
            )
        if found:
            problems.extend(found)
            continue
        valid.append(
            ExceptionEntry(
                stage=entry["stage"],
                id=entry["id"].strip(),
                reason=reason.strip(),
                owner=entry["owner"].strip(),
                expires=expires,
                path=normalize_path(entry.get("path", "").strip()),
            )
        )
    return valid, problems


def load_exceptions(target: Path, policy: Policy, today: dt.date) -> tuple[list[ExceptionEntry], list[Finding]]:
    path = target / EXCEPTIONS_FILE
    if not path.is_file():
        return [], []
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except tomllib.TOMLDecodeError as error:
        return [], [_problem("exception-file-invalid", f"not valid TOML: {error}")]
    return parse_exceptions(data, policy, today)


def find_suppression_files(target: Path, local_only_dirs: tuple[str, ...] = (".git",)) -> list[Finding]:
    """Report scanner-native ignore and config files anywhere in the tree.

    Top-level local-only directories are not walked: tracked_local_only_files
    makes sure nothing committed lives there.
    """
    findings = []
    for root, dirs, files in os.walk(target):
        here = Path(root)
        if here == target:
            dirs[:] = [name for name in dirs if name not in local_only_dirs]
        dirs[:] = sorted(name for name in dirs if name != ".git")
        for name in sorted(files):
            if name in SUPPRESSION_FILES:
                description = SUPPRESSION_FILES[name]
            elif name in ACTIONLINT_CONFIGS and here.name == ".github":
                description = "actionlint config file, which can ignore errors"
            else:
                continue
            findings.append(
                Finding(
                    stage="policy",
                    rule_id="suppression-file",
                    title=f"{description}. Use {EXCEPTIONS_FILE} instead.",
                    path=(here / name).relative_to(target).as_posix(),
                    line=1,
                )
            )
    return sorted(findings, key=lambda finding: finding.path)


def tracked_local_only_files(target: Path, policy: Policy) -> tuple[frozenset[str], list[Finding]]:
    """Return (tracked paths under local-only directories, policy findings).

    Scanners skip the local-only directories, so a committed file there would
    never be scanned. Each such file is a finding, and the paths are returned
    so the gate keeps, rather than drops, any finding in them.
    """
    present = [name for name in policy.local_only_dirs if name != ".git" and (target / name).exists()]
    if not present:
        return frozenset(), []
    git = find_git()
    output = None
    if git:
        try:
            result = run([git, "-C", str(target), "ls-files", "-z", "--", *present], cwd=target, timeout=60)
        except ToolError:
            result = None
        if result is not None and result.returncode == 0:
            output = result.stdout
    if output is None:
        return frozenset(), [
            Finding(
                stage="policy",
                rule_id="local-only-dir-unverifiable",
                title=f"{', '.join(present)} exist but git could not list tracked files, so the gate cannot show"
                " they hold no committed files",
                # No path: a path inside a local-only directory would be dropped by the very rule this checks.
            )
        ]
    paths = sorted(normalize_path(path) for path in output.split("\0") if path)
    findings = [
        Finding(
            stage="policy",
            rule_id="tracked-file-in-local-only-dir",
            title=f"committed file under {path.split('/')[0]}/, a directory the scanners skip",
            path=path,
            line=1,
        )
        for path in paths
    ]
    return frozenset(paths), findings


# Trivy's inline ignore comments, mirroring pkg/iac/ignore/parse.go in the
# pinned v0.76.2: a line is split on spaces, each word has leading `#`, `/`
# and `*` removed, and a word starting with one of these prefixes, followed
# by an `ignore` key with a non-empty id among its `:`-separated pairs, is a
# rule. Trivy matches the prefix case-sensitively and splits on single spaces;
# this check is looser on purpose (any case, any whitespace), so everything
# Trivy would honour is caught. Trivy has no switch to turn these off.
INLINE_PREFIXES = ("trivy" + ":", "tfsec" + ":")
INLINE_MAX_BYTES = 5_000_000


def inline_ignore_rule(word: str) -> str | None:
    """The check id a word would ask Trivy to ignore, or None."""
    word = word.strip().lstrip("#/*")
    lowered = word.lower()
    prefix = next((p for p in INLINE_PREFIXES if lowered.startswith(p)), None)
    if prefix is None:
        return None
    segments = word[len(prefix) :].split(":")
    for index in range(0, len(segments) - 1, 2):
        if segments[index].strip().lower() == "ignore":
            rule = segments[index + 1].split("[", 1)[0].strip()
            if rule:
                return rule
    return None


def find_inline_ignores(target: Path, local_only_dirs: tuple[str, ...] = (".git",)) -> list[Finding]:
    """Report every Trivy inline ignore comment in the tree's text files."""
    findings = []
    for root, dirs, files in os.walk(target):
        here = Path(root)
        if here == target:
            dirs[:] = [name for name in dirs if name not in local_only_dirs]
        dirs[:] = sorted(name for name in dirs if name != ".git")
        for name in sorted(files):
            path = here / name
            try:
                if path.stat().st_size > INLINE_MAX_BYTES:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\0" in data[:8192]:
                continue  # binary
            text = data.decode("utf-8", errors="replace")
            for number, line in enumerate(text.splitlines(), start=1):
                for word in re.split(r"\s+", line):
                    rule = inline_ignore_rule(word)
                    if rule:
                        findings.append(
                            Finding(
                                stage="policy",
                                rule_id="inline-ignore",
                                title=f"Trivy inline ignore for {rule}: Trivy drops that finding before the gate sees it."
                                f" Use {EXCEPTIONS_FILE} instead.",
                                path=path.relative_to(target).as_posix(),
                                line=number,
                            )
                        )
    return findings
