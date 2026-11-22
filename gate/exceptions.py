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
# The policy and workflow stages police this register, the scanner ignore
# files and the workflow itself. An exception for one of their findings would
# let the register switch off its own checks, so only scanner findings can be
# accepted.
NOT_EXCEPTABLE = ("policy", "workflow")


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
        elif entry.get("stage") in NOT_EXCEPTABLE:
            found.append(
                _problem("exception-stage-not-allowed", f"{name}: {entry['stage']} findings cannot be excepted; fix them", number)
            )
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


# Trivy's inline ignore comments. Trivy 0.76.2 (pkg/iac/ignore/parse.go)
# splits a file on "\n", trims each line, splits it on single spaces, trims
# each word and strips leading `#`, `/` and `*`; a word that then starts with
# one of these prefixes is split on `:` into key/value pairs, and an `ignore`
# key with a non-empty value (before any `[`) is a rule. This check does that
# exactly, and then again with two kinds of leniency on top: any whitespace
# separates words, and case is ignored. A comment Trivy would honour is always
# found; some it would not honour are found too. Trivy has no switch to turn
# these comments off.
INLINE_PREFIXES = ("trivy" + ":", "tfsec" + ":")


def _rule_from_word(word: str, fold_case: bool) -> str | None:
    word = word.strip().lstrip("#/*")
    compare = word.lower() if fold_case else word
    prefix = next((p for p in INLINE_PREFIXES if compare.startswith(p)), None)
    if prefix is None:
        return None
    segments = word[len(prefix) :].split(":")
    for index in range(0, len(segments) - 1, 2):
        key = segments[index].strip().lower() if fold_case else segments[index]
        if key == "ignore":
            rule = segments[index + 1].split("[", 1)[0]
            rule = rule.strip() if fold_case else rule
            if rule:
                return rule
    return None


def inline_ignore_rule(word: str) -> str | None:
    """The check id a single word asks Trivy to ignore, or None (lenient on case)."""
    return _rule_from_word(word, fold_case=True)


def inline_ignore_rules(line: str) -> list[str]:
    """Every rule a line asks for, under Trivy's tokenisation and the lenient one."""
    line = line.strip()
    exact = [_rule_from_word(word, fold_case=False) for word in line.split(" ") if word.strip()]
    lenient = [_rule_from_word(word, fold_case=True) for word in re.split(r"\s+", line) if word]
    return sorted({rule for rule in exact + lenient if rule})


class UnreadableFile(Exception):
    """A file in the tree could not be read, so it may hold an inline ignore."""


def files_to_check(target: Path, local_only_dirs: tuple[str, ...]) -> list[Path]:
    """Files a scanner could read: tracked plus untracked-not-ignored in a git
    checkout, otherwise every file. Top-level local-only directories are not
    walked; the policy stage proves nothing committed is there."""
    git = find_git()
    if git:
        result = run([git, "-C", str(target), "ls-files", "-z", "-co", "--exclude-standard"], cwd=target, timeout=120)
        if result.returncode == 0:
            relative = sorted({path for path in result.stdout.split("\0") if path})
            return [target / path for path in relative if path.split("/", 1)[0] not in local_only_dirs]
    found = []
    for root, dirs, files in os.walk(target):
        here = Path(root)
        if here == target:
            dirs[:] = [name for name in dirs if name not in local_only_dirs]
        dirs[:] = sorted(name for name in dirs if name != ".git")
        found += [here / name for name in sorted(files)]
    return found


def find_inline_ignores(target: Path, local_only_dirs: tuple[str, ...] = (".git",)) -> list[Finding]:
    """Report every Trivy inline ignore comment. Files are streamed, so size does
    not matter; a file that exists but cannot be read raises UnreadableFile."""
    findings = []
    for path in files_to_check(target, local_only_dirs):
        if path.is_symlink() or not path.exists():
            continue  # a deleted tracked file, or a link: Trivy does not follow links either
        try:
            with open(path, "rb") as handle:
                for number, raw in enumerate(handle, start=1):
                    for rule in inline_ignore_rules(raw.decode("utf-8", errors="replace")):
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
        except OSError as error:
            raise UnreadableFile(f"could not read {path.relative_to(target).as_posix()}: {error.strerror}") from None
    return findings
