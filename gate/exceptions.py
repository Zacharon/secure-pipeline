"""Accepted findings: one file, one format, every entry dated and explained.

Each scanner has its own way to silence a finding (`# nosec`, `.trivyignore`,
`gitleaks:allow`, `.gitleaksignore`). Those leave no reason and never expire,
so the gate turns them off where the tool allows it and reports their config
files as findings. The only supported route is `security/exceptions.toml`.
"""

from __future__ import annotations

import datetime as dt
import tomllib
from dataclasses import dataclass
from pathlib import Path

from gate import STAGES
from gate.model import Finding
from gate.policy import Policy, normalize_path

EXCEPTIONS_FILE = "security/exceptions.toml"

# Files a scanner would read on its own and that can hide findings.
SUPPRESSION_FILES = {
    ".trivyignore": "Trivy ignore list",
    ".trivyignore.yaml": "Trivy ignore list",
    "trivy.yaml": "Trivy config file, which can change severities and skipped paths",
    ".gitleaksignore": "gitleaks ignore list",
    ".gitleaks.toml": "gitleaks config file, which can allowlist paths and rules",
    ".bandit": "Bandit config file, which can skip tests and paths",
    ".github/actionlint.yaml": "actionlint config file, which can ignore errors",
    ".github/actionlint.yml": "actionlint config file, which can ignore errors",
}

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


def find_suppression_files(target: Path) -> list[Finding]:
    """Report scanner-native ignore and config files present in the tree."""
    findings = []
    for relative, description in SUPPRESSION_FILES.items():
        if (target / relative).is_file():
            findings.append(
                Finding(
                    stage="policy",
                    rule_id="suppression-file",
                    title=f"{description}. Use {EXCEPTIONS_FILE} instead.",
                    path=relative,
                    line=1,
                )
            )
    return findings
