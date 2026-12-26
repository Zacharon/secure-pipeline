"""Data shapes shared by every stage."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

# Stage statuses.
PASS = "PASS"  # noqa: S105  (a stage status, not a password)
FAIL = "FAIL"
ERROR = "ERROR"
NOT_RUN = "NOT RUN"

# What the gate decided about one finding.
GATING = "gating"  # fails the build
BELOW_THRESHOLD = "below-threshold"  # reported only
EXCEPTED = "excepted"  # matched a valid entry in exceptions.toml
PATH_EXCLUDED = "path-excluded"  # under a scan.path_exclusions path


def public(result: dict) -> dict:
    """Drop the in-memory objects so the result can be written as JSON."""
    return {key: value for key, value in result.items() if not key.startswith("_")}


@dataclass
class Finding:
    stage: str
    rule_id: str
    title: str
    severity: str = "N/A"
    confidence: str = ""
    path: str = ""
    line: int = 0
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    disposition: str = ""
    note: str = ""

    def to_dict(self) -> dict:
        return {key: value for key, value in asdict(self).items() if value not in ("", 0)}

    def where(self) -> str:
        if self.package:
            target = f"{self.package} {self.installed_version}".strip()
            return f"{self.path}: {target}" if self.path else target
        if self.path and self.line:
            return f"{self.path}:{self.line}"
        return self.path


@dataclass
class StageResult:
    stage: str
    tool: str = ""
    status: str = NOT_RUN
    detail: str = ""
    inputs: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    unused_exceptions: list[str] = field(default_factory=list)

    def count(self, disposition: str) -> int:
        return sum(1 for finding in self.findings if finding.disposition == disposition)

    def gating(self) -> list[Finding]:
        return [finding for finding in self.findings if finding.disposition == GATING]

    def to_dict(self) -> dict:
        visible = [f for f in self.findings if f.disposition != PATH_EXCLUDED]
        data: dict = {
            "stage": self.stage,
            "tool": self.tool,
            "status": self.status,
            "detail": self.detail,
            "inputs": self.inputs,
            "counts": {
                "gating": self.count(GATING),
                "reported_only": self.count(BELOW_THRESHOLD),
                "excepted": self.count(EXCEPTED),
                "path_excluded": self.count(PATH_EXCLUDED),
            },
            "findings": [finding.to_dict() for finding in visible],
        }
        if self.unused_exceptions:
            data["unused_exceptions"] = self.unused_exceptions
        return data
