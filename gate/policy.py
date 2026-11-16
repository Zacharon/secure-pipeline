"""Load and validate security/policy.toml.

Validation is strict on purpose. A misspelled key or an unknown severity is an
error, because the alternative is a gate that silently checks less than its
policy file says.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from gate import STAGES

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
CONFIDENCES = ("LOW", "MEDIUM", "HIGH")
ANY_FINDING_STAGES = ("policy", "workflow", "secrets")
SEVERITY_STAGES = ("sast", "sca", "iac", "image")
# The gate refuses a policy that does not fail on these. UNKNOWN is a scanner's
# word for "not rated yet", which is not the same as low.
REQUIRED_FAIL_ON = ("CRITICAL", "HIGH", "UNKNOWN")
BANDIT_RULE = re.compile(r"B\d{3}")


class PolicyError(Exception):
    """The policy file is missing, unreadable or invalid."""


@dataclass(frozen=True)
class PathExclusion:
    path: str
    reason: str


@dataclass(frozen=True)
class StagePolicy:
    mode: str
    fail_on: tuple[str, ...] = ()
    min_confidence: str = ""
    skip_rules: tuple[str, ...] = ()


@dataclass(frozen=True)
class Policy:
    fail_on: tuple[str, ...]
    unfixed: str
    stages: dict[str, StagePolicy]
    max_exception_days: int
    min_reason_chars: int
    local_only_dirs: tuple[str, ...]
    path_exclusions: tuple[PathExclusion, ...]

    def excluded_by(self, path: str) -> PathExclusion | None:
        """Return the exclusion covering `path`, matching whole path segments."""
        parts = PurePosixPath(normalize_path(path)).parts
        for exclusion in self.path_exclusions:
            prefix = PurePosixPath(exclusion.path).parts
            if parts[: len(prefix)] == prefix:
                return exclusion
        return None

    def is_local_only(self, path: str) -> bool:
        parts = PurePosixPath(normalize_path(path)).parts
        return bool(parts) and parts[0] in self.local_only_dirs


def normalize_path(path: str) -> str:
    """Scanner paths arrive as `.\\a\\b`, `./a/b` or `a/b`. Return `a/b`."""
    cleaned = path.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _require_keys(table: dict, allowed: set[str], required: set[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {', '.join(unknown)}")
    missing = sorted(required - set(table))
    if missing:
        raise PolicyError(f"{where}: missing key(s) {', '.join(missing)}")


def _severity_list(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{where}: expected a non-empty list of severities")
    bad = [v for v in value if v not in SEVERITIES]
    if bad:
        raise PolicyError(f"{where}: unknown severity {', '.join(bad)}; use {', '.join(SEVERITIES)}")
    return tuple(value)


def _relative_dir(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PolicyError(f"{where}: expected a path")
    path = PurePosixPath(normalize_path(value))
    if path.is_absolute() or ".." in path.parts or str(path) in ("", "."):
        raise PolicyError(f"{where}: '{value}' must be a relative path inside the repository")
    if any(char in value for char in "*?[]"):
        raise PolicyError(f"{where}: '{value}' must be a plain directory, not a pattern")
    return str(path)


def parse_policy(data: dict) -> Policy:
    _require_keys(
        data,
        {"schema", "gate", "stages", "exceptions", "scan"},
        {"schema", "gate", "stages", "exceptions", "scan"},
        "policy",
    )
    if data["schema"] != 1:
        raise PolicyError(f"policy: unsupported schema {data['schema']!r}")

    gate = data["gate"]
    _require_keys(gate, {"fail_on", "unfixed"}, {"fail_on", "unfixed"}, "[gate]")
    fail_on = _severity_list(gate["fail_on"], "[gate] fail_on")
    missing = [sev for sev in REQUIRED_FAIL_ON if sev not in fail_on]
    if missing:
        raise PolicyError(f"[gate] fail_on must include {', '.join(REQUIRED_FAIL_ON)}; missing {', '.join(missing)}")
    if gate["unfixed"] != "fail":
        raise PolicyError(
            "[gate] unfixed must be \"fail\": a vulnerability with no published fix is accepted only"
            " through a dated entry in security/exceptions.toml"
        )

    stage_tables = data["stages"]
    _require_keys(stage_tables, set(STAGES), set(STAGES), "[stages]")
    stages: dict[str, StagePolicy] = {}
    for name in STAGES:
        table = stage_tables[name]
        where = f"[stages.{name}]"
        if name in ANY_FINDING_STAGES:
            _require_keys(table, {"mode"}, {"mode"}, where)
            if table["mode"] != "any-finding":
                raise PolicyError(f"{where} mode must be \"any-finding\": this stage has no severity scale")
            stages[name] = StagePolicy(mode="any-finding")
            continue
        allowed = {"mode", "also_fail_on"} | ({"min_confidence", "skip_rules"} if name == "sast" else set())
        _require_keys(table, allowed, {"mode"}, where)
        if table["mode"] != "severity":
            raise PolicyError(f"{where} mode must be \"severity\"")
        extra = _severity_list(table["also_fail_on"], f"{where} also_fail_on") if "also_fail_on" in table else ()
        confidence = table.get("min_confidence", "")
        if name == "sast":
            if confidence not in CONFIDENCES:
                raise PolicyError(f"{where} min_confidence must be one of {', '.join(CONFIDENCES)}")
        skip_rules = table.get("skip_rules", [])
        if not isinstance(skip_rules, list) or not all(isinstance(r, str) and BANDIT_RULE.fullmatch(r) for r in skip_rules):
            raise PolicyError(f"{where} skip_rules must be a list of Bandit test ids such as B101")
        stages[name] = StagePolicy(
            mode="severity",
            fail_on=tuple(sev for sev in SEVERITIES if sev in fail_on or sev in extra),
            min_confidence=confidence,
            skip_rules=tuple(sorted(set(skip_rules))),
        )

    exceptions = data["exceptions"]
    _require_keys(exceptions, {"max_days", "min_reason_chars"}, {"max_days", "min_reason_chars"}, "[exceptions]")
    for key in ("max_days", "min_reason_chars"):
        value = exceptions[key]
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise PolicyError(f"[exceptions] {key} must be a positive whole number")

    scan = data["scan"]
    _require_keys(scan, {"local_only_dirs", "path_exclusions"}, {"local_only_dirs"}, "[scan]")
    if not isinstance(scan["local_only_dirs"], list):
        raise PolicyError("[scan] local_only_dirs must be a list")
    local_only = []
    for entry in scan["local_only_dirs"]:
        cleaned = _relative_dir(entry, "[scan] local_only_dirs")
        if "/" in cleaned:
            raise PolicyError(f"[scan] local_only_dirs: '{entry}' must be a top-level directory name")
        local_only.append(cleaned)
    exclusions = []
    for index, entry in enumerate(scan.get("path_exclusions", []), start=1):
        where = f"[[scan.path_exclusions]] #{index}"
        _require_keys(entry, {"path", "reason"}, {"path", "reason"}, where)
        if not isinstance(entry["reason"], str) or len(entry["reason"].strip()) < exceptions["min_reason_chars"]:
            raise PolicyError(f"{where}: reason must explain the exclusion ({exceptions['min_reason_chars']} characters or more)")
        exclusions.append(PathExclusion(_relative_dir(entry["path"], where), entry["reason"].strip()))

    return Policy(
        fail_on=tuple(sev for sev in SEVERITIES if sev in fail_on),
        unfixed=gate["unfixed"],
        stages=stages,
        max_exception_days=exceptions["max_days"],
        min_reason_chars=exceptions["min_reason_chars"],
        local_only_dirs=tuple(local_only),
        path_exclusions=tuple(exclusions),
    )


def load_policy(path: Path) -> Policy:
    try:
        with open(path, "rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError:
        raise PolicyError(f"policy file not found: {path.as_posix()}") from None
    except tomllib.TOMLDecodeError as error:
        raise PolicyError(f"policy file is not valid TOML: {error}") from None
    return parse_policy(data)
