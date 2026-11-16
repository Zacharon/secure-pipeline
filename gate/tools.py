"""Find scanner binaries and check they are the pinned versions.

Lookup order: the tool's environment variable, then PATH, then `.tools/bin`
in this repository (where scripts/install_scanners.py puts them). A copy on PATH
with the wrong version is passed over if `.tools/bin` has the pinned one.
"""

from __future__ import annotations

import functools
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_FILE = REPO_ROOT / "security" / "tools.toml"
LOCAL_BIN = REPO_ROOT / ".tools" / "bin"
ENV_OVERRIDES = {"trivy": "TRIVY_BIN", "gitleaks": "GITLEAKS_BIN", "actionlint": "ACTIONLINT_BIN"}
VERSION = re.compile(r"\d+\.\d+\.\d+")


class ToolError(Exception):
    """A scanner is missing, is the wrong version, or failed to run."""


@functools.lru_cache(maxsize=1)
def pinned_scanners() -> dict:
    with open(TOOLS_FILE, "rb") as handle:
        return tomllib.load(handle)


def find_candidates(name: str) -> list[str]:
    """Every place the tool was found, in lookup order. An override is the only candidate."""
    variable = ENV_OVERRIDES[name]
    override = os.environ.get(variable, "").strip()
    if override:
        if not Path(override).is_file():
            raise ToolError(f"{variable} points at a file that does not exist")
        return [override]
    found = [hit for hit in (shutil.which(name), shutil.which(name, path=str(LOCAL_BIN))) if hit]
    if not found:
        raise ToolError(
            f"{name} not found. Put it on PATH, set {variable}, or run: python scripts/install_scanners.py {name}"
        )
    return found


def find_tool(name: str) -> str:
    return find_candidates(name)[0]


def run(command: list[str], cwd: Path, timeout: int = 1500, env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a scanner. No shell, argument list only, output captured as text."""
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise ToolError(f"{Path(command[0]).stem} timed out after {timeout} seconds") from None
    except OSError as error:
        raise ToolError(f"could not start {Path(command[0]).stem}: {error.strerror}") from None


@functools.lru_cache(maxsize=None)
def _installed_version(name: str, binary: str) -> str:
    result = run([binary, *pinned_scanners()[name]["version_args"]], cwd=REPO_ROOT, timeout=60)
    match = VERSION.search(result.stdout + result.stderr)
    if not match:
        raise ToolError(f"could not read the version of {name}")
    return match.group(0)


def require_tool(name: str) -> tuple[str, str]:
    """Return (binary, version). Raise if it is missing or not the pinned version."""
    pinned = pinned_scanners()[name]["version"]
    seen = []
    for binary in find_candidates(name):
        version = _installed_version(name, binary)
        if version == pinned:
            return binary, version
        seen.append(version)
    raise ToolError(
        f"{name} {', '.join(seen)} found, but security/tools.toml pins {pinned}. "
        f"Run: python scripts/install_scanners.py {name}"
    )


def tail(text: str, lines: int = 3) -> str:
    """Last lines of scanner output, for an error message."""
    kept = [line.strip() for line in text.strip().splitlines() if line.strip()]
    return " | ".join(kept[-lines:])
