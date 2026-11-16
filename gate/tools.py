"""Find scanner binaries, check they are the pinned versions, and run them.

Lookup order: the tool's environment variable, then PATH, then `.tools/bin`
in this repository (where scripts/install_scanners.py puts them). A copy on PATH
with the wrong version is passed over if `.tools/bin` has the pinned one.

Nothing from the scanned tree may be run:

* PATH lookup is done here, not with shutil.which, because on Windows that
  also looks in the current directory, which is usually the scanned tree.
  Only absolute PATH entries are searched.
* A binary inside the scanned tree is refused, except the repository's own
  `.tools/bin`, which the policy stage proves holds no committed file.
* Scanners get an environment built from an allowlist (SCANNER_ENV), so a
  variable such as TRIVY_SEVERITY or GITLEAKS_CONFIG cannot change what they
  check. The gate passes those settings as flags instead.
"""

from __future__ import annotations

import functools
import os
import re
import subprocess
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_FILE = REPO_ROOT / "security" / "tools.toml"
LOCAL_BIN = REPO_ROOT / ".tools" / "bin"
ENV_OVERRIDES = {"trivy": "TRIVY_BIN", "gitleaks": "GITLEAKS_BIN", "actionlint": "ACTIONLINT_BIN"}
VERSION = re.compile(r"\d+\.\d+\.\d+")

# The only variables a scanner sees. Locating programs, a home and temp
# directory, the Windows system directories, proxies and certificates, and
# Trivy's database cache. Nothing that configures what a scanner checks.
SCANNER_ENV = (
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC",
    "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CACHE_HOME",
    "TEMP", "TMP", "TMPDIR",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
    "TRIVY_CACHE_DIR",
)  # fmt: skip


class ToolError(Exception):
    """A scanner is missing, is the wrong version, or failed to run."""


def scanner_env(source: dict | None = None) -> dict[str, str]:
    """The environment for a scanner: allowlisted variables only."""
    source = os.environ if source is None else source
    allowed = {name.upper() for name in SCANNER_ENV}
    return {key: value for key, value in source.items() if key.upper() in allowed}


@functools.lru_cache(maxsize=1)
def pinned_scanners() -> dict:
    with open(TOOLS_FILE, "rb") as handle:
        return tomllib.load(handle)


def which(name: str, directories: list[str] | None = None) -> str | None:
    """First executable called `name` in absolute PATH entries (or `directories`). Never the current directory."""
    entries = directories if directories is not None else os.environ.get("PATH", "").split(os.pathsep)
    names = [f"{name}.exe", name] if os.name == "nt" else [name]
    for entry in entries:
        if not entry or not os.path.isabs(entry):
            continue
        for candidate in names:
            path = Path(entry) / candidate
            if path.is_file() and os.access(path, os.X_OK):
                return str(path)
    return None


def inside(path: str | Path, directory: Path) -> bool:
    try:
        Path(path).resolve().relative_to(directory.resolve())
    except ValueError:
        return False
    return True


def find_candidates(name: str, untrusted: Path | None = None) -> list[str]:
    """Every place the tool was found, in lookup order. An override is the only candidate.

    A candidate inside `untrusted` (the tree being scanned) is refused unless it
    is in this repository's `.tools/bin`.
    """
    variable = ENV_OVERRIDES[name]
    override = os.environ.get(variable, "").strip()
    if override:
        if not Path(override).is_file():
            raise ToolError(f"{variable} points at a file that does not exist")
        found = [override]
    else:
        found = [hit for hit in (which(name), which(name, [str(LOCAL_BIN)])) if hit]
    if untrusted is not None:
        refused = [hit for hit in found if inside(hit, untrusted) and not inside(hit, LOCAL_BIN)]
        if refused:
            raise ToolError(f"{name} would run from inside the scanned tree ({Path(refused[0]).name}); refusing")
    if not found:
        raise ToolError(
            f"{name} not found. Put it on PATH, set {variable}, or run: python scripts/install_scanners.py {name}"
        )
    return found


def find_tool(name: str) -> str:
    return find_candidates(name)[0]


def find_git() -> str | None:
    return which("git")


def run(command: list[str], cwd: Path, timeout: int = 1500, env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a scanner. No shell, argument list only, output captured as text, allowlisted environment."""
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            env=scanner_env() if env is None else env,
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


def require_tool(name: str, untrusted: Path | None = None) -> tuple[str, str]:
    """Return (binary, version). Raise if it is missing, inside the scanned tree, or not the pinned version."""
    pinned = pinned_scanners()[name]["version"]
    seen = []
    for binary in find_candidates(name, untrusted):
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
