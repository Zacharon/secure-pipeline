"""Shared fixtures.

Tests marked `scanners` run the real gitleaks, Bandit, Trivy and actionlint.
They are skipped when a scanner is not installed, unless REQUIRE_SCANNERS=1
(set in CI), in which case a missing scanner is a failure, not a skip.
"""

from __future__ import annotations

import datetime as dt
import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
# Appended, not inserted: a file added at the root must not replace a module
# the tests import (tests/test_root_isolation.py).
sys.path.append(str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from gate.policy import load_policy  # noqa: E402
from gate.tools import ToolError, require_tool  # noqa: E402

FIXTURE = REPO_ROOT / "fixtures" / "insecure"
TODAY = dt.date(2026, 11, 16)


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "scanners: runs the real scanner binaries (slow)")


@pytest.fixture(scope="session")
def policy():
    return load_policy(REPO_ROOT / "security" / "policy.toml")


@pytest.fixture(scope="session")
def scanners() -> None:
    """Require the three pinned binaries, or skip (fail when REQUIRE_SCANNERS=1)."""
    try:
        for name in ("trivy", "gitleaks", "actionlint"):
            require_tool(name)
    except ToolError as error:
        if os.environ.get("REQUIRE_SCANNERS") == "1":
            pytest.fail(f"REQUIRE_SCANNERS=1 but {error}")
        pytest.skip(f"scanner not available: {error}")
