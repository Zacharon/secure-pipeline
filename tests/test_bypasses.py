"""Ways to make the gate pass without fixing anything, found by the round-2
cross-vendor review. Each test is the bypass itself, and must stay red-proof:
the gate has to fail (or error) where it used to pass.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from bandit.core.manager import _is_file_included
from conftest import FIXTURE, REPO_ROOT

import gate.scanners as scanners
from gate.engine import run_control, run_gate
from gate.scanners import ScanError, bandit_exclusions

SHELL_CALL = "import subprocess\n\n\ndef ping(host):\n    return subprocess.call('ping ' + host, shell=True)\n"


def stage(tree: Path, name: str) -> tuple[str, set[str], str]:
    result = run_gate(tree, (name,))["_results"][0]
    return result.status, {finding.rule_id for finding in result.gating()}, result.detail


def git_commit_all(tree: Path) -> None:
    git = shutil.which("git")
    if not git:
        pytest.skip("git not installed")
    for args in (["init", "-q"], ["add", "-f", "."], ["-c", "user.name=t", "-c", "user.email=test", "commit", "-qm", "t"]):
        subprocess.run([git, *args], cwd=tree, check=True, capture_output=True)


# --- 1. a scanner config file below the root ------------------------------------


@pytest.mark.scanners
def test_nested_bandit_config_does_not_switch_tests_off(tmp_path, scanners):
    """Before: docs/.bandit with `tests = B301` turned sast FAIL (B602) into PASS, and policy passed."""
    (tmp_path / "app.py").write_text(SHELL_CALL, encoding="utf-8")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / ".bandit").write_text("[bandit]\ntests = B301\n", encoding="utf-8")
    status, rules, _ = stage(tmp_path, "sast")
    assert status == "FAIL" and "B602" in rules
    status, rules, _ = stage(tmp_path, "policy")
    assert status == "FAIL" and rules == {"suppression-file"}


@pytest.mark.scanners
def test_fixture_nested_bandit_config_is_ignored_by_the_control(scanners):
    """fixtures/insecure/docs/.bandit runs only B301. The control still requires B602."""
    assert (FIXTURE / "docs" / ".bandit").is_file()
    row = next(r for r in run_control(FIXTURE, ("sast",))["stages"] if r["stage"] == "sast")
    assert row["control"] == "CAUGHT" and "B602" in row["flagged"]


# --- 3. a committed file in a directory the scanners skip ---------------------------


@pytest.mark.scanners
def test_tracked_file_under_a_local_only_directory_fails(tmp_path, scanners):
    """Before: a key in a committed out/tracked_secret.py disappeared, and every stage passed."""
    (tmp_path / "out").mkdir()
    shutil.copy(FIXTURE / "settings.py", tmp_path / "out" / "tracked_secret.py")
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    git_commit_all(tmp_path)
    status, rules, _ = stage(tmp_path, "policy")
    assert status == "FAIL" and rules == {"tracked-file-in-local-only-dir"}
    status, rules, _ = stage(tmp_path, "secrets")
    assert status == "FAIL" and "generic-api-key" in rules


@pytest.mark.scanners
def test_untracked_files_under_a_local_only_directory_are_still_skipped(tmp_path, scanners):
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    git_commit_all(tmp_path)
    (tmp_path / "out").mkdir()
    shutil.copy(FIXTURE / "settings.py", tmp_path / "out" / "local_build_output.py")
    assert stage(tmp_path, "policy")[0] == "PASS"
    assert stage(tmp_path, "secrets")[0] == "PASS"


def test_local_only_directory_outside_git_cannot_be_verified(tmp_path):
    (tmp_path / "out").mkdir()
    status, rules, _ = stage(tmp_path, "policy")
    assert status == "FAIL" and rules == {"local-only-dir-unverifiable"}


# --- 5. an exclusion that matches by substring ---------------------------------


def test_bandit_exclusions_stop_at_the_directory_boundary(policy):
    """Before: `-x ./out` also skipped ./outside.py on Linux when out/ did not exist."""
    patterns = bandit_exclusions(policy).split(",")
    assert "./out/*" in patterns
    for path in ("./outside.py", "./out_of_scope/app.py", "./tools.py", "./venv/app.py"):
        assert _is_file_included(path, ["*.py"], patterns), path
    for path in ("./out/x.py", "./out/deep/x.py", "./.venv/lib/x.py", "./.tools/bin/x.py"):
        assert not _is_file_included(path, ["*.py"], patterns), path
    # The bug itself, in Bandit's own matcher: a bare name is a substring match.
    assert not _is_file_included("./outside.py", ["*.py"], ["./out"])


@pytest.mark.scanners
def test_file_named_like_a_local_only_directory_is_scanned(tmp_path, scanners):
    (tmp_path / "outside.py").write_text(SHELL_CALL, encoding="utf-8")
    status, rules, _ = stage(tmp_path, "sast")
    assert status == "FAIL" and "B602" in rules


# --- 4. a scanner that failed, but printed something ------------------------------


def completed(code: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=["scanner"], returncode=code, stdout=stdout, stderr=stderr)


@pytest.fixture()
def stub_scanners(monkeypatch):
    monkeypatch.setattr(scanners, "require_tool", lambda name: (name, "0.0.0"))


def test_bandit_nonzero_exit_with_valid_json_is_an_error(tmp_path, monkeypatch, policy):
    """Before: exit 2 with a JSON report was trusted, so a partial scan could pass."""
    report = {"errors": [], "metrics": {"_totals": {}, "./app.py": {}}, "results": []}
    monkeypatch.setattr(scanners, "run", lambda *a, **k: completed(2, json.dumps(report), "Multiple .bandit files found"))
    with pytest.raises(ScanError, match="exit 2"):
        scanners.scan_sast(tmp_path, policy)


def test_gitleaks_nonzero_exit_is_an_error(tmp_path, monkeypatch, policy, stub_scanners):
    monkeypatch.setattr(scanners, "run", lambda *a, **k: completed(1, stderr="fatal"))
    with pytest.raises(ScanError, match="exit 1"):
        scanners.scan_secrets(tmp_path, policy)


def test_gitleaks_object_report_is_an_error(tmp_path, monkeypatch, policy, stub_scanners):
    """Before: `{}` was read as an empty report and the stage passed."""

    def run(command, cwd, timeout=1500, env=None):
        Path(command[command.index("--report-path") + 1]).write_text("{}", encoding="utf-8")
        return completed(0)

    monkeypatch.setattr(scanners, "run", run)
    with pytest.raises(ScanError, match="not a JSON array"):
        scanners.scan_secrets(tmp_path, policy)


def test_gitleaks_config_variables_are_not_passed_to_gitleaks(tmp_path, monkeypatch, policy, stub_scanners):
    seen = {}
    monkeypatch.setenv("GITLEAKS_CONFIG", "allow-everything.toml")

    def run(command, cwd, timeout=1500, env=None):
        seen.update(env or {})
        Path(command[command.index("--report-path") + 1]).write_text("[]", encoding="utf-8")
        return completed(0)

    monkeypatch.setattr(scanners, "run", run)
    scanners.scan_secrets(tmp_path, policy)
    assert "GITLEAKS_CONFIG" not in seen and "PATH" in seen


def test_trivy_class_only_result_is_an_error(tmp_path, monkeypatch, policy, stub_scanners):
    """Before: a result with only Class: lang-pkgs counted as a scanned manifest, so sca passed."""

    def run(command, cwd, timeout=1500, env=None):
        Path(command[command.index("--output") + 1]).write_text(
            json.dumps({"SchemaVersion": 2, "Results": [{"Class": "lang-pkgs"}]}), encoding="utf-8"
        )
        return completed(0)

    monkeypatch.setattr(scanners, "run", run)
    with pytest.raises(ScanError, match="Target"):
        scanners.scan_sca(tmp_path, policy)


def test_trivy_nonzero_exit_is_an_error(tmp_path, monkeypatch, policy, stub_scanners):
    monkeypatch.setattr(scanners, "run", lambda *a, **k: completed(1, stderr="FATAL db error"))
    with pytest.raises(ScanError, match="exit 1"):
        scanners.scan_iac(tmp_path, policy)


def test_trivy_is_run_with_its_in_tree_config_switched_off():
    flags = scanners.TRIVY_COMMON
    assert flags[flags.index("--config") + 1] == ""


@pytest.mark.scanners
def test_actionlint_config_in_the_tree_does_not_silence_errors(tmp_path, scanners):
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    shutil.copy(FIXTURE / ".github" / "workflows" / "bad.yml", workflows / "bad.yml")
    (tmp_path / ".github" / "actionlint.yaml").write_text(
        'paths:\n  .github/workflows/**/*.yml:\n    ignore:\n      - ".*"\n', encoding="utf-8"
    )
    status, rules, _ = stage(tmp_path, "workflow")
    assert status == "FAIL" and "actionlint-expression" in rules
    assert stage(tmp_path, "policy")[1] == {"suppression-file"}


def test_policy_names_no_scanner_config_as_allowed():
    """The only scanner config files in the repository are inside the excluded fixture."""
    names = {".bandit", ".trivyignore", ".trivyignore.yaml", "trivy.yaml", "trivy.yml", ".gitleaks.toml", ".gitleaksignore", ".semgrepignore"}
    tracked = subprocess.run([shutil.which("git") or "git", "ls-files"], cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.split()
    hits = [path for path in tracked if Path(path).name in names]
    assert hits and all(path.startswith("fixtures/insecure/") for path in hits), hits
