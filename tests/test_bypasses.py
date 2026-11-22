"""Ways to make the gate pass without fixing anything, found by the round-2
cross-vendor review. Each test is the bypass itself, and must stay red-proof:
the gate has to fail (or error) where it used to pass.
"""

from __future__ import annotations

import json
import os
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
    monkeypatch.setattr(scanners, "require_tool", lambda name, untrusted=None: (name, "0.0.0"))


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
    # This tree has a workflow and no rulesets or CODEOWNERS, so since the
    # sprint review (2026-11-21) those three are policy findings too.
    missing = {"ruleset-missing-file", "ruleset-no-code-owner-review", "codeowners-missing"}
    assert stage(tmp_path, "policy")[1] == {"suppression-file"} | missing


def test_policy_names_no_scanner_config_as_allowed():
    """The only scanner config files in the repository are inside the excluded fixture."""
    names = {".bandit", ".trivyignore", ".trivyignore.yaml", "trivy.yaml", "trivy.yml", ".gitleaks.toml", ".gitleaksignore", ".semgrepignore"}
    tracked = subprocess.run([shutil.which("git") or "git", "ls-files"], cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.split()
    hits = [path for path in tracked if Path(path).name in names]
    assert hits and all(path.startswith("fixtures/insecure/") for path in hits), hits


# --- round 3: code and settings from the scanned tree ---------------------------

CLEAN_BANDIT = 'import json\nprint(json.dumps({"errors": [], "metrics": {"_totals": {}}, "results": []}))\n'


@pytest.mark.scanners
def test_planted_bandit_module_is_not_imported(tmp_path, scanners):
    """Before: a root bandit.py printing a clean report made sast and policy PASS while app.py had B602."""
    (tmp_path / "app.py").write_text(SHELL_CALL, encoding="utf-8")
    (tmp_path / "bandit.py").write_text(CLEAN_BANDIT, encoding="utf-8")
    status, rules, _ = stage(tmp_path, "sast")
    assert status == "FAIL" and "B602" in rules


def test_bandit_runs_isolated(tmp_path, monkeypatch, policy):
    seen = {}

    def run(command, cwd, timeout=1500, env=None):
        seen["command"] = command
        return completed(2, "", "stop")

    monkeypatch.setattr(scanners, "run", run)
    with pytest.raises(ScanError):
        scanners.scan_sast(tmp_path, policy)
    assert seen["command"][1:4] == ["-I", "-m", "bandit"]


def test_scanner_binary_inside_the_scanned_tree_is_refused(tmp_path, monkeypatch):
    from gate import tools

    fake = tmp_path / "trivy.exe"
    fake.write_bytes(b"not trivy")
    monkeypatch.setenv("TRIVY_BIN", str(fake))
    with pytest.raises(tools.ToolError, match="inside the scanned tree"):
        tools.find_candidates("trivy", untrusted=tmp_path)


def test_program_lookup_ignores_the_current_directory(tmp_path, monkeypatch):
    """Before: shutil.which on Windows found .\git.exe in the current directory (the scanned tree)."""
    from gate import tools

    for name in ("git.exe", "git"):
        (tmp_path / name).write_bytes(b"x")
        os.chmod(tmp_path / name, 0o700)  # executable, so only the lookup rule can reject it
    monkeypatch.chdir(tmp_path)
    assert tools.which("git", ["", ".", "relative/dir"]) is None
    assert tools.which("git", [str(tmp_path)]) is not None  # an absolute entry is still searched


# --- round 3: Trivy inline ignore comments ----------------------------------------

PREFIX = "trivy" + ":"  # split so this file is not itself an inline ignore


@pytest.mark.parametrize(
    "line",
    [
        "# " + PREFIX + "ignore:DS-0005",  # each of these was observed to make Trivy 0.76.2 drop DS-0005
        "#" + PREFIX + "ignore:AVD-DS-0005",
        "# " + PREFIX + "exp:2099-01-01:ignore:DS-0005",
        "# tfsec" + ":ignore:DS-0005",
        "# x " + PREFIX + "ignore:DS-0005",
        "# " + PREFIX + "ignore:ds-0005",
        "/* " + PREFIX + "ignore:DS-0005[foo=bar] */",
        "# TRIVY" + ":ignore:DS-0005",  # Trivy ignores these two; flagged anyway, the check is looser on purpose
        "#\t" + PREFIX + "ignore:DS-0005",
    ],
)
def test_inline_ignore_is_recognised(line):
    from gate.exceptions import inline_ignore_rule

    assert any(inline_ignore_rule(word) for word in line.replace("\t", " ").split())


@pytest.mark.parametrize("line", ["# see the trivy docs", "# " + PREFIX + "ignore:", "url = 'https://trivy.dev'", "# " + PREFIX + "exp:2099-01-01"])
def test_text_that_is_not_an_inline_ignore(line):
    from gate.exceptions import inline_ignore_rule

    assert not any(inline_ignore_rule(word) for word in line.split())


def test_inline_ignore_anywhere_in_the_tree_is_a_policy_finding(tmp_path):
    (tmp_path / "infra").mkdir()
    (tmp_path / "infra" / "Dockerfile").write_text("FROM alpine:3.20\n# " + PREFIX + "ignore:DS-0005\nADD . /srv\n", encoding="utf-8")
    status, rules, _ = stage(tmp_path, "policy")
    assert status == "FAIL" and rules == {"inline-ignore"}


@pytest.mark.scanners
def test_fixture_inline_ignore_is_caught_by_the_control(scanners):
    row = next(r for r in run_control(FIXTURE, ("policy",))["stages"] if r["stage"] == "policy")
    assert row["control"] == "CAUGHT" and "inline-ignore" in row["flagged"]


@pytest.mark.scanners
def test_unparseable_dockerfile_is_an_error_not_a_pass(tmp_path, scanners):
    """Trivy logs a parse error, exits 0 and reports nothing for the file. Another Dockerfile must not cover for it."""
    (tmp_path / "Dockerfile").write_text("// not a Dockerfile instruction\nFROM alpine:3.20\nUSER 1000\n", encoding="utf-8")
    (tmp_path / "ok").mkdir()
    (tmp_path / "ok" / "Dockerfile").write_text("FROM alpine:3.20\nUSER 1000\nHEALTHCHECK CMD true\n", encoding="utf-8")
    status, _, detail = stage(tmp_path, "iac")
    assert status == "ERROR" and "did not scan Dockerfile" in detail


# --- round 3: settings from the environment ---------------------------------------

DANGEROUS_ENV = {
    "TRIVY_SEVERITY": "CRITICAL",
    "TRIVY_IGNORE_UNFIXED": "true",
    "TRIVY_SKIP_DIRS": ".",
    "TRIVY_IGNORE_POLICY": "allow-all.rego",
    "TRIVY_DB_REPOSITORY": "ghcr.io/attacker/db",
    "GITLEAKS_CONFIG": "allow-all.toml",
    "GIT_DIR": "elsewhere",
    "PYTHONPATH": "elsewhere",
}


def test_scanner_environment_is_an_allowlist(monkeypatch):
    from gate.tools import scanner_env

    for key, value in DANGEROUS_ENV.items():
        monkeypatch.setenv(key, value)
    env = scanner_env()
    assert not set(DANGEROUS_ENV) & set(env)
    assert "PATH" in {key.upper() for key in env}


def test_trivy_severity_and_unfixed_are_passed_as_flags():
    flags = scanners.TRIVY_COMMON
    assert flags[flags.index("--severity") + 1] == "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"
    assert "--ignore-unfixed=false" in scanners.TRIVY_VULN


@pytest.mark.scanners
def test_dangerous_environment_variables_have_no_effect(monkeypatch, scanners):
    """Before: TRIVY_SEVERITY=CRITICAL turned the control's sca and iac stages to MISSED."""
    monkeypatch.setenv("TRIVY_SEVERITY", "CRITICAL")
    monkeypatch.setenv("TRIVY_IGNORE_UNFIXED", "true")
    monkeypatch.setenv("GITLEAKS_CONFIG", str(FIXTURE / "missing.toml"))
    monkeypatch.setenv("PYTHONPATH", str(FIXTURE))  # holds the fake bandit.py
    result = run_control(FIXTURE, ("secrets", "sast", "sca", "iac"))
    assert {row["stage"]: row["control"] for row in result["stages"]} == {s: "CAUGHT" for s in ("secrets", "sast", "sca", "iac")}


# --- round 4 ---------------------------------------------------------------------


def test_inline_ignore_with_a_tab_inside_the_word():
    """Reviewer case: Trivy splits on single spaces, so a tab stays inside the word and the
    `ignore` pair is still found. A split on all whitespace used to miss it."""
    from gate.exceptions import inline_ignore_rules

    assert inline_ignore_rules("# " + PREFIX + "foo:\t:ignore:DS-0002") == ["DS-0002"]


def test_large_file_is_read_not_skipped(tmp_path):
    """Before: files over 5 MB were skipped. A 5.5 MB Dockerfile with an inline ignore at the end."""
    filler = ("# padding line for a large file\n" * 180_000).encode()
    (tmp_path / "Dockerfile").write_bytes(b"FROM alpine:3.20\n" + filler + ("# " + PREFIX + "ignore:DS-0005\nADD . /srv\n").encode())
    assert (tmp_path / "Dockerfile").stat().st_size > 5_500_000
    status, rules, _ = stage(tmp_path, "policy")
    assert status == "FAIL" and rules == {"inline-ignore"}


def test_unreadable_file_is_an_error(tmp_path, monkeypatch):
    import builtins

    import gate.exceptions as exceptions

    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")

    def refuse(path, *args, **kwargs):
        if str(path).endswith("Dockerfile"):
            raise PermissionError(13, "Permission denied")
        return builtins.open(path, *args, **kwargs)

    monkeypatch.setattr(exceptions, "open", refuse, raising=False)
    status, _, detail = stage(tmp_path, "policy")
    assert status == "ERROR" and "could not read Dockerfile" in detail


def test_iac_scan_uses_a_fresh_cache_and_no_cache_variables(tmp_path, monkeypatch, policy, stub_scanners):
    seen = {}
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "shared"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))

    def run(command, cwd, timeout=1500, env=None):
        seen["command"], seen["env"] = command, env
        cache = Path(command[command.index("--cache-dir") + 1])
        seen["cache_empty"] = cache.is_dir() and not any(cache.iterdir())
        return completed(1, stderr="stop")

    monkeypatch.setattr(scanners, "run", run)
    with pytest.raises(ScanError):
        scanners.scan_iac(tmp_path, policy)
    assert seen["cache_empty"] and "--skip-check-update" in seen["command"]
    assert not {"TRIVY_CACHE_DIR", "XDG_CACHE_HOME"} & {key.upper() for key in seen["env"]}


@pytest.mark.scanners
def test_planted_checks_bundle_in_a_cache_has_no_effect(tmp_path, monkeypatch, scanners):
    """Before: a cache holding policy/content with one empty rule made Trivy run no IaC checks at all."""
    for cache in (tmp_path / "trivy", tmp_path / "xdg" / "trivy"):
        (cache / "policy" / "content").mkdir(parents=True)
        (cache / "policy" / "content" / "x.rego").write_text("package user.nothing\n", encoding="utf-8")
    monkeypatch.setenv("TRIVY_CACHE_DIR", str(tmp_path / "trivy"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    row = run_control(FIXTURE, ("iac",))["stages"][0]
    assert row["control"] == "CAUGHT" and "DS-0002" in row["flagged"]


def test_the_workflow_scanner_lints_only_real_workflow_files(tmp_path, monkeypatch, policy):
    """actionlint gets regular .yml and .yaml files only, the same set the ruleset rule uses.

    Sprint report R4: the shared discovery was tested only through the
    missing-ruleset rule, so the scanner could drift back to its own glob
    unnoticed. A folder named old.yml would then reach actionlint.
    """
    folder = tmp_path / ".github" / "workflows"
    folder.mkdir(parents=True)
    shutil.copy(REPO_ROOT / ".github" / "workflows" / "security-gate.yml", folder / "security-gate.yml")
    (folder / "notes.yhtml").write_text("not: yaml\n", encoding="utf-8")
    (folder / "old.yml").mkdir()
    commands = []

    def run(command, cwd=None, **kwargs):
        commands.append(list(command))
        return completed(0, "[]")

    monkeypatch.setattr(scanners, "require_tool", lambda name, untrusted=None: (name, "0.0.0"))
    monkeypatch.setattr(scanners, "run", run)
    output = scanners.scan_workflow(tmp_path, policy)
    assert output.inputs == [".github/workflows/security-gate.yml"]
    assert len(commands) == 1
    # The whole command: the tool, its fixed options, then exactly the one workflow file.
    # Filtering on ".github/" let an extra absolute path through (follow-up review).
    command = commands[0]
    assert command[0] == "actionlint" and command[1] == "-config-file"
    assert command[3:7] == ["-shellcheck=", "-pyflakes=", "-format", "{{json .}}"]
    assert command[7:] == [".github/workflows/security-gate.yml"]
