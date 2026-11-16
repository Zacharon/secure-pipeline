"""What a bad pull request would do, simulated: break the real app one way at a time.

The negative-control fixture lives under an excluded path. These tests make
sure the main scan path fails too: each one copies the real service into a
temporary directory, introduces one flaw, and requires the matching stage to
fail with the matching finding. The unmodified copy must pass, so a failure
is caused by the change and nothing else.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from conftest import FIXTURE, REPO_ROOT

from gate.engine import run_gate

STAGES = ("secrets", "sast", "sca", "iac")


@pytest.fixture()
def tree(tmp_path: Path, scanners) -> Path:
    shutil.copytree(REPO_ROOT / "app", tmp_path / "app", ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("Dockerfile", "requirements.txt"):
        shutil.copy(REPO_ROOT / name, tmp_path / name)
    return tmp_path


def gating(tree: Path, stage: str) -> tuple[str, set[str]]:
    result = run_gate(tree, (stage,))["_results"][0]
    return result.status, {finding.rule_id for finding in result.gating()}


def edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{path.name} no longer contains {old!r}; update this test"
    path.write_text(text.replace(old, new), encoding="utf-8")


@pytest.mark.scanners
def test_unmodified_copy_passes(tree):
    for stage in STAGES:
        assert gating(tree, stage) == ("PASS", set()), stage


@pytest.mark.scanners
def test_downgrading_the_dependency_to_a_vulnerable_release_fails_sca(tree):
    edit(tree / "requirements.txt", "waitress==3.0.2", "waitress==2.1.2")
    status, rules = gating(tree, "sca")
    assert status == "FAIL" and {"CVE-2024-49768", "CVE-2024-49769"} <= rules


@pytest.mark.scanners
def test_removing_the_user_instruction_fails_iac(tree):
    edit(tree / "Dockerfile", "USER 10001:10001\n", "")
    status, rules = gating(tree, "iac")
    assert status == "FAIL" and "DS-0002" in rules


@pytest.mark.scanners
def test_adding_a_shell_call_fails_sast(tree):
    unsafe = "\n\ndef ping(host):\n    import subprocess\n\n    return subprocess.call('ping ' + host, shell=True)\n"
    with open(tree / "app" / "server.py", "a", encoding="utf-8") as handle:
        handle.write(unsafe)
    status, rules = gating(tree, "sast")
    assert status == "FAIL" and "B602" in rules


@pytest.mark.scanners
def test_committing_a_hardcoded_key_fails_secrets(tree):
    # The synthetic value is copied from the fixture at run time, so this file contains no key.
    shutil.copy(FIXTURE / "settings.py", tree / "app" / "settings.py")
    status, rules = gating(tree, "secrets")
    assert status == "FAIL" and "generic-api-key" in rules


@pytest.mark.scanners
def test_a_nosec_comment_does_not_rescue_the_shell_call(tree):
    unsafe = "\n\ndef ping(host):\n    import subprocess\n\n    return subprocess.call('ping ' + host, shell=True)  # nosec\n"
    with open(tree / "app" / "server.py", "a", encoding="utf-8") as handle:
        handle.write(unsafe)
    assert gating(tree, "sast")[0] == "FAIL"
