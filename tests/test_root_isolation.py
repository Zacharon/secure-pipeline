"""Nothing a pull request adds at the repository root runs inside a CI job.

CODEOWNERS owns the gate's own directories, not every file a pull request could
add at the root. `python -m` puts the working directory first on the import
path, so a root-level yaml.py ran inside the gate in place of PyYAML and the
policy stage exited 0 (sprint review, 2026-11-21). A root conftest.py or
pytest.ini would change the tests job the same way. The CI commands start
Python with -P, run the gate through scripts/run_gate.py, which adds the root
at the end of the import path, and run pytest with its configuration pinned to
tests/pytest.ini.

These tests build small trees from code-owned paths only (gate/, scripts/,
tests/) and plant the root files themselves. They never copy the checkout's own
root: in CI that root belongs to the pull request under test, and the negative
controls below deliberately run commands that would import from it.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import sys

import yaml
from conftest import REPO_ROOT

WORKFLOW = REPO_ROOT / ".github" / "workflows" / "security-gate.yml"
MARKER = "PLANTED_MODULE_RAN"
PLANT = f'import pathlib\npathlib.Path("{MARKER}").write_text("yes")\n'
SKIP = shutil.ignore_patterns("__pycache__")
TEST_FILES = ("conftest.py", "pytest.ini", "test_policy.py")


def workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def ci_python_commands():
    for path in sorted(WORKFLOW.parent.glob("*.yml")):
        for job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].values():
            for step in job["steps"]:
                for line in str(step.get("run", "")).splitlines():
                    if line.strip().startswith("python"):
                        yield line.strip()


def ci_command(job_id, starts_with):
    """The one run line of a job that starts with the given words, as the workflow has it."""
    lines = [
        line.strip()
        for step in workflow()["jobs"][job_id]["steps"]
        for line in str(step.get("run", "")).splitlines()
        if line.strip().startswith(starts_with)
    ]
    assert len(lines) == 1, lines
    return shlex.split(lines[0])


def owned_tree(tmp_path):
    """gate/, scripts/run_gate.py and three test files: code-owned paths only."""
    tree = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "gate", tree / "gate", ignore=SKIP)
    (tree / "scripts").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "scripts" / "run_gate.py", tree / "scripts" / "run_gate.py")
    (tree / "tests").mkdir()
    for name in TEST_FILES:
        shutil.copy(REPO_ROOT / "tests" / name, tree / "tests" / name)
    shutil.copytree(REPO_ROOT / "security", tree / "security")
    return tree


def run(tree, *arguments):
    return subprocess.run([sys.executable, *arguments], cwd=tree, capture_output=True, text=True, timeout=300, check=False)


def test_the_test_tree_holds_no_file_from_the_checkout_root(tmp_path):
    """The trees below are built from owned paths; nothing at the root of the checkout is copied."""
    tree = owned_tree(tmp_path)
    assert sorted(entry.name for entry in tree.iterdir()) == ["gate", "scripts", "security", "tests"]
    root_files = [entry.name for entry in REPO_ROOT.iterdir() if entry.is_file()]
    assert root_files and not any((tree / name).exists() for name in root_files)


def test_every_ci_python_command_keeps_the_root_off_the_front_of_the_path():
    """`python -P ...`, or a script under scripts/ (Python then puts scripts/, not the root, first)."""
    commands = list(ci_python_commands())
    assert len(commands) >= 8
    unsafe = [c for c in commands if not (c.startswith("python -P ") or re.match(r"python scripts/[a-z_]+\.py( |$)", c))]
    assert unsafe == []


def test_the_ci_test_command_pins_its_config():
    """With a path under tests/ pytest would find tests/pytest.ini by itself; the -c pin says so explicitly."""
    command = ci_command("tests", "python -P -m pytest")
    assert "-c" in command and command[command.index("-c") + 1] == "tests/pytest.ini"
    assert command[-1] == "tests"


def test_the_ci_gate_command_does_not_import_a_root_level_module(tmp_path):
    tree = owned_tree(tmp_path)
    (tree / "yaml.py").write_text(PLANT, encoding="utf-8")
    launcher = ci_command("gate", "python -P scripts/run_gate.py")[:3]
    assert launcher == ["python", "-P", "scripts/run_gate.py"]
    done = run(tree, *launcher[1:], "--help")
    assert done.returncode == 0, done.stderr
    assert not (tree / MARKER).exists()


def test_negative_control_python_dash_m_gate_does_import_it(tmp_path):
    tree = owned_tree(tmp_path)
    (tree / "yaml.py").write_text(PLANT, encoding="utf-8")
    run(tree, "-m", "gate", "--help")
    assert (tree / MARKER).exists()


def test_the_ci_test_command_ignores_a_root_conftest_and_config(tmp_path):
    tree = owned_tree(tmp_path)
    (tree / "conftest.py").write_text(PLANT, encoding="utf-8")
    (tree / "pytest.ini").write_text("[pytest]\naddopts = --deselect tests/test_policy.py\n", encoding="utf-8")
    command = ci_command("tests", "python -P -m pytest")
    done = run(tree, *command[1:], "--collect-only", "-p", "no:cacheprovider")
    assert done.returncode == 0, done.stdout + done.stderr
    assert not (tree / MARKER).exists()
    assert "test_policy.py" in done.stdout


def test_negative_control_without_the_pinned_config_pytest_loads_the_root_conftest(tmp_path):
    tree = owned_tree(tmp_path)
    (tree / "tests" / "pytest.ini").unlink()
    (tree / "conftest.py").write_text(PLANT, encoding="utf-8")
    run(tree, "-m", "pytest", "-q", "--collect-only", "-p", "no:cacheprovider", "tests/test_policy.py")
    assert (tree / MARKER).exists()
