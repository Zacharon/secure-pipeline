"""Nothing a pull request adds at the repository root runs inside a CI job.

CODEOWNERS owns the gate's own directories, not every file a pull request could
add at the root. `python -m` puts the working directory first on the import
path, so a root-level yaml.py ran inside the gate in place of PyYAML and the
policy stage exited 0 (sprint review, 2026-11-21). A root conftest.py or
pytest.ini would change the tests job the same way. The CI commands start
Python with -P, run the gate through scripts/run_gate.py, which adds the root
at the end of the import path, and run pytest with its configuration pinned to
tests/pytest.ini.
"""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import sys

import yaml
from conftest import REPO_ROOT

from gate.workflow_guard import GATE_STEPS

WORKFLOW = REPO_ROOT / ".github" / "workflows" / "security-gate.yml"
MARKER = "PLANTED_MODULE_RAN"
PLANT = f'import pathlib\npathlib.Path("{MARKER}").write_text("yes")\n'
SKIP = shutil.ignore_patterns(".venv", ".git", ".tools", "out", ".pytest_cache", "__pycache__")


def ci_python_commands():
    data = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    for job in data["jobs"].values():
        for step in job["steps"]:
            for line in str(step.get("run", "")).splitlines():
                if line.strip().startswith("python"):
                    yield line.strip()


def copy_of_the_repository(tmp_path):
    tree = tmp_path / "repo"
    shutil.copytree(REPO_ROOT, tree, ignore=SKIP)
    return tree


def run(tree, *arguments):
    return subprocess.run([sys.executable, *arguments], cwd=tree, capture_output=True, text=True, timeout=300, check=False)


def test_every_ci_python_command_keeps_the_root_off_the_front_of_the_path():
    """`python -P ...`, or a script under scripts/ (Python then puts scripts/, not the root, first)."""
    commands = list(ci_python_commands())
    assert len(commands) >= 8
    unsafe = [c for c in commands if not (c.startswith("python -P ") or re.match(r"python scripts/[a-z_]+\.py( |$)", c))]
    assert unsafe == []


def test_the_ci_gate_command_does_not_import_a_root_level_module(tmp_path):
    tree = copy_of_the_repository(tmp_path)
    (tree / "yaml.py").write_text(PLANT, encoding="utf-8")
    done = run(tree, "-P", "scripts/run_gate.py", "--help")
    assert done.returncode == 0, done.stderr
    assert not (tree / MARKER).exists()


def test_negative_control_python_dash_m_gate_does_import_it(tmp_path):
    tree = copy_of_the_repository(tmp_path)
    (tree / "yaml.py").write_text(PLANT, encoding="utf-8")
    run(tree, "-m", "gate", "--help")
    assert (tree / MARKER).exists()


def test_the_ci_test_command_ignores_a_root_conftest_and_config(tmp_path):
    tree = copy_of_the_repository(tmp_path)
    (tree / "conftest.py").write_text(PLANT, encoding="utf-8")
    (tree / "pytest.ini").write_text("[pytest]\naddopts = --deselect tests/test_policy.py\n", encoding="utf-8")
    command = shlex.split(GATE_STEPS["tests"])
    assert command[:2] == ["python", "-P"]
    # The CI command exactly as written, collecting only. No path is added here:
    # a path under tests/ would make pytest find tests/pytest.ini by itself and
    # hide a command that dropped the -c.
    done = run(tree, *command[1:], "--collect-only", "-p", "no:cacheprovider")
    assert done.returncode == 0, done.stdout + done.stderr
    assert not (tree / MARKER).exists()
    assert "test_policy.py" in done.stdout


def test_negative_control_without_the_pinned_config_pytest_loads_the_root_conftest(tmp_path):
    tree = copy_of_the_repository(tmp_path)
    (tree / "tests" / "pytest.ini").unlink()
    (tree / "conftest.py").write_text(PLANT, encoding="utf-8")
    run(tree, "-m", "pytest", "-q", "--collect-only", "-p", "no:cacheprovider", "tests/test_policy.py")
    assert (tree / MARKER).exists()
