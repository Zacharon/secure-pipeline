"""List the files a branch changes that are part of the gate itself.

    python scripts/gate_changes.py --base origin/main
    python scripts/gate_changes.py --base origin/main --json
    python scripts/gate_changes.py --base origin/main --github-summary   # CI: also write the job summary

A pull request is judged by the gate code on its own branch, so a pull
request that edits the workflow, gate/, the policy or the tests can change
how it is itself judged. This script does not block anything. It makes such
a change visible in the job summary. The block is code-owner review, set in
the branch ruleset. "Part of the gate" means a path matching GATE_PATH_PATTERNS
in gate/ruleset.py, the same list the CODEOWNERS check uses.

Exit 0 when it could compare, 2 when git could not (for example, the base
branch was not fetched).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.append(str(REPO_ROOT))  # last, so a root-level file cannot replace a module

from gate.ruleset import is_gate_file  # noqa: E402
from gate.tools import find_git, scanner_env  # noqa: E402


def gate_files(changed: list[str]) -> list[str]:
    return sorted(path for path in changed if is_gate_file(path))


def changed_files(base: str, cwd: Path = REPO_ROOT) -> list[str]:
    git = find_git()
    if not git:
        raise RuntimeError("git not found")
    result = subprocess.run(
        [git, "diff", "--name-only", "-z", f"{base}...HEAD"],
        cwd=cwd,
        env=scanner_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"git diff against {base} failed: {result.stderr.strip()}")
    return [path for path in result.stdout.split("\0") if path]


def summary(base: str, files: list[str]) -> str:
    if not files:
        return f"This change edits none of the gate's own files (compared with {base})."
    lines = [
        f"**This change edits the gate itself** ({len(files)} file(s), compared with {base}). "
        "These checks ran with the edited version, so a green result here does not show the old gate would pass it. "
        "The branch ruleset requires code-owner review for these files.",
        "",
    ]
    return "\n".join(lines + [f"- `{path}`" for path in files]) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="List changed files that belong to the gate itself.")
    parser.add_argument("--base", required=True, help="ref to compare with, for example origin/main")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--github-summary", action="store_true", help="also append to the file named by GITHUB_STEP_SUMMARY")
    args = parser.parse_args(argv)
    try:
        files = gate_files(changed_files(args.base))
    except (OSError, RuntimeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    text = summary(args.base, files)
    print(json.dumps({"base": args.base, "gate_files_changed": files}, indent=2) if args.json else text, end="\n" if args.json else "")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if args.github_summary and summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write("### Changes to the gate\n\n" + text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
