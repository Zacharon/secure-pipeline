"""Rebuild the generated tables in README.md from committed files.

    python scripts/readme_tables.py           # rewrite the blocks in README.md
    python scripts/readme_tables.py --check   # exit 1 if README.md is out of date, write nothing
    python scripts/readme_tables.py --json    # print the blocks as JSON, write nothing

Every table and number in the README that describes a result sits between
`<!-- BEGIN GENERATED: name -->` and `<!-- END GENERATED: name -->` markers
and comes from here. Sources: security/policy.toml, reports/*.json (written by
demo.py), .github/rulesets/main.json and .github/workflows. No scanner runs,
so this is fast and works on any machine.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from gate.policy import load_policy  # noqa: E402
from gate.ruleset import required_contexts, workflow_check_names  # noqa: E402

README = REPO_ROOT / "README.md"
REPORTS = REPO_ROOT / "reports"
RULESET = REPO_ROOT / ".github" / "rulesets" / "main.json"
NOT_RUN_LOCALLY = "NOT RUN LOCALLY"
FROM_LINE = re.compile(r"^\s*FROM\s+(\S+)", re.IGNORECASE | re.MULTILINE)


def _table(headers: list[str], rows: list[list[str]]) -> str:
    def clean(cell: object) -> str:
        return str(cell).replace("|", "\\|")

    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(clean(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines)


def _report(name: str) -> dict | None:
    path = REPORTS / name
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _codes(ids: list[str]) -> str:
    return ", ".join(f"`{rule}`" for rule in ids) or "-"


def policy_block() -> str:
    policy = load_policy(REPO_ROOT / "security" / "policy.toml")
    gate = _report("gate.json") or {"stages": []}
    tools = {stage["stage"]: stage["tool"] for stage in gate["stages"]}
    rows = []
    for name, rules in policy.stages.items():
        if rules.mode == "any-finding":
            fails = "any finding"
        else:
            base = [severity for severity in rules.fail_on if severity in policy.fail_on]
            extra = [severity for severity in rules.fail_on if severity not in policy.fail_on]
            fails = ", ".join(base)
            if name == "sast":
                fails += " at any confidence"
            if name in ("sca", "image"):
                fails += ", fixed or not"
            if extra:
                fails += f"; also {', '.join(extra)}"
                if rules.min_confidence:
                    fails += f" at {rules.min_confidence} confidence or higher"
        rows.append([f"`{name}`", tools.get(name, "-"), fails])
    lines = [
        _table(["Stage", "Tool", "Fails the build on"], rows),
        "",
        "A vulnerability with no fixed version fails like any other"
        + (" (`unfixed = \"fail\"`, the only value the gate accepts)." if policy.unfixed == "fail" else ".")
        + " The one way to accept a finding is a dated entry in `security/exceptions.toml`:"
        f" at most {policy.max_exception_days} days, with a reason of {policy.min_reason_chars} characters or more.",
    ]
    return "\n".join(lines)


def results_block() -> str:
    gate, control = _report("gate.json"), _report("control.json")
    if not gate or not control:
        return "Reports are missing. Run `python demo.py`."
    controls = {stage["stage"]: stage for stage in control["stages"]}
    rows = []
    for stage in gate["stages"]:
        row = controls[stage["stage"]]
        if stage["status"] == "NOT RUN":
            clean = NOT_RUN_LOCALLY
        else:
            clean = f"{stage['status']} ({stage['counts']['gating']} failing, {stage['counts']['reported_only']} reported only)"
        if row["control"] == "NOT RUN":
            bad, flagged = NOT_RUN_LOCALLY, "-"
        else:
            bad, flagged = f"{row['control']} (gate status {row['gate_status']})", _codes(row["flagged"])
        rows.append([f"`{stage['stage']}`", stage["tool"], clean, bad, flagged])
    ran = [stage for stage in control["stages"] if stage["control"] != "NOT RUN"]
    caught = [stage for stage in ran if stage["control"] == "CAUGHT"]
    lines = [
        _table(
            ["Stage", "Tool", "This repository", "`fixtures/insecure`", "Finding ids that failed the gate in the fixture"],
            rows,
        ),
        "",
        f"Repository verdict: **{gate['verdict']}**. Negative control verdict: **{control['verdict']}**"
        f" ({len(caught)} of {len(ran)} stages that ran rejected the fixture,"
        f" {len(control['stages']) - len(ran)} not run locally).",
    ]
    return "\n".join(lines)


def base_images_block() -> str:
    clean, bad = _report("base-image.json"), _report("base-image-fixture.json")
    if not clean or not bad:
        return "Not generated. Run `python demo.py --base-images`."
    stage, row = clean["stages"][0], bad["stages"][0]

    def from_image(dockerfile: str) -> str:
        match = FROM_LINE.search((REPO_ROOT / dockerfile).read_text(encoding="utf-8"))
        return match.group(1).split("@")[0] if match else "?"

    rows = [
        [
            "`Dockerfile`",
            f"`{from_image('Dockerfile')}`",
            f"{stage['status']} ({stage['counts']['gating']} failing, {stage['counts']['reported_only']} reported only)",
        ],
        [
            "`fixtures/insecure/Dockerfile`",
            f"`{from_image('fixtures/insecure/Dockerfile')}`",
            f"{row['control']} (gate status {row['gate_status']}), required: {_codes(row['must_flag'])}",
        ],
    ]
    packages = sorted({f["package"] for f in stage["findings"] if f.get("disposition") == "gating"})
    lines = [_table(["Dockerfile", "Base image (FROM line)", "Image stage on the base image alone"], rows)]
    if packages:
        lines += ["", f"Packages behind the failing findings in the `Dockerfile` base image: {_codes(packages)}."]
    return "\n".join(lines)


def checks_block() -> str:
    ruleset = json.loads(RULESET.read_text(encoding="utf-8"))
    produced = workflow_check_names(REPO_ROOT, on_pull_request=True)
    rows = [
        [f"`{context}`", f"`{produced[context]}`" if context in produced else "**no workflow job produces this**"]
        for context in required_contexts(ruleset)
    ]
    return _table(["Required status check", "Produced by"], rows)


BLOCKS = {
    "gate-policy": policy_block,
    "results": results_block,
    "base-images": base_images_block,
    "required-checks": checks_block,
}


def build_blocks() -> dict[str, str]:
    return {name: build() for name, build in BLOCKS.items()}


def apply(text: str, blocks: dict[str, str]) -> str:
    """Replace the body of every generated block. A block missing from the README is an error."""
    for name, body in blocks.items():
        pattern = re.compile(
            rf"(<!-- BEGIN GENERATED: {re.escape(name)} -->\n).*?(\n<!-- END GENERATED: {re.escape(name)} -->)",
            re.DOTALL,
        )
        if not pattern.search(text):
            raise ValueError(f"README.md has no generated block named '{name}'")
        text = pattern.sub(lambda match: match.group(1) + body + match.group(2), text)
    return text


def sync(write: bool = True) -> dict:
    """Return {"blocks": ..., "up_to_date": bool}. Rewrites README.md when `write` is true."""
    blocks = build_blocks()
    current = README.read_text(encoding="utf-8")
    updated = apply(current, blocks)
    if write and updated != current:
        README.write_text(updated, encoding="utf-8", newline="\n")
    return {"blocks": blocks, "up_to_date": updated == current}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rebuild the generated tables in README.md.")
    parser.add_argument("--check", action="store_true", help="exit 1 if README.md is out of date; write nothing")
    parser.add_argument("--json", action="store_true", help="print the blocks as JSON; write nothing")
    args = parser.parse_args(argv)
    try:
        result = sync(write=not (args.check or args.json))
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    elif args.check:
        print("README.md is up to date" if result["up_to_date"] else "README.md is OUT OF DATE: run python demo.py")
    else:
        print("README.md already up to date" if result["up_to_date"] else "README.md tables rewritten")
    return 1 if args.check and not result["up_to_date"] else 0


if __name__ == "__main__":
    sys.exit(main())
