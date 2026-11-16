"""Command line for the gate. CI jobs and demo.py both go through main()."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
from pathlib import Path

from gate import STAGES
from gate.engine import POLICY_FILE, run_control, run_gate
from gate.model import ERROR, FAIL, NOT_RUN
from gate.policy import PolicyError
from gate.report import control_markdown, control_text, gate_markdown, gate_text, to_json
from gate.sarif import write_sarif
from gate.scanners import ScanError, write_sbom
from gate.tools import REPO_ROOT, ToolError

EXIT_OK, EXIT_FAILED, EXIT_ERROR = 0, 1, 2
CONTROL_TARGET = "fixtures/insecure"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m gate",
        description="Security gate. Reads security/policy.toml and fails on findings the policy does not allow.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text, target in (
        ("run", "Gate a tree that should be clean. Exit 0 = pass, 1 = findings, 2 = could not run.", "."),
        (
            "control",
            "Gate a tree that is insecure on purpose. Exit 0 only if every stage rejects it.",
            CONTROL_TARGET,
        ),
    ):
        command = commands.add_parser(name, help=text, description=text)
        command.add_argument("--target", default=target, help=f"directory to scan (default: {target})")
        command.add_argument(
            "--stage", action="append", choices=STAGES, help="stage to run; repeat for several (default: all)"
        )
        command.add_argument("--image", help="container image reference for the image stage")
        command.add_argument("--policy", default=str(POLICY_FILE), help="policy file (default: security/policy.toml)")
        command.add_argument("--json", action="store_true", help="print the result as JSON instead of text")
        command.add_argument("--today", help=argparse.SUPPRESS)  # fixed date for tests
        command.add_argument(
            "--require-all",
            action="store_true",
            help="treat a stage that did not run as an error (CI uses this so NOT RUN can never read as a pass)",
        )
        command.add_argument(
            "--github-summary",
            action="store_true",
            help="also append a Markdown summary to the file named by GITHUB_STEP_SUMMARY",
        )
        if name == "run":
            command.add_argument("--sarif-dir", help="write one SARIF file per stage into this directory")
    sbom = commands.add_parser("sbom", help="Write a CycloneDX SBOM for a container image.")
    sbom.add_argument("--image", required=True, help="container image reference")
    sbom.add_argument("--output", required=True, help="file to write, for example out/sbom.cdx.json")
    return parser


def _resolve_target(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else (REPO_ROOT / path if not path.exists() else path.resolve())


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "sbom":
        try:
            version = write_sbom(args.image, Path(args.output).resolve())
        except (ScanError, ToolError) as error:
            print(f"error: {error}", file=sys.stderr)
            return EXIT_ERROR
        print(f"CycloneDX SBOM for {args.image} written to {args.output} (trivy {version})")
        return EXIT_OK
    stages = tuple(stage for stage in STAGES if stage in args.stage) if args.stage else STAGES
    try:
        today = dt.date.fromisoformat(args.today) if args.today else None
    except ValueError:
        print("error: --today must look like 2026-12-31", file=sys.stderr)
        return EXIT_ERROR
    runner = run_gate if args.command == "run" else run_control
    try:
        result = runner(_resolve_target(args.target), stages, args.image, Path(args.policy), today)
    except PolicyError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR

    if args.command == "run":
        text, markdown = gate_text(result), gate_markdown(result)
        stage_results = result["_results"]
        if args.sarif_dir:
            for stage_result in stage_results:
                if stage_result.status in ("PASS", FAIL):
                    write_sarif(stage_result, Path(args.sarif_dir))
        statuses = [stage_result.status for stage_result in stage_results]
    else:
        text, markdown = control_text(result), control_markdown(result)
        statuses = [row["control"] for row in result["stages"]]

    print(to_json(result) if args.json else text, end="")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if args.github_summary and summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(markdown + "\n")

    # A stage that was asked for by name and did not run is an error, not a pass.
    if (args.stage or args.require_all) and NOT_RUN in statuses:
        print("error: a requested stage did not run", file=sys.stderr)
        return EXIT_ERROR
    if result["verdict"] == ERROR:
        return EXIT_ERROR
    if result["verdict"] in (FAIL, "MISSED"):
        return EXIT_FAILED
    return EXIT_OK
