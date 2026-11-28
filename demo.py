"""Run the security gate locally, the same way CI does, and write the reports.

    python demo.py                 # gate the repository, run the negative control, write reports/
    python demo.py --json          # same, and print the combined result as JSON
    python demo.py --base-images   # also scan both Dockerfile base images straight from the registry

Two runs, one gate (`gate/`, policy in security/policy.toml):

1. The repository itself. Every stage must PASS.
2. fixtures/insecure, a tree that is wrong on purpose. Every stage must FAIL
   and report the findings listed in fixtures/insecure/expected.toml.

Exit code 0 means both held. 1 means the repository has a finding that fails
the build, or the gate missed something in the fixture. 2 means a stage could
not run (for example a scanner is not installed).

The image stage needs a built container image. Without Docker it is reported
as NOT RUN LOCALLY; CI builds the image and runs it. Pass --image and
--control-image if you have built them yourself.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import readme_tables  # noqa: E402  (scripts/readme_tables.py)

from gate.engine import run_control, run_gate  # noqa: E402
from gate.model import ERROR, FAIL, public  # noqa: E402
from gate.policy import PolicyError  # noqa: E402
from gate.report import control_text, gate_text, to_json  # noqa: E402

REPORTS = REPO_ROOT / "reports"
FIXTURE = REPO_ROOT / "fixtures" / "insecure"
FROM_LINE = re.compile(r"^\s*FROM\s+(\S+)", re.IGNORECASE | re.MULTILINE)
BASE_IMAGE_NOTE = (
    "BASE IMAGE ONLY. Trivy pulled this image from the registry. It is the FROM line of the\n"
    "Dockerfile, not the image the Dockerfile builds, so later RUN steps are not reflected.\n"
)


def write(name: str, text: str) -> None:
    REPORTS.mkdir(exist_ok=True)
    (REPORTS / name).write_text(text, encoding="utf-8", newline="\n")


def base_image(dockerfile: Path) -> str:
    match = FROM_LINE.search(dockerfile.read_text(encoding="utf-8"))
    if not match:
        raise PolicyError(f"no FROM line in {dockerfile.name}")
    return match.group(1)


def run(args: argparse.Namespace) -> tuple[dict, int]:
    gate = run_gate(REPO_ROOT, image=args.image)
    control = run_control(FIXTURE, image=args.control_image)
    write("gate.txt", gate_text(gate))
    write("gate.json", to_json(gate))
    write("control.txt", control_text(control))
    write("control.json", to_json(control))
    # The same fixture run, finding by finding: what a failing build looks like.
    write("fixture-findings.txt", gate_text(control["_gate"]))
    write("fixture-findings.json", to_json(control["_gate"]))
    combined = {"gate": public(gate), "control": public(control)}
    verdicts = [gate["verdict"], control["verdict"]]

    if args.base_images:
        clean = run_gate(REPO_ROOT, ("image",), image=base_image(REPO_ROOT / "Dockerfile"))
        bad = run_control(FIXTURE, ("image",), image=base_image(FIXTURE / "Dockerfile"))
        write("base-image.txt", BASE_IMAGE_NOTE + "\n" + gate_text(clean))
        write("base-image.json", to_json(clean))
        write("base-image-fixture.txt", BASE_IMAGE_NOTE + "\n" + control_text(bad))
        write("base-image-fixture.json", to_json(bad))
        combined["base_image"] = public(clean)
        combined["base_image_fixture"] = public(bad)
        # The unhardened base image is expected to have findings. Only a scan
        # that could not run, or a fixture image the gate let through, counts.
        if clean["verdict"] == ERROR:
            verdicts.append(ERROR)
        verdicts.append(bad["verdict"])

    try:
        readme_tables.sync()
    except (OSError, ValueError) as error:
        raise PolicyError(f"reports were written, but README.md could not be refreshed: {error}") from None
    if ERROR in verdicts:
        return combined, 2
    if FAIL in verdicts or "MISSED" in verdicts:
        return combined, 1
    return combined, 0


def summary(combined: dict, code: int) -> str:
    lines = ["", "=== 1. This repository (every stage must PASS) ===", ""]
    lines += [f"  {s['stage']:<9} {s['status']:<8} {s['tool']}" for s in combined["gate"]["stages"]]
    lines += [f"  verdict: {combined['gate']['verdict']}", ""]
    lines += ["=== 2. fixtures/insecure (every stage must FAIL: CAUGHT) ===", ""]
    lines += [
        f"  {s['stage']:<9} {s['control']:<8} gate status {s['gate_status']:<8} {len(s['flagged'])} finding id(s) failed the gate"
        for s in combined["control"]["stages"]
    ]
    lines += [f"  verdict: {combined['control']['verdict']}", ""]
    if "base_image" in combined:
        clean, bad = combined["base_image"]["stages"][0], combined["base_image_fixture"]["stages"][0]
        lines += [
            "=== 3. Base images, pulled from the registry (not the built images) ===",
            "",
            f"  Dockerfile FROM image:          {clean['status']}, {clean['counts']['gating']} finding(s) fail the build",
            f"  fixture Dockerfile FROM image:  {bad['control']}, gate status {bad['gate_status']}",
            "",
        ]
    not_run = [s["stage"] for s in combined["gate"]["stages"] if s["status"] == "NOT RUN"]
    if not_run:
        lines.append(f"NOT RUN LOCALLY: {', '.join(not_run)} (needs a built container image; CI builds one).")
    lines.append("Reports written to reports/. README tables refreshed from them.")
    lines.append({0: "Result: OK", 1: "Result: FAILED", 2: "Result: ERROR, a stage could not run (see above)"}[code])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the gate on this repository and on the insecure fixture.")
    parser.add_argument("--json", action="store_true", help="print the combined result as JSON instead of text")
    parser.add_argument("--image", help="built image of ./Dockerfile, to run the image stage locally")
    parser.add_argument("--control-image", help="built image of fixtures/insecure/Dockerfile, for the control")
    parser.add_argument(
        "--base-images",
        action="store_true",
        help="also scan the FROM image of both Dockerfiles from the registry (needs network, no Docker)",
    )
    args = parser.parse_args(argv)
    try:
        combined, code = run(args)
    except PolicyError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(combined, indent=2))
    else:
        print(summary(combined, code), end="")
        for stage in combined["gate"]["stages"]:
            if stage["status"] == ERROR:
                print(f"error: [{stage['stage']}] {stage['detail']}", file=sys.stderr)
        for stage in combined["control"]["stages"]:
            if stage["control"] in (ERROR, "MISSED"):
                print(f"error: [{stage['stage']}] {stage['detail']}", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
