"""The claim this repository makes, tested with the real scanners.

1. The gate FAILS on fixtures/insecure, in every stage, for the listed reasons.
2. The same gate PASSES on this repository.

Either one alone proves little. A gate that only ever passes may be checking
nothing; a gate that only ever fails is noise.

The image stage needs a built container image, so it is NOT RUN here. CI
builds both images and runs it (the `gate / image` and `negative control` jobs).
"""

from __future__ import annotations

import json
import re

import pytest
import readme_tables
from conftest import FIXTURE, REPO_ROOT

from gate.engine import run_control, run_gate
from gate.model import PATH_EXCLUDED

LOCAL_STAGES = ("policy", "workflow", "secrets", "sast", "sca", "iac")


@pytest.fixture(scope="module")
def control(scanners) -> dict:
    return run_control(FIXTURE)


@pytest.fixture(scope="module")
def gate(scanners) -> dict:
    return run_gate(REPO_ROOT)


@pytest.mark.scanners
@pytest.mark.parametrize("stage", LOCAL_STAGES)
def test_every_stage_fails_on_the_insecure_fixture(control, stage):
    row = next(row for row in control["stages"] if row["stage"] == stage)
    assert row["gate_status"] == "FAIL", row["detail"]
    assert row["control"] == "CAUGHT", row["detail"]
    assert set(row["must_flag"]) <= set(row["flagged"])


@pytest.mark.scanners
def test_control_verdict_is_caught_and_only_the_image_stage_did_not_run(control):
    assert control["verdict"] == "CAUGHT"
    assert [row["stage"] for row in control["stages"] if row["control"] == "NOT RUN"] == ["image"]


@pytest.mark.scanners
def test_fixture_ignore_files_and_invalid_exceptions_hide_nothing(control):
    """The fixture ships a .trivyignore and three bad exceptions naming these exact findings."""
    flagged = {row["stage"]: row["flagged"] for row in control["stages"]}
    assert {"CVE-2024-49768", "CVE-2024-49769"} <= set(flagged["sca"])
    assert "B602" in flagged["sast"]
    assert "DS-0002" in flagged["iac"]
    excepted = [f for result in control["_gate"]["_results"] for f in result.findings if f.disposition == "excepted"]
    assert excepted == []


@pytest.mark.scanners
@pytest.mark.parametrize("stage", LOCAL_STAGES)
def test_every_stage_passes_on_this_repository(gate, stage):
    result = next(result for result in gate["_results"] if result.stage == stage)
    assert result.status == "PASS", [finding.to_dict() for finding in result.gating()] or result.detail


@pytest.mark.scanners
def test_the_path_exclusion_only_drops_fixture_findings_and_says_how_many(gate):
    excluded = [f for result in gate["_results"] for f in result.findings if f.disposition == PATH_EXCLUDED]
    assert excluded, "the main scan should still see the fixture and count what it drops"
    assert all(f.path.startswith("fixtures/insecure/") for f in excluded)
    by_stage = {result.stage: result.count(PATH_EXCLUDED) for result in gate["_results"]}
    assert all(by_stage[stage] > 0 for stage in ("secrets", "sast", "sca", "iac"))


# --- committed reports (no scanner needed) --------------------------------------


def report(name: str) -> dict:
    return json.loads((REPO_ROOT / "reports" / name).read_text(encoding="utf-8"))


def test_committed_reports_show_a_passing_gate_and_a_caught_control():
    gate, control = report("gate.json"), report("control.json")
    assert gate["verdict"] == "PASS"
    assert {s["stage"]: s["status"] for s in gate["stages"]} == {**{stage: "PASS" for stage in LOCAL_STAGES}, "image": "NOT RUN"}
    assert control["verdict"] == "CAUGHT"
    assert {s["stage"]: s["control"] for s in control["stages"]} == {**{stage: "CAUGHT" for stage in LOCAL_STAGES}, "image": "NOT RUN"}


# A drive letter followed by a slash or backslash (but not the "s://" of a URL), or a Linux home directory.
MACHINE_PATH = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/](?!/)|/home/")


def test_machine_path_pattern_matches_what_it_should():
    assert MACHINE_PATH.search("D:" + "\\" + "work") and MACHINE_PATH.search("D:/work") and MACHINE_PATH.search("/home/runner/x")
    assert not MACHINE_PATH.search("see https://example.invalid/x") and not MACHINE_PATH.search("requirements.txt: waitress 2.1.2")


def test_committed_reports_contain_no_machine_paths_and_no_secret_value():
    needle = "3d5083035dd2" + "a2cd90120e25"  # start of the synthetic fixture value, split so this line is not a finding
    for path in sorted((REPO_ROOT / "reports").iterdir()):
        text = path.read_text(encoding="utf-8")
        assert not MACHINE_PATH.search(text), path.name
        assert needle not in text, path.name


def test_readme_tables_match_the_committed_reports():
    assert readme_tables.sync(write=False)["up_to_date"], "run: python demo.py"
