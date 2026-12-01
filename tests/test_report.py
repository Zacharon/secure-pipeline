"""Reporting contracts for invented summaries, with no scanner execution."""

import json
import sys
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest.mock import patch

from gate.model import ERROR, FAIL, NOT_RUN, PASS, StageResult
from gate.report import gate_markdown, gate_text, to_json


def stage_summary(name: str, status: str) -> dict:
    return StageResult(
        stage=name,
        status=status,
        tool="example-tool",
        inputs=["invented-input"],
        detail="invented summary",
    ).to_dict()


def gate_summary(*stages: dict) -> dict:
    return {
        "kind": "gate",
        "target": "invented-target",
        "policy": {"fail_on": ["HIGH"], "path_exclusions": []},
        "verdict": ERROR,
        "stages": list(stages),
    }


class ReportTests(unittest.TestCase):
    def test_text_and_markdown_only_show_counts_after_evaluation(self):
        result = gate_summary(
            stage_summary("evaluated", PASS),
            stage_summary("aborted", ERROR),
            stage_summary("unrun", NOT_RUN),
            stage_summary("unrecognized", "UNRECOGNIZED"),
        )

        text_rows = {line.split()[0]: line.split()[-4:] for line in gate_text(result).splitlines() if line}
        self.assertEqual(text_rows["evaluated"], ["0"] * 4)
        for name in ("aborted", "unrun", "unrecognized"):
            self.assertEqual(text_rows[name], ["-"] * 4)

        markdown = gate_markdown(result)
        self.assertIn("| evaluated | PASS | example-tool | 0 | 0 | 0 | 0 |", markdown)
        self.assertIn("| aborted | ERROR | example-tool | - | - | - | - |", markdown)
        self.assertIn("| unrun | NOT RUN | example-tool | - | - | - | - |", markdown)
        self.assertIn("| unrecognized | UNRECOGNIZED | example-tool | - | - | - | - |", markdown)

    def test_readme_results_distinguish_completed_unavailable_and_unrun(self):
        # Load the repository file even when site-packages provides a scripts package.
        script = Path(__file__).resolve().parents[1] / "scripts" / "readme_tables.py"
        spec = spec_from_file_location("readme_tables", script)
        assert spec is not None and spec.loader is not None
        readme_tables = module_from_spec(spec)
        with patch.object(sys, "path", sys.path.copy()):
            spec.loader.exec_module(readme_tables)

        completed = stage_summary("evaluated", FAIL)
        completed["counts"]["gating"] = 2
        gate = gate_summary(completed, stage_summary("aborted", ERROR), stage_summary("unrun", NOT_RUN))
        control = {
            "verdict": "ERROR",
            "stages": [
                {"stage": "evaluated", "control": "CAUGHT", "gate_status": FAIL, "flagged": ["EXAMPLE-1"]},
                {"stage": "aborted", "control": ERROR, "gate_status": ERROR, "flagged": []},
                {"stage": "unrun", "control": NOT_RUN},
            ],
        }
        summaries = {"gate.json": gate, "control.json": control}

        with patch.object(readme_tables, "_report", side_effect=summaries.__getitem__):
            markdown = readme_tables.results_block()

        self.assertIn("| `evaluated` | example-tool | FAIL (2 failing, 0 reported only) |", markdown)
        self.assertIn("| `aborted` | example-tool | ERROR (counts unavailable) |", markdown)
        self.assertIn("| `unrun` | example-tool | NOT RUN LOCALLY | NOT RUN LOCALLY | - |", markdown)

    def test_json_preserves_status_counts_and_public_field_order(self):
        result = gate_summary(stage_summary("aborted", ERROR))
        result["_results"] = object()
        public_result = {key: value for key, value in result.items() if key != "_results"}

        self.assertEqual(to_json(result), json.dumps(public_result, indent=2) + "\n")


if __name__ == "__main__":
    unittest.main()
