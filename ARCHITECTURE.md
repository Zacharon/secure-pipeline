# How the reports are made

One run of the gate is shown in four places: the terminal, a Markdown summary on
GitHub, JSON files, and the tables in the [README](README.md). This page says
which module owns which part. The scanners, the workflow and the GitHub settings
are described in the README.

## Modules

| Module | What it owns |
| --- | --- |
| [`gate/model.py`](gate/model.py) | Stage statuses, what happens to a finding, and the JSON fields and counts of a stage. `public()` drops the in-memory keys before a result is written. |
| [`gate/engine.py`](gate/engine.py) | Runs the stages and gives the verdict to `gate/cli.py` and `demo.py`. |
| [`gate/report.py`](gate/report.py) | Turns a result into text, Markdown or JSON, and decides when a count may be shown. It imports only the model, so a report can be made and tested without a scanner. |
| [`gate/sarif.py`](gate/sarif.py) | Turns one stage into a SARIF 2.1.0 file for GitHub code scanning. |
| [`gate/cli.py`](gate/cli.py) | Sends a result to the terminal, the optional summary and SARIF files, and the exit code. |
| [`demo.py`](demo.py) | Runs the gate on this repository and on the insecure fixture, saves the results in `reports/`, and refreshes the README tables. |
| [`scripts/readme_tables.py`](scripts/readme_tables.py) | Builds the marked README blocks from the saved results. `--check` changes nothing and fails when a table is out of date. |
| [`tests/test_report.py`](tests/test_report.py) | Checks the report functions and the README table on made-up results. |

The files in `reports/` record past local runs. They say nothing about which
rules are active on GitHub.

## Decisions

1. **A count is shown only for a stage that finished: `PASS` or `FAIL`.** The
   README used to print `ERROR (0 failing, 0 reported only)` for a stage that had
   stopped before it counted anything. It now prints `ERROR (counts unavailable)`.
   The rule lives in one function, `evaluated_counts()`.
2. **`public()` lives with the data model.** The report code used to import the
   whole engine for this one function. The engine still exports it under its old
   name.
3. **One Markdown table function.** The gate and the README had a copy each.

## Not done yet

- The README generator expects the two saved results to belong together. It does
  not yet refuse a pair from different runs.
- The control summary counts a stage that stopped with an error among the stages
  "that ran". It could name it separately.
