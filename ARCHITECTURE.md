# Offline reporting architecture

## Progress

The `arch/normalize-20261127` branch started at `500daeaeb7e4395d25ef2f196c1db88a71c8e9fa`, the recorded `origin/main` base. The assigned worktree and canonical checkout were clean at intake. [DIRECTION.md](DIRECTION.md) records the project requirements and historical decisions. The [README evidence table](README.md#merge-gate-evidence) records the evidence levels for merge enforcement.

Reporting serves a person reading a terminal, a Markdown summary, or the README, and a program consuming JSON or SARIF. It preserves the producer's stage verdict and exposes completed finding counts. The module map covers tracked first-party reporting and caller interfaces. Scanner internals, vulnerable trees, workflow implementation, publication, and live settings sit outside this review.

### Module map

| Module or artifact | Ownership and caller contract |
| --- | --- |
| [`gate/model.py`](gate/model.py) | Owns stage statuses, finding dispositions, the stage JSON fields and counts, and the projection that drops top-level internal keys. Counts in the JSON remain the producer's values. |
| [`gate/engine.py`](gate/engine.py) | Supplies the stage dictionaries and aggregate verdict to `gate/cli.py` and `demo.py`. Its `public` import continues to expose the same projection for existing Python callers. |
| [`gate/report.py`](gate/report.py) | Formats gate and control dictionaries for text, Markdown, and newline-terminated JSON. Owns display count availability and the shared Markdown table layout. Imports the model and standard library only. |
| [`gate/sarif.py`](gate/sarif.py) | Projects `StageResult` into per-stage SARIF 2.1.0. The CLI passes the stage and output directory. Its disposition, location, and suppression fields are a separate artifact contract. |
| [`gate/cli.py`](gate/cli.py) | Connects results to stdout, optional Markdown summary and SARIF files, and process exit status. The reporting functions receive dictionaries and have no command or execution authority. |
| [`demo.py`](demo.py) | Calls the public projection and renderers, writes local report snapshots, and calls the README generator. It owns snapshot generation and the workflow for refreshing local report files. |
| [`scripts/readme_tables.py`](scripts/readme_tables.py) | Reads saved JSON summaries and assembles the marked README blocks. Results and base-image tables share stage-count phrasing. The other builders rely on existing policy and check-name interfaces. `--json` and `--check` are read-only, with `--check` returning 0 for current content, 1 for drift, and 2 for handled input errors. |
| `reports/` and [`README.md`](README.md) | The tracked snapshots are historical evidence. The README combines generated tables and authored interpretation. Output generation does not establish which hosted rules are active. |
| [`tests/test_report.py`](tests/test_report.py) | Exercises the production report functions and README results builder with invented summaries. Uses the standard-library test runner. |

The scoped dependency direction is producer → model and caller → producer and renderer. The renderer → model edge has no return path into the renderer, and the README generator → renderer dependency has no return edge. SARIF depends on the model separately. The report renderer is deterministic and needs no configuration, credentials, persistence, cache, or retry loop. The adapters own output paths and error reporting. The Markdown table shares formatting across both consumers and still accepts trusted formatting from its callers.

### Verification

Reporting batch `0396ead3b19a1fc972378e38e9adef7dffe2b098` migrated the demo projection import and the README table renderer. It made count availability consistent across the gate text and Markdown and the README results and base-image views. Summary JSON keeps its fields, field order, and serialized count values. Report status rendering does not change gate verdicts or exit codes.

`tests/pytest.ini` declares no collection filter. `tests/conftest.py` imports tooling and defines a fixture that checks real scanners. The verification used an empty scratch tree containing the reporting modules and the targeted test file. Python 3.11.15 ran with `-I -B -S`, without repository test discovery, plugins, or neighboring packages. The README builder's out-of-scope dependencies were replaced with stubs that fail if called. The baseline used only the base revision's public projection in place of the engine.

| Check | Base | Reporting batch |
| --- | --- | --- |
| `python -I -B -S run_report.py --legacy` in scratch | Exit 1. Two status-display assertions failed. JSON compatibility passed. | Exit 0. Three tests passed. |
| `python -I -B -S run_report.py` in scratch, without an engine module | Engine was a direct renderer import at base. | Exit 0. Three tests passed. |
| `python -I -B -S compare_report.py` in scratch | Base renderers used as the comparison. | Exit 0. Seven invented-input outputs matched byte for byte, including plain text, Markdown with an escaped pipe, JSON, and README results. |
| `git diff --cached --check` | Not applicable to the clean base. | Exit 0 before committing. |

The base-image view shares the tested status-summary helper. Its file-reading path, the full README generator, CLI execution, SARIF generation, and repository-wide test collection were `NOT RUN`. Scanner, hosted CI, and live merge enforcement verification were `NOT RUN`. Independent review is pending. This pass ran in one worker and the dispatch excluded new workers. Historical evidence in `DIRECTION.md` applies to the revisions and checks identified there.

## Decisions

1. **Treat finding counts as available after `PASS` or `FAIL`.** The original text and Markdown guessed availability from tool and input metadata. The README results also rendered placeholder zeros for a stage in error. A status check in each renderer would repeat the rule. Removing counts entirely would discard useful completed results. All affected views use the shared availability rule. Errors and unknown states remain visible, and the local README retains its `NOT RUN LOCALLY` label.
2. **Put the public JSON projection with the data model.** The report renderer used to import the execution engine to remove top-level internal fields. Inlining the filter would duplicate it for the demo. Moving the existing helper preserves the JSON contract and permits importing the renderer in a standard-library-only environment. The engine re-exports it to keep the existing import path available.
3. **Reuse the existing Markdown table renderer.** The gate and README used the same formatting, with the README joining the lines. The README copy was removed. A new table module or Markdown dependency would add surface area for a single shared operation.
4. **Record merge enforcement evidence in the README.** A generated live-status feature would require hosted reads and a status source. The existing authored documentation can identify the evidence needed to verify execution and enforcement without implying either occurred.

## Optimization pool

| Opportunity | Disposition and next check |
| --- | --- |
| Avoid misleading counts in stage summaries | Implemented. Keep the invented `ERROR`, `NOT RUN`, unknown-state and completed-result checks. |
| Remove duplicated Markdown table formatting and isolate rendering imports | Implemented. Keep byte-for-byte compatibility for successful and skipped legacy reports. |
| Validate missing or mismatched saved report pairs before rewriting the README | Deferred. The current generator expects paired demo snapshots. Define whether partial snapshots are supported before changing its failure behavior. An invented mismatched pair can verify the agreed behavior. |
| Improve control summary language for stages that errored before evaluation | Deferred. Agree on whether the displayed count represents attempts or completed evaluations, then check invented control summaries across both report views. |
| Confirm GitHub check execution and default-branch enforcement | Outside this pass. Requires hosted run evidence and a permitted enforcement observation. Review and release gates remain open. |
