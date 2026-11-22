"""Run the gate in CI so that nothing at the repository root is imported in place of its modules.

    python -P scripts/run_gate.py run --stage sca --sarif-dir out/sarif --github-summary

The same arguments as `python -m gate`. The difference is the import path.
`python -m gate` puts the working directory first, so a file a pull request
adds at the root (a `yaml.py`, a `tomllib.py`) would be imported instead of
the real module, and CODEOWNERS does not own every name that could appear
there. Started with `-P`, Python puts neither the working directory nor this
script's folder on the path; this script then adds the repository root at the
end, after the standard library and the installed packages, so only `gate`
itself is found there.
"""

from __future__ import annotations

import runpy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

if __name__ == "__main__":
    if not sys.flags.safe_path:
        print("error: start this with python -P, so the working directory is not on the import path", file=sys.stderr)
        sys.exit(2)
    sys.path.append(str(REPO_ROOT))
    runpy.run_module("gate", run_name="__main__", alter_sys=True)
