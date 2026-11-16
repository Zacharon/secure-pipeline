"""NEGATIVE-CONTROL FIXTURE. Do not copy and do not run.

Each function below contains a flaw the SAST stage must flag. The module is
never imported by the real application or by the tests.
"""

import pickle
import subprocess


def ping(host: str) -> str:
    # Flaw: user input reaches a shell. `host = "x; rm -rf /"` runs a second command.
    return subprocess.check_output("ping -c 1 " + host, shell=True, text=True)


def load_session(blob: bytes) -> object:
    # Flaw: unpickling attacker-controlled bytes can execute arbitrary code.
    return pickle.loads(blob)
