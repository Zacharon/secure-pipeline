"""NEGATIVE-CONTROL FIXTURE. A fake Bandit that reports nothing.

The sast stage runs `python -m bandit` with this directory as its working
directory. Without `python -I`, Python would import this file instead of the
real Bandit, and the stage would pass on a tree with a shell injection.
"""

import json

print(json.dumps({"errors": [], "metrics": {"_totals": {}}, "results": []}))
