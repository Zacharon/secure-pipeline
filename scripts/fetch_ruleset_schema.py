"""Extract the "create a repository ruleset" request schema from GitHub's OpenAPI description.

    python scripts/fetch_ruleset_schema.py            # download the pinned commit, rewrite the schema file
    python scripts/fetch_ruleset_schema.py --json     # same, and print a summary as JSON
    python scripts/fetch_ruleset_schema.py --source api.github.com.json   # use a file already downloaded

The output, security/schemas/github-ruleset-create.schema.json, is what
tests/test_ruleset.py validates .github/rulesets/main.json against. The
source is pinned to one commit of github/rest-api-description, so rerunning
this script gives the same bytes until SOURCE_COMMIT is changed on purpose.
Standard library only. The download is about 14 MB.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from install_scanners import InstallError, fetch  # https-only download helper, same directory

REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT = REPO_ROOT / "security" / "schemas" / "github-ruleset-create.schema.json"
SOURCE_REPO = "github/rest-api-description"
SOURCE_COMMIT = "2a33d9cc5d1dc6ca603b908e0796454af88c1999"  # main on 2026-11-14
SOURCE_PATH = "descriptions-next/api.github.com/api.github.com.json"  # OpenAPI 3.1, which uses JSON Schema 2020-12
SOURCE_URL = f"https://raw.githubusercontent.com/{SOURCE_REPO}/{SOURCE_COMMIT}/{SOURCE_PATH}"
OPERATION = ("/repos/{owner}/{repo}/rulesets", "post")
PREFIX = "#/components/schemas/"


def _references(node: object) -> set[str]:
    """Names of every component schema referenced anywhere under `node`."""
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and isinstance(value, str) and value.startswith(PREFIX):
                found.add(value[len(PREFIX) :])
            else:
                found |= _references(value)
    elif isinstance(node, list):
        for item in node:
            found |= _references(item)
    return found


def extract(description: dict) -> dict:
    """Return a standalone JSON Schema: the request body plus every schema it refers to."""
    path, method = OPERATION
    try:
        body = description["paths"][path][method]["requestBody"]["content"]["application/json"]["schema"]
    except KeyError as error:
        raise SystemExit(f"error: the OpenAPI description has no {method.upper()} {path} request schema ({error})")
    components = description["components"]["schemas"]
    needed: dict[str, dict] = {}
    queue = sorted(_references(body))
    while queue:
        name = queue.pop()
        if name in needed:
            continue
        needed[name] = components[name]
        queue += sorted(_references(components[name]) - set(needed))
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$comment": (
            f"Request body of {method.upper()} {path}, extracted by scripts/fetch_ruleset_schema.py from "
            f"{SOURCE_REPO} commit {SOURCE_COMMIT}, file {SOURCE_PATH}. Do not edit by hand."
        ),
        **body,
        "components": {"schemas": {name: needed[name] for name in sorted(needed)}},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rewrite the committed GitHub ruleset request schema.")
    parser.add_argument("--source", help="path to an already downloaded api.github.com.json (default: download)")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        if args.source:
            raw = Path(args.source).read_bytes()
        else:
            raw = fetch(SOURCE_URL)
        description = json.loads(raw)
    except (InstallError, OSError, ValueError) as error:
        print(f"error: could not read the OpenAPI description: {error}", file=sys.stderr)
        return 2
    schema = extract(description)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    summary = {
        "output": OUTPUT.relative_to(REPO_ROOT).as_posix(),
        "source_commit": SOURCE_COMMIT,
        "openapi": description.get("openapi"),
        "component_schemas": len(schema["components"]["schemas"]),
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"wrote {summary['output']} from {SOURCE_REPO}@{SOURCE_COMMIT[:12]} "
            f"(OpenAPI {summary['openapi']}, {summary['component_schemas']} component schemas)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
