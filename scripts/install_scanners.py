"""Download the pinned scanner binaries into .tools/bin and verify each hash.

    python scripts/install_scanners.py              # all scanners
    python scripts/install_scanners.py trivy cosign # named tools, including ones marked default = false
    python scripts/install_scanners.py trivy        # one tool
    python scripts/install_scanners.py --json

Versions, URLs and SHA-256 values come from security/tools.toml. A download
whose hash differs is deleted and the script exits non-zero. Standard library
only, so it runs before any dependency is installed.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import io
import json
import platform
import stat
import sys
import tarfile
import tomllib
import urllib.parse
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_FILE = REPO_ROOT / "security" / "tools.toml"
DEFAULT_DESTINATION = REPO_ROOT / ".tools" / "bin"
ALLOWED_PREFIX = "https://github.com/"


class InstallError(Exception):
    pass


def platform_key() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64"}.get(machine, machine)
    return f"{system}-{arch}"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str, redirects: int = 5) -> bytes:
    """HTTPS GET that follows redirects only to other HTTPS URLs.

    The first URL must be on github.com. Release downloads redirect to a
    storage host; that is allowed because the SHA-256 check below does not
    depend on which host served the bytes.
    """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise InstallError(f"refusing a download that is not https: {url}")
    connection = http.client.HTTPSConnection(parts.hostname, timeout=300)
    try:
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        connection.request("GET", path, headers={"User-Agent": "install-tools", "Accept": "*/*"})
        response = connection.getresponse()
        if response.status in (301, 302, 303, 307, 308):
            location = response.getheader("Location")
            if not location or redirects == 0:
                raise InstallError(f"too many redirects while downloading {url}")
            return fetch(urllib.parse.urljoin(url, location), redirects - 1)
        if response.status != 200:
            raise InstallError(f"download failed with HTTP {response.status}: {url}")
        return response.read()
    finally:
        connection.close()


def extract_member(archive: bytes, url: str, member: str) -> bytes:
    """Return one file from a .tar.gz or .zip held in memory. Nothing else is unpacked."""
    if url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            try:
                return bundle.read(member)
            except KeyError:
                raise InstallError(f"{member} is not in the archive") from None
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        try:
            handle = bundle.extractfile(member)
        except KeyError:
            handle = None
        if handle is None:
            raise InstallError(f"{member} is not in the archive")
        return handle.read()


def install(name: str, spec: dict, destination: Path, download=fetch) -> dict:
    key = platform_key()
    asset = spec.get("assets", {}).get(key)
    if not asset:
        raise InstallError(f"security/tools.toml has no {name} asset for {key}")
    if not asset["url"].startswith(ALLOWED_PREFIX):
        raise InstallError(f"{name}: refusing to download from outside {ALLOWED_PREFIX}")
    archive = download(asset["url"])
    actual = sha256(archive)
    if actual != asset["sha256"]:
        raise InstallError(
            f"{name}: SHA-256 mismatch. Expected {asset['sha256']}, got {actual}. Nothing was installed."
        )
    # Some releases publish the executable itself (`binary = true`), not an archive.
    binary = archive if asset.get("binary") else extract_member(archive, asset["url"], asset["member"])
    destination.mkdir(parents=True, exist_ok=True)
    path = destination / asset["member"]
    path.write_bytes(binary)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return {"tool": name, "version": spec["version"], "platform": key, "sha256": actual, "installed": True}


def default_tools(pinned: dict) -> list[str]:
    """What a run with no names installs: every tool not marked `default = false`."""
    return [name for name, spec in pinned.items() if spec.get("default", True)]


def main(argv: list[str] | None = None) -> int:
    with open(TOOLS_FILE, "rb") as handle:
        pinned = tomllib.load(handle)
    parser = argparse.ArgumentParser(description="Install the pinned, hash-verified scanner binaries.")
    parser.add_argument("tools", nargs="*", help=f"tools to install: {', '.join(pinned)} (default: {', '.join(default_tools(pinned))})")
    parser.add_argument("--dest", default=str(DEFAULT_DESTINATION), help="directory to install into (default: .tools/bin)")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    unknown = [name for name in args.tools if name not in pinned]
    if unknown:
        parser.error(f"unknown tool {', '.join(unknown)}; choose from {', '.join(pinned)}")

    results, failed = [], False
    for name in args.tools or default_tools(pinned):
        try:
            results.append(install(name, pinned[name], Path(args.dest)))
        except (InstallError, OSError) as error:
            failed = True
            results.append({"tool": name, "version": pinned[name]["version"], "installed": False, "error": str(error)})

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for item in results:
            if item["installed"]:
                print(f"installed {item['tool']} {item['version']} ({item['platform']}), sha256 verified")
            else:
                print(f"FAILED {item['tool']} {item['version']}: {item['error']}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
