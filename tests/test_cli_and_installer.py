"""Command line behaviour, the scanner installer, and the demo service."""

from __future__ import annotations

import hashlib
import io
import json
import tomllib
import zipfile

import install_scanners
import pytest
from conftest import REPO_ROOT

from app.server import application
from gate.cli import main


def write_exceptions(tree, body: str) -> None:
    (tree / "security").mkdir()
    (tree / "security" / "exceptions.toml").write_text(body, encoding="utf-8")


EXPIRED = """\
[[exception]]
stage = "sca"
id = "CVE-0000-00000"
reason = "Accepted until the next release window, then removed."
owner = "someone"
expires = 2020-01-01
"""


def test_exit_0_when_the_stage_passes(tmp_path, capsys):
    assert main(["run", "--target", str(tmp_path), "--stage", "policy"]) == 0
    assert "Verdict: PASS" in capsys.readouterr().out


def test_exit_1_when_a_finding_fails_the_gate(tmp_path, capsys):
    write_exceptions(tmp_path, EXPIRED)
    assert main(["run", "--target", str(tmp_path), "--stage", "policy"]) == 1
    out = capsys.readouterr().out
    assert "Verdict: FAIL" in out and "exception-expired" in out


def test_json_and_text_come_from_the_same_result(tmp_path, capsys):
    write_exceptions(tmp_path, EXPIRED)
    main(["run", "--target", str(tmp_path), "--stage", "policy"])
    text = capsys.readouterr().out
    main(["run", "--target", str(tmp_path), "--stage", "policy", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "FAIL" and f"Verdict: {data['verdict']}" in text
    assert [f["rule_id"] for f in data["stages"][0]["findings"]] == ["exception-expired"]
    assert data["stages"][0]["counts"]["gating"] == 1


def test_exit_2_on_a_missing_policy_file_or_target(tmp_path, capsys):
    assert main(["run", "--target", str(tmp_path), "--stage", "policy", "--policy", str(tmp_path / "none.toml")]) == 2
    assert "error: policy file not found" in capsys.readouterr().err
    assert main(["run", "--target", str(tmp_path / "missing"), "--stage", "policy"]) == 2


def test_a_stage_asked_for_by_name_that_did_not_run_is_an_error(tmp_path, capsys):
    assert main(["run", "--target", str(tmp_path), "--stage", "image"]) == 2
    captured = capsys.readouterr()
    assert "NOT RUN" in captured.out and "did not run" in captured.err


def test_summary_is_appended_for_github(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    main(["run", "--target", str(tmp_path), "--stage", "policy", "--github-summary"])
    assert "### Security gate: PASS" in summary.read_text(encoding="utf-8")


def test_sarif_file_is_written_per_stage(tmp_path):
    out = tmp_path / "sarif"
    main(["run", "--target", str(tmp_path), "--stage", "policy", "--sarif-dir", str(out)])
    assert json.loads((out / "policy.sarif").read_text(encoding="utf-8"))["version"] == "2.1.0"


# --- scripts/install_scanners.py --------------------------------------------------


def archive(member: str, content: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr(member, content)
    return buffer.getvalue()


def spec(data: bytes, url: str = "https://github.com/example/tool/releases/download/v1/tool.zip") -> dict:
    asset = {"url": url, "sha256": hashlib.sha256(data).hexdigest(), "member": "tool.exe"}
    return {"version": "1.0.0", "assets": {install_scanners.platform_key(): asset}}


def test_installer_writes_the_binary_when_the_hash_matches(tmp_path):
    data = archive("tool.exe", b"binary")
    result = install_scanners.install("tool", spec(data), tmp_path, download=lambda url: data)
    assert result["installed"] and (tmp_path / "tool.exe").read_bytes() == b"binary"


def test_installer_refuses_a_download_whose_hash_differs(tmp_path):
    data = archive("tool.exe", b"binary")
    tampered = archive("tool.exe", b"something else")
    with pytest.raises(install_scanners.InstallError, match="SHA-256 mismatch"):
        install_scanners.install("tool", spec(data), tmp_path, download=lambda url: tampered)
    assert list(tmp_path.iterdir()) == []


def test_installer_refuses_a_url_outside_github(tmp_path):
    data = archive("tool.exe", b"binary")
    with pytest.raises(install_scanners.InstallError, match="refusing to download"):
        install_scanners.install("tool", spec(data, "https://example.invalid/tool.zip"), tmp_path, download=lambda url: data)


def test_every_pinned_tool_has_a_release_url_and_a_sha256_for_both_platforms():
    pinned = tomllib.loads((REPO_ROOT / "security" / "tools.toml").read_text(encoding="utf-8"))
    assert set(pinned) == {"trivy", "gitleaks", "actionlint", "cosign"}
    for name, tool in pinned.items():
        assert set(tool["assets"]) == {"linux-amd64", "windows-amd64"}
        for asset in tool["assets"].values():
            assert asset["url"].startswith(f"https://github.com/") and f"/v{tool['version']}/" in asset["url"], name
            assert len(asset["sha256"]) == 64 and int(asset["sha256"], 16) >= 0


def test_installer_writes_a_release_that_is_a_plain_binary_only_when_the_hash_matches(tmp_path):
    data = b"\x7fELF not an archive"
    pinned = spec(data, "https://github.com/o/r/releases/download/v1.0.0/tool-linux-amd64")
    pinned["assets"][install_scanners.platform_key()]["binary"] = True
    with pytest.raises(install_scanners.InstallError, match="SHA-256 mismatch"):
        install_scanners.install("tool", pinned, tmp_path, download=lambda url: data + b"x")
    assert list(tmp_path.iterdir()) == []
    assert install_scanners.install("tool", pinned, tmp_path, download=lambda url: data)["installed"]
    assert (tmp_path / "tool.exe").read_bytes() == data


def test_a_plain_install_fetches_the_scanners_and_not_the_signing_tool():
    pinned = tomllib.loads((REPO_ROOT / "security" / "tools.toml").read_text(encoding="utf-8"))
    assert install_scanners.default_tools(pinned) == ["trivy", "gitleaks", "actionlint"]


# --- the demo service ----------------------------------------------------------


def call(method: str, path: str) -> tuple[str, dict, dict]:
    captured = {}

    def start_response(status, headers):
        captured["status"], captured["headers"] = status, dict(headers)

    body = b"".join(application({"REQUEST_METHOD": method, "PATH_INFO": path}, start_response))
    return captured["status"], captured["headers"], json.loads(body)


def test_service_routes():
    assert call("GET", "/healthz")[::2] == ("200 OK", {"status": "ok"})
    assert call("GET", "/nope")[0] == "404 Not Found"
    assert call("POST", "/")[0] == "405 Method Not Allowed"
    assert call("GET", "/")[1]["X-Content-Type-Options"] == "nosniff"


def test_dockerfile_pins_the_base_image_by_digest_and_sets_a_numeric_user():
    text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert len([line for line in text.splitlines() if line.startswith("FROM ")]) == 1
    assert "@sha256:" in next(line for line in text.splitlines() if line.startswith("FROM "))
    assert "\nUSER 10001:10001\n" in text
