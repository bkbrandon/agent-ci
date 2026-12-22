"""Tests for actions/zero-pii/action.yml, release-zero-pii.yml, and reusable-security-ci.yml."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
ACTION_YML = REPO_ROOT / "actions" / "zero-pii" / "action.yml"
RELEASE_WORKFLOW_YML = REPO_ROOT / ".github" / "workflows" / "release-zero-pii.yml"
REUSABLE_SECURITY_YML = REPO_ROOT / ".github" / "workflows" / "reusable-security-ci.yml"

SHA_PINNED_USES_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")
TEMPLATE_EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)


def _load_yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path} did not parse as a YAML mapping"
    return data


def _find_step_by_id(steps: list[dict[str, Any]], step_id: str) -> dict[str, Any]:
    for step in steps:
        if step.get("id") == step_id:
            return step
    raise AssertionError(f"Step with id={step_id!r} not found")


def _assert_no_template_in_run_and_valid_bash(steps: list[dict[str, Any]], label: str) -> None:
    for idx, step in enumerate(steps):
        run_script = step.get("run")
        if not run_script:
            continue
        step_name = step.get("name", f"step[{idx}]")
        assert not TEMPLATE_EXPR_RE.search(run_script), (
            f"{label} step {step_name!r} interpolates ${{{{ ... }}}} directly in run:"
        )
        shell = step.get("shell", "bash")
        if "bash" in str(shell):
            res = subprocess.run(
                ["bash", "-n"],
                input=run_script,
                text=True,
                capture_output=True,
                check=False,
            )
            assert res.returncode == 0, f"bash -n failed for {label} step {step_name!r}: {res.stderr}"


def _assert_uses_sha_pinned(steps: list[dict[str, Any]], label: str) -> None:
    for idx, step in enumerate(steps):
        uses = step.get("uses")
        if not uses:
            continue
        if uses.startswith("$/") or uses.startswith("./"):
            continue
        step_name = step.get("name", f"step[{idx}]")
        assert SHA_PINNED_USES_RE.match(uses), (
            f"{label} step {step_name!r} uses unpinned action reference: {uses!r}"
        )


def _run_step_script(
    script: str,
    env: dict[str, str],
    cwd: Path,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", script],
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def _parse_github_output(path: Path) -> dict[str, str]:
    outputs: dict[str, str] = {}
    if not path.exists():
        return outputs
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, val = line.split("=", 1)
            outputs[key] = val
    return outputs


def test_action_yaml_schema_and_security_invariants() -> None:
    action = _load_yaml(ACTION_YML)
    assert action["runs"]["using"] == "composite"

    inputs = action["inputs"]
    for expected in (
        "root",
        "config",
        "enforcement",
        "sarif-out",
        "meta-out",
        "go-version",
        "scanner-dir",
        "blocked-digests",
        "token-salt",
        "skip-setup-go",
        "binary-version",
        "binary-sha256",
        "binary-repo",
    ):
        assert expected in inputs, f"Missing input {expected!r} in {ACTION_YML}"

    assert inputs["binary-version"]["default"] == ""
    assert inputs["binary-sha256"]["default"] == ""
    assert inputs["binary-repo"]["default"] == "bkbrandon/agent-ci"

    steps = action["runs"]["steps"]
    _assert_uses_sha_pinned(steps, "actions/zero-pii/action.yml")
    _assert_no_template_in_run_and_valid_bash(steps, "actions/zero-pii/action.yml")

    setup_go_steps = [s for s in steps if str(s.get("uses", "")).startswith("actions/setup-go@")]
    assert len(setup_go_steps) == 1
    setup_go = setup_go_steps[0]
    assert setup_go["with"]["cache"] is False
    assert "steps.mode.outputs.use_binary != 'true'" in str(setup_go.get("if", ""))
    assert "inputs.skip-setup-go != 'true'" in str(setup_go.get("if", ""))

    scan_step = _find_step_by_id(steps, "scan")
    assert "--proto '=https' --tlsv1.2" in scan_step["run"]
    assert "sha256sum -c -" in scan_step["run"]


def test_release_workflow_security_and_build_invariants() -> None:
    workflow = _load_yaml(RELEASE_WORKFLOW_YML)
    # PyYAML 1.1 parses bare 'on:' as boolean True.
    triggers = workflow.get("on", workflow.get(True))
    assert isinstance(triggers, dict)
    assert "zero-pii-v*" in triggers["push"]["tags"]
    assert "workflow_dispatch" in triggers
    assert "tag" in triggers["workflow_dispatch"]["inputs"]

    assert workflow["permissions"] == {}
    jobs = workflow["jobs"]
    assert len(jobs) == 1
    release_job = next(iter(jobs.values()))
    assert release_job["permissions"] == {"contents": "write"}
    assert release_job["timeout-minutes"] <= 15

    steps = release_job["steps"]
    _assert_uses_sha_pinned(steps, "release-zero-pii.yml")
    _assert_no_template_in_run_and_valid_bash(steps, "release-zero-pii.yml")

    checkout_steps = [s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert len(checkout_steps) == 1
    assert checkout_steps[0]["with"]["persist-credentials"] is False

    setup_go_steps = [s for s in steps if str(s.get("uses", "")).startswith("actions/setup-go@")]
    assert len(setup_go_steps) == 1
    assert setup_go_steps[0]["with"]["cache"] is False

    combined_runs = "\n".join(str(s.get("run", "")) for s in steps)
    assert "go test -race" in combined_runs
    assert "CGO_ENABLED=0 GOOS=linux GOARCH=amd64" in combined_runs
    assert "-trimpath" in combined_runs
    assert '-ldflags="-s -w"' in combined_runs
    assert "SHA256SUMS" in combined_runs
    assert "gh release" in combined_runs

    publish_steps = [s for s in steps if "gh release" in str(s.get("run", ""))]
    assert len(publish_steps) == 1
    assert publish_steps[0]["env"]["GH_TOKEN"] == "${{ github.token }}"


def test_reusable_security_ci_forwards_zero_pii_binary_inputs() -> None:
    workflow = _load_yaml(REUSABLE_SECURITY_YML)
    assert workflow["permissions"] == {}

    triggers = workflow.get("on", workflow.get(True))
    call_inputs = triggers["workflow_call"]["inputs"]
    assert call_inputs["zero_pii_binary_version"]["default"] == ""
    assert call_inputs["zero_pii_binary_sha256"]["default"] == ""

    steps = workflow["jobs"]["security-scan"]["steps"]
    _assert_uses_sha_pinned(steps, "reusable-security-ci.yml")
    _assert_no_template_in_run_and_valid_bash(steps, "reusable-security-ci.yml")

    zero_pii_step = _find_step_by_id(steps, "zero_pii")
    assert zero_pii_step["uses"] == "$/actions/zero-pii"
    with_map = zero_pii_step["with"]
    assert with_map["binary-version"] == "${{ inputs.zero_pii_binary_version }}"
    assert with_map["binary-sha256"] == "${{ inputs.zero_pii_binary_sha256 }}"
    assert with_map["binary-repo"] == "${{ inputs.engine_repo }}"

    checkout_engine = next(s for s in steps if s.get("name") == "Checkout engine repository for Zero-PII")
    stage_engine = next(s for s in steps if s.get("name") == "Stage Zero-PII engine outside target workspace")
    for step in (checkout_engine, stage_engine):
        cond = str(step.get("if", ""))
        assert "inputs.zero_pii_binary_version != ''" in cond
        assert "inputs.zero_pii_binary_sha256 != ''" in cond
        assert "runner.os == 'Linux'" in cond
        assert "runner.arch == 'X64'" in cond


@pytest.mark.parametrize(
    ("version", "sha256", "repo", "runner_os", "runner_arch", "expect_ok", "expect_use_binary"),
    [
        ("", "", "example-org/example-repo", "Linux", "X64", True, "false"),
        ("v0.1.0", "a" * 64, "example-org/example-repo", "Linux", "X64", True, "true"),
        ("v1.2.3-rc.1", "0123456789abcdef" * 4, "example-org/example-repo", "Linux", "X64", True, "true"),
        ("v0.1.0", "a" * 64, "example-org/example-repo", "macOS", "ARM64", True, "false"),
        ("v0.1.0", "a" * 64, "example-org/example-repo", "Linux", "ARM64", True, "false"),
        # Fail-closed partial inputs
        ("v0.1.0", "", "example-org/example-repo", "Linux", "X64", False, None),
        ("", "a" * 64, "example-org/example-repo", "Linux", "X64", False, None),
        # Fail-closed malformed sha256
        ("v0.1.0", "A" * 64, "example-org/example-repo", "Linux", "X64", False, None),
        ("v0.1.0", "a" * 63, "example-org/example-repo", "Linux", "X64", False, None),
        ("v0.1.0", "g" * 64, "example-org/example-repo", "Linux", "X64", False, None),
        # Fail-closed malformed version / traversal
        ("0.1.0", "a" * 64, "example-org/example-repo", "Linux", "X64", False, None),
        ("v0.1.0/../evil", "a" * 64, "example-org/example-repo", "Linux", "X64", False, None),
        ("v0.1.0-..1", "a" * 64, "example-org/example-repo", "Linux", "X64", False, None),
        # Fail-closed malformed repo
        ("v0.1.0", "a" * 64, "../evil/repo", "Linux", "X64", False, None),
        ("v0.1.0", "a" * 64, "owner/repo/extra", "Linux", "X64", False, None),
        ("v0.1.0", "a" * 64, "https://example.com/a/b", "Linux", "X64", False, None),
    ],
)
def test_action_mode_validation_behavior(
    tmp_path: Path,
    version: str,
    sha256: str,
    repo: str,
    runner_os: str,
    runner_arch: str,
    expect_ok: bool,
    expect_use_binary: str | None,
) -> None:
    action = _load_yaml(ACTION_YML)
    mode_step = _find_step_by_id(action["runs"]["steps"], "mode")
    gh_out = tmp_path / "github_output"
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_OUTPUT": str(gh_out),
        "BINARY_VERSION": version,
        "BINARY_SHA256": sha256,
        "BINARY_REPO": repo,
        "TARGET_OS": runner_os,
        "TARGET_ARCH": runner_arch,
    }
    res = _run_step_script(mode_step["run"], env=env, cwd=tmp_path)
    if expect_ok:
        assert res.returncode == 0, f"Unexpected failure: {res.stdout}\n{res.stderr}"
        assert _parse_github_output(gh_out)["use_binary"] == expect_use_binary
    else:
        assert res.returncode != 0, f"Expected fail-closed non-zero exit, got 0: {res.stdout}"


def _build_synthetic_tarball(tmp_path: Path, marker_file: Path, *, symlink: bool = False) -> tuple[Path, str]:
    tarball = tmp_path / "zero-pii_v0.1.0_linux_amd64.tar.gz"
    if symlink:
        with tarfile.open(tarball, "w:gz") as tf:
            info = tarfile.TarInfo(name="zero-pii")
            info.type = tarfile.SYMTYPE
            info.linkname = "/bin/true"
            tf.addfile(info)
    else:
        fake_bin = tmp_path / "zero-pii"
        fake_bin.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            f'printf "%s\\n" "$*" > "{marker_file}"\n'
            'out=""\n'
            'while [[ $# -gt 0 ]]; do\n'
            '  if [[ "$1" == "--out" ]]; then out="$2"; shift 2; else shift; fi\n'
            'done\n'
            'printf \'{"version":"2.1.0","runs":[{"results":[]}]}\\n\' > "${out}"\n',
            encoding="utf-8",
        )
        fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)
        with tarfile.open(tarball, "w:gz") as tf:
            tf.add(fake_bin, arcname="zero-pii")
        fake_bin.unlink()

    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    return tarball, digest


def _install_curl_stub(bin_dir: Path, tarball: Path, args_log: Path) -> None:
    curl_stub = bin_dir / "curl"
    curl_stub.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'printf "%s\\n" "$*" > "{args_log}"\n'
        'out=""\n'
        'while [[ $# -gt 0 ]]; do\n'
        '  if [[ "$1" == "-o" ]]; then out="$2"; shift 2; else shift; fi\n'
        'done\n'
        f'cp "{tarball}" "${{out}}"\n',
        encoding="utf-8",
    )
    curl_stub.chmod(curl_stub.stat().st_mode | stat.S_IXUSR)


def test_action_scan_verified_binary_happy_path_and_relative_paths(tmp_path: Path) -> None:
    action = _load_yaml(ACTION_YML)
    scan_step = _find_step_by_id(action["runs"]["steps"], "scan")

    work_dir = tmp_path / "workspace"
    (work_dir / "repo").mkdir(parents=True)
    cfg_file = work_dir / "repo" / ".zero-pii.json"
    cfg_file.write_text("{}\n", encoding="utf-8")

    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir()
    marker = tmp_path / "invoked_args.txt"
    curl_log = tmp_path / "curl_args.txt"
    tarball, digest = _build_synthetic_tarball(tmp_path, marker)
    _install_curl_stub(stub_bin, tarball, curl_log)

    gh_out = tmp_path / "github_output"
    gh_summary = tmp_path / "github_summary"
    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()

    env = {
        "PATH": f"{stub_bin}:{os.environ['PATH']}",
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_OUTPUT": str(gh_out),
        "GITHUB_STEP_SUMMARY": str(gh_summary),
        "GITHUB_ACTION_PATH": str(ACTION_YML.parent),
        "SCAN_ROOT": "repo",
        "SCAN_CONFIG": "repo/.zero-pii.json",
        "ENFORCEMENT": "blocking",
        "SARIF_OUT": "out/zero-pii.sarif",
        "META_OUT": "out/zero-pii.meta.json",
        "SCANNER_DIR": "",
        "ZERO_PII_BLOCKED_DIGESTS": "",
        "ZERO_PII_SALT": "",
        "USE_BINARY": "true",
        "BINARY_VERSION": "v0.1.0",
        "BINARY_SHA256": digest,
        "BINARY_REPO": "example-org/example-repo",
    }

    res = _run_step_script(scan_step["run"], env=env, cwd=work_dir)
    assert res.returncode == 0, f"Scan step failed: {res.stdout}\n{res.stderr}"

    curl_args = curl_log.read_text(encoding="utf-8")
    assert "--proto =https --tlsv1.2" in curl_args
    assert (
        "https://github.com/example-org/example-repo/releases/download/"
        "zero-pii-v0.1.0/zero-pii_v0.1.0_linux_amd64.tar.gz"
    ) in curl_args

    invoked = marker.read_text(encoding="utf-8")
    assert f"--root {(work_dir / 'repo').resolve()}" in invoked
    assert f"--config {cfg_file.resolve()}" in invoked
    assert f"--out {(work_dir / 'out' / 'zero-pii.sarif').resolve()}" in invoked

    meta = json.loads((work_dir / "out" / "zero-pii.meta.json").read_text(encoding="utf-8"))
    assert meta["scanner"] == "zero-pii"
    assert meta["status"] == "clean"
    assert meta["findings_count"] == 0
    assert _parse_github_output(gh_out)["count"] == "0"


def test_action_scan_fails_closed_on_sha256_mismatch_even_when_advisory(tmp_path: Path) -> None:
    action = _load_yaml(ACTION_YML)
    scan_step = _find_step_by_id(action["runs"]["steps"], "scan")

    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir()
    marker = tmp_path / "should_never_run.txt"
    curl_log = tmp_path / "curl_args.txt"
    tarball, digest = _build_synthetic_tarball(tmp_path, marker)
    _install_curl_stub(stub_bin, tarball, curl_log)

    wrong_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()

    env = {
        "PATH": f"{stub_bin}:{os.environ['PATH']}",
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_OUTPUT": str(tmp_path / "github_output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "github_summary"),
        "GITHUB_ACTION_PATH": str(ACTION_YML.parent),
        "SCAN_ROOT": ".",
        "SCAN_CONFIG": "",
        "ENFORCEMENT": "advisory",
        "SARIF_OUT": "zero-pii.sarif",
        "META_OUT": "zero-pii.meta.json",
        "SCANNER_DIR": "",
        "ZERO_PII_BLOCKED_DIGESTS": "",
        "ZERO_PII_SALT": "",
        "USE_BINARY": "true",
        "BINARY_VERSION": "v0.1.0",
        "BINARY_SHA256": wrong_digest,
        "BINARY_REPO": "example-org/example-repo",
    }

    res = _run_step_script(scan_step["run"], env=env, cwd=tmp_path)
    assert res.returncode != 0
    assert not marker.exists(), "Unverified binary must never be executed on SHA-256 mismatch"


def test_action_scan_rejects_symlink_binary_in_tarball(tmp_path: Path) -> None:
    action = _load_yaml(ACTION_YML)
    scan_step = _find_step_by_id(action["runs"]["steps"], "scan")

    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir()
    marker = tmp_path / "unused.txt"
    curl_log = tmp_path / "curl_args.txt"
    tarball, digest = _build_synthetic_tarball(tmp_path, marker, symlink=True)
    _install_curl_stub(stub_bin, tarball, curl_log)

    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()

    env = {
        "PATH": f"{stub_bin}:{os.environ['PATH']}",
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_OUTPUT": str(tmp_path / "github_output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "github_summary"),
        "GITHUB_ACTION_PATH": str(ACTION_YML.parent),
        "SCAN_ROOT": ".",
        "SCAN_CONFIG": "",
        "ENFORCEMENT": "blocking",
        "SARIF_OUT": "zero-pii.sarif",
        "META_OUT": "zero-pii.meta.json",
        "SCANNER_DIR": "",
        "ZERO_PII_BLOCKED_DIGESTS": "",
        "ZERO_PII_SALT": "",
        "USE_BINARY": "true",
        "BINARY_VERSION": "v0.1.0",
        "BINARY_SHA256": digest,
        "BINARY_REPO": "example-org/example-repo",
    }

    res = _run_step_script(scan_step["run"], env=env, cwd=tmp_path)
    assert res.returncode != 0


def test_action_scan_fallback_uses_go_run_when_use_binary_false(tmp_path: Path) -> None:
    action = _load_yaml(ACTION_YML)
    scan_step = _find_step_by_id(action["runs"]["steps"], "scan")

    stub_bin = tmp_path / "stub_bin"
    stub_bin.mkdir()
    go_log = tmp_path / "go_args.txt"
    go_stub = stub_bin / "go"
    go_stub.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'printf "%s\\n" "$*" > "{go_log}"\n'
        'out=""\n'
        'while [[ $# -gt 0 ]]; do\n'
        '  if [[ "$1" == "--out" ]]; then out="$2"; shift 2; else shift; fi\n'
        'done\n'
        'printf \'{"version":"2.1.0","runs":[{"results":[]}]}\\n\' > "${out}"\n',
        encoding="utf-8",
    )
    go_stub.chmod(go_stub.stat().st_mode | stat.S_IXUSR)

    scanner_dir = tmp_path / "scanner_src"
    scanner_dir.mkdir()
    gh_out = tmp_path / "github_output"

    env = {
        "PATH": f"{stub_bin}:{os.environ['PATH']}",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(gh_out),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "github_summary"),
        "GITHUB_ACTION_PATH": str(ACTION_YML.parent),
        "SCAN_ROOT": ".",
        "SCAN_CONFIG": "",
        "ENFORCEMENT": "blocking",
        "SARIF_OUT": "zero-pii.sarif",
        "META_OUT": "zero-pii.meta.json",
        "SCANNER_DIR": str(scanner_dir),
        "ZERO_PII_BLOCKED_DIGESTS": "",
        "ZERO_PII_SALT": "",
        "USE_BINARY": "false",
        "BINARY_VERSION": "",
        "BINARY_SHA256": "",
        "BINARY_REPO": "example-org/example-repo",
    }

    res = _run_step_script(scan_step["run"], env=env, cwd=tmp_path)
    assert res.returncode == 0, f"Fallback scan failed: {res.stdout}\n{res.stderr}"
    go_args = go_log.read_text(encoding="utf-8")
    assert f"run -C {scanner_dir} ./cmd/zero-pii scan" in go_args
    assert _parse_github_output(gh_out)["count"] == "0"


@pytest.mark.parametrize(
    ("dispatch_tag", "ref_type", "ref_name", "expect_ok", "expect_tag", "expect_version"),
    [
        ("", "tag", "zero-pii-v0.1.0", True, "zero-pii-v0.1.0", "v0.1.0"),
        ("zero-pii-v1.2.3-rc.1", "branch", "main", True, "zero-pii-v1.2.3-rc.1", "v1.2.3-rc.1"),
        ("", "branch", "main", False, None, None),
        ("v0.1.0", "branch", "main", False, None, None),
        ("zero-pii-v1.0.0;id", "branch", "main", False, None, None),
        ("zero-pii-v1.0.0-..1", "branch", "main", False, None, None),
    ],
)
def test_release_workflow_resolve_tag_behavior(
    tmp_path: Path,
    dispatch_tag: str,
    ref_type: str,
    ref_name: str,
    expect_ok: bool,
    expect_tag: str | None,
    expect_version: str | None,
) -> None:
    workflow = _load_yaml(RELEASE_WORKFLOW_YML)
    resolve_step = _find_step_by_id(workflow["jobs"]["release"]["steps"], "resolve")
    gh_out = tmp_path / "github_output"
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_OUTPUT": str(gh_out),
        "DISPATCH_TAG": dispatch_tag,
        "REF_TYPE": ref_type,
        "REF_NAME": ref_name,
    }
    res = _run_step_script(resolve_step["run"], env=env, cwd=tmp_path)
    if expect_ok:
        assert res.returncode == 0, f"Tag resolution failed: {res.stdout}\n{res.stderr}"
        outputs = _parse_github_output(gh_out)
        assert outputs["tag"] == expect_tag
        assert outputs["version"] == expect_version
    else:
        assert res.returncode != 0
