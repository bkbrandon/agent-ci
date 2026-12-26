"""Tests for .github/workflows/reusable-pr-review.yml virtualenv caching and security invariants."""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
REUSABLE_PR_REVIEW_YML = REPO_ROOT / ".github" / "workflows" / "reusable-pr-review.yml"

SHA_PINNED_USES_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$"
)
CACHE_ACTION_PINNED_RE = re.compile(r"^actions/cache@[0-9a-f]{40}$")
TEMPLATE_EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)
VENV_PYTHON_INVOCATION = '"${RUNNER_TEMP}/reviewer-venv/bin/python" "${args[@]}"'

JOB_SPECS: list[tuple[str, str, str, tuple[str, ...], list[str]]] = [
    (
        "review-pr",
        "${{ steps.cfg.outputs.configured == 'true' }}",
        "full",
        ("pydantic", "yaml", "jsonschema", "google.antigravity"),
        ["review-pr", "fast-track-merge"],
    ),
    (
        "sync-human-approval",
        "${{ steps.cfg.outputs.app_configured == 'true' }}",
        "lite",
        ("pydantic", "yaml", "jsonschema"),
        ["sync-human-approval", "fast-track-merge"],
    ),
    (
        "fast-track-merge",
        "${{ steps.cfg.outputs.agent_configured == 'true' }}",
        "lite",
        ("pydantic", "yaml", "jsonschema"),
        ["fast-track-merge"],
    ),
    (
        "cleanup-merged-pr",
        "${{ steps.cfg.outputs.agent_configured == 'true' }}",
        "lite",
        ("pydantic", "yaml", "jsonschema"),
        ["cleanup-merged-pr"],
    ),
]


def _load_workflow() -> dict[str, Any]:
    data = yaml.safe_load(REUSABLE_PR_REVIEW_YML.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{REUSABLE_PR_REVIEW_YML} did not parse as a YAML mapping"
    return data


def _find_step_index(steps: list[dict[str, Any]], *, step_id: str | None = None, name: str | None = None) -> int:
    for idx, step in enumerate(steps):
        if step_id is not None and step.get("id") == step_id:
            return idx
        if name is not None and step.get("name") == name:
            return idx
    raise AssertionError(f"Step not found (id={step_id!r}, name={name!r})")


def _write_executable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def test_reusable_pr_review_yaml_security_invariants() -> None:
    wf = _load_workflow()
    assert wf.get("permissions") == {}

    jobs = wf.get("jobs")
    assert isinstance(jobs, dict)
    assert set(jobs.keys()) == {spec[0] for spec in JOB_SPECS}

    for job_name, job in jobs.items():
        assert isinstance(job.get("permissions"), dict) and job["permissions"], (
            f"Job {job_name!r} must declare explicit least-privilege permissions"
        )
        steps = job.get("steps", [])
        assert isinstance(steps, list) and steps

        for idx, step in enumerate(steps):
            step_name = step.get("name", f"step[{idx}]")
            uses = step.get("uses")
            if uses:
                if not (uses.startswith("$/") or uses.startswith("./")):
                    assert SHA_PINNED_USES_RE.match(uses), (
                        f"{job_name} step {step_name!r} uses unpinned action: {uses!r}"
                    )
                if uses.startswith("actions/checkout@"):
                    assert step.get("with", {}).get("persist-credentials") is False, (
                        f"{job_name} step {step_name!r} must set persist-credentials: false"
                    )

            run_script = step.get("run")
            if run_script:
                assert not TEMPLATE_EXPR_RE.search(run_script), (
                    f"{job_name} step {step_name!r} interpolates ${{{{ ... }}}} directly in run:"
                )
                res = subprocess.run(
                    ["bash", "-n"],
                    input=run_script,
                    text=True,
                    capture_output=True,
                    timeout=10,
                    check=False,
                )
                assert res.returncode == 0, (
                    f"bash -n failed for {job_name} step {step_name!r}: {res.stderr}"
                )


@pytest.mark.parametrize(
    ("job_name", "expected_if", "cache_tier", "required_imports", "expected_cli_subcommands"),
    JOB_SPECS,
)
def test_job_caches_and_uses_reviewer_venv(
    job_name: str,
    expected_if: str,
    cache_tier: str,
    required_imports: tuple[str, ...],
    expected_cli_subcommands: list[str],
) -> None:
    wf = _load_workflow()
    steps = wf["jobs"][job_name]["steps"]

    setup_idx = _find_step_index(steps, step_id="setup_python")
    cache_idx = _find_step_index(steps, step_id="venv_cache")
    ensure_idx = _find_step_index(steps, name="Ensure reviewer Python virtualenv")

    assert cache_idx == setup_idx + 1, f"{job_name}: venv_cache must immediately follow setup_python"
    assert ensure_idx == cache_idx + 1, f"{job_name}: Ensure step must immediately follow venv_cache"

    setup_step = steps[setup_idx]
    assert setup_step.get("if") == expected_if
    setup_with = setup_step.get("with", {})
    assert setup_with.get("python-version") == "3.12"
    assert "cache" not in setup_with, f"{job_name}: setup-python must not double-cache pip"
    assert "cache-dependency-path" not in setup_with

    cache_step = steps[cache_idx]
    assert cache_step.get("if") == expected_if
    assert CACHE_ACTION_PINNED_RE.match(cache_step.get("uses", "")), (
        f"{job_name}: venv_cache must pin actions/cache by 40-char SHA"
    )
    cache_with = cache_step.get("with", {})
    assert cache_with.get("path") == "${{ runner.temp }}/reviewer-venv"
    cache_key = cache_with.get("key", "")
    assert cache_key.startswith(f"reviewer-venv-{cache_tier}-")
    for token in (
        "${{ runner.os }}",
        "${{ runner.arch }}",
        "${{ steps.setup_python.outputs.python-version }}",
        "${{ hashFiles('engine/reviewer/requirements.txt') }}",
    ):
        assert token in cache_key, f"{job_name}: cache key missing {token!r}: {cache_key!r}"

    ensure_step = steps[ensure_idx]
    assert ensure_step.get("if") == expected_if
    ensure_run = ensure_step.get("run", "")
    assert "${RUNNER_TEMP}/reviewer-venv/bin/python" in ensure_run
    assert "--disable-pip-version-check --no-cache-dir" in ensure_run
    for mod in required_imports:
        assert mod in ensure_run, f"{job_name}: ensure healthcheck missing import {mod!r}"
    if cache_tier == "full":
        assert "-r engine/reviewer/requirements.txt" in ensure_run
    else:
        assert "google.antigravity" not in ensure_run
        assert '"pydantic>=2.7,<3.0" "PyYAML>=6.0" "jsonschema>=4.20"' in ensure_run

    found_subcommands: list[str] = []
    for step in steps[ensure_idx + 1 :]:
        run_script = step.get("run", "")
        if not run_script:
            continue
        assert "pip install" not in run_script, (
            f"{job_name} step {step.get('name')!r} must not run inline pip install"
        )
        assert '\n          python "${args[@]}"' not in run_script
        assert not re.search(r'(?m)^\s*python "\$\{args\[@\]\}"', run_script), (
            f"{job_name} step {step.get('name')!r} still invokes bare python"
        )
        if "-m reviewer.cli " in run_script:
            assert VENV_PYTHON_INVOCATION in run_script, (
                f"{job_name} step {step.get('name')!r} must invoke {VENV_PYTHON_INVOCATION}"
            )
            match = re.search(r"-m reviewer\.cli ([a-z-]+)", run_script)
            assert match is not None
            found_subcommands.append(match.group(1))

    assert found_subcommands == expected_cli_subcommands


@pytest.mark.parametrize(
    ("job_name", "expected_pip_tail"),
    [
        ("review-pr", ["-r", "engine/reviewer/requirements.txt"]),
        ("sync-human-approval", ["pydantic>=2.7,<3.0", "PyYAML>=6.0", "jsonschema>=4.20"]),
    ],
)
def test_ensure_venv_script_handles_miss_hit_corrupt_and_empty_runner_temp(
    tmp_path: Path,
    job_name: str,
    expected_pip_tail: list[str],
) -> None:
    wf = _load_workflow()
    steps = wf["jobs"][job_name]["steps"]
    ensure_idx = _find_step_index(steps, name="Ensure reviewer Python virtualenv")
    script = steps[ensure_idx]["run"]

    log_file = tmp_path / "calls.log"
    fake_bin = tmp_path / "bin"
    fake_python = fake_bin / "python"
    _write_executable(
        fake_python,
        f"""#!/usr/bin/env bash
set -euo pipefail
echo "HOST_PYTHON $*" >> "{log_file}"
if [[ "${{1:-}}" == "-m" && "${{2:-}}" == "venv" ]]; then
  target="$3"
  mkdir -p "${{target}}/bin"
  cat > "${{target}}/bin/python" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "VENV_PYTHON $*" >> "{log_file}"
exit 0
EOF
  chmod +x "${{target}}/bin/python"
  exit 0
fi
exit 1
""",
    )

    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()
    base_env = {
        "PATH": f"{fake_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "RUNNER_TEMP": str(runner_temp),
    }

    # 1. Cache miss: builds venv and installs dependencies.
    res_miss = subprocess.run(
        ["bash", "-c", script],
        cwd=str(tmp_path),
        env=base_env,
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert res_miss.returncode == 0, res_miss.stderr
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert lines[0] == f"HOST_PYTHON -m venv {runner_temp}/reviewer-venv"
    expected_pip_line = (
        "VENV_PYTHON -m pip install --disable-pip-version-check --no-cache-dir "
        + " ".join(expected_pip_tail)
    )
    assert lines[1] == expected_pip_line

    # 2. Cache hit (healthy venv): skips venv creation and pip install.
    log_file.write_text("", encoding="utf-8")
    res_hit = subprocess.run(
        ["bash", "-c", script],
        cwd=str(tmp_path),
        env=base_env,
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert res_hit.returncode == 0, res_hit.stderr
    hit_lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(hit_lines) == 1
    assert hit_lines[0].startswith("VENV_PYTHON -c import ")

    # 3. Corrupted cached venv (import fails): removes stale dir and rebuilds cleanly.
    stale_marker = runner_temp / "reviewer-venv" / "stale.marker"
    stale_marker.write_text("stale", encoding="utf-8")
    _write_executable(
        runner_temp / "reviewer-venv" / "bin" / "python",
        "#!/usr/bin/env bash\nexit 1\n",
    )
    log_file.write_text("", encoding="utf-8")
    res_corrupt = subprocess.run(
        ["bash", "-c", script],
        cwd=str(tmp_path),
        env=base_env,
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert res_corrupt.returncode == 0, res_corrupt.stderr
    assert not stale_marker.exists(), "Stale venv directory must be removed before recreation"
    corrupt_lines = log_file.read_text(encoding="utf-8").splitlines()
    assert corrupt_lines[0] == f"HOST_PYTHON -m venv {runner_temp}/reviewer-venv"
    assert corrupt_lines[1] == expected_pip_line

    # 4. Boundary failure: empty RUNNER_TEMP fails fast without deleting anything.
    res_empty = subprocess.run(
        ["bash", "-c", script],
        cwd=str(tmp_path),
        env={**base_env, "RUNNER_TEMP": ""},
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert res_empty.returncode != 0
    assert "RUNNER_TEMP must be set" in res_empty.stderr


def test_reusable_pr_review_default_models_match_engine() -> None:
    from reviewer.run_review import DEFAULT_REVIEW_MODEL, DEFAULT_SCOUT_MODEL

    wf = _load_workflow()
    on_block = wf.get("on") if "on" in wf else wf.get(True)
    assert isinstance(on_block, dict)
    inputs = on_block["workflow_call"]["inputs"]
    assert inputs["scout_model"]["default"] == DEFAULT_SCOUT_MODEL == "gemini-helium"
    assert inputs["review_model"]["default"] == DEFAULT_REVIEW_MODEL == "gemini-4-neon"

