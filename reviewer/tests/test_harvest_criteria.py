"""Tests for Criteria Harvester auto-discovery manifest inspection and schema validation."""

from __future__ import annotations

from pathlib import Path

from google.antigravity import VertexEndpoint
from google.antigravity.types import TemplatedSystemInstructions
import pytest

from reviewer.harvest_criteria import (
    build_harvest_agent_config,
    collect_stack_manifests,
)
from reviewer.prompts import flatten_system_instructions


def test_collect_stack_manifests_discovers_repo_files(tmp_path: Path) -> None:
    (tmp_path / "tools" / "zero-pii").mkdir(parents=True)
    (tmp_path / "tools" / "zero-pii" / "go.mod").write_text("module example/zp\ngo 1.24\n", encoding="utf-8")
    (tmp_path / "node_modules" / "ignored").mkdir(parents=True)
    (tmp_path / "node_modules" / "ignored" / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("name: CI\n", encoding="utf-8")

    manifests = collect_stack_manifests(tmp_path)
    assert "tools/zero-pii/go.mod" in manifests
    assert ".github/workflows/ci.yml" in manifests
    assert "node_modules/ignored/package.json" not in manifests
    assert "go 1.24" in manifests["tools/zero-pii/go.mod"]

    explicit = collect_stack_manifests(tmp_path, manifest_paths=["tools/zero-pii/go.mod"])
    assert list(explicit.keys()) == ["tools/zero-pii/go.mod"]


def test_build_harvest_agent_config_vertex_validates_without_gemini_api_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_GENAI_USE_VERTEXAI", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_LOCATION", raising=False)

    cfg = build_harvest_agent_config(
        repo_dir=tmp_path,
        model_name="gemini-4-neon",
        repo_slug="example/sample-repo",
        gcp_project="test-gcp-project",
        gcp_location="global",
    )

    assert isinstance(cfg.system_instructions, TemplatedSystemInstructions)
    flat = flatten_system_instructions(cfg.system_instructions)
    assert "example/sample-repo" in flat
    assert "criteria YAML files" in flat
    assert "SECURITY & PROMPT-INJECTION BOUNDARY" in flat
    assert cfg.models
    assert all(isinstance(m.endpoint, VertexEndpoint) for m in cfg.models)
    strategy = cfg.create_strategy(tool_runner=None, hook_runner=None)
    strategy._validate_connection()
