"""Tests for .github/review-agent.yml configuration parsing and schema validation."""

from __future__ import annotations

from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from reviewer.config import (
    DEFAULT_CONFIG_SCHEMA_PATH,
    ReviewAgentConfig,
    load_review_config,
    load_review_config_schema,
)


def test_load_review_config_defaults_when_missing(tmp_path: Path) -> None:
    cfg = load_review_config(trusted_root=tmp_path)
    assert isinstance(cfg, ReviewAgentConfig)
    assert cfg.risk.threshold == 50
    assert cfg.criteria.packs == ["core"]
    assert cfg.evidence.short_circuit_scanners == ["gitleaks"]
    assert cfg.merge.enabled is True
    assert cfg.merge.merge_method == "squash"
    assert cfg.merge.cleanup_issue_labels == ["agent:in-review", "agent:in-progress"]
    assert cfg.human_reviewers == []

    schema = load_review_config_schema(DEFAULT_CONFIG_SCHEMA_PATH)
    assert schema["properties"]["merge"]["properties"]["cleanup_issue_labels"]["default"] == [
        "agent:in-review",
        "agent:in-progress",
    ]

    with pytest.raises(FileNotFoundError):
        load_review_config(tmp_path / "missing.yml", require_exists=True)


def test_load_review_config_parses_valid_yaml_and_cleans_reviewers(tmp_path: Path) -> None:
    cfg_file = tmp_path / "review-agent.yml"
    cfg_file.write_text(
        """
human_reviewers:
  - "@Alice"
  - "bob"
  - "alice"
risk:
  threshold: 45
  max_non_test_loc: 200
  shared_contract_paths: ["api/models/", "web/src/types/"]
  cross_stack_pairs: [["api", "web"]]
  extra_test_paths: ["eval/**"]
  extra_lockfiles: ["bun.lockb"]
criteria:
  packs: ["core", "go", "python"]
  local_dir: ".agents/criteria"
  disable_ids: ["CORE-READ-01"]
prompts:
  context_file: "AGENTS.md"
  max_context_chars: 2500
evidence:
  short_circuit_scanners: ["gitleaks", "zero-pii"]
  advisory_in_diff_risk_floor: 55
  blocking_scanner_risk_floor: 80
  max_prompt_chars: 6000
  max_findings_per_scanner: 10
merge:
  enabled: true
  allowed_base_refs: ["main", "release"]
  merge_method: "squash"
  cleanup_issue_labels: ["agent:in-review", "triage"]
harvest:
  manifests: ["go.mod", "pyproject.toml"]
  output_dir: ".agents/criteria"
required_checks:
  - "CI Tests"
""",
        encoding="utf-8",
    )

    cfg = load_review_config(cfg_file, schema_path=DEFAULT_CONFIG_SCHEMA_PATH, require_exists=True)
    assert cfg.human_reviewers == ["Alice", "bob"]
    assert cfg.risk.threshold == 45
    assert cfg.risk.cross_stack_pairs == [("api", "web")]
    assert cfg.criteria.packs == ["core", "go", "python"]
    assert cfg.criteria.disable_ids == ["CORE-READ-01"]
    assert cfg.evidence.short_circuit_scanners == ["gitleaks", "zero-pii"]
    assert cfg.merge.allowed_base_refs == ["main", "release"]
    assert cfg.required_checks == ["CI Tests"]


def test_load_review_config_rejects_unknown_fields_and_invalid_types(tmp_path: Path) -> None:
    bad_unknown = tmp_path / "unknown.yml"
    bad_unknown.write_text("unknown_top_key: true\n", encoding="utf-8")
    with pytest.raises((jsonschema.ValidationError, ValidationError)):
        load_review_config(bad_unknown, schema_path=DEFAULT_CONFIG_SCHEMA_PATH)

    bad_thresh = tmp_path / "bad_thresh.yml"
    bad_thresh.write_text("risk:\n  threshold: 150\n", encoding="utf-8")
    with pytest.raises((jsonschema.ValidationError, ValidationError)):
        load_review_config(bad_thresh, schema_path=DEFAULT_CONFIG_SCHEMA_PATH)
