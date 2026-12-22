"""Per-repository configuration loader and validator for .github/review-agent.yml."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import jsonschema
from pydantic import BaseModel, ConfigDict, Field, model_validator
import yaml

DEFAULT_CONFIG_REL_PATH = ".github/review-agent.yml"
DEFAULT_CONFIG_SCHEMA_PATH = (
    Path(__file__).resolve().parent.parent
    / "criteria-packs"
    / "schemas"
    / "review_config.schema.json"
)


class RiskConfig(BaseModel):
    """Deterministic risk thresholds and repo-specific path rules."""

    model_config = ConfigDict(extra="forbid")

    threshold: int = Field(default=50, ge=0, le=100)
    max_non_test_loc: int = Field(default=250, ge=1)
    moderate_non_test_loc: int = Field(default=120, ge=1)
    max_non_test_files: int = Field(default=8, ge=1)
    moderate_non_test_files: int = Field(default=5, ge=1)
    shared_contract_paths: list[str] = Field(default_factory=list)
    cross_stack_pairs: list[tuple[str, str]] = Field(default_factory=list)
    extra_test_paths: list[str] = Field(default_factory=list)
    extra_lockfiles: list[str] = Field(default_factory=list)
    default_codeowners_fallback: list[str] = Field(
        default_factory=lambda: [".github/"]
    )


class CriteriaConfig(BaseModel):
    """Criteria pack selection and repo-local overlay settings."""

    model_config = ConfigDict(extra="forbid")

    packs: list[str] = Field(default_factory=lambda: ["core"])
    local_dir: str | None = ".agents/skills/pr-code-review/criteria"
    disable_ids: list[str] = Field(default_factory=list)


class PromptsConfig(BaseModel):
    """Repo-specific trusted prompt context settings."""

    model_config = ConfigDict(extra="forbid")

    context_file: str | None = "AGENTS.md"
    max_context_chars: int = Field(default=4000, ge=0)


class EvidenceConfig(BaseModel):
    """Stage 1 deterministic scanner evidence normalization settings."""

    model_config = ConfigDict(extra="forbid")

    short_circuit_scanners: list[str] = Field(default_factory=lambda: ["gitleaks"])
    advisory_in_diff_risk_floor: int = Field(default=50, ge=0, le=100)
    blocking_scanner_risk_floor: int = Field(default=75, ge=0, le=100)
    max_prompt_chars: int = Field(default=10000, ge=500)
    max_findings_per_scanner: int = Field(default=15, ge=1)


class MergeConfig(BaseModel):
    """Zero-LLM fast-track merge and issue-cleanup settings."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    allowed_base_refs: list[str] = Field(default_factory=list)
    merge_method: Literal["squash", "merge", "rebase"] = "squash"
    cleanup_issue_labels: list[str] = Field(
        default_factory=lambda: ["agent:in-review", "agent:in-progress"]
    )


class HarvestConfig(BaseModel):
    """Scheduled criteria harvester manifest and output settings."""

    model_config = ConfigDict(extra="forbid")

    manifests: list[str] = Field(default_factory=list)
    output_dir: str = ".agents/skills/pr-code-review/criteria"


class IssueSpecSubsectionConfig(BaseModel):
    """Required subsection definition within the issue specification heading."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    aliases: list[str] = Field(min_length=1)


def _default_issue_spec_subsections() -> list[IssueSpecSubsectionConfig]:
    return [
        IssueSpecSubsectionConfig(name="Must-Hold Invariants", aliases=["Must-Hold Invariants", "Invariants"]),
        IssueSpecSubsectionConfig(name="Boundary Cases", aliases=["Boundary Cases", "Edge Cases"]),
        IssueSpecSubsectionConfig(
            name="Trusted Assumptions (TCB)", aliases=["Trusted Assumptions (TCB)", "Trusted Assumptions", "TCB"]
        ),
        IssueSpecSubsectionConfig(
            name="Falsifiable Red→Green Witnesses",
            aliases=[
                "Falsifiable Red→Green Witnesses",
                "Falsifiable Red->Green Witnesses",
                "Red→Green Witnesses",
                "Red->Green Witnesses",
                "Witnesses",
            ],
        ),
    ]


class IssueSpecGateConfig(BaseModel):
    """Deterministic zero-LLM issue specification gate settings."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    ready_label: str = Field(default="agent:ready", min_length=1)
    exempt_labels: list[str] = Field(
        default_factory=lambda: ["documentation", "trivial", "question", "wontfix", "duplicate"]
    )
    required_heading: str = Field(default="Invariants & Proof Obligations", min_length=1)
    required_subsections: list[IssueSpecSubsectionConfig] = Field(default_factory=_default_issue_spec_subsections)
    min_content_chars_per_section: int = Field(default=12, ge=1)
    remove_ready_label_on_fail: bool = True


class ReviewAgentConfig(BaseModel):
    """Top-level configuration parsed from .github/review-agent.yml."""

    model_config = ConfigDict(extra="forbid")

    human_reviewers: list[str] = Field(default_factory=list)
    risk: RiskConfig = Field(default_factory=RiskConfig)
    criteria: CriteriaConfig = Field(default_factory=CriteriaConfig)
    prompts: PromptsConfig = Field(default_factory=PromptsConfig)
    evidence: EvidenceConfig = Field(default_factory=EvidenceConfig)
    merge: MergeConfig = Field(default_factory=MergeConfig)
    harvest: HarvestConfig = Field(default_factory=HarvestConfig)
    issue_spec_gate: IssueSpecGateConfig = Field(default_factory=IssueSpecGateConfig)
    required_checks: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _clean_reviewers(self) -> "ReviewAgentConfig":
        cleaned: list[str] = []
        seen: set[str] = set()
        for r in self.human_reviewers:
            s = r.strip().lstrip("@")
            if s and s.lower() not in seen:
                seen.add(s.lower())
                cleaned.append(s)
        self.human_reviewers = cleaned
        return self


def load_review_config_schema(
    schema_path: Path = DEFAULT_CONFIG_SCHEMA_PATH,
) -> dict[str, Any]:
    """Load the JSON Schema for .github/review-agent.yml."""
    with schema_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def resolve_review_config_path(
    trusted_root: Path, explicit_path: Path | None = None
) -> Path | None:
    """Resolve explicit config path or <trusted_root>/.github/review-agent.yml."""
    if explicit_path is not None:
        return explicit_path
    for rel in (DEFAULT_CONFIG_REL_PATH, ".github/review-agent.yaml"):
        candidate = trusted_root / rel
        if candidate.is_file():
            return candidate
    return None


def load_review_config(
    config_path: Path | None = None,
    *,
    trusted_root: Path | None = None,
    schema_path: Path | None = DEFAULT_CONFIG_SCHEMA_PATH,
    require_exists: bool = False,
) -> ReviewAgentConfig:
    """Load and validate ReviewAgentConfig, returning defaults if absent and optional."""
    target = config_path
    if target is None and trusted_root is not None:
        target = resolve_review_config_path(trusted_root)

    if target is None or not target.is_file():
        if require_exists:
            raise FileNotFoundError(
                f"Review config file does not exist: {target or DEFAULT_CONFIG_REL_PATH}"
            )
        return ReviewAgentConfig()

    raw_text = target.read_text(encoding="utf-8")
    raw_obj = yaml.safe_load(raw_text)
    if raw_obj is None:
        raw_obj = {}
    if not isinstance(raw_obj, dict):
        raise ValueError(f"{target} must contain a YAML mapping at top level")

    if schema_path is not None and schema_path.is_file():
        jsonschema.validate(instance=raw_obj, schema=load_review_config_schema(schema_path))

    return ReviewAgentConfig.model_validate(raw_obj)
