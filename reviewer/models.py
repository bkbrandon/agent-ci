"""Pydantic schemas and deterministic data models for PR code review."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal

from pydantic import BaseModel, Field


Severity = Literal["blocking", "suggestion", "nit"]
Category = Literal[
    "correctness",
    "testing",
    "readability",
    "security_privacy",
    "architecture",
]
RiskLevel = Literal["low", "medium", "high"]
VerdictType = Literal["APPROVE", "REQUEST_CHANGES"]


class Criterion(BaseModel):
    """Structured review criterion card loaded from criteria YAML packs."""

    id: str = Field(..., pattern=r"^[A-Z0-9]+(?:-[A-Z0-9]+)+$")
    applies_to: list[str] = Field(..., min_length=1)
    exclude: list[str] = Field(default_factory=list)
    category: Category
    default_severity: Severity
    title: str = Field(..., min_length=5, max_length=140)
    check: str = Field(..., min_length=10)
    why: str = Field(..., min_length=10)


class ReviewFinding(BaseModel):
    """Single actionable finding produced by the review agent."""

    criterion_id: str = Field(
        ..., description="ID of the matched criterion card (e.g., GO-CTX-01)."
    )
    severity: Severity
    category: Category
    path: str = Field(..., description="Repository-relative POSIX file path.")
    line: int = Field(
        ..., ge=1, description="End line number in the RIGHT-side (new) file."
    )
    start_line: int | None = Field(
        default=None,
        ge=1,
        description="Optional start line in the same diff hunk for multi-line comments.",
    )
    title: str = Field(..., min_length=3, max_length=160)
    body: str = Field(..., min_length=5)
    suggested_code: str | None = Field(
        default=None,
        description="Optional drop-in replacement snippet for a GitHub suggestion fence.",
    )
    thread_id: str | None = Field(
        default=None,
        description="Optional GraphQL review thread ID (e.g., PRRT_...) when replying to and re-opening an existing open or author-resolved review thread whose fix is incomplete.",
    )


class TestAssessment(BaseModel):
    """Structured assessment of test coverage and edge-case rigor."""

    __test__: ClassVar[bool] = False

    adequate: bool
    summary: str
    missing_cases: list[str] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    """Agent semantic risk scoring across blast radius, data, security, concurrency, and tests."""

    score: int = Field(..., ge=0, le=100)
    level: RiskLevel
    requires_human_review: bool
    rationale: str
    factors: list[str] = Field(default_factory=list)


class PRReviewVerdict(BaseModel):
    """Top-level structured output enforced via Antigravity SDK response_schema."""

    verdict: VerdictType
    summary_bluf: str = Field(..., min_length=10)
    criteria_checked: list[str] = Field(default_factory=list)
    test_assessment: TestAssessment
    risk_assessment: RiskAssessment
    findings: list[ReviewFinding] = Field(default_factory=list)


class CallerContextNote(BaseModel):
    """Distilled evidence from an untouched caller, shared contract, or sibling test."""

    path: str = Field(..., description="Repository-relative POSIX file path inspected.")
    summary: str = Field(
        ...,
        min_length=5,
        max_length=1200,
        description="Concise summary of caller contract, type invariant, or test gap.",
    )


class ScoutReport(BaseModel):
    """Phase-1 Context Scout output: distilled repo context + draft PRReviewVerdict."""

    draft_verdict: PRReviewVerdict
    caller_context_notes: list[CallerContextNote] = Field(default_factory=list)
    needs_deep_judge: bool = Field(
        default=False,
        description="True when concurrency, auth/security, cross-stack contracts, or subtle defects warrant Phase-2 deep judge verification.",
    )


@dataclass(frozen=True)
class DiffHunk:
    """Single contiguous unified diff hunk on the RIGHT-side (new) file."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    valid_right_lines: frozenset[int] = field(default_factory=frozenset)


@dataclass
class DiffFile:
    """Parsed unified diff metadata for one modified file."""

    path: str
    old_path: str | None = None
    is_new: bool = False
    is_deleted: bool = False
    is_binary: bool = False
    added_lines: int = 0
    deleted_lines: int = 0
    hunks: list[DiffHunk] = field(default_factory=list)

    @property
    def valid_right_lines(self) -> set[int]:
        lines: set[int] = set()
        for h in self.hunks:
            lines.update(h.valid_right_lines)
        return lines

    def find_hunk_for_line(self, line: int) -> DiffHunk | None:
        for h in self.hunks:
            if line in h.valid_right_lines:
                return h
        return None


@dataclass
class DiffStats:
    """Aggregate churn statistics used for deterministic risk scoring."""

    files_changed: int = 0
    non_test_files_changed: int = 0
    test_files_changed: int = 0
    added_lines: int = 0
    deleted_lines: int = 0
    non_test_loc_changed: int = 0
    test_loc_changed: int = 0


@dataclass(frozen=True)
class DeterministicRisk:
    """Deterministic pre-LLM risk signals and score floor."""

    floor_score: int
    touches_codeowners: bool
    codeowners_matched_paths: list[str]
    reasons: list[str]
    stats: DiffStats


@dataclass(frozen=True)
class ReconciledDecision:
    """Final deterministic + LLM review decision driving GitHub API publishing."""

    verdict: VerdictType
    blocking_count: int
    non_blocking_count: int
    final_risk_score: int
    final_risk_level: RiskLevel
    requires_human_review: bool
    risk_reasons: list[str]
    inline_findings: list[ReviewFinding]
    summary_findings: list[ReviewFinding]
    non_blocking_findings: list[ReviewFinding]


@dataclass(frozen=True)
class ReviewMeta:
    """Machine-readable trailer embedded in reviewer bot reviews."""

    head_sha: str
    blocking_count: int
    risk_score: int
    risk_level: RiskLevel
    requires_human_review: bool
    round: int
    reopen_thread_ids: tuple[str, ...] = ()
