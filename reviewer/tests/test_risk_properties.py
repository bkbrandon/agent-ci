"""Hypothesis property-based tests for reviewer/risk.py fail-closed invariants."""

from __future__ import annotations

import pytest

hypothesis = pytest.importorskip(
    "hypothesis",
    reason="Install reviewer/requirements-dev.txt to run Hypothesis property tests",
)
from hypothesis import example, given, settings, strategies as st  # noqa: E402

from reviewer.config import EvidenceConfig, RiskConfig  # noqa: E402
from reviewer.evidence import EvidenceSummary, ScannerFinding, ScannerReport  # noqa: E402
from reviewer.models import (  # noqa: E402
    DeterministicRisk,
    DiffFile,
    DiffHunk,
    DiffStats,
    PRReviewVerdict,
    ReviewFinding,
    RiskAssessment,
    TestAssessment,
)
from reviewer.risk import (  # noqa: E402
    compute_deterministic_risk,
    reconcile_verdict_and_risk,
    score_to_level,
)

PBT_SETTINGS = settings(
    max_examples=75,
    deadline=None,
    database=None,
    derandomize=True,
)

_LEVEL_RANK = {"low": 0, "medium": 1, "high": 2}

_SAFE_SEGMENT = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-",
    min_size=1,
    max_size=12,
)

_SAFE_SCANNER_NAME = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyz0123456789-",
    min_size=1,
    max_size=24,
).filter(lambda s: s[0].isalpha())


@st.composite
def _repo_paths(draw: st.DrawFn) -> str:
    prefix = draw(st.sampled_from(["src", "app", "docs", "tests", "pkg", "reviewer"]))
    name = draw(_SAFE_SEGMENT)
    ext = draw(st.sampled_from([".py", ".go", ".ts", ".md", ".txt", "_test.py"]))
    return f"{prefix}/{name}{ext}"


@st.composite
def _review_findings(draw: st.DrawFn) -> ReviewFinding:
    severity = draw(st.sampled_from(["blocking", "suggestion", "nit"]))
    category = draw(
        st.sampled_from(
            ["correctness", "testing", "readability", "security_privacy", "architecture"]
        )
    )
    path = draw(st.sampled_from(["src/app.py", "src/other.py", "docs/guide.md"]))
    line = draw(st.integers(min_value=1, max_value=50))
    cid_prefix = draw(st.sampled_from(["CORE-CORRECT", "PY-SEC", "STAGE1-GITLEAKS"]))
    cid_num = draw(st.integers(min_value=1, max_value=9))
    cid = cid_prefix if cid_prefix.startswith("STAGE1-") else f"{cid_prefix}-0{cid_num}"
    return ReviewFinding(
        criterion_id=cid,
        severity=severity,
        category=category,
        path=path,
        line=line,
        title=f"Synthetic finding {cid}",
        body="Synthetic verification finding body for property testing.",
    )


@st.composite
def _blocking_scanner_reports(draw: st.DrawFn) -> ScannerReport:
    scanner = draw(
        st.one_of(
            st.sampled_from(["gitleaks", "zero-pii", "zizmor", "semgrep", "gosec"]),
            _SAFE_SCANNER_NAME,
        )
    )
    has_finding = draw(st.booleans())
    status = draw(st.sampled_from(["findings", "error"])) if not has_finding else "findings"
    findings: tuple[ScannerFinding, ...] = ()
    if has_finding:
        findings = (
            ScannerFinding(
                scanner=scanner,
                rule_id="RULE-001",
                severity="error",
                path="src/app.py",
                line=draw(st.integers(min_value=-5, max_value=30)),
                message="Synthetic scanner finding message",
                in_pr_diff=draw(st.booleans()),
            ),
        )
    return ScannerReport(
        scanner=scanner,
        status=status,
        enforcement="blocking",
        findings_count=len(findings),
        in_diff_count=sum(1 for f in findings if f.in_pr_diff),
        findings=findings,
        error="Synthetic scanner error" if status == "error" else "",
    )


def _build_verdict(
    *,
    verdict: str,
    score: int,
    requires_human: bool,
    findings: list[ReviewFinding],
    allow_out_of_range_score: bool = False,
) -> PRReviewVerdict:
    clamped_level = score_to_level(max(0, min(100, score)))
    if allow_out_of_range_score:
        risk_assessment = RiskAssessment.model_construct(
            score=score,
            level=clamped_level,
            requires_human_review=requires_human,
            rationale="Synthetic risk rationale for boundary property check.",
            factors=["Synthetic factor"],
        )
        return PRReviewVerdict.model_construct(
            verdict=verdict,
            summary_bluf="Synthetic property-test review summary.",
            criteria_checked=["CORE-CORRECT-01"],
            test_assessment=TestAssessment(
                adequate=True,
                summary="Synthetic test assessment.",
                missing_cases=[],
            ),
            risk_assessment=risk_assessment,
            findings=findings,
        )
    return PRReviewVerdict(
        verdict=verdict,  # type: ignore[arg-type]
        summary_bluf="Synthetic property-test review summary.",
        criteria_checked=["CORE-CORRECT-01"],
        test_assessment=TestAssessment(
            adequate=True,
            summary="Synthetic test assessment.",
            missing_cases=[],
        ),
        risk_assessment=RiskAssessment(
            score=score,
            level=clamped_level,
            requires_human_review=requires_human,
            rationale="Synthetic risk rationale for property check.",
            factors=["Synthetic factor"],
        ),
        findings=findings,
    )


def _sample_diff_map() -> dict[str, DiffFile]:
    return {
        "src/app.py": DiffFile(
            path="src/app.py",
            added_lines=10,
            hunks=[
                DiffHunk(
                    old_start=1,
                    old_count=5,
                    new_start=1,
                    new_count=15,
                    valid_right_lines=frozenset(range(1, 16)),
                )
            ],
        )
    }


@PBT_SETTINGS
@given(
    score=st.integers(min_value=0, max_value=100),
    other_score=st.integers(min_value=0, max_value=100),
    threshold=st.integers(min_value=0, max_value=100),
)
@example(score=0, other_score=75, threshold=0)
@example(score=49, other_score=50, threshold=50)
@example(score=74, other_score=75, threshold=75)
@example(score=75, other_score=100, threshold=100)
def test_score_to_level_partitioning_and_monotonicity(
    score: int, other_score: int, threshold: int
) -> None:
    """score_to_level partitions [0, 100] cleanly and is monotonically non-decreasing."""
    level = score_to_level(score, threshold=threshold)
    if threshold <= 75:
        if score >= 75:
            assert level == "high"
        elif score >= threshold:
            assert level == "medium"
        else:
            assert level == "low"
    else:
        if score >= 75:
            assert level == "high"
        else:
            assert level == "low"

    lo, hi = (score, other_score) if score <= other_score else (other_score, score)
    assert _LEVEL_RANK[score_to_level(lo, threshold)] <= _LEVEL_RANK[
        score_to_level(hi, threshold)
    ]


@PBT_SETTINGS
@given(
    llm_verdict=st.sampled_from(["APPROVE", "REQUEST_CHANGES"]),
    llm_score=st.integers(min_value=0, max_value=100),
    llm_requires_human=st.booleans(),
    findings=st.lists(_review_findings(), max_size=8),
    blocking_reports=st.lists(_blocking_scanner_reports(), max_size=3),
    threshold=st.integers(min_value=0, max_value=100),
    max_non_blocking=st.integers(min_value=0, max_value=10),
)
@example(
    llm_verdict="APPROVE",
    llm_score=0,
    llm_requires_human=False,
    findings=[],
    blocking_reports=[],
    threshold=50,
    max_non_blocking=5,
)
@example(
    llm_verdict="REQUEST_CHANGES",
    llm_score=10,
    llm_requires_human=False,
    findings=[],
    blocking_reports=[],
    threshold=50,
    max_non_blocking=5,
)
@example(
    llm_verdict="APPROVE",
    llm_score=10,
    llm_requires_human=False,
    findings=[
        ReviewFinding(
            criterion_id="CORE-READ-01",
            severity="nit",
            category="readability",
            path="src/app.py",
            line=5,
            title="Synthetic nit finding",
            body="All findings including nits are actionable.",
        )
    ],
    blocking_reports=[],
    threshold=50,
    max_non_blocking=5,
)
def test_reconcile_verdict_fail_closed_and_consistency(
    llm_verdict: str,
    llm_score: int,
    llm_requires_human: bool,
    findings: list[ReviewFinding],
    blocking_reports: list[ScannerReport],
    threshold: int,
    max_non_blocking: int,
) -> None:
    """Any finding (any severity) or Stage 1 blocker forces REQUEST_CHANGES; zero findings APPROVE."""
    evidence = (
        EvidenceSummary(
            scanners=tuple(blocking_reports),
            blocking_failures=tuple(blocking_reports),
        )
        if blocking_reports
        else None
    )
    det = compute_deterministic_risk(
        changed_files=["src/app.py"],
        stats=DiffStats(files_changed=1, non_test_files_changed=1, non_test_loc_changed=10),
        threshold=threshold,
        evidence=evidence,
    )
    verdict = _build_verdict(
        verdict=llm_verdict,
        score=llm_score,
        requires_human=llm_requires_human,
        findings=findings,
    )
    dec = reconcile_verdict_and_risk(
        verdict,
        det,
        diff_map=_sample_diff_map(),
        threshold=threshold,
        max_non_blocking=max_non_blocking,
        evidence=evidence,
    )

    has_input_actionable = bool(blocking_reports) or bool(findings)
    assert dec.blocking_count == len(dec.inline_findings) + len(dec.summary_findings)
    assert (dec.verdict == "REQUEST_CHANGES") == (dec.blocking_count > 0)
    assert dec.non_blocking_count == 0
    assert dec.non_blocking_findings == []

    if has_input_actionable:
        assert dec.verdict == "REQUEST_CHANGES"
        assert dec.blocking_count >= 1
    else:
        assert dec.verdict == "APPROVE"
        assert dec.blocking_count == 0



@PBT_SETTINGS
@given(
    floor_score=st.integers(min_value=0, max_value=100),
    touches_codeowners=st.booleans(),
    raw_llm_score=st.integers(min_value=-200, max_value=300),
    llm_requires_human=st.booleans(),
    threshold=st.integers(min_value=0, max_value=100),
)
@example(floor_score=0, touches_codeowners=False, raw_llm_score=-50, llm_requires_human=False, threshold=0)
@example(floor_score=0, touches_codeowners=False, raw_llm_score=150, llm_requires_human=False, threshold=50)
@example(floor_score=75, touches_codeowners=True, raw_llm_score=-1, llm_requires_human=False, threshold=75)
@example(floor_score=100, touches_codeowners=False, raw_llm_score=0, llm_requires_human=False, threshold=100)
def test_reconcile_risk_floor_clamping_and_escalation(
    floor_score: int,
    touches_codeowners: bool,
    raw_llm_score: int,
    llm_requires_human: bool,
    threshold: int,
) -> None:
    """final_risk_score is clamped to [0, 100], >= floor_score, and escalates human review."""
    eff_floor = max(floor_score, 75) if touches_codeowners else floor_score
    det = DeterministicRisk(
        floor_score=eff_floor,
        touches_codeowners=touches_codeowners,
        codeowners_matched_paths=[".github/workflows/ci.yml"] if touches_codeowners else [],
        reasons=["Synthetic floor"],
        stats=DiffStats(files_changed=1, non_test_files_changed=1, non_test_loc_changed=5),
    )
    verdict = _build_verdict(
        verdict="APPROVE",
        score=raw_llm_score,
        requires_human=llm_requires_human,
        findings=[],
        allow_out_of_range_score=True,
    )
    dec = reconcile_verdict_and_risk(verdict, det, diff_map={}, threshold=threshold)

    assert 0 <= dec.final_risk_score <= 100
    assert dec.final_risk_score >= det.floor_score
    assert dec.final_risk_score == max(det.floor_score, max(0, min(100, raw_llm_score)))
    assert dec.final_risk_level == score_to_level(dec.final_risk_score, threshold=threshold)

    expected_human = (
        dec.final_risk_score >= threshold
        or det.touches_codeowners
        or llm_requires_human
    )
    assert dec.requires_human_review is expected_human


@PBT_SETTINGS
@given(
    co_file=st.sampled_from(
        [
            ".github/workflows/ci.yml",
            "AGENTS.md",
            "reviewer/risk.py",
            "reviewer/tests/test_sample.py",
        ]
    ),
    extra_files=st.lists(_repo_paths(), max_size=4),
    non_test_loc=st.integers(min_value=0, max_value=400),
    llm_score=st.integers(min_value=0, max_value=100),
    llm_requires_human=st.booleans(),
    threshold=st.integers(min_value=0, max_value=100),
)
@example(
    co_file="AGENTS.md",
    extra_files=[],
    non_test_loc=0,
    llm_score=0,
    llm_requires_human=False,
    threshold=0,
)
@example(
    co_file="AGENTS.md",
    extra_files=[],
    non_test_loc=0,
    llm_score=0,
    llm_requires_human=False,
    threshold=100,
)
def test_codeowners_lock_always_enforces_high_risk_and_human_review(
    co_file: str,
    extra_files: list[str],
    non_test_loc: int,
    llm_score: int,
    llm_requires_human: bool,
    threshold: int,
) -> None:
    """Touching any CODEOWNERS path locks floor >= 75, level == high, and human review."""
    patterns = ["/.github/", "/AGENTS.md", "/reviewer/"]
    all_files = [co_file, *extra_files]
    det = compute_deterministic_risk(
        changed_files=all_files,
        stats=DiffStats(
            files_changed=len(all_files),
            non_test_files_changed=1 if non_test_loc > 0 else 0,
            non_test_loc_changed=non_test_loc,
        ),
        codeowners_patterns=patterns,
        threshold=threshold,
    )
    assert det.touches_codeowners is True
    assert det.floor_score >= 75
    assert 0 <= det.floor_score <= 100

    verdict = _build_verdict(
        verdict="APPROVE",
        score=llm_score,
        requires_human=llm_requires_human,
        findings=[],
    )
    dec = reconcile_verdict_and_risk(verdict, det, diff_map={}, threshold=threshold)
    assert dec.final_risk_score >= 75
    assert dec.final_risk_level == "high"
    assert dec.requires_human_review is True


@PBT_SETTINGS
@given(
    changed_files=st.lists(_repo_paths(), max_size=6),
    non_test_loc=st.integers(min_value=0, max_value=500),
    non_test_files=st.integers(min_value=0, max_value=20),
    threshold=st.integers(min_value=0, max_value=100),
    blocking_floor=st.integers(min_value=0, max_value=100),
    advisory_floor=st.integers(min_value=0, max_value=100),
    evidence_mode=st.sampled_from(["none", "advisory_in_diff", "blocking"]),
)
@example(
    changed_files=[],
    non_test_loc=0,
    non_test_files=0,
    threshold=50,
    blocking_floor=75,
    advisory_floor=50,
    evidence_mode="none",
)
@example(
    changed_files=["docs/readme.md"],
    non_test_loc=0,
    non_test_files=0,
    threshold=50,
    blocking_floor=75,
    advisory_floor=50,
    evidence_mode="blocking",
)
def test_compute_deterministic_risk_bounds_and_stage1_evidence_floors(
    changed_files: list[str],
    non_test_loc: int,
    non_test_files: int,
    threshold: int,
    blocking_floor: int,
    advisory_floor: int,
    evidence_mode: str,
) -> None:
    """compute_deterministic_risk stays within [0, 100] and never discounts Stage 1 floors."""
    ev_cfg = EvidenceConfig(
        blocking_scanner_risk_floor=blocking_floor,
        advisory_in_diff_risk_floor=advisory_floor,
    )
    evidence: EvidenceSummary | None = None
    if evidence_mode == "blocking":
        rep = ScannerReport(
            scanner="semgrep",
            status="findings",
            enforcement="blocking",
            findings_count=1,
            in_diff_count=1,
        )
        evidence = EvidenceSummary(scanners=(rep,), blocking_failures=(rep,))
    elif evidence_mode == "advisory_in_diff":
        rep = ScannerReport(
            scanner="gosec",
            status="findings",
            enforcement="advisory",
            findings_count=1,
            in_diff_count=1,
        )
        evidence = EvidenceSummary(
            scanners=(rep,),
            advisory_in_diff_count=1,
            advisory_in_diff_scanners=("gosec",),
        )

    det = compute_deterministic_risk(
        changed_files=changed_files,
        stats=DiffStats(
            files_changed=len(changed_files),
            non_test_files_changed=non_test_files,
            non_test_loc_changed=non_test_loc,
        ),
        codeowners_patterns=["/.github/"],
        risk_config=RiskConfig(threshold=threshold),
        evidence=evidence,
        evidence_config=ev_cfg,
    )
    assert 0 <= det.floor_score <= 100
    if evidence_mode == "blocking":
        assert det.floor_score >= blocking_floor
    elif evidence_mode == "advisory_in_diff":
        assert det.floor_score >= advisory_floor
