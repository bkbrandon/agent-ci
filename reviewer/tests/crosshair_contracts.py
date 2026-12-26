"""CrossHair (Z3) symbolic execution contracts for reviewer/risk.py and reviewer/evidence.py.

Run via:
    crosshair check reviewer/tests/crosshair_contracts.py

Each contract wrapper accepts pure-Python symbolic parameters (avoiding Pydantic C-extension
input synthesis limits) and invokes the real production functions in reviewer.risk and
reviewer.evidence.
"""

from __future__ import annotations

from reviewer.evidence import (
    ScannerFinding,
    ScannerReport,
    _build_prompt_bundle,
    _map_sarif_level,
    _truncate_clean,
)
from reviewer.models import (
    DeterministicRisk,
    DiffStats,
    PRReviewVerdict,
    ReviewFinding,
    RiskAssessment,
    TestAssessment,
)
from reviewer.risk import (
    _strip_rel_prefix,
    reconcile_verdict_and_risk,
    score_to_level,
)

_LEVEL_RANK = {"low": 0, "medium": 1, "high": 2}

_BLOCKING_FINDING = ReviewFinding.model_construct(
    criterion_id="CORE-CORRECT-01",
    severity="blocking",
    category="correctness",
    path="src/app.py",
    line=1,
    start_line=None,
    title="Synthetic blocking finding",
    body="Synthetic body for symbolic contract check.",
    suggested_code=None,
    thread_id=None,
)
_NIT_FINDING = ReviewFinding.model_construct(
    criterion_id="CORE-READ-01",
    severity="nit",
    category="readability",
    path="src/app.py",
    line=1,
    start_line=None,
    title="Synthetic nit finding",
    body="Synthetic nit body for symbolic contract check.",
    suggested_code=None,
    thread_id=None,
)
_TEST_ASSESSMENT = TestAssessment.model_construct(
    adequate=True,
    summary="Synthetic test assessment.",
    missing_cases=[],
)
_EMPTY_STATS = DiffStats()
_EMPTY_DIFF: dict = {}


def check_score_to_level_partition(score: int, threshold: int) -> str:
    """
    pre: 0 <= score <= 100 and 0 <= threshold <= 75
    post: ((__return__ == "high") == (score >= 75)) and ((__return__ == "medium") == (threshold <= score < 75)) and ((__return__ == "low") == (score < threshold))
    """
    return score_to_level(score, threshold=threshold)


def check_score_to_level_monotonic(
    low_score: int, high_score: int, threshold: int
) -> tuple[int, int]:
    """
    pre: 0 <= low_score <= high_score <= 100 and 0 <= threshold <= 100
    post: __return__[0] <= __return__[1]
    """
    return (
        _LEVEL_RANK[score_to_level(low_score, threshold=threshold)],
        _LEVEL_RANK[score_to_level(high_score, threshold=threshold)],
    )


def check_reconcile_verdict_fail_closed(
    has_any_finding: bool,
    is_nit: bool,
    llm_requests_changes: bool,
) -> tuple[str, int, int]:
    """
    post: (__return__[0] == "REQUEST_CHANGES") == (__return__[1] > 0) and __return__[2] == 0 and ((not has_any_finding) or (__return__[0] == "REQUEST_CHANGES" and __return__[1] >= 1)) and (has_any_finding or (__return__[0] == "APPROVE" and __return__[1] == 0))
    """
    finding_list = []
    if has_any_finding:
        finding_list = [_NIT_FINDING if is_nit else _BLOCKING_FINDING]
    verdict = PRReviewVerdict.model_construct(
        verdict="REQUEST_CHANGES" if llm_requests_changes else "APPROVE",
        summary_bluf="Synthetic summary for symbolic verification.",
        criteria_checked=[],
        test_assessment=_TEST_ASSESSMENT,
        risk_assessment=RiskAssessment.model_construct(
            score=10,
            level="low",
            requires_human_review=False,
            rationale="Synthetic rationale.",
            factors=[],
        ),
        findings=finding_list,
    )
    det = DeterministicRisk(
        floor_score=0,
        touches_codeowners=False,
        codeowners_matched_paths=[],
        reasons=[],
        stats=_EMPTY_STATS,
    )
    dec = reconcile_verdict_and_risk(verdict, det, diff_map=_EMPTY_DIFF, threshold=50)
    return dec.verdict, dec.blocking_count, dec.non_blocking_count



def check_reconcile_risk_floor_and_escalation(
    floor_score: int,
    raw_llm_score: int,
    threshold: int,
    touches_codeowners: bool,
    llm_requires_human: bool,
) -> tuple[int, str, bool]:
    """
    pre: 0 <= floor_score <= 100
    pre: -50 <= raw_llm_score <= 150
    pre: 0 <= threshold <= 100
    pre: (not touches_codeowners) or (floor_score >= 75)
    post: 0 <= __return__[0] <= 100 and __return__[0] >= floor_score and ((not touches_codeowners) or (__return__[0] >= 75 and __return__[1] == "high" and __return__[2])) and (__return__[2] == (__return__[0] >= threshold or touches_codeowners or llm_requires_human))
    """
    verdict = PRReviewVerdict.model_construct(
        verdict="APPROVE",
        summary_bluf="Synthetic summary for symbolic verification.",
        criteria_checked=[],
        test_assessment=_TEST_ASSESSMENT,
        risk_assessment=RiskAssessment.model_construct(
            score=raw_llm_score,
            level="low",
            requires_human_review=llm_requires_human,
            rationale="Synthetic rationale.",
            factors=[],
        ),
        findings=[],
    )
    det = DeterministicRisk(
        floor_score=floor_score,
        touches_codeowners=touches_codeowners,
        codeowners_matched_paths=[".github/workflows/ci.yml"] if touches_codeowners else [],
        reasons=[],
        stats=_EMPTY_STATS,
    )
    dec = reconcile_verdict_and_risk(verdict, det, diff_map=_EMPTY_DIFF, threshold=threshold)
    return dec.final_risk_score, dec.final_risk_level, dec.requires_human_review


def check_strip_rel_prefix_preserves_dotdir(suffix: str) -> str:
    """
    pre: len(suffix) <= 16 and not suffix.startswith("/")
    post: __return__.startswith(".github/")
    """
    return _strip_rel_prefix("./.github/" + suffix)


def check_truncate_clean_bounds(text: str, limit: int) -> str:
    """
    pre: 3 <= limit <= 40 and len(text) <= 50
    post: len(__return__) <= limit and __return__ == __return__.strip()
    """
    return _truncate_clean(text, limit=limit)


def check_map_sarif_level_domain(raw_level: str) -> str:
    """
    pre: len(raw_level) <= 16
    post: __return__ in ("error", "warning", "note")
    """
    return _map_sarif_level(raw_level)


def check_build_prompt_bundle_sanitization_and_budget(
    message: str,
    max_prompt_chars: int,
) -> str:
    """
    pre: 500 <= max_prompt_chars <= 2000 and len(message) <= 80
    post: len(__return__) <= max_prompt_chars and "</untrusted_scanner_evidence_json" not in __return__.lower()
    """
    report = ScannerReport(
        scanner="semgrep",
        status="findings",
        enforcement="advisory",
        findings_count=1,
        in_diff_count=1,
        findings=(
            ScannerFinding(
                scanner="semgrep",
                rule_id="RULE-01",
                severity="warning",
                path="src/app.py",
                line=1,
                message=message,
                in_pr_diff=True,
            ),
        ),
    )
    return _build_prompt_bundle(
        [report],
        max_prompt_chars=max_prompt_chars,
        max_findings_per_scanner=5,
    )
