"""Tests for config-driven Risk-Score gating, Stage 1 evidence floors, and reconciliation."""

from __future__ import annotations

from pathlib import Path

from reviewer.config import EvidenceConfig, RiskConfig, load_review_config
from reviewer.diff_mapper import compute_diff_stats, parse_unified_diff
from reviewer.evidence import EvidenceSummary, ScannerFinding, ScannerReport
from reviewer.models import (
    DiffStats,
    PRReviewVerdict,
    ReviewFinding,
    RiskAssessment,
    TestAssessment,
)
from reviewer.risk import (
    compute_deterministic_risk,
    load_codeowners_patterns,
    reconcile_verdict_and_risk,
)


def _sample_verdict(
    *,
    verdict: str = "APPROVE",
    score: int = 20,
    requires_human: bool = False,
    findings: list[ReviewFinding] | None = None,
) -> PRReviewVerdict:
    level = "high" if score >= 75 else ("medium" if score >= 50 else "low")
    return PRReviewVerdict(
        verdict=verdict,  # type: ignore[arg-type]
        summary_bluf="Small localized fix with targeted unit tests.",
        criteria_checked=["CORE-CORRECT-01", "TEST-ADEQUACY-01"],
        test_assessment=TestAssessment(
            adequate=True,
            summary="Added deterministic unit test covering edge case.",
            missing_cases=[],
        ),
        risk_assessment=RiskAssessment(
            score=score,
            level=level,  # type: ignore[arg-type]
            requires_human_review=requires_human,
            rationale="Localized change with isolated blast radius.",
            factors=["Single component modified"],
        ),
        findings=findings or [],
    )


def test_small_bug_fix_is_low_risk_and_direct_merge_eligible() -> None:
    det = compute_deterministic_risk(
        changed_files=["web/src/lib/calc.ts", "web/src/lib/calc.test.ts"],
        stats=DiffStats(
            files_changed=2,
            non_test_files_changed=1,
            test_files_changed=1,
            non_test_loc_changed=18,
            test_loc_changed=25,
        ),
    )
    assert det.floor_score < 50
    assert not det.touches_codeowners

    verdict = _sample_verdict(
        verdict="REQUEST_CHANGES",
        score=22,
        requires_human=False,
        findings=[],
    )
    dec = reconcile_verdict_and_risk(verdict, det, diff_map={})
    assert dec.verdict == "APPROVE"
    assert dec.blocking_count == 0
    assert dec.non_blocking_count == 0
    assert dec.non_blocking_findings == []
    assert dec.final_risk_score == 22
    assert dec.final_risk_level == "low"
    assert dec.requires_human_review is False


def test_nit_and_suggestion_findings_force_request_changes() -> None:
    diff_map = parse_unified_diff(
        "diff --git a/web/src/lib/calc.ts b/web/src/lib/calc.ts\n"
        "--- a/web/src/lib/calc.ts\n"
        "+++ b/web/src/lib/calc.ts\n"
        "@@ -8,2 +8,4 @@\n export function add(a: number, b: number) {\n+  const s = a + b;\n+  return s;\n }\n"
    )
    det = compute_deterministic_risk(
        changed_files=["web/src/lib/calc.ts"],
        stats=DiffStats(files_changed=1, non_test_files_changed=1, non_test_loc_changed=2),
    )
    verdict = _sample_verdict(
        verdict="APPROVE",
        score=15,
        requires_human=False,
        findings=[
            ReviewFinding(
                criterion_id="CORE-READ-01",
                severity="nit",
                category="readability",
                path="web/src/lib/calc.ts",
                line=9,
                title="Rename temp variable",
                body="Use a descriptive name instead of `s`.",
            ),
            ReviewFinding(
                criterion_id="CORE-COMPLEX-01",
                severity="suggestion",
                category="readability",
                path="web/src/lib/calc.ts",
                line=99,
                title="Out-of-diff helper extraction",
                body="Extract repeated math logic into a shared helper.",
            ),
        ],
    )
    dec = reconcile_verdict_and_risk(verdict, det, diff_map=diff_map)
    assert dec.verdict == "REQUEST_CHANGES"
    assert dec.blocking_count == 2
    assert dec.non_blocking_count == 0
    assert dec.non_blocking_findings == []
    assert len(dec.inline_findings) == 1
    assert len(dec.summary_findings) == 1



def test_large_diff_and_custom_risk_config() -> None:
    cfg = RiskConfig(
        threshold=45,
        max_non_test_loc=150,
        shared_contract_paths=["api/internal/models/", "web/package.json"],
        cross_stack_pairs=[("api", "web")],
    )
    det = compute_deterministic_risk(
        changed_files=["web/src/components/View.tsx"],
        stats=DiffStats(
            files_changed=1,
            non_test_files_changed=1,
            non_test_loc_changed=180,
        ),
        risk_config=cfg,
    )
    assert det.floor_score >= 45

    verdict = _sample_verdict(verdict="APPROVE", score=25, requires_human=False)
    dec = reconcile_verdict_and_risk(verdict, det, diff_map={}, threshold=45)
    assert dec.verdict == "APPROVE"
    assert dec.final_risk_score >= 45
    assert dec.final_risk_level in ("medium", "high")
    assert dec.requires_human_review is True

    cross_det = compute_deterministic_risk(
        changed_files=["api/handler.go", "web/App.tsx"],
        stats=DiffStats(files_changed=2, non_test_files_changed=2, non_test_loc_changed=20),
        risk_config=cfg,
    )
    assert cross_det.floor_score == 45
    assert any("Cross-stack" in r for r in cross_det.reasons)


def test_codeowners_path_forces_high_risk_and_human_review() -> None:
    det = compute_deterministic_risk(
        changed_files=["firebase/firestore.rules"],
        stats=DiffStats(
            files_changed=1,
            non_test_files_changed=1,
            non_test_loc_changed=6,
        ),
        codeowners_patterns=["/firebase/firestore.rules"],
    )
    assert det.touches_codeowners is True
    assert det.floor_score >= 75

    verdict = _sample_verdict(verdict="APPROVE", score=15, requires_human=False)
    dec = reconcile_verdict_and_risk(verdict, det, diff_map={})
    assert dec.final_risk_score >= 75
    assert dec.final_risk_level == "high"
    assert dec.requires_human_review is True


def test_codeowners_dotdir_path_preserves_leading_dot() -> None:
    det = compute_deterministic_risk(
        changed_files=[".github/workflows/ci.yml", "./.github/review-agent.yml"],
        stats=DiffStats(
            files_changed=2,
            non_test_files_changed=2,
            non_test_loc_changed=4,
        ),
        codeowners_patterns=["/.github/"],
    )
    assert det.touches_codeowners is True
    assert det.codeowners_matched_paths == [
        ".github/review-agent.yml",
        ".github/workflows/ci.yml",
    ]
    assert det.floor_score >= 75


def test_blocking_finding_forces_request_changes() -> None:
    diff_map = parse_unified_diff(
        "diff --git a/api/internal/svc/chat.go b/api/internal/svc/chat.go\n"
        "--- a/api/internal/svc/chat.go\n"
        "+++ b/api/internal/svc/chat.go\n"
        "@@ -1,2 +1,3 @@\n package svc\n+var x = 1\n"
    )
    det = compute_deterministic_risk(
        changed_files=["api/internal/svc/chat.go"],
        stats=DiffStats(files_changed=1, non_test_files_changed=1, non_test_loc_changed=1),
    )
    verdict = _sample_verdict(
        verdict="APPROVE",
        score=18,
        findings=[
            ReviewFinding(
                criterion_id="GO-CTX-01",
                severity="blocking",
                category="correctness",
                path="api/internal/svc/chat.go",
                line=2,
                title="Missing ctx propagation",
                body="Pass req.Context() into outbound call.",
            )
        ],
    )
    dec = reconcile_verdict_and_risk(verdict, det, diff_map=diff_map)
    assert dec.verdict == "REQUEST_CHANGES"
    assert dec.blocking_count == 1
    assert len(dec.inline_findings) == 1


def test_load_codeowners_patterns_parses_file(tmp_path: Path) -> None:
    co = tmp_path / "CODEOWNERS"
    co.write_text(
        "# comment\n/api/internal/auth/ @alice\n/firebase/firestore.rules @alice\n",
        encoding="utf-8",
    )
    patterns = load_codeowners_patterns(co)
    assert patterns == ["/api/internal/auth/", "/firebase/firestore.rules"]


def test_root_agents_md_triggers_codeowners_without_matching_subdirectories(tmp_path: Path) -> None:
    co = tmp_path / "CODEOWNERS"
    co.write_text("/AGENTS.md @alice\n", encoding="utf-8")
    repo_codeowners = load_codeowners_patterns(co)

    root_det = compute_deterministic_risk(
        changed_files=["AGENTS.md"],
        stats=DiffStats(files_changed=1, non_test_files_changed=0, non_test_loc_changed=0),
        codeowners_patterns=repo_codeowners,
    )
    assert root_det.touches_codeowners is True
    assert root_det.floor_score >= 75

    nested_det = compute_deterministic_risk(
        changed_files=["agent/AGENTS.md"],
        stats=DiffStats(files_changed=1, non_test_files_changed=0, non_test_loc_changed=0),
        codeowners_patterns=repo_codeowners,
    )
    assert nested_det.touches_codeowners is False
    assert nested_det.floor_score < 50


def test_test_files_do_not_trigger_shared_contract_floor() -> None:
    cfg = RiskConfig(shared_contract_paths=["api/internal/svc/", "web/package.json"])
    test_only_det = compute_deterministic_risk(
        changed_files=["api/internal/svc/handler_test.go", "api/internal/helper/calc.go"],
        stats=DiffStats(
            files_changed=2,
            non_test_files_changed=1,
            test_files_changed=1,
            non_test_loc_changed=20,
            test_loc_changed=150,
        ),
        risk_config=cfg,
    )
    assert test_only_det.floor_score < 35
    assert not any("shared contract" in r for r in test_only_det.reasons)

    prod_det = compute_deterministic_risk(
        changed_files=["api/internal/svc/handler.go"],
        stats=DiffStats(files_changed=1, non_test_files_changed=1, non_test_loc_changed=20),
        risk_config=cfg,
    )
    assert prod_det.floor_score == 35
    assert any("shared contract" in r for r in prod_det.reasons)


def test_lockfiles_do_not_trigger_large_diff_floor_or_doc_discount() -> None:
    pkg_lines = "\n".join(f'+"dep{i}": "1.0.0",' for i in range(20))
    lock_lines = "\n".join(f'+"pkg-{i}": {{"version": "1.0.0"}}' for i in range(1200))
    diff_text = (
        "diff --git a/web/package.json b/web/package.json\n"
        "--- a/web/package.json\n"
        "+++ b/web/package.json\n"
        f"@@ -1,1 +1,21 @@\n{pkg_lines}\n"
        "diff --git a/web/package-lock.json b/web/package-lock.json\n"
        "--- a/web/package-lock.json\n"
        "+++ b/web/package-lock.json\n"
        f"@@ -1,1 +1,1201 @@\n{lock_lines}\n"
    )
    diff_map = parse_unified_diff(diff_text)
    stats = compute_diff_stats(diff_map)
    assert stats.non_test_files_changed == 1
    assert stats.non_test_loc_changed == 20

    cfg = RiskConfig(shared_contract_paths=["web/package.json"])
    det = compute_deterministic_risk(["web/package.json", "web/package-lock.json"], stats, risk_config=cfg)
    assert det.floor_score == 35
    assert det.floor_score < 50

    lock_only = compute_deterministic_risk(
        ["web/package-lock.json"],
        DiffStats(files_changed=1, non_test_files_changed=0, non_test_loc_changed=0, added_lines=50),
    )
    assert not any("Test-only or documentation-only" in r for r in lock_only.reasons)


def test_stage1_evidence_raises_risk_floor_and_fails_closed_on_blocking_scanners() -> None:
    advisory_ev = EvidenceSummary(
        scanners=(
            ScannerReport(
                scanner="gosec",
                status="findings",
                enforcement="advisory",
                findings_count=1,
                in_diff_count=1,
                findings=(
                    ScannerFinding(
                        scanner="gosec",
                        rule_id="G401",
                        severity="warning",
                        path="api/hash.go",
                        line=12,
                        message="Weak hash usage",
                        in_pr_diff=True,
                    ),
                ),
            ),
        ),
        advisory_in_diff_count=1,
        advisory_in_diff_scanners=("gosec",),
    )
    det_adv = compute_deterministic_risk(
        changed_files=["api/hash.go"],
        stats=DiffStats(files_changed=1, non_test_files_changed=1, non_test_loc_changed=5),
        evidence=advisory_ev,
        evidence_config=EvidenceConfig(advisory_in_diff_risk_floor=50),
    )
    assert det_adv.floor_score >= 50

    # Even on docs-only PR, blocking Stage 1 scanner cannot be discounted to 15 or approved by LLM!
    blocking_rep = ScannerReport(
        scanner="semgrep",
        status="findings",
        enforcement="blocking",
        findings_count=1,
        in_diff_count=1,
        findings=(
            ScannerFinding(
                scanner="semgrep",
                rule_id="python.security.eval",
                severity="error",
                path="README.md",
                line=4,
                message="Blocking rule hit",
                in_pr_diff=True,
            ),
        ),
    )
    blocking_ev = EvidenceSummary(
        scanners=(blocking_rep,),
        blocking_failures=(blocking_rep,),
    )
    det_blk = compute_deterministic_risk(
        changed_files=["README.md"],
        stats=DiffStats(files_changed=1, non_test_files_changed=0, non_test_loc_changed=0),
        evidence=blocking_ev,
        evidence_config=EvidenceConfig(blocking_scanner_risk_floor=75),
    )
    assert det_blk.floor_score >= 75

    llm_approve = _sample_verdict(verdict="APPROVE", score=5, requires_human=False)
    dec = reconcile_verdict_and_risk(llm_approve, det_blk, diff_map={}, evidence=blocking_ev)
    assert dec.verdict == "REQUEST_CHANGES"
    assert dec.blocking_count == 1
    assert dec.final_risk_score >= 75
    assert dec.requires_human_review is True
    assert dec.summary_findings[0].criterion_id == "STAGE1-SEMGREP"


def test_repo_codeowners_protects_skills_and_evals() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    patterns = load_codeowners_patterns(repo_root / ".github" / "CODEOWNERS")
    cfg = load_review_config(repo_root / ".github" / "review-agent.yml", require_exists=True)

    for protected_path in ("skills/agent-roster/SKILL.md", "evals/reviewer/case.yaml"):
        stats = DiffStats(files_changed=1, non_test_files_changed=1, non_test_loc_changed=5)
        det = compute_deterministic_risk(
            changed_files=[protected_path],
            stats=stats,
            codeowners_patterns=patterns,
        )
        assert det.touches_codeowners is True
        assert det.codeowners_matched_paths == [protected_path]
        assert det.floor_score >= 75

        verdict = _sample_verdict(verdict="APPROVE", score=10, requires_human=False)
        dec = reconcile_verdict_and_risk(verdict, det, diff_map={})
        assert dec.final_risk_score >= 75
        assert dec.final_risk_level == "high"
        assert dec.requires_human_review is True

        fallback_det = compute_deterministic_risk(
            changed_files=[protected_path],
            stats=stats,
            codeowners_patterns=None,
            risk_config=cfg.risk,
        )
        assert fallback_det.touches_codeowners is True
        assert fallback_det.floor_score >= 75

    for unprotected_path in ("README.md", "docs/skills/guide.md", "docs/evals/notes.md"):
        det_unprotected = compute_deterministic_risk(
            changed_files=[unprotected_path],
            stats=DiffStats(files_changed=1, non_test_files_changed=0, non_test_loc_changed=0),
            codeowners_patterns=patterns,
        )
        assert det_unprotected.touches_codeowners is False
        assert det_unprotected.floor_score < 50
