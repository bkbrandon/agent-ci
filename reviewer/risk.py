"""Hybrid deterministic + LLM risk scoring and verdict reconciliation."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Iterable

from reviewer.config import EvidenceConfig, RiskConfig
from reviewer.criteria_loader import matches_glob
from reviewer.diff_mapper import is_test_path, partition_findings_for_github
from reviewer.evidence import EvidenceSummary
from reviewer.models import (
    DeterministicRisk,
    DiffFile,
    DiffStats,
    PRReviewVerdict,
    ReconciledDecision,
    ReviewFinding,
    RiskLevel,
    VerdictType,
)

DEFAULT_RISK_THRESHOLD = 50
DEFAULT_CODEOWNERS_FALLBACK: tuple[str, ...] = (".github/",)


def load_codeowners_patterns(
    codeowners_path: Path,
    fallback_patterns: Iterable[str] = DEFAULT_CODEOWNERS_FALLBACK,
) -> list[str]:
    """Parse non-comment path patterns from a GitHub CODEOWNERS file."""
    fallback = list(fallback_patterns) or list(DEFAULT_CODEOWNERS_FALLBACK)
    if not codeowners_path.is_file():
        return fallback
    patterns: list[str] = []
    for raw_line in codeowners_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        if len(tokens) >= 2:
            patterns.append(tokens[0])
    return patterns or fallback


def _strip_rel_prefix(raw_path: str) -> str:
    """Strip leading './' and '/' prefixes without removing dots from dotfiles/dotdirs."""
    clean = raw_path.strip()
    while clean.startswith("./") or clean.startswith("/"):
        clean = clean[2:] if clean.startswith("./") else clean[1:]
    return clean


def _matches_codeowners_pattern(rel_path: str, pattern: str) -> bool:
    """Match a POSIX relative path against a GitHub CODEOWNERS pattern."""
    raw_clean = _strip_rel_prefix(rel_path)
    if not raw_clean or raw_clean == ".":
        return False
    clean_path = PurePosixPath(raw_clean).as_posix()
    pat = pattern.strip()
    anchored = pat.startswith("/")
    if anchored:
        pat = pat.lstrip("/")
    if pat.endswith("/"):
        if anchored:
            return clean_path.startswith(pat)
        return f"/{clean_path}".find(f"/{pat}") >= 0
    if "*" not in pat and "?" not in pat:
        if anchored:
            return clean_path == pat or clean_path.startswith(pat + "/")
        return clean_path.endswith("/" + pat) or clean_path == pat
    if anchored:
        return matches_glob(clean_path, pat)
    return matches_glob(clean_path, pat) or matches_glob(clean_path, f"**/{pat}")


def _matches_contract_path(rel_path: str, pattern: str) -> bool:
    pat = _strip_rel_prefix(pattern)
    if not pat or pat == ".":
        return False
    if "*" in pat or "?" in pat:
        return matches_glob(rel_path, pat)
    if pat.endswith("/"):
        return rel_path.startswith(pat)
    return rel_path == pat or rel_path.startswith(pat + "/")


def compute_deterministic_risk(
    changed_files: Iterable[str],
    stats: DiffStats,
    codeowners_patterns: Iterable[str] | None = None,
    threshold: int = DEFAULT_RISK_THRESHOLD,
    *,
    risk_config: RiskConfig | None = None,
    evidence: EvidenceSummary | None = None,
    evidence_config: EvidenceConfig | None = None,
) -> DeterministicRisk:
    """Compute deterministic blast-radius signals and minimum risk floor (0..100)."""
    cfg = risk_config or RiskConfig(threshold=threshold)
    eff_threshold = threshold if risk_config is None else cfg.threshold
    ev_cfg = evidence_config or EvidenceConfig()

    norm_files = sorted(
        {
            PurePosixPath(clean).as_posix()
            for p in changed_files
            if p and (clean := _strip_rel_prefix(p)) and clean != "."
        }
    )
    fallback = cfg.default_codeowners_fallback or list(DEFAULT_CODEOWNERS_FALLBACK)
    patterns = list(codeowners_patterns) if codeowners_patterns is not None else fallback
    if not patterns:
        patterns = list(DEFAULT_CODEOWNERS_FALLBACK)

    codeowners_matched: list[str] = []
    shared_contract_matched: list[str] = []
    top_areas: set[str] = set()
    all_docs_or_tests = bool(norm_files)

    for p in norm_files:
        if any(_matches_codeowners_pattern(p, pat) for pat in patterns):
            codeowners_matched.append(p)
        if not is_test_path(p, extra_test_paths=cfg.extra_test_paths) and any(
            _matches_contract_path(p, pref) for pref in cfg.shared_contract_paths
        ):
            shared_contract_matched.append(p)
        top = p.split("/", 1)[0]
        top_areas.add(top)
        if not (
            is_test_path(p, extra_test_paths=cfg.extra_test_paths)
            or p.endswith(".md")
            or p.endswith(".txt")
        ):
            all_docs_or_tests = False

    reasons: list[str] = []
    floor = 0

    if codeowners_matched:
        floor = max(floor, 75)
        reasons.append(
            f"Touches CODEOWNERS high-risk path(s): {', '.join(codeowners_matched[:4])}"
        )

    if stats.non_test_loc_changed > cfg.max_non_test_loc:
        floor = max(floor, eff_threshold)
        reasons.append(
            f"Large production diff ({stats.non_test_loc_changed} non-test LOC changed > {cfg.max_non_test_loc})"
        )
    elif stats.non_test_loc_changed > cfg.moderate_non_test_loc:
        floor = max(floor, 30)
        reasons.append(
            f"Moderate production diff ({stats.non_test_loc_changed} non-test LOC changed)"
        )

    if stats.non_test_files_changed > cfg.max_non_test_files:
        floor = max(floor, eff_threshold)
        reasons.append(
            f"Wide file spread ({stats.non_test_files_changed} non-test files changed > {cfg.max_non_test_files})"
        )
    elif stats.non_test_files_changed >= cfg.moderate_non_test_files:
        floor = max(floor, 30)

    cross_stack = any(
        {a.strip().strip("/"), b.strip().strip("/")}.issubset(top_areas)
        for a, b in cfg.cross_stack_pairs
        if a.strip() and b.strip()
    )
    if cross_stack:
        floor = max(floor, 45)
        reasons.append("Cross-stack change spanning configured runtime boundaries")

    if shared_contract_matched:
        floor = max(floor, 35)
        reasons.append(
            f"Modifies shared contract/persistence/manifest file(s): {', '.join(shared_contract_matched[:4])}"
        )

    has_scanner_blocking = bool(evidence and evidence.blocking_failures)
    has_advisory_in_diff = bool(evidence and evidence.advisory_in_diff_count > 0)

    if has_scanner_blocking and evidence is not None:
        floor = max(floor, ev_cfg.blocking_scanner_risk_floor)
        scanner_names = ", ".join(r.scanner for r in evidence.blocking_failures[:4])
        reasons.append(f"Stage 1 blocking scanner failure(s): {scanner_names}")
    elif has_advisory_in_diff and evidence is not None:
        floor = max(floor, ev_cfg.advisory_in_diff_risk_floor)
        scanner_names = ", ".join(evidence.advisory_in_diff_scanners[:4])
        reasons.append(
            f"Stage 1 advisory scanner finding(s) inside PR diff ({evidence.advisory_in_diff_count} across {scanner_names})"
        )

    if all_docs_or_tests and not codeowners_matched and not has_scanner_blocking and not has_advisory_in_diff:
        floor = min(floor, 15)
        reasons.append("Test-only or documentation-only change")

    if not reasons and norm_files:
        reasons.append(
            f"Localized change ({stats.non_test_files_changed} non-test file(s), {stats.non_test_loc_changed} LOC)"
        )

    return DeterministicRisk(
        floor_score=min(100, floor),
        touches_codeowners=bool(codeowners_matched),
        codeowners_matched_paths=codeowners_matched,
        reasons=reasons,
        stats=stats,
    )


def score_to_level(score: int, threshold: int = DEFAULT_RISK_THRESHOLD) -> RiskLevel:
    """Convert numeric 0..100 risk score to categorical low/medium/high."""
    if score >= 75:
        return "high"
    if score >= threshold:
        return "medium"
    return "low"


def _synthesize_blocking_scanner_findings(
    evidence: EvidenceSummary,
    existing_blocking: Iterable[ReviewFinding],
) -> list[ReviewFinding]:
    """Ensure deterministic Stage 1 blocking failures cannot be downgraded by the LLM."""
    existing_cids = {f.criterion_id.upper() for f in existing_blocking}
    synthesized: list[ReviewFinding] = []
    sec_scanners = {"gitleaks", "zero-pii", "zizmor", "osv-scanner", "govulncheck", "gosec"}

    for rep in evidence.blocking_failures:
        cid = f"STAGE1-{rep.scanner.upper()}"
        if cid in existing_cids:
            continue
        if rep.findings:
            first = rep.findings[0]
            target_path = first.path
            target_line = max(1, first.line)
            detail = (
                f"Stage 1 blocking scanner `{rep.scanner}` reported {rep.findings_count} "
                f"finding(s) (e.g. `{first.rule_id}` at `{first.path}:{first.line}`: {first.message})."
            )
        else:
            target_path = ".github/workflows"
            target_line = 1
            detail = (
                f"Stage 1 blocking scanner `{rep.scanner}` exited in state `{rep.status}`"
                + (f": {rep.error}" if rep.error else ".")
            )
        synthesized.append(
            ReviewFinding(
                criterion_id=cid,
                severity="blocking",
                category="security_privacy" if rep.scanner.lower() in sec_scanners else "correctness",
                path=target_path,
                line=target_line,
                title=f"Stage 1 {rep.scanner} blocking failure",
                body=detail,
            )
        )
    return synthesized


def reconcile_verdict_and_risk(
    verdict: PRReviewVerdict,
    det: DeterministicRisk,
    diff_map: dict[str, DiffFile],
    threshold: int = DEFAULT_RISK_THRESHOLD,
    max_non_blocking: int = 5,
    *,
    evidence: EvidenceSummary | None = None,
) -> ReconciledDecision:
    """Combine deterministic risk floors + Stage 1 blocking gates with the LLM verdict."""
    partitioned = partition_findings_for_github(
        verdict.findings, diff_map, max_non_blocking=max_non_blocking
    )
    summary_blocking = list(partitioned.summary_blocking)
    if evidence is not None and evidence.blocking_failures:
        extra = _synthesize_blocking_scanner_findings(
            evidence, [*partitioned.inline_blocking, *summary_blocking]
        )
        summary_blocking.extend(extra)

    blocking_count = len(partitioned.inline_blocking) + len(summary_blocking)
    non_blocking_count = len(partitioned.non_blocking)

    # Guarantee consistency: every finding (including suggestion/nit) and every Stage 1
    # blocking failure is actionable and forces REQUEST_CHANGES; APPROVE only on zero findings.
    final_verdict: VerdictType = "REQUEST_CHANGES" if blocking_count > 0 else "APPROVE"

    raw_score = max(0, min(100, verdict.risk_assessment.score))
    final_score = max(det.floor_score, raw_score)
    final_level = score_to_level(final_score, threshold=threshold)

    requires_human = (
        final_score >= threshold
        or det.touches_codeowners
        or verdict.risk_assessment.requires_human_review
    )

    combined_reasons: list[str] = []
    seen_reasons: set[str] = set()
    for r in [*det.reasons, *verdict.risk_assessment.factors]:
        clean = r.strip()
        if clean and clean not in seen_reasons:
            seen_reasons.add(clean)
            combined_reasons.append(clean)

    return ReconciledDecision(
        verdict=final_verdict,
        blocking_count=blocking_count,
        non_blocking_count=non_blocking_count,
        final_risk_score=final_score,
        final_risk_level=final_level,
        requires_human_review=requires_human,
        risk_reasons=combined_reasons,
        inline_findings=partitioned.inline_blocking,
        summary_findings=summary_blocking,
        non_blocking_findings=partitioned.non_blocking,
    )
