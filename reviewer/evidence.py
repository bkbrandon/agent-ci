"""Stage 1 deterministic scanner evidence parser, redactor, and prompt-bundle builder."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any, Literal

from reviewer.config import EvidenceConfig
from reviewer.models import DiffFile

ScannerStatus = Literal["clean", "findings", "error", "skipped"]
ScannerEnforcement = Literal["blocking", "advisory"]
FindingSeverity = Literal["error", "warning", "note", "info"]

_SECRET_REDACTION_MSG = "Potential secret detected (redacted)"
_MAX_MESSAGE_CHARS = 240
_CLOSE_TAG_RE = re.compile(r"</untrusted_scanner_evidence_json", re.IGNORECASE)
_SEVERITY_RANK = {"error": 0, "warning": 1, "note": 2, "info": 3}


@dataclass(frozen=True)
class ScannerFinding:
    """Single normalized finding extracted from a Stage 1 SARIF or JSON report."""

    scanner: str
    rule_id: str
    severity: FindingSeverity
    path: str
    line: int
    message: str
    in_pr_diff: bool


@dataclass(frozen=True)
class ScannerReport:
    """Normalized execution summary and bounded findings for one Stage 1 tool."""

    scanner: str
    status: ScannerStatus
    enforcement: ScannerEnforcement
    findings_count: int
    in_diff_count: int
    summary: str = ""
    findings: tuple[ScannerFinding, ...] = ()
    error: str = ""


@dataclass(frozen=True)
class EvidenceSummary:
    """Aggregated Stage 1 evidence bundle consumed by risk scoring and review prompt."""

    scanners: tuple[ScannerReport, ...] = ()
    blocking_failures: tuple[ScannerReport, ...] = ()
    advisory_in_diff_count: int = 0
    advisory_in_diff_scanners: tuple[str, ...] = ()
    short_circuit_scanners_triggered: tuple[str, ...] = ()
    prompt_json: str = ""
    total_findings: int = 0

    @property
    def has_evidence(self) -> bool:
        return bool(self.scanners)


def _normalize_repo_path(raw_uri: str | None, *, path_prefix: str = "") -> str:
    uri = (raw_uri or "").strip()
    if uri.startswith("file://"):
        uri = uri[7:]
    while uri.startswith("./") or uri.startswith("/"):
        uri = uri[2:] if uri.startswith("./") else uri[1:]
    if not uri or uri == ".":
        return ""
    p = PurePosixPath(uri)
    if p.is_absolute():
        parts = [part for part in p.parts if part not in ("/", "")]
        uri = "/".join(parts)
    else:
        uri = p.as_posix()
    prefix = path_prefix.strip().strip("/")
    if prefix and uri and not uri.startswith(prefix + "/") and uri != prefix:
        uri = f"{prefix}/{uri}"
    return uri


def _map_sarif_level(raw_level: str | None) -> FindingSeverity:
    lvl = (raw_level or "").strip().lower()
    if lvl == "error":
        return "error"
    if lvl == "warning":
        return "warning"
    if lvl in {"note", "info"}:
        return "note"
    return "warning"


def _is_finding_in_pr_diff(
    rel_path: str, line: int, diff_map: dict[str, DiffFile]
) -> bool:
    if not rel_path or not diff_map:
        return False
    df = diff_map.get(rel_path)
    if df is None:
        return False
    if line <= 0 or not df.hunks:
        return True
    return df.find_hunk_for_line(line) is not None


def _truncate_clean(text: str, limit: int = _MAX_MESSAGE_CHARS) -> str:
    clean = " ".join((text or "").split())
    if len(clean) <= limit:
        return clean
    return clean[: limit - 3] + "..."


def _parse_sarif_findings(
    *,
    scanner_name: str,
    sarif_path: Path,
    diff_map: dict[str, DiffFile],
    redact_messages: bool,
    path_prefix: str = "",
) -> list[ScannerFinding]:
    raw = json.loads(sarif_path.read_text(encoding="utf-8"))
    runs = raw.get("runs") or []
    findings: list[ScannerFinding] = []

    for run in runs:
        if not isinstance(run, dict):
            continue
        rule_levels: dict[str, str] = {}
        driver = ((run.get("tool") or {}).get("driver") or {})
        for rule in driver.get("rules") or []:
            if not isinstance(rule, dict):
                continue
            rid = str(rule.get("id") or "")
            default_cfg = rule.get("defaultConfiguration") or {}
            if rid and default_cfg.get("level"):
                rule_levels[rid] = str(default_cfg["level"])

        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or "unknown")
            raw_lvl = result.get("level") or rule_levels.get(rule_id)
            severity = _map_sarif_level(str(raw_lvl) if raw_lvl else None)

            locs = result.get("locations") or []
            first_loc = locs[0] if locs and isinstance(locs[0], dict) else {}
            phys = first_loc.get("physicalLocation") or {}
            art = phys.get("artifactLocation") or {}
            region = phys.get("region") or {}

            rel_path = _normalize_repo_path(
                str(art.get("uri") or ""), path_prefix=path_prefix
            )
            try:
                line = int(region.get("startLine") or 1)
            except (TypeError, ValueError):
                line = 1
            if line < 1:
                line = 1

            if redact_messages or scanner_name.lower() == "gitleaks":
                msg = _SECRET_REDACTION_MSG
            else:
                msg_obj = result.get("message") or {}
                raw_msg = str(msg_obj.get("text") or rule_id)
                msg = _truncate_clean(raw_msg)

            in_diff = _is_finding_in_pr_diff(rel_path, line, diff_map)
            findings.append(
                ScannerFinding(
                    scanner=scanner_name,
                    rule_id=rule_id,
                    severity=severity,
                    path=rel_path or "(repository)",
                    line=line,
                    message=msg,
                    in_pr_diff=in_diff,
                )
            )

    findings.sort(
        key=lambda f: (
            not f.in_pr_diff,
            _SEVERITY_RANK.get(f.severity, 9),
            f.path,
            f.line,
            f.rule_id,
        )
    )
    return findings


def _build_prompt_bundle(
    reports: list[ScannerReport],
    *,
    max_prompt_chars: int,
    max_findings_per_scanner: int,
) -> str:
    payload: list[dict[str, Any]] = []
    for rep in reports:
        bounded = list(rep.findings[:max_findings_per_scanner])
        entry: dict[str, Any] = {
            "scanner": rep.scanner,
            "status": rep.status,
            "enforcement": rep.enforcement,
            "findings_count": rep.findings_count,
            "in_diff_count": rep.in_diff_count,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "path": f.path,
                    "line": f.line,
                    "in_pr_diff": f.in_pr_diff,
                    "message": f.message,
                }
                for f in bounded
            ],
        }
        if rep.summary:
            entry["summary"] = _truncate_clean(rep.summary, 300)
        if rep.error:
            entry["error"] = _truncate_clean(rep.error, 200)
        if len(rep.findings) > len(bounded):
            entry["omitted_findings_count"] = len(rep.findings) - len(bounded)
        payload.append(entry)

    def _serialize(items: list[dict[str, Any]]) -> str:
        raw = json.dumps({"scanners": items}, indent=2)
        return _CLOSE_TAG_RE.sub(lambda _m: "<\\/untrusted_scanner_evidence_json", raw)

    rendered = _serialize(payload)
    if len(rendered) <= max_prompt_chars:
        return rendered

    # Shrink finding lists across scanners until under budget while preserving summaries.
    trimmed = [dict(item) for item in payload]
    for limit in (5, 2, 0):
        for item in trimmed:
            orig_len = len(item.get("findings", []))
            if orig_len > limit:
                item["findings"] = item["findings"][:limit]
                item["omitted_findings_count"] = int(
                    item.get("omitted_findings_count", 0)
                ) + (orig_len - limit)
        rendered = _serialize(trimmed)
        if len(rendered) <= max_prompt_chars:
            return rendered

    return rendered[: max_prompt_chars - 24] + "\n... [truncated]"


def load_evidence_dir(
    evidence_dir: Path | None,
    diff_map: dict[str, DiffFile],
    config: EvidenceConfig | None = None,
) -> EvidenceSummary:
    """Discover and normalize Stage 1 SARIF/meta evidence files in evidence_dir."""
    if evidence_dir is None or not evidence_dir.is_dir():
        return EvidenceSummary()

    cfg = config or EvidenceConfig()
    short_circuit_set = {s.strip().lower() for s in cfg.short_circuit_scanners if s.strip()}

    meta_files = sorted(evidence_dir.rglob("*.meta.json"))
    consumed_sarifs: set[Path] = set()
    reports: list[ScannerReport] = []

    for mf in meta_files:
        try:
            meta = json.loads(mf.read_text(encoding="utf-8"))
        except Exception as exc:
            reports.append(
                ScannerReport(
                    scanner=mf.name.removesuffix(".meta.json"),
                    status="error",
                    enforcement="advisory",
                    findings_count=0,
                    in_diff_count=0,
                    error=f"Malformed evidence metadata: {exc}",
                )
            )
            continue

        if not isinstance(meta, dict):
            continue

        scanner_name = str(meta.get("scanner") or mf.name.removesuffix(".meta.json")).strip()
        raw_status = str(meta.get("status") or "clean").strip().lower()
        status: ScannerStatus = (
            raw_status
            if raw_status in {"clean", "findings", "error", "skipped"}
            else "error"
        )
        raw_enf = str(meta.get("enforcement") or "advisory").strip().lower()
        enforcement: ScannerEnforcement = (
            "blocking" if raw_enf == "blocking" else "advisory"
        )
        redact_messages = bool(meta.get("redact_messages", False)) or (
            scanner_name.lower() == "gitleaks"
        )
        path_prefix = str(meta.get("path_prefix") or "")
        summary = str(meta.get("summary") or "")
        error_msg = str(meta.get("error") or "")

        sarif_rel = str(meta.get("sarif_file") or "").strip()
        findings: list[ScannerFinding] = []
        if sarif_rel:
            candidate = (mf.parent / sarif_rel).resolve()
            if not candidate.is_relative_to(evidence_dir.resolve()):
                status = "error"
                error_msg = f"Invalid sarif_file path outside evidence_dir: {sarif_rel!r}"
            elif candidate.is_file():
                consumed_sarifs.add(candidate)
                try:
                    findings = _parse_sarif_findings(
                        scanner_name=scanner_name,
                        sarif_path=candidate,
                        diff_map=diff_map,
                        redact_messages=redact_messages,
                        path_prefix=path_prefix,
                    )
                except Exception as exc:
                    status = "error"
                    error_msg = f"Failed parsing SARIF {sarif_rel}: {exc}"

        raw_extra = meta.get("findings") or []
        if isinstance(raw_extra, list):
            for entry in raw_extra:
                if not isinstance(entry, dict):
                    continue
                rel_p = _normalize_repo_path(
                    str(entry.get("path") or ""), path_prefix=path_prefix
                )
                line_num = int(entry.get("line") or 1)
                if line_num < 1:
                    line_num = 1
                msg = (
                    _SECRET_REDACTION_MSG
                    if redact_messages
                    else _truncate_clean(str(entry.get("message") or ""))
                )
                findings.append(
                    ScannerFinding(
                        scanner=scanner_name,
                        rule_id=str(entry.get("rule_id") or scanner_name),
                        severity=_map_sarif_level(str(entry.get("severity") or "warning")),
                        path=rel_p or "(repository)",
                        line=line_num,
                        message=msg,
                        in_pr_diff=_is_finding_in_pr_diff(rel_p, line_num, diff_map),
                    )
                )

        findings_count = max(
            int(meta.get("findings_count") or 0),
            len(findings),
        )
        if findings_count > 0 and status == "clean":
            status = "findings"
        in_diff_count = sum(1 for f in findings if f.in_pr_diff)

        reports.append(
            ScannerReport(
                scanner=scanner_name,
                status=status,
                enforcement=enforcement,
                findings_count=findings_count,
                in_diff_count=in_diff_count,
                summary=summary,
                findings=tuple(findings),
                error=error_msg,
            )
        )

    # Pick up any standalone *.sarif files that have no .meta.json sidecar.
    for sf in sorted(evidence_dir.rglob("*.sarif")):
        if sf.resolve() in consumed_sarifs:
            continue
        scanner_name = sf.stem
        redact = scanner_name.lower() == "gitleaks"
        try:
            findings = _parse_sarif_findings(
                scanner_name=scanner_name,
                sarif_path=sf,
                diff_map=diff_map,
                redact_messages=redact,
            )
            status_val: ScannerStatus = "findings" if findings else "clean"
            reports.append(
                ScannerReport(
                    scanner=scanner_name,
                    status=status_val,
                    enforcement="advisory",
                    findings_count=len(findings),
                    in_diff_count=sum(1 for f in findings if f.in_pr_diff),
                    findings=tuple(findings),
                )
            )
        except Exception as exc:
            reports.append(
                ScannerReport(
                    scanner=scanner_name,
                    status="error",
                    enforcement="advisory",
                    findings_count=0,
                    in_diff_count=0,
                    error=f"Failed parsing standalone SARIF {sf.name}: {exc}",
                )
            )

    if not reports:
        return EvidenceSummary()

    reports.sort(key=lambda r: r.scanner)

    blocking_failures = tuple(
        r
        for r in reports
        if r.enforcement == "blocking" and r.status in {"findings", "error"}
    )
    advisory_in_diff_scanners = tuple(
        r.scanner
        for r in reports
        if r.enforcement == "advisory" and r.in_diff_count > 0
    )
    advisory_in_diff_count = sum(
        r.in_diff_count for r in reports if r.enforcement == "advisory"
    )
    short_circuit_triggered = tuple(
        r.scanner
        for r in reports
        if r.scanner.lower() in short_circuit_set
        and r.enforcement == "blocking"
        and r.status == "findings"
        and r.findings_count > 0
    )
    total_findings = sum(r.findings_count for r in reports)
    prompt_json = _build_prompt_bundle(
        reports,
        max_prompt_chars=cfg.max_prompt_chars,
        max_findings_per_scanner=cfg.max_findings_per_scanner,
    )

    return EvidenceSummary(
        scanners=tuple(reports),
        blocking_failures=blocking_failures,
        advisory_in_diff_count=advisory_in_diff_count,
        advisory_in_diff_scanners=advisory_in_diff_scanners,
        short_circuit_scanners_triggered=short_circuit_triggered,
        prompt_json=prompt_json,
        total_findings=total_findings,
    )
