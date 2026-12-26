"""Generalized GitHub App client, PR review / Check Run publisher, and merge gating."""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from reviewer.models import PRReviewVerdict, ReconciledDecision, ReviewFinding, ReviewMeta

META_MARKER_PREFIX = "<!-- code-review-agent:meta "
META_MARKER_SUFFIX = " -->"
_META_RE = re.compile(r"<!--\s*code-review-agent:meta\s+(\{.*?\})\s*-->")
_ISSUE_LINK_RE = re.compile(
    r"(?i)\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#(\d+)\b"
)
_CRITERION_LINE_RE = re.compile(r"\*\*\[([A-Z0-9-]+)\]\*\*")
_SLASH_CMD_RE = re.compile(r"^/(?:review|merge)(?:\s+.*)?$", re.IGNORECASE)

CHECK_RUN_NAME = "code-review-agent"

LABEL_APPROVED = "review:approved"
LABEL_NEEDS_HUMAN = "review:needs-human"
LABEL_CHANGES_REQUESTED = "review:changes-requested"
LABEL_AGENT_IN_REVIEW = "agent:in-review"

LABEL_SPECS: dict[str, tuple[str, str]] = {
    LABEL_APPROVED: ("0E8A16", "Code Review Agent approved (low risk or human-verified)"),
    LABEL_NEEDS_HUMAN: ("FBCA04", "Code Review Agent flagged for human review"),
    LABEL_CHANGES_REQUESTED: ("D93F0B", "Code Review Agent requested blocking changes"),
}

_PLATFORM_BOT_LOGINS = frozenset(
    {
        "github-actions",
        "dependabot",
        "renovate",
    }
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def normalize_pem(raw: str) -> str:
    """Normalize raw PEM or base64-encoded PEM into standard 64-char PEM format."""
    s = raw.strip()
    if "\\n" in s and "-----BEGIN" in s:
        s = s.replace("\\n", "\n")
    if "-----BEGIN" not in s:
        try:
            decoded = base64.b64decode(s).decode("utf-8").strip()
            if "-----BEGIN" in decoded:
                s = decoded
        except Exception as exc:
            raise RuntimeError(
                "GitHub App private key is neither PEM nor base64-encoded PEM"
            ) from exc

    m = re.match(
        r"(-----BEGIN [A-Z0-9 ]+-----)\s*(.+?)\s*(-----END [A-Z0-9 ]+-----)",
        s,
        re.DOTALL,
    )
    if not m:
        raise RuntimeError("Invalid PEM format in GitHub App private key")
    header, body, footer = m.groups()
    clean_body = re.sub(r"\s+", "", body)
    wrapped = "\n".join(clean_body[i : i + 64] for i in range(0, len(clean_body), 64))
    return f"{header}\n{wrapped}\n{footer}\n"


def sign_app_jwt(app_id: str, pem: str) -> str:
    """Sign a short-lived RS256 GitHub App JWT using openssl."""
    now = int(time.time())
    header = _b64url(
        json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode()
    )
    payload = _b64url(
        json.dumps(
            {"iat": now - 60, "exp": now + 540, "iss": str(app_id)},
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")

    fd, key_path = tempfile.mkstemp(prefix=".agy_rev_pem_", text=True)
    try:
        os.chmod(key_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(pem)
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key_path],
            input=signing_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"openssl JWT signing failed (exit {proc.returncode})")
        sig = _b64url(proc.stdout)
        return f"{header}.{payload}.{sig}"
    finally:
        try:
            os.remove(key_path)
        except OSError:
            pass


def format_meta_trailer(meta: ReviewMeta) -> str:
    """Serialize ReviewMeta into an HTML comment trailer embedded in PR reviews."""
    payload: dict[str, Any] = {
        "head_sha": meta.head_sha,
        "blocking_count": meta.blocking_count,
        "risk_score": meta.risk_score,
        "risk_level": meta.risk_level,
        "requires_human_review": meta.requires_human_review,
        "round": meta.round,
    }
    if meta.reopen_thread_ids:
        payload["reopen_thread_ids"] = list(meta.reopen_thread_ids)
    return f"{META_MARKER_PREFIX}{json.dumps(payload, separators=(',', ':'))}{META_MARKER_SUFFIX}"


def parse_meta_trailer(body: str | None) -> ReviewMeta | None:
    """Extract ReviewMeta from a PR review body, returning None if absent/invalid."""
    if not body:
        return None
    matches = _META_RE.findall(body)
    if not matches:
        return None
    try:
        data = json.loads(matches[-1])
        raw_reopen = data.get("reopen_thread_ids")
        if raw_reopen is not None and not isinstance(raw_reopen, list):
            return None
        reopen_ids = tuple(
            str(x).strip() for x in (raw_reopen or []) if str(x).strip()
        )
        return ReviewMeta(
            head_sha=str(data["head_sha"]),
            blocking_count=int(data["blocking_count"]),
            risk_score=int(data["risk_score"]),
            risk_level=data["risk_level"],
            requires_human_review=bool(data["requires_human_review"]),
            round=int(data["round"]),
            reopen_thread_ids=reopen_ids,
        )
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        return None


def extract_linked_issue_numbers(pr_body: str | None) -> list[int]:
    """Extract unique issue numbers referenced via Closes/Fixes/Resolves #N."""
    if not pr_body:
        return []
    seen: list[int] = []
    for raw_num in _ISSUE_LINK_RE.findall(pr_body):
        num = int(raw_num)
        if num not in seen:
            seen.append(num)
    return seen


def normalize_login(login: str | None) -> str:
    """Normalize REST (`app[bot]`) and GraphQL (`app`) bot logins for comparison."""
    if not login:
        return ""
    s = login.strip().lstrip("@").lower()
    if s.endswith("[bot]"):
        s = s[:-5]
    return s


def resolve_human_logins(
    human_login: str = "",
    human_logins: Iterable[str] = (),
) -> tuple[str, ...]:
    """Merge single human_login and iterable human_logins into unique ordered tuple."""
    raw: list[str] = []
    if human_login:
        raw.extend(part.strip() for part in human_login.split(",") if part.strip())
    raw.extend(str(item).strip() for item in human_logins if str(item).strip())
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        clean = item.lstrip("@")
        norm = clean.lower()
        if clean and norm not in seen:
            seen.add(norm)
            out.append(clean)
    return tuple(out)


def _format_human_mentions(logins: Iterable[str]) -> str:
    cleaned = [x.lstrip("@") for x in logins if x.strip()]
    if not cleaned:
        return "a human reviewer"
    return ", ".join(f"@{x}" for x in cleaned)


def _env_known_bot_logins() -> set[str]:
    out: set[str] = set()
    for var in ("REVIEWER_GH_BOT_LOGIN", "AGENT_GH_BOT_LOGIN", "KNOWN_BOT_LOGINS"):
        raw = os.environ.get(var, "").strip()
        if raw:
            for item in raw.split(","):
                norm = normalize_login(item)
                if norm:
                    out.add(norm)
    return out


def _env_trusted_reviewer_logins() -> set[str]:
    out: set[str] = set()
    for var in ("REVIEWER_GH_BOT_LOGIN", "KNOWN_REVIEWER_BOT_LOGINS"):
        raw = os.environ.get(var, "").strip()
        if raw:
            for item in raw.split(","):
                norm = normalize_login(item)
                if norm:
                    out.add(norm)
    return out


def is_bot_identity(
    *,
    login: str | None,
    user_type: str | None = None,
    known_bot_logins: Iterable[str] = (),
) -> bool:
    """Return True if a GitHub actor is a bot/App account rather than a human user."""
    if (user_type or "").strip().lower() == "bot":
        return True
    raw_login = (login or "").strip().lower()
    if raw_login.endswith("[bot]"):
        return True
    known = (
        set(_PLATFORM_BOT_LOGINS)
        | _env_known_bot_logins()
        | {normalize_login(item) for item in known_bot_logins if item}
    )
    norm = normalize_login(login)
    return bool(norm and norm in known)


def is_slash_command_comment(body: str | None) -> bool:
    """Return True if body is a single-line /review or /merge command comment."""
    stripped = (body or "").strip()
    if not stripped or any(ch in stripped for ch in ("\n", "\r")):
        return False
    return bool(_SLASH_CMD_RE.match(stripped))


def has_human_approval_for_sha(
    reviews: list[dict[str, Any]],
    human_login: str = "",
    head_sha: str = "",
    *,
    human_logins: Iterable[str] = (),
    known_bot_logins: Iterable[str] = (),
) -> bool:
    """Return True if an authorized human reviewer has an active APPROVED review on head_sha."""
    targets = {
        normalize_login(x) for x in resolve_human_logins(human_login, human_logins)
    }
    conclusive_by_author: dict[str, list[dict[str, Any]]] = {}

    for rev in reviews:
        user = rev.get("user") or {}
        if is_bot_identity(
            login=user.get("login"),
            user_type=user.get("type"),
            known_bot_logins=known_bot_logins,
        ):
            continue
        author = normalize_login(user.get("login"))
        if not author:
            continue
        if targets and author not in targets:
            continue
        if rev.get("commit_id") != head_sha:
            continue
        state = str(rev.get("state", "")).upper()
        if state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            conclusive_by_author.setdefault(author, []).append(rev)

    for author_reviews in conclusive_by_author.values():
        author_reviews.sort(
            key=lambda r: (str(r.get("submitted_at") or ""), int(r.get("id") or 0))
        )
        if str(author_reviews[-1].get("state", "")).upper() == "APPROVED":
            return True

    return False


def _is_verified_bot_review_user(
    user: dict[str, Any],
    *,
    known_bot_logins: Iterable[str] = (),
) -> bool:
    """Return True if a PR review user object belongs to a bot/App account (never a human User)."""
    raw_login = str(user.get("login") or "").strip().lower()
    raw_type = str(user.get("type") or "").strip().lower()
    if raw_type == "user" and not raw_login.endswith("[bot]"):
        return False
    return is_bot_identity(
        login=raw_login,
        user_type=raw_type,
        known_bot_logins=known_bot_logins,
    )


def find_latest_reviewer_meta(
    reviews: list[dict[str, Any]],
    reviewer_login: str,
    *,
    excluded_logins: Iterable[str] = (),
    trusted_reviewer_logins: Iterable[str] = (),
) -> tuple[ReviewMeta | None, int]:
    """Return the latest ReviewMeta from a verified reviewer bot and the max round seen."""
    target = normalize_login(reviewer_login)
    trusted = {
        normalize_login(x) for x in trusted_reviewer_logins if normalize_login(x)
    } | _env_trusted_reviewer_logins()
    excluded = {
        normalize_login(login) for login in excluded_logins if normalize_login(login)
    }
    ordered = sorted(
        reviews,
        key=lambda r: (str(r.get("submitted_at") or ""), int(r.get("id") or 0)),
    )
    latest_meta: ReviewMeta | None = None
    max_round = 0
    for rev in ordered:
        user = rev.get("user") or {}
        author = normalize_login(user.get("login"))
        if not author or author in excluded:
            continue
        if target:
            if author != target or not _is_verified_bot_review_user(
                user, known_bot_logins=(target,)
            ):
                continue
        else:
            if not trusted or author not in trusted or not _is_verified_bot_review_user(
                user, known_bot_logins=trusted
            ):
                continue
        parsed = parse_meta_trailer(rev.get("body"))
        if parsed is not None:
            latest_meta = parsed
            max_round = max(max_round, parsed.round)
    return latest_meta, max_round


def has_unanswered_human_feedback(
    *,
    reviews: list[dict[str, Any]],
    issue_comments: list[dict[str, Any]],
    raw_threads: list[dict[str, Any]],
    human_login: str = "",
    head_sha: str = "",
    human_logins: Iterable[str] = (),
    known_bot_logins: Iterable[str] = (),
) -> tuple[bool, str | None]:
    """Return (True, reason) if any human feedback/thread remains unresolved or unapproved."""
    target_humans = resolve_human_logins(human_login, human_logins)
    target_norm_set = {normalize_login(x) for x in target_humans}
    human_label = _format_human_mentions(target_humans)

    latest_human_approval_ts = ""
    if has_human_approval_for_sha(
        reviews,
        human_login=human_login,
        head_sha=head_sha,
        human_logins=human_logins,
        known_bot_logins=known_bot_logins,
    ):
        latest_human_approval_ts = max(
            (
                str(r.get("submitted_at") or "")
                for r in reviews
                if not is_bot_identity(
                    login=(r.get("user") or {}).get("login"),
                    user_type=(r.get("user") or {}).get("type"),
                    known_bot_logins=known_bot_logins,
                )
                and (
                    not target_norm_set
                    or normalize_login((r.get("user") or {}).get("login"))
                    in target_norm_set
                )
                and r.get("commit_id") == head_sha
                and str(r.get("state") or "").upper() == "APPROVED"
            ),
            default="",
        )

    ack_ts = latest_human_approval_ts

    for node in raw_threads:
        comments = ((node.get("comments") or {}).get("nodes")) or []
        loc = str(node.get("path") or "PR")
        if not bool(node.get("isResolved")):
            for comment in comments:
                author = comment.get("author") or {}
                if not is_bot_identity(
                    login=author.get("login"),
                    user_type=author.get("__typename") or author.get("type"),
                    known_bot_logins=known_bot_logins,
                ):
                    return True, f"Unresolved human review thread on {loc}"
            continue

        resolved_by = node.get("resolvedBy") or {}
        resolved_by_login = resolved_by.get("login")
        resolved_by_type = resolved_by.get("__typename") or resolved_by.get("type")
        is_human_resolver = not is_bot_identity(
            login=resolved_by_login,
            user_type=resolved_by_type,
            known_bot_logins=known_bot_logins,
        )
        resolved_by_target_human = bool(
            resolved_by_login
            and is_human_resolver
            and (
                not target_norm_set
                or normalize_login(resolved_by_login) in target_norm_set
            )
        )
        if not resolved_by_target_human:
            for comment in comments:
                author = comment.get("author") or {}
                if not is_bot_identity(
                    login=author.get("login"),
                    user_type=author.get("__typename") or author.get("type"),
                    known_bot_logins=known_bot_logins,
                ):
                    c_ts = str(
                        comment.get("createdAt") or comment.get("created_at") or ""
                    )
                    if (not ack_ts) or (c_ts and c_ts > ack_ts):
                        return (
                            True,
                            f"Bot-resolved human review thread on {loc} awaits {human_label} approval",
                        )

    conclusive_by_author: dict[str, list[dict[str, Any]]] = {}
    for rev in reviews:
        user = rev.get("user") or {}
        if is_bot_identity(
            login=user.get("login"),
            user_type=user.get("type"),
            known_bot_logins=known_bot_logins,
        ):
            continue
        state = str(rev.get("state") or "").upper()
        if state in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            author_key = normalize_login(user.get("login")) or "__unknown__"
            conclusive_by_author.setdefault(author_key, []).append(rev)

    for author_reviews in conclusive_by_author.values():
        author_reviews.sort(
            key=lambda r: (str(r.get("submitted_at") or ""), int(r.get("id") or 0))
        )
        if (
            str(author_reviews[-1].get("state") or "").upper()
            == "CHANGES_REQUESTED"
        ):
            return True, "Human reviewer has active CHANGES_REQUESTED review"

    for comment in issue_comments:
        user = comment.get("user") or {}
        if is_bot_identity(
            login=user.get("login"),
            user_type=user.get("type"),
            known_bot_logins=known_bot_logins,
        ):
            continue
        body = str(comment.get("body") or "").strip()
        if not body or is_slash_command_comment(body):
            continue
        if str(comment.get("created_at") or "") > ack_ts:
            return True, "Unanswered human issue comment on PR"

    for rev in reviews:
        if str(rev.get("state") or "").upper() != "COMMENTED":
            continue
        user = rev.get("user") or {}
        if is_bot_identity(
            login=user.get("login"),
            user_type=user.get("type"),
            known_bot_logins=known_bot_logins,
        ):
            continue
        body = str(rev.get("body") or "").strip()
        if not body or is_slash_command_comment(body):
            continue
        if str(rev.get("submitted_at") or "") > ack_ts:
            return True, "Unanswered human review comment on PR"

    return False, None


@dataclass
class PriorThreadInfo:
    """Summary of an existing PR review thread for deduplication, verification, and re-opening."""

    thread_id: str
    path: str
    line: int | None
    is_resolved: bool
    started_by_reviewer: bool
    human_participated: bool
    first_body: str
    criterion_id: str | None
    resolved_by_login: str | None = None
    resolved_by_bot: bool = False
    latest_reply_body: str = ""
    first_comment_database_id: int | None = None


def analyze_review_threads(
    raw_threads: list[dict[str, Any]],
    reviewer_login: str,
    human_login: str = "",
    *,
    human_logins: Iterable[str] = (),
) -> tuple[list[PriorThreadInfo], list[PriorThreadInfo]]:
    """Split prior threads into (threads_to_verify, human_dismissed_or_resolved)."""
    rev_norm = normalize_login(reviewer_login)
    human_norms = {
        normalize_login(x) for x in resolve_human_logins(human_login, human_logins)
    }
    known_bots = [reviewer_login] if reviewer_login else []

    threads_to_verify: list[PriorThreadInfo] = []
    dismissed_or_resolved: list[PriorThreadInfo] = []

    for node in raw_threads:
        comments = ((node.get("comments") or {}).get("nodes")) or []
        if not comments:
            continue
        first_comment = comments[0]
        first_author = normalize_login(
            ((first_comment.get("author") or {}).get("login"))
        )
        started_by_reviewer = bool(rev_norm and first_author == rev_norm)

        first_body = str(first_comment.get("body") or "")
        crit_match = _CRITERION_LINE_RE.search(first_body)
        criterion_id = crit_match.group(1) if crit_match else None

        raw_db_id = first_comment.get("databaseId")
        first_comment_database_id = (
            raw_db_id
            if isinstance(raw_db_id, int) and not isinstance(raw_db_id, bool)
            else None
        )

        def _is_human_comment(comment: dict[str, Any]) -> bool:
            author_obj = comment.get("author") or {}
            login = author_obj.get("login")
            if human_norms and normalize_login(login) in human_norms:
                return True
            return not is_bot_identity(
                login=login,
                user_type=author_obj.get("__typename") or author_obj.get("type"),
                known_bot_logins=known_bots,
            )

        human_replied = any(_is_human_comment(c) for c in comments[1:])
        any_human_comment = any(_is_human_comment(c) for c in comments)
        human_participated = human_replied if started_by_reviewer else any_human_comment

        last_author = comments[-1].get("author") or {}
        last_comment_by_bot = is_bot_identity(
            login=last_author.get("login"),
            user_type=last_author.get("__typename") or last_author.get("type"),
            known_bot_logins=known_bots,
        )
        latest_reply_body = (
            str(comments[-1].get("body") or "") if len(comments) > 1 else ""
        )

        is_resolved = bool(node.get("isResolved"))
        resolved_by = node.get("resolvedBy") or {}
        raw_resolved_by_login = resolved_by.get("login")
        resolved_by_login = (
            str(raw_resolved_by_login) if raw_resolved_by_login else None
        )
        resolved_by_type = resolved_by.get("__typename") or resolved_by.get("type")

        if is_resolved:
            if resolved_by_login:
                resolved_by_bot = is_bot_identity(
                    login=resolved_by_login,
                    user_type=resolved_by_type,
                    known_bot_logins=known_bots,
                )
            else:
                resolved_by_bot = bool(len(comments) > 1 and last_comment_by_bot)
        else:
            resolved_by_bot = False

        info = PriorThreadInfo(
            thread_id=str(node.get("id") or ""),
            path=str(node.get("path") or ""),
            line=node.get("line"),
            is_resolved=is_resolved,
            started_by_reviewer=started_by_reviewer,
            human_participated=human_participated,
            first_body=first_body,
            criterion_id=criterion_id,
            resolved_by_login=resolved_by_login,
            resolved_by_bot=resolved_by_bot,
            latest_reply_body=latest_reply_body,
            first_comment_database_id=first_comment_database_id,
        )

        if is_resolved:
            if resolved_by_bot:
                threads_to_verify.append(info)
            else:
                dismissed_or_resolved.append(info)
        elif started_by_reviewer:
            if human_participated and not last_comment_by_bot:
                dismissed_or_resolved.append(info)
            else:
                threads_to_verify.append(info)
        elif len(comments) > 1 and last_comment_by_bot:
            threads_to_verify.append(info)

    return threads_to_verify, dismissed_or_resolved


def format_inline_comment_body(finding: ReviewFinding) -> str:
    """Format a GitHub inline review comment body with optional suggestion fence."""
    lines = [
        f"**[{finding.criterion_id}]** `{finding.severity}` · *{finding.category}* — **{finding.title}**",
        "",
        finding.body.strip(),
    ]
    if finding.suggested_code:
        lines.extend(["", "```suggestion", finding.suggested_code.rstrip("\n"), "```"])
    return "\n".join(lines)


def format_standalone_finding_comment_body(finding: ReviewFinding) -> str:
    """Format a standalone PR comment for an actionable finding outside diff hunks."""
    clean_path = finding.path.lstrip("./")
    loc = (
        f"`{clean_path}:{finding.start_line}-{finding.line}`"
        if finding.start_line is not None and finding.start_line < finding.line
        else f"`{clean_path}:{finding.line}`"
    )
    lines = [
        f"**[{finding.criterion_id}]** `{finding.severity}` · *{finding.category}* · {loc} — **{finding.title}**",
        "",
        finding.body.strip(),
    ]
    if finding.suggested_code:
        lines.extend(["", "```", finding.suggested_code.rstrip("\n"), "```"])
    return "\n".join(lines)


def format_review_summary_body(
    verdict: PRReviewVerdict,
    decision: ReconciledDecision,
    meta: ReviewMeta,
    human_login: str = "",
    awaiting_human: bool = False,
    human_already_approved: bool = False,
    *,
    human_logins: Iterable[str] = (),
) -> str:
    """Render concise BLUF review summary and metadata without embedded findings."""
    mentions = _format_human_mentions(resolve_human_logins(human_login, human_logins))
    if decision.verdict == "REQUEST_CHANGES":
        badge = "🔴 **Changes Requested**"
    elif awaiting_human:
        badge = f"🟡 **Review Clean — Human Review Required ({mentions})**"
    elif human_already_approved:
        badge = f"🟢 **Approved (Review Agent + {mentions})**"
    else:
        badge = "🟢 **Approved (Low Risk — Eligible for Direct Merge)**"

    lines = [
        f"### {badge}",
        "",
        f"**BLUF:** {verdict.summary_bluf.strip()}",
        "",
        f"- **Risk Score:** `{decision.final_risk_score}/100` (`{decision.final_risk_level}`) · **Human Review Required:** `{'Yes' if decision.requires_human_review else 'No'}` · **Review Round:** `{meta.round}`",
        f"- **Tests:** {'✅ Adequate' if verdict.test_assessment.adequate else '❌ Gaps found'} — {verdict.test_assessment.summary.strip()}",
    ]
    if verdict.test_assessment.missing_cases:
        lines.append(
            "  - Missing test cases: "
            + "; ".join(verdict.test_assessment.missing_cases[:5])
        )
    if decision.blocking_count > 0:
        lines.append(
            f"- **Actionable Findings:** `{decision.blocking_count}` (posted as separate review/PR comments)"
        )
    if decision.risk_reasons:
        lines.append("- **Risk Factors:** " + " · ".join(decision.risk_reasons[:5]))
    if verdict.criteria_checked:
        lines.append(
            "- **Criteria Checked:** "
            + ", ".join(f"`{c}`" for c in verdict.criteria_checked[:16])
        )

    lines.extend(["", format_meta_trailer(meta)])
    return "\n".join(lines)


def build_check_run_payload(
    *,
    head_sha: str,
    decision: ReconciledDecision,
    verdict: PRReviewVerdict,
    human_login: str = "",
    awaiting_human: bool = False,
    human_already_approved: bool = False,
    details_url: str | None = None,
    human_logins: Iterable[str] = (),
) -> dict[str, Any]:
    """Build GitHub Checks API payload for `code-review-agent`."""
    mentions = _format_human_mentions(resolve_human_logins(human_login, human_logins))
    if decision.verdict == "REQUEST_CHANGES":
        conclusion = "failure"
        title = (
            f"Changes requested ({decision.blocking_count} blocking, "
            f"risk {decision.final_risk_score}/100)"
        )
    elif awaiting_human:
        conclusion = "action_required"
        title = (
            f"Awaiting {mentions} approval "
            f"(risk {decision.final_risk_score}/100 · {decision.final_risk_level})"
        )
    elif human_already_approved:
        conclusion = "success"
        title = (
            f"Approved with {mentions} "
            f"(risk {decision.final_risk_score}/100 · {decision.final_risk_level})"
        )
    else:
        conclusion = "success"
        title = (
            f"Approved — low risk ({decision.final_risk_score}/100), "
            "eligible for direct merge"
        )

    annotations: list[dict[str, Any]] = []
    for f in [
        *decision.inline_findings,
        *decision.summary_findings,
        *decision.non_blocking_findings,
    ]:
        start = f.start_line if f.start_line and f.start_line <= f.line else f.line
        annotations.append(
            {
                "path": f.path.lstrip("./"),
                "start_line": max(1, start),
                "end_line": max(1, f.line),
                "annotation_level": "failure",
                "title": f"[{f.criterion_id}] {f.title}",
                "message": f.body.strip()[:2000],
            }
        )

    summary_lines = [
        f"**BLUF:** {verdict.summary_bluf.strip()}",
        "",
        f"- **Risk Score:** `{decision.final_risk_score}/100` (`{decision.final_risk_level}`)",
        f"- **Human Review Required:** `{decision.requires_human_review}`",
        f"- **Actionable Findings:** `{decision.blocking_count}`",
    ]
    if decision.risk_reasons:
        summary_lines.append("- **Risk Factors:** " + "; ".join(decision.risk_reasons[:5]))

    payload: dict[str, Any] = {
        "name": CHECK_RUN_NAME,
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": conclusion,
        "completed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "output": {
            "title": title[:140],
            "summary": "\n".join(summary_lines),
            "annotations": annotations[:50],
        },
    }
    if details_url:
        payload["details_url"] = details_url
    return payload


class GitHubAppClient:
    """Minimal REST + GraphQL GitHub client authenticated as a GitHub App."""

    def __init__(
        self,
        repo: str,
        *,
        app_id: str | None = None,
        private_key_pem: str | None = None,
        token: str | None = None,
        reviewer_login: str | None = None,
        api_base: str = "https://api.github.com",
    ) -> None:
        self.repo = repo.strip()
        if "/" not in self.repo:
            raise ValueError(f"repo must be 'owner/name', got {repo!r}")
        self.owner, self.name = self.repo.split("/", 1)
        clean_base = api_base.strip().rstrip("/")
        base = urllib.parse.urlparse(clean_base)
        if (
            base.scheme != "https"
            or not base.hostname
            or base.username is not None
            or base.password is not None
            or base.query
            or base.fragment
        ):
            raise ValueError(f"api_base must be a clean https:// origin, got {api_base!r}")
        self.api_base = clean_base
        self._api_origin = (base.scheme, base.netloc.lower())
        self._app_id = app_id
        self._private_key_pem = private_key_pem
        self._token = token
        self._reviewer_login = reviewer_login or ""

    @classmethod
    def from_env(cls, repo: str) -> "GitHubAppClient":
        token = os.environ.get("REVIEWER_GH_TOKEN", "").strip()
        app_id = os.environ.get("REVIEWER_GH_APP_ID", "").strip()
        private_key = os.environ.get("REVIEWER_GH_APP_PRIVATE_KEY", "").strip()
        reviewer_login = os.environ.get("REVIEWER_GH_BOT_LOGIN", "").strip()
        if token:
            return cls(
                repo,
                token=token,
                reviewer_login=reviewer_login or "pr-reviewer[bot]",
            )
        if not app_id or not private_key:
            raise RuntimeError(
                "Configure REVIEWER_GH_APP_ID + REVIEWER_GH_APP_PRIVATE_KEY (or REVIEWER_GH_TOKEN)"
            )
        return cls(
            repo,
            app_id=app_id,
            private_key_pem=private_key,
            reviewer_login=reviewer_login,
        )

    @classmethod
    def agent_from_env(cls, repo: str) -> "GitHubAppClient":
        token = os.environ.get("AGENT_GH_TOKEN", "").strip()
        app_id = os.environ.get("AGENT_GH_APP_ID", "").strip()
        private_key = os.environ.get("AGENT_GH_APP_PRIVATE_KEY", "").strip()
        bot_login = os.environ.get("AGENT_GH_BOT_LOGIN", "").strip()
        if token:
            return cls(
                repo,
                token=token,
                reviewer_login=bot_login or "repo-agent[bot]",
            )
        if not app_id or not private_key:
            raise RuntimeError(
                "Configure AGENT_GH_APP_ID + AGENT_GH_APP_PRIVATE_KEY (or AGENT_GH_TOKEN)"
            )
        return cls(
            repo,
            app_id=app_id,
            private_key_pem=private_key,
            reviewer_login=bot_login,
        )

    def _validate_url(self, path: str) -> str:
        raw_path = path.strip()
        if not raw_path:
            raise ValueError("GitHub API path must be non-empty")
        if raw_path.startswith("/") and not raw_path.startswith("//"):
            url = f"{self.api_base}{raw_path}"
        else:
            url = raw_path
        parsed = urllib.parse.urlparse(url)
        if (
            parsed.scheme != "https"
            or parsed.netloc.lower() != self._api_origin[1]
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError(
                f"disallowed GitHub API URL (expected https origin {self._api_origin[1]}): {path!r}"
            )
        return url

    def _request(
        self,
        method: str,
        path: str,
        *,
        bearer: str,
        body: dict[str, Any] | list[Any] | None = None,
    ) -> Any:
        url = self._validate_url(path)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("Authorization", f"Bearer {bearer}")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", "antigravity-pr-reviewer/1.0")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(
                f"GitHub API {method} {path} failed ({e.code}): {err_body}"
            ) from e

    def ensure_auth(self) -> tuple[str, str]:
        """Mint installation access token if needed and return (token, bot_login)."""
        if self._token:
            return self._token, self._reviewer_login or "pr-reviewer[bot]"
        assert self._app_id and self._private_key_pem
        pem = normalize_pem(self._private_key_pem)
        jwt_tok = sign_app_jwt(self._app_id, pem)
        if not self._reviewer_login:
            app_info = self._request("GET", "/app", bearer=jwt_tok)
            self._reviewer_login = f"{app_info['slug']}[bot]"
        inst = self._request(
            "GET", f"/repos/{self.repo}/installation", bearer=jwt_tok
        )
        tok_resp = self._request(
            "POST",
            f"/app/installations/{inst['id']}/access_tokens",
            bearer=jwt_tok,
            body={},
        )
        self._token = tok_resp["token"]
        return self._token, self._reviewer_login

    @property
    def reviewer_login(self) -> str:
        _, login = self.ensure_auth()
        return login

    def get(self, path: str) -> Any:
        tok, _ = self.ensure_auth()
        return self._request("GET", path, bearer=tok)

    def post(self, path: str, body: dict[str, Any] | list[Any]) -> Any:
        tok, _ = self.ensure_auth()
        return self._request("POST", path, bearer=tok, body=body)

    def put(self, path: str, body: dict[str, Any]) -> Any:
        tok, _ = self.ensure_auth()
        return self._request("PUT", path, bearer=tok, body=body)

    def patch(self, path: str, body: dict[str, Any]) -> Any:
        tok, _ = self.ensure_auth()
        return self._request("PATCH", path, bearer=tok, body=body)

    def delete(self, path: str) -> Any:
        tok, _ = self.ensure_auth()
        return self._request("DELETE", path, bearer=tok)

    def graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        resp = self.post("/graphql", {"query": query, "variables": variables})
        if resp.get("errors"):
            raise RuntimeError(f"GitHub GraphQL errors: {resp['errors']}")
        return resp.get("data") or {}

    def get_pull_request(self, pr_number: int) -> dict[str, Any]:
        return self.get(f"/repos/{self.repo}/pulls/{pr_number}")

    def list_pull_files(self, pr_number: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page = 1
        while True:
            batch = self.get(
                f"/repos/{self.repo}/pulls/{pr_number}/files?per_page=100&page={page}"
            )
            if not batch:
                break
            out.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return out

    def list_pull_reviews(self, pr_number: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page = 1
        while True:
            batch = self.get(
                f"/repos/{self.repo}/pulls/{pr_number}/reviews?per_page=100&page={page}"
            )
            if not batch:
                break
            out.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return out

    def list_issue_comments(self, issue_number: int) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page = 1
        while True:
            batch = self.get(
                f"/repos/{self.repo}/issues/{issue_number}/comments?per_page=100&page={page}"
            )
            if not batch:
                break
            out.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return out

    def create_issue_comment(self, issue_number: int, body: str) -> dict[str, Any]:
        return self.post(
            f"/repos/{self.repo}/issues/{issue_number}/comments",
            {"body": body},
        )

    def list_check_runs_for_ref(
        self, ref: str, *, check_name: str | None = None
    ) -> list[dict[str, Any]]:
        encoded_ref = urllib.parse.quote(ref, safe="")
        query = f"/repos/{self.repo}/commits/{encoded_ref}/check-runs?per_page=100"
        if check_name:
            query += f"&check_name={urllib.parse.quote(check_name, safe='')}"
        resp = self.get(query)
        return list((resp or {}).get("check_runs") or [])

    def get_issue(self, issue_number: int) -> dict[str, Any]:
        return self.get(f"/repos/{self.repo}/issues/{issue_number}")

    def list_review_threads(self, pr_number: int) -> list[dict[str, Any]]:
        query = """
        query($owner: String!, $name: String!, $pr: Int!) {
          repository(owner: $owner, name: $name) {
            pullRequest(number: $pr) {
              reviewThreads(first: 100) {
                nodes {
                  id
                  isResolved
                  resolvedBy { __typename login }
                  path
                  line
                  comments(first: 20) {
                    nodes {
                      id
                      databaseId
                      createdAt
                      author { __typename login }
                      body
                    }
                  }
                }
              }
            }
          }
        }
        """
        data = self.graphql(
            query, {"owner": self.owner, "name": self.name, "pr": pr_number}
        )
        return (
            (((data.get("repository") or {}).get("pullRequest") or {}).get("reviewThreads") or {}).get(
                "nodes"
            )
            or []
        )

    def resolve_review_thread(self, thread_id: str) -> None:
        mutation = """
        mutation($threadId: ID!) {
          resolveReviewThread(input: {threadId: $threadId}) {
            thread { id isResolved }
          }
        }
        """
        self.graphql(mutation, {"threadId": thread_id})

    def unresolve_review_thread(self, thread_id: str) -> None:
        mutation = """
        mutation($threadId: ID!) {
          unresolveReviewThread(input: {threadId: $threadId}) {
            thread { id isResolved }
          }
        }
        """
        self.graphql(mutation, {"threadId": thread_id})

    def reply_to_review_thread(
        self,
        pr_number: int,
        thread_id: str,
        body: str,
        *,
        comment_database_id: int | None = None,
    ) -> dict[str, Any]:
        if comment_database_id is not None:
            return self.post(
                f"/repos/{self.repo}/pulls/{pr_number}/comments/{comment_database_id}/replies",
                {"body": body},
            )
        mutation = """
        mutation($threadId: ID!, $body: String!) {
          addPullRequestReviewThreadReply(input: {pullRequestReviewThreadId: $threadId, body: $body}) {
            comment {
              id
              pullRequestReview { id state }
            }
          }
        }
        """
        data = self.graphql(mutation, {"threadId": thread_id, "body": body})
        comment = (
            (data.get("addPullRequestReviewThreadReply") or {}).get("comment") or {}
        )
        review = comment.get("pullRequestReview") or {}
        review_id = review.get("id")
        review_state = str(review.get("state") or "").upper()
        if review_id and review_state == "PENDING":
            submit_mutation = """
            mutation($reviewId: ID!) {
              submitPullRequestReview(input: {pullRequestReviewId: $reviewId, event: COMMENT}) {
                pullRequestReview { id state }
              }
            }
            """
            self.graphql(submit_mutation, {"reviewId": review_id})
        return comment

    def merge_pull_request(
        self,
        pr_number: int,
        *,
        head_sha: str,
        merge_method: str = "squash",
    ) -> dict[str, Any]:
        return self.put(
            f"/repos/{self.repo}/pulls/{pr_number}/merge",
            {"sha": head_sha, "merge_method": merge_method},
        )

    def enable_pull_request_auto_merge(
        self,
        pull_request_node_id: str,
        *,
        merge_method: str = "SQUASH",
        expected_head_oid: str | None = None,
    ) -> dict[str, Any]:
        if expected_head_oid:
            mutation = """
            mutation($prId: ID!, $method: PullRequestMergeMethod!, $expectedHeadOid: GitObjectID!) {
              enablePullRequestAutoMerge(
                input: {pullRequestId: $prId, mergeMethod: $method, expectedHeadOid: $expectedHeadOid}
              ) {
                pullRequest {
                  id
                  autoMergeRequest {
                    enabledAt
                    mergeMethod
                  }
                }
              }
            }
            """
            variables: dict[str, Any] = {
                "prId": pull_request_node_id,
                "method": merge_method,
                "expectedHeadOid": expected_head_oid,
            }
        else:
            mutation = """
            mutation($prId: ID!, $method: PullRequestMergeMethod!) {
              enablePullRequestAutoMerge(input: {pullRequestId: $prId, mergeMethod: $method}) {
                pullRequest {
                  id
                  autoMergeRequest {
                    enabledAt
                    mergeMethod
                  }
                }
              }
            }
            """
            variables = {"prId": pull_request_node_id, "method": merge_method}
        return self.graphql(mutation, variables)

    def disable_pull_request_auto_merge(self, pull_request_node_id: str) -> None:
        mutation = """
        mutation($prId: ID!) {
          disablePullRequestAutoMerge(input: {pullRequestId: $prId}) {
            pullRequest { id }
          }
        }
        """
        self.graphql(mutation, {"prId": pull_request_node_id})

    def remove_issue_label(self, issue_number: int, label: str) -> bool:
        encoded = urllib.parse.quote(label, safe="")
        try:
            self.delete(f"/repos/{self.repo}/issues/{issue_number}/labels/{encoded}")
            return True
        except RuntimeError as exc:
            if "(404)" in str(exc):
                return False
            raise

    def create_in_progress_check_run(
        self, head_sha: str, details_url: str | None = None
    ) -> int:
        payload: dict[str, Any] = {
            "name": CHECK_RUN_NAME,
            "head_sha": head_sha,
            "status": "in_progress",
            "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "output": {
                "title": "Reviewing PR against structured criteria…",
                "summary": "Antigravity PR Code Review Agent is evaluating diff, caller context, tests, Stage 1 evidence, and risk score.",
            },
        }
        if details_url:
            payload["details_url"] = details_url
        resp = self.post(f"/repos/{self.repo}/check-runs", payload)
        return int(resp["id"])

    def complete_check_run(
        self,
        check_run_id: int | None,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        if check_run_id is not None:
            return self.patch(
                f"/repos/{self.repo}/check-runs/{check_run_id}", payload
            )
        return self.post(f"/repos/{self.repo}/check-runs", payload)

    def submit_pull_review(
        self,
        pr_number: int,
        *,
        head_sha: str,
        event: str,
        body: str,
        inline_findings: list[ReviewFinding],
    ) -> dict[str, Any]:
        comments: list[dict[str, Any]] = []
        for f in inline_findings:
            c: dict[str, Any] = {
                "path": f.path.lstrip("./"),
                "line": f.line,
                "side": "RIGHT",
                "body": format_inline_comment_body(f),
            }
            if f.start_line is not None and f.start_line < f.line:
                c["start_line"] = f.start_line
                c["start_side"] = "RIGHT"
            comments.append(c)

        payload: dict[str, Any] = {
            "commit_id": head_sha,
            "event": event,
            "body": body,
        }
        if comments:
            payload["comments"] = comments
        return self.post(f"/repos/{self.repo}/pulls/{pr_number}/reviews", payload)

    def request_human_reviewer(
        self,
        pr_number: int,
        human_login: str = "",
        pr_author_login: str = "",
        *,
        human_logins: Iterable[str] = (),
    ) -> None:
        author_norm = normalize_login(pr_author_login)
        candidates = [
            x
            for x in resolve_human_logins(human_login, human_logins)
            if normalize_login(x) != author_norm
        ]
        if not candidates:
            return
        try:
            self.post(
                f"/repos/{self.repo}/pulls/{pr_number}/requested_reviewers",
                {"reviewers": candidates},
            )
        except RuntimeError:
            pass

    def _ensure_label_exists(self, label: str) -> None:
        color, desc = LABEL_SPECS.get(label, ("EDEDED", "Code Review Agent status"))
        encoded = urllib.parse.quote(label, safe="")
        try:
            self.get(f"/repos/{self.repo}/labels/{encoded}")
        except RuntimeError:
            try:
                self.post(
                    f"/repos/{self.repo}/labels",
                    {"name": label, "color": color, "description": desc},
                )
            except RuntimeError:
                pass

    def sync_review_labels(
        self, pr_number: int, target_label: str, existing_labels: list[str]
    ) -> None:
        self._ensure_label_exists(target_label)
        review_labels = {LABEL_APPROVED, LABEL_NEEDS_HUMAN, LABEL_CHANGES_REQUESTED}
        existing_set = set(existing_labels)

        for lbl in review_labels:
            if lbl != target_label and lbl in existing_set:
                encoded = urllib.parse.quote(lbl, safe="")
                try:
                    self.delete(
                        f"/repos/{self.repo}/issues/{pr_number}/labels/{encoded}"
                    )
                except RuntimeError:
                    pass

        if target_label not in existing_set:
            self.post(
                f"/repos/{self.repo}/issues/{pr_number}/labels",
                {"labels": [target_label]},
            )


def publish_review_decision(
    *,
    client: GitHubAppClient,
    pr_data: dict[str, Any],
    reviews: list[dict[str, Any]],
    open_bot_threads: list[PriorThreadInfo],
    verdict: PRReviewVerdict,
    decision: ReconciledDecision,
    human_login: str = "",
    round_num: int = 1,
    check_run_id: int | None = None,
    details_url: str | None = None,
    human_logins: Iterable[str] = (),
) -> dict[str, Any]:
    """Publish PR Review, auto-resolve fixed threads, update Check Run, and sync labels."""
    pr_number = int(pr_data["number"])
    head_sha = str((pr_data.get("head") or {}).get("sha") or "")
    pr_author = str((pr_data.get("user") or {}).get("login") or "")
    existing_labels = [str(l.get("name") or "") for l in (pr_data.get("labels") or [])]

    humans = resolve_human_logins(human_login, human_logins)
    human_approved = has_human_approval_for_sha(
        reviews, head_sha=head_sha, human_logins=humans
    )
    awaiting_human = (
        decision.blocking_count == 0
        and decision.requires_human_review
        and not human_approved
    )

    if decision.verdict == "REQUEST_CHANGES":
        review_event = "REQUEST_CHANGES"
        target_label = LABEL_CHANGES_REQUESTED
    elif awaiting_human:
        review_event = "COMMENT"
        target_label = LABEL_NEEDS_HUMAN
    else:
        review_event = "APPROVE"
        target_label = LABEL_APPROVED

    known_threads_by_id = {
        t.thread_id: t for t in open_bot_threads if t.thread_id
    }
    reopen_thread_ids: list[str] = []
    seen_reopen_ids: set[str] = set()
    still_flagged_thread_ids: set[str] = set()

    def _record_reopen(tid: str) -> None:
        if tid not in seen_reopen_ids:
            seen_reopen_ids.add(tid)
            reopen_thread_ids.append(tid)

    def _route_blocking_findings(
        findings: list[ReviewFinding],
    ) -> list[ReviewFinding]:
        remaining: list[ReviewFinding] = []
        for f in findings:
            tid = (f.thread_id or "").strip()
            if tid and tid in known_threads_by_id:
                still_flagged_thread_ids.add(tid)
                t_info = known_threads_by_id[tid]
                try:
                    client.reply_to_review_thread(
                        pr_number,
                        tid,
                        format_inline_comment_body(f),
                        comment_database_id=t_info.first_comment_database_id,
                    )
                    _record_reopen(tid)
                    if t_info.is_resolved:
                        try:
                            client.unresolve_review_thread(tid)
                        except RuntimeError:
                            pass
                except RuntimeError:
                    remaining.append(f)
                    if t_info.is_resolved:
                        _record_reopen(tid)
            else:
                remaining.append(f)
        return remaining

    if decision.blocking_count > 0:
        new_inline_findings = _route_blocking_findings(decision.inline_findings)
        remaining_summary_findings = _route_blocking_findings(decision.summary_findings)
    else:
        new_inline_findings = list(decision.inline_findings)
        remaining_summary_findings = list(decision.summary_findings)

    meta = ReviewMeta(
        head_sha=head_sha,
        blocking_count=decision.blocking_count,
        risk_score=decision.final_risk_score,
        risk_level=decision.final_risk_level,
        requires_human_review=decision.requires_human_review,
        round=round_num,
        reopen_thread_ids=tuple(reopen_thread_ids),
    )

    still_flagged_keys = {
        (f.path.lstrip("./"), f.criterion_id)
        for f in [*decision.inline_findings, *decision.summary_findings]
    }
    resolved_thread_ids: list[str] = []
    for thread in open_bot_threads:
        key = (thread.path.lstrip("./"), thread.criterion_id)
        if (
            not thread.is_resolved
            and thread.started_by_reviewer
            and not thread.human_participated
            and thread.thread_id
            and thread.thread_id not in still_flagged_thread_ids
            and key not in still_flagged_keys
        ):
            try:
                client.resolve_review_thread(thread.thread_id)
                resolved_thread_ids.append(thread.thread_id)
            except RuntimeError:
                pass

    summary_decision = replace(
        decision,
        inline_findings=new_inline_findings,
        summary_findings=remaining_summary_findings,
    )
    review_body = format_review_summary_body(
        verdict=verdict,
        decision=summary_decision,
        meta=meta,
        human_logins=humans,
        awaiting_human=awaiting_human,
        human_already_approved=human_approved,
    )
    review_resp = client.submit_pull_review(
        pr_number,
        head_sha=head_sha,
        event=review_event,
        body=review_body,
        inline_findings=new_inline_findings if decision.blocking_count > 0 else [],
    )

    standalone_comment_ids: list[Any] = []
    if decision.blocking_count > 0:
        for finding in remaining_summary_findings:
            comment_resp = client.create_issue_comment(
                pr_number,
                format_standalone_finding_comment_body(finding),
            )
            standalone_comment_ids.append(comment_resp.get("id"))

    if awaiting_human:
        client.request_human_reviewer(
            pr_number, pr_author_login=pr_author, human_logins=humans
        )

    check_payload = build_check_run_payload(
        head_sha=head_sha,
        decision=decision,
        verdict=verdict,
        human_logins=humans,
        awaiting_human=awaiting_human,
        human_already_approved=human_approved,
        details_url=details_url,
    )
    check_resp = client.complete_check_run(check_run_id, check_payload)
    client.sync_review_labels(pr_number, target_label, existing_labels)

    return {
        "review_event": review_event,
        "check_conclusion": check_payload["conclusion"],
        "label": target_label,
        "resolved_threads": resolved_thread_ids,
        "reopened_threads": reopen_thread_ids,
        "standalone_comment_ids": standalone_comment_ids,
        "review_id": review_resp.get("id"),
        "check_run_id": check_resp.get("id"),
    }


def sync_human_approval(
    *,
    client: GitHubAppClient,
    pr_number: int,
    human_login: str = "",
    expected_head_sha: str | None = None,
    dry_run: bool = False,
    human_logins: Iterable[str] = (),
    trusted_reviewer_logins: Iterable[str] = (),
) -> dict[str, Any]:
    """Zero-LLM fast-path: unlock check & approve when a human reviewer approves a flagged PR."""
    humans = resolve_human_logins(human_login, human_logins)
    mentions = _format_human_mentions(humans)

    pr_data = client.get_pull_request(pr_number)
    head_sha = str((pr_data.get("head") or {}).get("sha") or "")
    if expected_head_sha and head_sha != expected_head_sha:
        return {
            "synced": False,
            "reason": f"PR head SHA changed ({expected_head_sha} != {head_sha})",
        }

    reviews = client.list_pull_reviews(pr_number)
    latest_meta, _ = find_latest_reviewer_meta(
        reviews,
        client.reviewer_login,
        trusted_reviewer_logins=trusted_reviewer_logins,
    )
    if latest_meta is None:
        return {"synced": False, "reason": "No prior code-review-agent metadata found"}
    if latest_meta.head_sha != head_sha:
        return {
            "synced": False,
            "reason": f"Latest agent review was for {latest_meta.head_sha}, not current {head_sha}",
        }
    if latest_meta.blocking_count > 0:
        return {
            "synced": False,
            "reason": f"Agent still has {latest_meta.blocking_count} blocking finding(s)",
        }

    if not has_human_approval_for_sha(
        reviews, head_sha=head_sha, human_logins=humans
    ):
        return {
            "synced": False,
            "reason": f"{mentions} has not approved current head {head_sha}",
        }

    if dry_run:
        return {
            "synced": True,
            "dry_run": True,
            "head_sha": head_sha,
            "risk_score": latest_meta.risk_score,
        }

    updated_meta = ReviewMeta(
        head_sha=head_sha,
        blocking_count=0,
        risk_score=latest_meta.risk_score,
        risk_level=latest_meta.risk_level,
        requires_human_review=latest_meta.requires_human_review,
        round=latest_meta.round,
    )
    approve_body = (
        f"### 🟢 **Approved (Review Agent + {mentions})**\n\n"
        f"{mentions} approved commit `{head_sha[:7]}` "
        f"(Risk Score: `{latest_meta.risk_score}/100`, `{latest_meta.risk_level}`). "
        "Unlocking `code-review-agent` merge check.\n\n"
        f"{format_meta_trailer(updated_meta)}"
    )
    review_resp = client.submit_pull_review(
        pr_number,
        head_sha=head_sha,
        event="APPROVE",
        body=approve_body,
        inline_findings=[],
    )
    check_payload = {
        "name": CHECK_RUN_NAME,
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": "success",
        "completed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "output": {
            "title": (
                f"Approved with {mentions} "
                f"(risk {latest_meta.risk_score}/100 · {latest_meta.risk_level})"
            )[:140],
            "summary": approve_body,
        },
    }
    check_resp = client.complete_check_run(None, check_payload)
    existing_labels = [str(l.get("name") or "") for l in (pr_data.get("labels") or [])]
    client.sync_review_labels(pr_number, LABEL_APPROVED, existing_labels)

    return {
        "synced": True,
        "head_sha": head_sha,
        "review_id": review_resp.get("id"),
        "check_run_id": check_resp.get("id"),
    }


def cleanup_merged_pr_issues(
    *,
    agent_client: GitHubAppClient,
    pr_data: dict[str, Any],
    label_to_remove: str = LABEL_AGENT_IN_REVIEW,
    labels_to_remove: Iterable[str] = (),
    dry_run: bool = False,
) -> dict[str, Any]:
    """Remove lifecycle labels (e.g. agent:in-review) from issues linked in a merged PR."""
    linked = extract_linked_issue_numbers(pr_data.get("body"))
    if not bool(pr_data.get("merged")):
        return {
            "cleaned": False,
            "reason": "PR is not merged",
            "linked_issues": linked,
            "removed_from": [],
        }

    targets = [lbl.strip() for lbl in labels_to_remove if lbl.strip()]
    if not targets and label_to_remove.strip():
        targets = [label_to_remove.strip()]

    removed: list[int] = []
    if not dry_run:
        for issue_num in linked:
            removed_any = False
            for lbl in targets:
                if agent_client.remove_issue_label(issue_num, lbl):
                    removed_any = True
            if removed_any:
                removed.append(issue_num)

    return {
        "cleaned": True,
        "dry_run": dry_run,
        "linked_issues": linked,
        "removed_from": removed,
    }


def _disarm_stale_auto_merge(
    *,
    agent_client: GitHubAppClient,
    pr_data: dict[str, Any],
    dry_run: bool,
) -> None:
    if not dry_run and pr_data.get("auto_merge") and pr_data.get("node_id"):
        try:
            agent_client.disable_pull_request_auto_merge(str(pr_data["node_id"]))
        except RuntimeError:
            pass


def _resolve_bot_only_threads(
    *,
    agent_client: GitHubAppClient,
    raw_threads: list[dict[str, Any]],
    reviewer_login: str,
    known_bots: Iterable[str],
    dry_run: bool,
    exclude_thread_ids: Iterable[str] = (),
    trusted_reviewer_logins: Iterable[str] = (),
) -> list[str]:
    excluded = {str(t) for t in exclude_thread_ids if t}
    trusted = {
        normalize_login(x) for x in trusted_reviewer_logins if normalize_login(x)
    } | _env_trusted_reviewer_logins()
    resolved_threads: list[str] = []
    for node in raw_threads:
        if bool(node.get("isResolved")):
            continue
        if node.get("id") and str(node["id"]) in excluded:
            continue
        comments = ((node.get("comments") or {}).get("nodes")) or []
        if not comments:
            continue
        first_author = comments[0].get("author") or {}
        first_login = first_author.get("login")
        first_type = first_author.get("__typename") or first_author.get("type")
        if reviewer_login.strip():
            started_by_reviewer = (
                normalize_login(first_login) == normalize_login(reviewer_login)
            )
        else:
            started_by_reviewer = (
                normalize_login(first_login) in trusted
                and is_bot_identity(
                    login=first_login,
                    user_type=first_type,
                    known_bot_logins=known_bots,
                )
                and normalize_login(first_login)
                != normalize_login(agent_client.reviewer_login)
            )
        any_human_comment = any(
            not is_bot_identity(
                login=(c.get("author") or {}).get("login"),
                user_type=(c.get("author") or {}).get("__typename")
                or (c.get("author") or {}).get("type"),
                known_bot_logins=known_bots,
            )
            for c in comments
        )
        if started_by_reviewer and not any_human_comment and node.get("id"):
            tid = str(node["id"])
            if tid in excluded:
                continue
            if dry_run:
                resolved_threads.append(tid)
            else:
                try:
                    agent_client.resolve_review_thread(tid)
                    resolved_threads.append(tid)
                    node["isResolved"] = True
                except RuntimeError:
                    pass
    return resolved_threads


def _finalize_merged_pr(
    *,
    agent_client: GitHubAppClient,
    pr_data: dict[str, Any],
    head_sha: str,
    resolved_threads: list[str],
    action: str,
    merge_sha: str | None = None,
    cleanup_issue_labels: Iterable[str] = (),
) -> dict[str, Any]:
    cleanup_err: str | None = None
    removed_from: list[int] = []
    try:
        cleanup = cleanup_merged_pr_issues(
            agent_client=agent_client,
            pr_data={**pr_data, "merged": True},
            labels_to_remove=cleanup_issue_labels,
        )
        removed_from = list(cleanup["removed_from"])
    except RuntimeError as exc:
        cleanup_err = str(exc)

    res: dict[str, Any] = {
        "action": action,
        "merged": True,
        "head_sha": head_sha,
        "resolved_threads": resolved_threads,
        "cleaned_issues": removed_from,
    }
    if merge_sha is not None:
        res["merge_sha"] = merge_sha
    if cleanup_err is not None:
        res["cleanup_error"] = cleanup_err
    return res


def _select_verified_reviewer_check_run(
    check_runs: list[dict[str, Any]],
    *,
    reviewer_app_id: int | None,
    reviewer_login: str,
    excluded_login: str,
    excluded_app_id: int | None = None,
    trusted_reviewer_logins: Iterable[str] = (),
) -> tuple[dict[str, Any] | None, str, str | None]:
    """Verify the latest code-review-agent Check Run and resolve the reviewer bot login."""
    trusted = {
        normalize_login(x) for x in trusted_reviewer_logins if normalize_login(x)
    } | _env_trusted_reviewer_logins()
    filtered = [
        cr
        for cr in check_runs
        if (reviewer_app_id is None or int((cr.get("app") or {}).get("id") or 0) == reviewer_app_id)
        and (excluded_app_id is None or int((cr.get("app") or {}).get("id") or 0) != excluded_app_id)
    ]
    if not filtered:
        return None, "", "Missing code-review-agent check run on head SHA"
    latest_cr = max(filtered, key=lambda cr: int(cr.get("id") or 0))
    if str(latest_cr.get("status") or "").lower() != "completed":
        return None, "", f"code-review-agent check status is {latest_cr.get('status')!r}"
    conclusion = str(latest_cr.get("conclusion") or "").lower()
    if conclusion not in {"success", "action_required", "failure"}:
        return None, "", f"code-review-agent check conclusion is {latest_cr.get('conclusion')!r}"
    cr_slug = str(((latest_cr.get("app") or {}).get("slug")) or "").strip()
    if cr_slug and normalize_login(cr_slug) == normalize_login(excluded_login):
        return None, "", f"code-review-agent check app slug {cr_slug!r} matches agent login"
    if reviewer_login.strip() and cr_slug and normalize_login(reviewer_login) != normalize_login(cr_slug):
        return None, "", f"code-review-agent check app slug {cr_slug!r} does not match reviewer {reviewer_login!r}"
    if reviewer_app_id is None and not reviewer_login.strip() and cr_slug and normalize_login(cr_slug) not in trusted:
        return None, "", f"code-review-agent check app slug {cr_slug!r} is not a trusted reviewer app"
    effective_login = reviewer_login.strip() or (f"{cr_slug}[bot]" if cr_slug else "")
    return latest_cr, effective_login, None


def fast_track_merge(
    *,
    agent_client: GitHubAppClient,
    pr_number: int,
    human_login: str = "",
    reviewer_login: str = "",
    reviewer_app_id: int | None = None,
    expected_head_sha: str | None = None,
    allowed_base_refs: Iterable[str] | None = None,
    merge_method: str = "squash",
    cleanup_issue_labels: Iterable[str] = (),
    dry_run: bool = False,
    retry_delays: tuple[float, ...] = (0.0, 2.0, 3.0),
    sleep_fn: Callable[[float], None] = time.sleep,
    human_logins: Iterable[str] = (),
    trusted_reviewer_logins: Iterable[str] = (),
) -> dict[str, Any]:
    """Squash-merge (or merge/rebase) eligible PRs or arm auto-merge as the Engineer GitHub App."""
    humans = resolve_human_logins(human_login, human_logins)
    mentions = _format_human_mentions(humans)

    pr_data = agent_client.get_pull_request(pr_number)
    if bool(pr_data.get("merged")):
        cleanup = cleanup_merged_pr_issues(
            agent_client=agent_client,
            pr_data=pr_data,
            labels_to_remove=cleanup_issue_labels,
            dry_run=dry_run,
        )
        return {
            "action": "already_merged",
            "merged": True,
            "cleaned_issues": cleanup["removed_from"],
        }

    if str(pr_data.get("state") or "").lower() != "open":
        return {"action": "skipped", "merged": False, "reason": "PR is not open"}
    if bool(pr_data.get("draft")):
        return {"action": "skipped", "merged": False, "reason": "PR is a draft"}

    base_ref = str((pr_data.get("base") or {}).get("ref") or "")
    default_branch = str(
        (((pr_data.get("base") or {}).get("repo") or {}).get("default_branch")) or "main"
    )
    eff_allowed = (
        tuple(str(x).strip() for x in allowed_base_refs if str(x).strip())
        if allowed_base_refs is not None
        else (default_branch,)
    )
    if eff_allowed and base_ref not in eff_allowed:
        return {
            "action": "skipped",
            "merged": False,
            "reason": f"Base branch {base_ref!r} not eligible for fast-track merge",
        }

    head_sha = str((pr_data.get("head") or {}).get("sha") or "")
    if expected_head_sha and head_sha != expected_head_sha:
        return {
            "action": "skipped",
            "merged": False,
            "reason": f"PR head SHA changed ({expected_head_sha} != {head_sha})",
        }

    check_runs = agent_client.list_check_runs_for_ref(head_sha, check_name=CHECK_RUN_NAME)
    raw_agent_app_id = (agent_client._app_id or "").strip()
    excluded_app_id = int(raw_agent_app_id) if raw_agent_app_id.isdigit() and int(raw_agent_app_id) > 0 else None
    latest_cr, effective_reviewer_login, cr_skip_reason = _select_verified_reviewer_check_run(
        check_runs,
        reviewer_app_id=reviewer_app_id,
        reviewer_login=reviewer_login,
        excluded_login=agent_client.reviewer_login,
        excluded_app_id=excluded_app_id,
        trusted_reviewer_logins=trusted_reviewer_logins,
    )
    if latest_cr is None:
        _disarm_stale_auto_merge(agent_client=agent_client, pr_data=pr_data, dry_run=dry_run)
        return {"action": "skipped", "merged": False, "head_sha": head_sha, "resolved_threads": [], "reason": cr_skip_reason}
    cr_conclusion = str(latest_cr.get("conclusion") or "").lower()

    reviews = agent_client.list_pull_reviews(pr_number)
    latest_meta, _ = find_latest_reviewer_meta(
        reviews,
        effective_reviewer_login,
        excluded_logins=(agent_client.reviewer_login,),
        trusted_reviewer_logins=trusted_reviewer_logins,
    )

    if latest_meta is None or latest_meta.head_sha != head_sha:
        _disarm_stale_auto_merge(
            agent_client=agent_client, pr_data=pr_data, dry_run=dry_run
        )
        return {
            "action": "skipped",
            "merged": False,
            "reason": "No code-review-agent metadata for current head SHA",
        }
    reopened_threads: list[str] = []
    if cr_conclusion == "failure" and latest_meta.blocking_count > 0 and latest_meta.reopen_thread_ids:
        for tid in latest_meta.reopen_thread_ids:
            if dry_run:
                reopened_threads.append(tid)
            else:
                try:
                    agent_client.unresolve_review_thread(tid)
                    reopened_threads.append(tid)
                except RuntimeError:
                    pass

    if latest_meta.blocking_count > 0:
        _disarm_stale_auto_merge(
            agent_client=agent_client, pr_data=pr_data, dry_run=dry_run
        )
        return {
            "action": "skipped",
            "merged": False,
            "reopened_threads": reopened_threads,
            "reason": f"Agent still has {latest_meta.blocking_count} blocking finding(s)",
        }

    if cr_conclusion == "failure":
        _disarm_stale_auto_merge(agent_client=agent_client, pr_data=pr_data, dry_run=dry_run)
        return {"action": "skipped", "merged": False, "head_sha": head_sha, "resolved_threads": [], "reason": f"code-review-agent check conclusion is {latest_cr.get('conclusion')!r}"}

    raw_threads = agent_client.list_review_threads(pr_number)
    issue_comments = agent_client.list_issue_comments(pr_number)
    known_bots = [agent_client.reviewer_login, effective_reviewer_login]
    resolved_threads = _resolve_bot_only_threads(
        agent_client=agent_client,
        raw_threads=raw_threads,
        reviewer_login=effective_reviewer_login,
        known_bots=known_bots,
        dry_run=dry_run,
        exclude_thread_ids=latest_meta.reopen_thread_ids,
        trusted_reviewer_logins=trusted_reviewer_logins,
    )

    human_approved = has_human_approval_for_sha(
        reviews, head_sha=head_sha, human_logins=humans, known_bot_logins=known_bots
    )
    if latest_meta.requires_human_review and not human_approved:
        _disarm_stale_auto_merge(
            agent_client=agent_client, pr_data=pr_data, dry_run=dry_run
        )
        return {
            "action": "awaiting_human_review",
            "merged": False,
            "head_sha": head_sha,
            "risk_score": latest_meta.risk_score,
            "resolved_threads": resolved_threads,
            "reason": f"Awaiting {mentions} approval (risk {latest_meta.risk_score}/100)",
        }

    has_unanswered, feedback_reason = has_unanswered_human_feedback(
        reviews=reviews,
        issue_comments=issue_comments,
        raw_threads=raw_threads,
        head_sha=head_sha,
        human_logins=humans,
        known_bot_logins=known_bots,
    )
    if has_unanswered:
        _disarm_stale_auto_merge(
            agent_client=agent_client, pr_data=pr_data, dry_run=dry_run
        )
        return {
            "action": "skipped",
            "merged": False,
            "head_sha": head_sha,
            "resolved_threads": resolved_threads,
            "reason": feedback_reason,
        }

    if cr_conclusion != "success":
        _disarm_stale_auto_merge(agent_client=agent_client, pr_data=pr_data, dry_run=dry_run)
        return {"action": "skipped", "merged": False, "head_sha": head_sha, "resolved_threads": resolved_threads, "reason": f"code-review-agent check conclusion is {latest_cr.get('conclusion')!r}"}

    if dry_run:
        return {
            "action": "would_merge",
            "merged": False,
            "dry_run": True,
            "head_sha": head_sha,
            "resolved_threads": resolved_threads,
        }

    if pr_data.get("mergeable") is False:
        _disarm_stale_auto_merge(
            agent_client=agent_client, pr_data=pr_data, dry_run=dry_run
        )
        return {
            "action": "skipped",
            "merged": False,
            "head_sha": head_sha,
            "resolved_threads": resolved_threads,
            "reason": "PR has merge conflicts with base branch",
        }

    eff_method = merge_method.lower() if merge_method.lower() in {"squash", "merge", "rebase"} else "squash"
    gql_method = eff_method.upper()

    last_err: Exception | None = None
    did_merge = False
    merge_sha: str | None = None
    already_merged_pr: dict[str, Any] | None = None

    for delay in (retry_delays or (0.0,)):
        if delay > 0:
            sleep_fn(delay)
        try:
            merge_resp = agent_client.merge_pull_request(
                pr_number, head_sha=head_sha, merge_method=eff_method
            )
            if merge_resp.get("merged"):
                did_merge = True
                merge_sha = merge_resp.get("sha")
                break
        except RuntimeError as merge_err:
            last_err = merge_err
            pr_data = agent_client.get_pull_request(pr_number)
            if bool(pr_data.get("merged")):
                already_merged_pr = pr_data
                break
            if str((pr_data.get("head") or {}).get("sha") or "") != head_sha:
                _disarm_stale_auto_merge(
                    agent_client=agent_client, pr_data=pr_data, dry_run=dry_run
                )
                return {
                    "action": "skipped",
                    "merged": False,
                    "head_sha": head_sha,
                    "resolved_threads": resolved_threads,
                    "reason": "PR head SHA changed during merge attempt",
                }
            if pr_data.get("mergeable") is False:
                _disarm_stale_auto_merge(
                    agent_client=agent_client, pr_data=pr_data, dry_run=dry_run
                )
                return {
                    "action": "skipped",
                    "merged": False,
                    "head_sha": head_sha,
                    "resolved_threads": resolved_threads,
                    "reason": "PR has merge conflicts with base branch",
                }

            node_id = str(pr_data.get("node_id") or "")
            if node_id:
                try:
                    agent_client.enable_pull_request_auto_merge(
                        node_id,
                        merge_method=gql_method,
                        expected_head_oid=head_sha,
                    )
                    return {
                        "action": "auto_merge_enabled",
                        "merged": False,
                        "auto_merge_enabled": True,
                        "head_sha": head_sha,
                        "resolved_threads": resolved_threads,
                    }
                except RuntimeError as auto_err:
                    if "clean status" in str(auto_err).lower():
                        try:
                            merge_resp = agent_client.merge_pull_request(
                                pr_number, head_sha=head_sha, merge_method=eff_method
                            )
                            if merge_resp.get("merged"):
                                did_merge = True
                                merge_sha = merge_resp.get("sha")
                                break
                        except RuntimeError as retry_merge_err:
                            last_err = retry_merge_err
                    else:
                        last_err = auto_err

    if did_merge:
        return _finalize_merged_pr(
            agent_client=agent_client,
            pr_data=pr_data,
            head_sha=head_sha,
            resolved_threads=resolved_threads,
            action="merged",
            merge_sha=merge_sha,
            cleanup_issue_labels=cleanup_issue_labels,
        )
    if already_merged_pr is not None:
        return _finalize_merged_pr(
            agent_client=agent_client,
            pr_data=already_merged_pr,
            head_sha=head_sha,
            resolved_threads=resolved_threads,
            action="already_merged",
            cleanup_issue_labels=cleanup_issue_labels,
        )

    return {
        "action": "skipped",
        "merged": False,
        "head_sha": head_sha,
        "resolved_threads": resolved_threads,
        "reason": f"Merge deferred: {last_err}",
    }
