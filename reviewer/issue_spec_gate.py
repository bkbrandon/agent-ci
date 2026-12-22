"""Linear-time, fence-aware Issue Spec Gate validator and idempotent GitHub updater."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from reviewer.config import IssueSpecGateConfig

MARKER = "<!-- agent-ci:issue-spec-gate -->"
_PASS_BANNER = "✅ Issue spec gate passed"
_HOLLOW_PLACEHOLDERS = frozenset(
    {"tbd", "todo", "n/a", "na", "none", "nil", "null", "pending", "later", "fixme", "wip", "xxx", "unknown", "placeholder"}
)


class IssueSpecClient(Protocol):
    """Minimal REST surface satisfied by GitHubAppClient and fake test clients."""

    def get(self, path: str) -> Any: ...
    def post(self, path: str, body: dict[str, Any]) -> Any: ...
    def patch(self, path: str, body: dict[str, Any]) -> Any: ...
    def remove_issue_label(self, issue_number: int, label: str) -> bool: ...


@dataclass(frozen=True)
class IssueSpecResult:
    """Structured evaluation outcome for a single GitHub issue payload."""

    action: Literal["skip", "pass", "fail"]
    reason: str
    missing_sections: tuple[str, ...] = ()
    hollow_sections: tuple[str, ...] = ()


def _strip_comments_and_fences(text: str) -> list[str]:
    """Return non-fenced, HTML-comment-stripped lines in a single O(n) pass."""
    out: list[str] = []
    fence_char = ""
    fence_len = 0
    in_comment = False

    for raw in text.splitlines():
        if fence_char:
            stripped = raw.lstrip(" ")
            if len(raw) - len(stripped) <= 3 and stripped.startswith(fence_char * fence_len):
                rest = stripped.lstrip(fence_char)
                if not rest.strip(" \t"):
                    fence_char, fence_len = "", 0
            continue

        if not in_comment:
            stripped = raw.lstrip(" ")
            if len(raw) - len(stripped) <= 3 and stripped[:3] in ("```", "~~~"):
                ch = stripped[0]
                count = len(stripped) - len(stripped.lstrip(ch))
                info = stripped[count:]
                if ch == "~" or "`" not in info:
                    fence_char, fence_len = ch, count
                    continue

        pos, parts = 0, []
        line_len = len(raw)
        while pos < line_len:
            if in_comment:
                end = raw.find("-->", pos)
                if end == -1:
                    break
                in_comment = False
                pos = end + 3
            else:
                start = raw.find("<!--", pos)
                if start == -1:
                    parts.append(raw[pos:])
                    break
                parts.append(raw[pos:start])
                in_comment = True
                pos = start + 4
        out.append("".join(parts))
    return out


def _parse_atx_heading(line: str) -> tuple[int, str] | None:
    """Parse a CommonMark ATX heading (#..######), returning (level, text) or None."""
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3 or not stripped.startswith("#"):
        return None
    level = len(stripped) - len(stripped.lstrip("#"))
    if level > 6:
        return None
    rest = stripped[level:]
    if rest and rest[0] not in (" ", "\t"):
        return None
    text = rest.strip()
    end_trimmed = text.rstrip("#")
    if len(end_trimmed) != len(text) and (not end_trimmed or end_trimmed[-1] in (" ", "\t")):
        text = end_trimmed.rstrip()
    return level, text


def _normalize_label(text: str) -> str:
    """Normalize heading/alias text deterministically without nested regexes."""
    s = text.strip()
    i = 0
    while i < len(s) and not s[i].isalnum():
        i += 1
    s = s[i:]
    j = 0
    while j < len(s) and (s[j].isdigit() or s[j] == "."):
        j += 1
    if j > 0 and j < len(s) and (s[j - 1] == "." or ("." in s[:j] and s[j] == " ")):
        s = s[j:]
    elif j > 0 and j < len(s) and s[j] in (")", ":"):
        s = s[j + 1 :]
    s = s.replace("&", " and ").replace("→", "->")
    return " ".join(s.lower().split()).rstrip(":.")


def _parse_inline_subsection(line: str) -> tuple[str, str] | None:
    """Parse optional bullet/quote prefix + **Header:** inline text (or standalone **Header**)."""
    s = _strip_list_prefix(line)
    for delim in ("**", "__"):
        if s.startswith(delim):
            close = s.find(delim, len(delim))
            if close != -1:
                raw_header = s[len(delim) : close].strip()
                after = s[close + len(delim) :].lstrip()
                has_colon = raw_header.endswith(":") or after.startswith(":")
                if not has_colon and after:
                    return None
                return raw_header.rstrip(":"), after.lstrip(":").strip()
    return None


def _strip_list_prefix(line: str) -> str:
    """Strip leading Markdown blockquote, bullet, numeric list, and task markers."""
    s = line.strip()
    while s.startswith(">"):
        s = s[1:].lstrip()
    if s.startswith(("- ", "* ", "+ ")):
        s = s[2:].lstrip()
    else:
        i = 0
        while i < len(s) and s[i].isdigit():
            i += 1
        if 0 < i < len(s) and s[i] in (".", ")") and (i + 1 == len(s) or s[i + 1] == " "):
            s = s[i + 1 :].lstrip()
    if len(s) >= 3 and s[0] == "[" and s[1] in (" ", "x", "X") and s[2] == "]":
        s = s[3:].lstrip()
    return s


def _is_substantive(lines: list[str], min_chars: int) -> bool:
    """Return True if at least one non-placeholder line meets min_chars."""
    for raw in lines:
        cleaned = _strip_list_prefix(raw).strip()
        if not cleaned or not any(ch.isalnum() for ch in cleaned):
            continue
        token = cleaned.strip("`*_~()[]<>").rstrip(".:;!?-").strip().lower()
        if token in _HOLLOW_PLACEHOLDERS:
            continue
        if len(cleaned) >= min_chars:
            return True
    return False


def _extract_labels(issue_payload: Mapping[str, Any]) -> set[str]:
    labels: set[str] = set()
    for item in issue_payload.get("labels") or ():
        name = item.get("name") if isinstance(item, Mapping) else item
        if isinstance(name, str) and name.strip():
            labels.add(name.strip().lower())
    return labels


def evaluate_issue_spec(issue_payload: Mapping[str, Any], config: IssueSpecGateConfig) -> IssueSpecResult:
    """Evaluate an issue payload against IssueSpecGateConfig with zero side effects."""
    if not config.enabled:
        return IssueSpecResult(action="skip", reason="issue_spec_gate disabled")
    if "pull_request" in issue_payload:
        return IssueSpecResult(action="skip", reason="payload is a pull request")
    if str(issue_payload.get("state") or "").strip().lower() != "open":
        return IssueSpecResult(action="skip", reason="issue is not open")

    labels = _extract_labels(issue_payload)
    exempt = {lbl.strip().lower() for lbl in config.exempt_labels if lbl.strip()}
    matched_exempt = sorted(labels & exempt)
    if matched_exempt:
        return IssueSpecResult(action="skip", reason=f"exempt label present: {matched_exempt[0]}")
    if config.ready_label.strip().lower() not in labels:
        return IssueSpecResult(action="skip", reason=f"missing label: {config.ready_label}")

    raw_body = issue_payload.get("body")
    body = raw_body if isinstance(raw_body, str) else ""
    lines = _strip_comments_and_fences(body)
    target_heading = _normalize_label(config.required_heading)

    section_level: int | None = None
    section_lines: list[str] = []
    for line in lines:
        heading = _parse_atx_heading(line)
        if section_level is None:
            if heading and heading[0] in (2, 3) and _normalize_label(heading[1]) == target_heading:
                section_level = heading[0]
        elif heading and heading[0] <= section_level:
            break
        else:
            section_lines.append(line)

    if section_level is None:
        return IssueSpecResult(
            action="fail",
            reason=f"Missing required heading '## {config.required_heading}'",
            missing_sections=(config.required_heading,),
        )

    alias_map = {
        _normalize_label(alias): sub.name for sub in config.required_subsections for alias in sub.aliases if alias.strip()
    }
    subsection_content: dict[str, list[str]] = {}
    current_sub: str | None = None

    for line in section_lines:
        heading = _parse_atx_heading(line)
        if heading and heading[0] > section_level:
            canonical = alias_map.get(_normalize_label(heading[1]))
            current_sub = canonical
            if canonical is not None:
                subsection_content.setdefault(canonical, [])
            continue
        inline = _parse_inline_subsection(line)
        if inline is not None:
            canonical = alias_map.get(_normalize_label(inline[0]))
            if canonical is not None:
                current_sub = canonical
                bucket = subsection_content.setdefault(canonical, [])
                if inline[1]:
                    bucket.append(inline[1])
                continue
        if current_sub is not None:
            subsection_content[current_sub].append(line)

    missing: list[str] = []
    hollow: list[str] = []
    for sub in config.required_subsections:
        if sub.name not in subsection_content:
            missing.append(sub.name)
        elif not _is_substantive(subsection_content[sub.name], config.min_content_chars_per_section):
            hollow.append(sub.name)

    if missing or hollow:
        parts = []
        if missing:
            parts.append(f"missing: {', '.join(missing)}")
        if hollow:
            parts.append(f"hollow: {', '.join(hollow)}")
        return IssueSpecResult(
            action="fail",
            reason=f"Incomplete '{config.required_heading}' ({'; '.join(parts)})",
            missing_sections=tuple(missing),
            hollow_sections=tuple(hollow),
        )
    return IssueSpecResult(action="pass", reason="All required proof obligations are present and substantive")


def format_failure_comment(result: IssueSpecResult, config: IssueSpecGateConfig) -> str:
    """Render the idempotent failure comment with exact missing/hollow items and template."""
    lines = [MARKER, "### ❌ Issue spec gate failed", "", result.reason]
    if config.remove_ready_label_on_fail:
        lines.append(f"\nThe `{config.ready_label}` label has been removed until these sections are completed.")
    if result.missing_sections:
        lines.append("\n**Missing:** " + ", ".join(f"`{s}`" for s in result.missing_sections))
    if result.hollow_sections:
        lines.append(
            f"\n**Hollow (< {config.min_content_chars_per_section} substantive chars or placeholder):** "
            + ", ".join(f"`{s}`" for s in result.hollow_sections)
        )
    lines.extend(["", "<details><summary>Copy-paste template</summary>", "", "```markdown", f"## {config.required_heading}"])
    for sub in config.required_subsections:
        lines.extend(["", f"### {sub.name}", "- <specific, falsifiable detail>"])
    lines.extend(["```", "</details>"])
    return "\n".join(lines)


def format_pass_comment(config: IssueSpecGateConfig) -> str:
    """Render the concise marker comment used when updating a prior failure note."""
    return f"{MARKER}\n{_PASS_BANNER} — `{config.required_heading}` is complete and `{config.ready_label}` remains applied."


def _find_marker_comment(
    client: IssueSpecClient, repo: str, issue_number: int, max_pages: int = 10
) -> dict[str, Any] | None:
    found: dict[str, Any] | None = None
    for page in range(1, max_pages + 1):
        batch = client.get(f"/repos/{repo}/issues/{issue_number}/comments?per_page=100&page={page}")
        if not batch:
            break
        for comment in batch:
            if MARKER in str(comment.get("body") or ""):
                found = comment
        if len(batch) < 100:
            break
    return found


def apply_issue_spec_decision(
    *,
    client: IssueSpecClient,
    repo: str,
    issue_number: int,
    result: IssueSpecResult,
    config: IssueSpecGateConfig,
    max_comment_pages: int = 10,
) -> dict[str, Any]:
    """Execute idempotent label and marker-comment updates for an IssueSpecResult."""
    if result.action == "skip":
        return {"mutated": False, "label_removed": False, "comment_action": "none", "comment_id": None}

    existing = _find_marker_comment(client, repo, issue_number, max_pages=max_comment_pages)
    if result.action == "pass":
        if existing is None or _PASS_BANNER in str(existing.get("body") or ""):
            return {"mutated": False, "label_removed": False, "comment_action": "none", "comment_id": existing.get("id") if existing else None}
        client.patch(f"/repos/{repo}/issues/comments/{existing['id']}", {"body": format_pass_comment(config)})
        return {"mutated": True, "label_removed": False, "comment_action": "updated", "comment_id": existing["id"]}

    label_removed = False
    if config.remove_ready_label_on_fail:
        label_removed = bool(client.remove_issue_label(issue_number, config.ready_label))

    body = format_failure_comment(result, config)
    if existing is not None:
        client.patch(f"/repos/{repo}/issues/comments/{existing['id']}", {"body": body})
        return {"mutated": True, "label_removed": label_removed, "comment_action": "updated", "comment_id": existing["id"]}
    created = client.post(f"/repos/{repo}/issues/{issue_number}/comments", {"body": body})
    return {"mutated": True, "label_removed": label_removed, "comment_action": "created", "comment_id": created.get("id") if isinstance(created, Mapping) else None}
