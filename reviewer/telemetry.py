"""Stateless, strictly zero-PII multi-repo telemetry extractor (Named Failure Mode Ledger)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
from typing import Any, Protocol
import urllib.error
import urllib.parse
import urllib.request

from reviewer.evidence import _truncate_clean
from reviewer.github_client import (
    GitHubAppClient,
    _is_verified_bot_review_user,
    is_bot_identity,
    normalize_login,
    normalize_pem,
    parse_meta_trailer,
    resolve_human_logins,
    sign_app_jwt,
)
from reviewer.models import ReviewMeta

LEDGER_SCHEMA_VERSION = 1
DEFAULT_SINCE_DAYS = 14
DEFAULT_MAX_PAGES_PER_REPO = 5
MAX_SNIPPET_CHARS = 160
REPO_HASH_LENGTH = 12

STACK_CATEGORIES: tuple[str, ...] = (
    "python",
    "go",
    "ts-react",
    "github-actions",
    "infra",
    "skills",
    "docs",
    "other",
)

KNOWN_CRITERION_PREFIXES: frozenset[str] = frozenset(
    {
        "CORE",
        "TEST",
        "PY",
        "GO",
        "TS",
        "REACT",
        "FB",
        "INFRA",
        "GHA",
        "UX",
    }
)

KNOWN_STAGE1_SCANNERS: frozenset[str] = frozenset(
    {
        "GITLEAKS",
        "ZERO-PII",
        "SEMGREP",
        "GOSEC",
        "GOVULNCHECK",
        "ZIZMOR",
        "BANDIT",
        "PIP-AUDIT",
        "NPM-AUDIT",
        "TRIVY",
        "CHECKOV",
        "CODEQL",
        "OSV",
        "OSV-SCANNER",
        "RUFF",
        "MYPY",
        "ESLINT",
        "TSC",
    }
)

FAILURE_MODE_ROUND_FRICTION = "REVIEW-ROUND-GE-2"
FAILURE_MODE_THREAD_REOPEN = "THREAD-REOPEN"
FAILURE_MODE_HUMAN_DISMISSAL = "HUMAN-DISMISSAL"
FAILURE_MODE_LOCAL_CRITERION = "LOCAL-CRITERION"
FAILURE_MODE_STAGE1_OTHER = "STAGE1-OTHER"

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_CRITERION_TOKEN_RE = re.compile(r"\*\*\[([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)\]\*\*")
_STAGE1_TOKEN_RE = re.compile(r"\bSTAGE1-([A-Z0-9]+(?:-[A-Z0-9]+)*)\b")
_STANDARD_CRITERION_RE = re.compile(r"^([A-Z]+)-[A-Z0-9]+-\d{2}$")
_INLINE_PATH_RE = re.compile(r"`([A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,10})(?::\d+)?`")
_RED_GREEN_RE = re.compile(r"\bred\s*(?:→|->|to)\s*green\b", re.IGNORECASE)
_PRE_FIX_RE = re.compile(r"\bpre-fix\b", re.IGNORECASE)
_POST_FIX_RE = re.compile(r"\bpost-fix\b", re.IGNORECASE)
_DISMISSAL_RE = re.compile(
    r"\b(?:intentional(?:ly)?|won['\u2019]?t\s*fix|wontfix|false\s+positive|by\s+design)\b",
    re.IGNORECASE,
)

# Sanitization patterns used by sanitize_telemetry_snippet (never emit raw code/PII).
_CLOSE_BOUNDARY_TAG_RE = re.compile(r"</[a-zA-Z0-9_:-]+", re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
_URL_RE = re.compile(r"https?://\S+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{16,})\b"
)
_POSIX_PATH_RE = re.compile(r"(?:^|\s)(?:/|\./)?(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+")

_INFRA_FILENAMES = frozenset(
    {
        "dockerfile",
        "firestore.rules",
        "firestore.indexes.json",
        "firebase.json",
    }
)
_PYTHON_FILENAMES = frozenset({"pyproject.toml", "setup.py", "setup.cfg"})
_GO_FILENAMES = frozenset({"go.mod", "go.sum", "go.work"})
_TS_EXTS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".css", ".scss"})
_DOC_EXTS = frozenset({".md", ".mdx", ".rst", ".txt"})
_INFRA_EXTS = frozenset({".tf", ".tfvars", ".hcl"})

_KPI_KEYS_FOR_DELTA: tuple[str, ...] = (
    "merged_prs",
    "reviewed_prs",
    "round1_clean_prs",
    "multi_round_prs",
    "mean_rounds",
    "red_green_witness_prs",
    "reopen_events",
    "stage1_blocking_events",
    "human_dismissal_events",
)


class TelemetryGitHubClient(Protocol):
    """Minimal read-only GitHub client surface required by telemetry extraction."""

    def get(self, path: str) -> Any: ...

    def list_pull_reviews(self, pr_number: int) -> list[dict[str, Any]]: ...

    def list_review_threads(self, pr_number: int) -> list[dict[str, Any]]: ...

    def list_issue_comments(self, issue_number: int) -> list[dict[str, Any]]: ...

    def list_pull_files(self, pr_number: int) -> list[dict[str, Any]]: ...


class RepoDiscoveryClient(Protocol):
    """Optional GitHub App discovery seam returning allowlisted owner/repo slugs."""

    def discover_installation_repos(self) -> list[str]: ...


@dataclass(frozen=True)
class TelemetryWindow:
    """UTC sliding window bounds for stateless PR telemetry extraction."""

    since_days: int
    window_offset_days: int
    start: datetime
    end: datetime

    @property
    def start_iso(self) -> str:
        return self.start.strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def end_iso(self) -> str:
        return self.end.strftime("%Y-%m-%dT%H:%M:%SZ")

    def contains(self, timestamp: datetime) -> bool:
        utc_ts = _to_utc(timestamp)
        if self.window_offset_days == 0:
            return self.start <= utc_ts <= self.end
        return self.start <= utc_ts < self.end


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return _to_utc(dt)


def compute_telemetry_window(
    *,
    since_days: int = DEFAULT_SINCE_DAYS,
    window_offset_days: int = 0,
    now: datetime | None = None,
) -> TelemetryWindow:
    """Compute a deterministic UTC sliding window (half-open when offset > 0)."""
    if isinstance(since_days, bool) or since_days < 1:
        raise ValueError("since_days must be an integer >= 1")
    if isinstance(window_offset_days, bool) or window_offset_days < 0:
        raise ValueError("window_offset_days must be an integer >= 0")
    ref = _to_utc(now) if now is not None else datetime.now(timezone.utc)
    end = ref - timedelta(days=window_offset_days)
    start = end - timedelta(days=since_days)
    return TelemetryWindow(
        since_days=since_days,
        window_offset_days=window_offset_days,
        start=start,
        end=end,
    )


def hash_repo_slug(repo: str, ephemeral_salt: str) -> str:
    """Hash an owner/repo slug with HMAC-SHA256 and an ephemeral run salt."""
    digest = hmac.new(
        ephemeral_salt.encode("utf-8"),
        repo.strip().lower().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return digest[:REPO_HASH_LENGTH]


def classify_file_stack(path: str | None) -> str:
    """Map a file path to a coarse stack category without retaining the path."""
    if not path:
        return "other"
    norm = str(path).replace("\\", "/").strip()
    while norm.startswith("./") or norm.startswith("/"):
        norm = norm[2:] if norm.startswith("./") else norm[1:]
    if not norm:
        return "other"
    low = norm.lower()
    fname = low.rsplit("/", 1)[-1]

    if (
        low.startswith(".github/workflows/")
        or low.startswith(".github/actions/")
        or fname in {"action.yml", "action.yaml"}
    ):
        return "github-actions"

    if low.startswith("skills/") or fname == "skill.md":
        return "skills"

    if (
        low.startswith(("infra/", "deploy/", "terraform/"))
        or fname in _INFRA_FILENAMES
        or (fname.startswith("cloudbuild") and fname.endswith((".yml", ".yaml")))
        or fname in {"service.yml", "service.yaml"}
        or any(fname.endswith(ext) for ext in _INFRA_EXTS)
    ):
        return "infra"

    if (
        fname.endswith((".py", ".pyi"))
        or fname in _PYTHON_FILENAMES
        or (fname.startswith("requirements") and fname.endswith(".txt"))
    ):
        return "python"

    if fname.endswith(".go") or fname in _GO_FILENAMES:
        return "go"

    if any(fname.endswith(ext) for ext in _TS_EXTS) or (
        fname.startswith("tsconfig") and fname.endswith(".json")
    ):
        return "ts-react"

    if low.startswith("docs/") or any(fname.endswith(ext) for ext in _DOC_EXTS):
        return "docs"

    return "other"


def sanitize_telemetry_snippet(text: str | None, max_chars: int = MAX_SNIPPET_CHARS) -> str:
    """Strip code fences, URLs, emails, paths, and tokens; escape closing boundary tags."""
    if not text:
        return ""
    cleaned = _CODE_FENCE_RE.sub(" [code] ", str(text))
    cleaned = _TOKEN_RE.sub("[redacted-token]", cleaned)
    cleaned = _EMAIL_RE.sub("[redacted-email]", cleaned)
    cleaned = _URL_RE.sub("[url]", cleaned)
    cleaned = _POSIX_PATH_RE.sub(" [path]", cleaned)
    cleaned = _CLOSE_BOUNDARY_TAG_RE.sub(lambda m: "<\\/" + m.group(0)[2:], cleaned)
    return _truncate_clean(cleaned, limit=max(16, max_chars))


def _is_valid_repo_slug(raw: str) -> bool:
    slug = raw.strip()
    if not _REPO_SLUG_RE.match(slug):
        return False
    owner, name = slug.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        return False
    return True


def _dedupe_repo_slugs(candidates: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in candidates:
        slug = str(raw).strip()
        if not slug or not _is_valid_repo_slug(slug):
            continue
        key = slug.lower()
        if key not in seen:
            seen.add(key)
            out.append(slug)
    return sorted(out, key=lambda s: s.lower())


def _validate_https_api_origin(api_base: str) -> tuple[str, str]:
    clean_base = api_base.strip().rstrip("/")
    parsed = urllib.parse.urlparse(clean_base)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("api_base must be a clean https:// origin")
    return clean_base, parsed.netloc.lower()


def _https_json_request(
    method: str,
    url: str,
    *,
    allowed_netloc: str,
    bearer: str,
    body: dict[str, Any] | None = None,
    timeout: int = 25,
) -> Any:
    parsed = urllib.parse.urlparse(url)
    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() != allowed_netloc
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("disallowed GitHub API URL origin")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("Authorization", f"Bearer {bearer}")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "agent-ci-telemetry/1.0")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw.strip() else {}


def discover_app_installation_repos(
    *,
    app_id: str | None = None,
    private_key_pem: str | None = None,
    api_base: str = "https://api.github.com",
    env: Mapping[str, str] | None = None,
    request_fn: Callable[..., Any] | None = None,
) -> list[str]:
    """Discover repositories via GitHub App /app/installations; degrade cleanly to []."""
    eff_env = os.environ if env is None else env
    eff_app_id = (
        app_id
        if app_id is not None
        else eff_env.get("REVIEWER_GH_APP_ID", "") or eff_env.get("AGENT_GH_APP_ID", "")
    ).strip()
    eff_pem = (
        private_key_pem
        if private_key_pem is not None
        else eff_env.get("REVIEWER_GH_APP_PRIVATE_KEY", "")
        or eff_env.get("AGENT_GH_APP_PRIVATE_KEY", "")
    ).strip()
    if not eff_app_id or not eff_pem:
        return []

    try:
        clean_base, netloc = _validate_https_api_origin(api_base)
        pem = normalize_pem(eff_pem)
        jwt_tok = sign_app_jwt(eff_app_id, pem)
    except (RuntimeError, ValueError, OSError):
        return []

    req_fn = request_fn or _https_json_request
    discovered: list[str] = []
    try:
        installations = req_fn(
            "GET",
            f"{clean_base}/app/installations?per_page=100",
            allowed_netloc=netloc,
            bearer=jwt_tok,
        )
    except (RuntimeError, ValueError, OSError, urllib.error.URLError, json.JSONDecodeError):
        return []

    if not isinstance(installations, list):
        return []

    for inst in installations:
        if not isinstance(inst, dict) or "id" not in inst:
            continue
        inst_id = inst["id"]
        if not isinstance(inst_id, int) or isinstance(inst_id, bool) or inst_id < 1:
            continue
        try:
            tok_resp = req_fn(
                "POST",
                f"{clean_base}/app/installations/{inst_id}/access_tokens",
                allowed_netloc=netloc,
                bearer=jwt_tok,
                body={},
            )
            inst_token = str((tok_resp or {}).get("token") or "").strip()
            if not inst_token:
                continue
            page = 1
            while page <= DEFAULT_MAX_PAGES_PER_REPO:
                repos_resp = req_fn(
                    "GET",
                    f"{clean_base}/installation/repositories?per_page=100&page={page}",
                    allowed_netloc=netloc,
                    bearer=inst_token,
                )
                batch = (repos_resp or {}).get("repositories") or []
                if not isinstance(batch, list) or not batch:
                    break
                for item in batch:
                    if isinstance(item, dict) and item.get("full_name"):
                        discovered.append(str(item["full_name"]))
                if len(batch) < 100:
                    break
                page += 1
        except (RuntimeError, ValueError, OSError, urllib.error.URLError, json.JSONDecodeError):
            continue

    return _dedupe_repo_slugs(discovered)


def resolve_telemetry_repos(
    repos: Iterable[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    discovery_client: RepoDiscoveryClient | None = None,
) -> list[str]:
    """Resolve repo allowlist from explicit list, RSI_TELEMETRY_REPOS, or App discovery."""
    if repos is not None:
        return _dedupe_repo_slugs(repos)

    eff_env = os.environ if env is None else env
    raw_env = str(eff_env.get("RSI_TELEMETRY_REPOS", "") or "").strip()
    if raw_env:
        return _dedupe_repo_slugs(part for part in raw_env.split(","))

    if discovery_client is not None:
        try:
            discovered = discovery_client.discover_installation_repos()
        except Exception:
            return []
        return _dedupe_repo_slugs(discovered or ())

    return discover_app_installation_repos(env=eff_env)


def _normalize_criterion_id(raw_id: str) -> str:
    candidate = raw_id.strip().upper()
    if candidate.startswith("STAGE1-"):
        scanner = candidate[len("STAGE1-") :]
        if scanner in KNOWN_STAGE1_SCANNERS:
            return candidate
        return FAILURE_MODE_STAGE1_OTHER
    m = _STANDARD_CRITERION_RE.match(candidate)
    if m and m.group(1) in KNOWN_CRITERION_PREFIXES:
        return candidate
    return FAILURE_MODE_LOCAL_CRITERION


def _extract_failure_mode_ids(body: str | None) -> list[tuple[str, str]]:
    """Extract allowlisted (failure_mode_id, kind) tuples from trusted bot review text."""
    if not body:
        return []
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for raw_cid in _CRITERION_TOKEN_RE.findall(body):
        norm = _normalize_criterion_id(raw_cid)
        kind = "stage1" if norm.startswith("STAGE1-") else "criterion"
        key = (norm, kind)
        if key not in seen:
            seen.add(key)
            found.append(key)

    for raw_scanner in _STAGE1_TOKEN_RE.findall(body):
        norm = _normalize_criterion_id(f"STAGE1-{raw_scanner}")
        key = (norm, "stage1")
        if key not in seen:
            seen.add(key)
            found.append(key)

    return found


def _extract_line_stack(line: str, default_stack: str) -> str:
    m = _INLINE_PATH_RE.search(line)
    if m:
        return classify_file_stack(m.group(1))
    return default_stack


def _has_red_green_witness(text: str | None) -> bool:
    if not text:
        return False
    if _RED_GREEN_RE.search(text):
        return True
    return bool(_PRE_FIX_RE.search(text) and _POST_FIX_RE.search(text))


def _is_trusted_bot_actor(
    user: Mapping[str, Any] | None,
    *,
    known_bot_logins: Iterable[str] = (),
) -> bool:
    if not isinstance(user, Mapping):
        return False
    return _is_verified_bot_review_user(dict(user), known_bot_logins=known_bot_logins)


def _is_trusted_human_actor(
    user: Mapping[str, Any] | None,
    *,
    human_norm_set: frozenset[str],
    known_bot_logins: Iterable[str] = (),
) -> bool:
    if not human_norm_set or not isinstance(user, Mapping):
        return False
    if is_bot_identity(
        login=user.get("login"),
        user_type=user.get("type") or user.get("__typename"),
        known_bot_logins=known_bot_logins,
    ):
        return False
    return normalize_login(user.get("login")) in human_norm_set


def _is_fork_pr(pr: Mapping[str, Any], repo: str) -> bool:
    head = pr.get("head")
    if not isinstance(head, Mapping) or "repo" not in head:
        return False
    head_repo = head.get("repo")
    if head_repo is None:
        return True
    if not isinstance(head_repo, Mapping):
        return True
    full_name = str(head_repo.get("full_name") or "").strip()
    if full_name and full_name.lower() != repo.lower():
        return True
    return False


def _dominant_stack(files: Iterable[Mapping[str, Any]]) -> str:
    counts: Counter[str] = Counter()
    for item in files:
        if not isinstance(item, Mapping):
            continue
        filename = item.get("filename") or item.get("path")
        if filename:
            counts[classify_file_stack(str(filename))] += 1
    if not counts:
        return "other"
    return min(
        counts.items(),
        key=lambda kv: (-kv[1], kv[0] == "other", kv[0] == "docs", kv[0]),
    )[0]


def _default_client_factory(repo: str) -> GitHubAppClient:
    if (
        os.environ.get("REVIEWER_GH_TOKEN", "").strip()
        or (
            os.environ.get("REVIEWER_GH_APP_ID", "").strip()
            and os.environ.get("REVIEWER_GH_APP_PRIVATE_KEY", "").strip()
        )
    ):
        return GitHubAppClient.from_env(repo)
    gh_token = os.environ.get("GITHUB_TOKEN", "").strip()
    if gh_token:
        return GitHubAppClient(
            repo,
            token=gh_token,
            api_base=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
        )
    return GitHubAppClient.from_env(repo)


def _fetch_merged_prs_in_window(
    client: TelemetryGitHubClient,
    repo: str,
    window: TelemetryWindow,
    *,
    max_pages: int = DEFAULT_MAX_PAGES_PER_REPO,
) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        batch = client.get(
            f"/repos/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100&page={page}"
        )
        if not isinstance(batch, list) or not batch:
            break
        all_older_than_start = True
        for pr in batch:
            if not isinstance(pr, dict):
                continue
            if str(pr.get("state") or "").lower() == "open":
                continue
            updated_dt = _parse_iso_utc(pr.get("updated_at"))
            if updated_dt is None or updated_dt >= window.start:
                all_older_than_start = False
            merged_dt = _parse_iso_utc(pr.get("merged_at"))
            if merged_dt is None:
                continue
            if not window.contains(merged_dt):
                continue
            if _is_fork_pr(pr, repo):
                continue
            pr_num = pr.get("number")
            if isinstance(pr_num, int) and not isinstance(pr_num, bool) and pr_num > 0:
                matched.append(pr)
        if len(batch) < 100 or all_older_than_start:
            break
    return matched


@dataclass
class _ModeAccumulator:
    kind: str
    occurrences: int = 0
    pr_keys: set[tuple[str, int]] = None  # type: ignore[assignment]
    repo_hashes: set[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.pr_keys is None:
            self.pr_keys = set()
        if self.repo_hashes is None:
            self.repo_hashes = set()

    def record(self, repo_hash: str, pr_number: int) -> None:
        self.occurrences += 1
        self.pr_keys.add((repo_hash, pr_number))
        self.repo_hashes.add(repo_hash)


def _safe_review_sort_key(review: Mapping[str, Any]) -> tuple[str, int]:
    raw_id = review.get("id")
    if isinstance(raw_id, int) and not isinstance(raw_id, bool):
        rid = raw_id
    elif isinstance(raw_id, str) and raw_id.strip().isdigit():
        rid = int(raw_id.strip())
    else:
        rid = 0
    return (str(review.get("submitted_at") or ""), rid)


def _extract_bot_metas(
    reviews: list[dict[str, Any]],
    *,
    known_bot_logins: Iterable[str],
) -> tuple[list[ReviewMeta], ReviewMeta | None, int]:
    """Extract all verified-bot ReviewMeta trailers in chronological order."""
    ordered = sorted(
        (r for r in reviews if isinstance(r, dict)),
        key=_safe_review_sort_key,
    )
    metas: list[ReviewMeta] = []
    max_round = 0
    for rev in ordered:
        if not _is_trusted_bot_actor(rev.get("user"), known_bot_logins=known_bot_logins):
            continue
        parsed = parse_meta_trailer(rev.get("body"))
        if parsed is not None:
            metas.append(parsed)
            max_round = max(max_round, parsed.round)
    latest = metas[-1] if metas else None
    return metas, latest, max_round


@dataclass(frozen=True)
class _PRSignals:
    """Normalized per-PR KPI flags and failure-mode occurrences."""

    reviewed: bool = False
    max_round: int = 0
    round1_clean: bool = False
    multi_round: bool = False
    has_red_green_witness: bool = False
    reopen_events: int = 0
    stage1_blocking_events: int = 0
    human_dismissal_events: int = 0
    mode_events: tuple[tuple[str, str, str], ...] = ()


def _fetch_pr_artifacts(
    client: TelemetryGitHubClient,
    pr_num: int,
) -> tuple[list[Any], list[Any], list[Any], list[Any], int]:
    """Fetch PR files, reviews, review threads, and issue comments with per-call error counting."""
    errors = 0
    fetched: list[list[Any]] = []
    for getter in (
        client.list_pull_files,
        client.list_pull_reviews,
        client.list_review_threads,
        client.list_issue_comments,
    ):
        try:
            raw = getter(pr_num) or []
        except Exception:
            raw = []
            errors += 1
        fetched.append(raw if isinstance(raw, list) else [])
    return fetched[0], fetched[1], fetched[2], fetched[3], errors


def _extract_pr_signals(
    *,
    pr_body: Any,
    files: list[Any],
    reviews: list[Any],
    threads: list[Any],
    issue_comments: list[Any],
    human_norm_set: frozenset[str],
    repo_known_bots: Iterable[str],
) -> _PRSignals:
    """Extract normalized KPI flags and deduplicated failure-mode events for one merged PR."""
    dom_stack = _dominant_stack(files)
    mode_events: list[tuple[str, str, str]] = []
    stage1_blocking_events = 0
    human_dismissal_events = 0
    reopen_events = 0

    # Red->Green witness check (merged non-fork PR body or trusted author comments).
    has_witness = _has_red_green_witness(pr_body)
    if not has_witness:
        for comment in issue_comments:
            if not isinstance(comment, dict):
                continue
            user = comment.get("user")
            if _is_trusted_bot_actor(user, known_bot_logins=repo_known_bots) or _is_trusted_human_actor(
                user,
                human_norm_set=human_norm_set,
                known_bot_logins=repo_known_bots,
            ):
                if _has_red_green_witness(comment.get("body")):
                    has_witness = True
                    break

    # Review metadata (round friction, round-1 clean, reopen_thread_ids).
    metas, latest_meta, max_round = _extract_bot_metas(
        reviews, known_bot_logins=repo_known_bots
    )
    reviewed = latest_meta is not None
    round1_clean = bool(reviewed and max_round == 1 and latest_meta.blocking_count == 0)
    multi_round = bool(reviewed and max_round >= 2)
    if multi_round:
        mode_events.append((FAILURE_MODE_ROUND_FRICTION, "friction", dom_stack))

    thread_stacks: dict[str, str] = {}
    thread_mode_hits: set[tuple[str, str]] = set()

    for node in threads:
        if not isinstance(node, dict):
            continue
        tid = str(node.get("id") or "")
        t_stack = classify_file_stack(node.get("path"))
        if tid:
            thread_stacks[tid] = t_stack
        comments = ((node.get("comments") or {}).get("nodes")) or []
        if not isinstance(comments, list) or not comments:
            continue
        first = comments[0]
        if not isinstance(first, dict):
            continue
        first_author = first.get("author") or {}
        first_user_dict = {
            "login": first_author.get("login"),
            "type": first_author.get("__typename") or first_author.get("type"),
        }
        if not _is_trusted_bot_actor(first_user_dict, known_bot_logins=repo_known_bots):
            continue

        for mode_id, kind in _extract_failure_mode_ids(first.get("body")):
            thread_mode_hits.add((mode_id, t_stack))
            mode_events.append((mode_id, kind, t_stack))
            if kind == "stage1":
                stage1_blocking_events += 1

        for reply in comments[1:]:
            if not isinstance(reply, dict):
                continue
            r_author = reply.get("author") or {}
            r_user_dict = {
                "login": r_author.get("login"),
                "type": r_author.get("__typename") or r_author.get("type"),
            }
            if not _is_trusted_human_actor(
                r_user_dict,
                human_norm_set=human_norm_set,
                known_bot_logins=repo_known_bots,
            ):
                continue
            if _DISMISSAL_RE.search(str(reply.get("body") or "")):
                mode_events.append((FAILURE_MODE_HUMAN_DISMISSAL, "dismissal", t_stack))
                human_dismissal_events += 1
                break

    # Reopen thread events across all verified bot review rounds on this PR.
    seen_reopen_tids: set[str] = set()
    for meta in metas:
        for tid in meta.reopen_thread_ids:
            if tid and tid not in seen_reopen_tids:
                seen_reopen_tids.add(tid)
                t_stack = thread_stacks.get(tid, dom_stack)
                mode_events.append((FAILURE_MODE_THREAD_REOPEN, "reopen", t_stack))
                reopen_events += 1

    # Summary-level criterion and STAGE1-* hits from verified bot reviews.
    summary_mode_hits: set[tuple[str, str]] = set()
    for rev in reviews:
        if not isinstance(rev, dict):
            continue
        if not _is_trusted_bot_actor(rev.get("user"), known_bot_logins=repo_known_bots):
            continue
        body = str(rev.get("body") or "")
        for line in body.splitlines():
            extracted = _extract_failure_mode_ids(line)
            if not extracted:
                continue
            line_stack = _extract_line_stack(line, dom_stack)
            for mode_id, kind in extracted:
                key = (mode_id, line_stack)
                if key in thread_mode_hits or key in summary_mode_hits:
                    continue
                summary_mode_hits.add(key)
                mode_events.append((mode_id, kind, line_stack))
                if kind == "stage1":
                    stage1_blocking_events += 1

    return _PRSignals(
        reviewed=reviewed,
        max_round=max_round if reviewed else 0,
        round1_clean=round1_clean,
        multi_round=multi_round,
        has_red_green_witness=has_witness,
        reopen_events=reopen_events,
        stage1_blocking_events=stage1_blocking_events,
        human_dismissal_events=human_dismissal_events,
        mode_events=tuple(mode_events),
    )


def collect_telemetry_ledger(
    *,
    repos: Iterable[str] | None = None,
    since_days: int = DEFAULT_SINCE_DAYS,
    window_offset_days: int = 0,
    now: datetime | None = None,
    human_reviewers: Iterable[str] = (),
    known_bot_logins: Iterable[str] = (),
    ephemeral_salt: str | None = None,
    client_factory: Callable[[str], TelemetryGitHubClient] | None = None,
    discovery_client: RepoDiscoveryClient | None = None,
    env: Mapping[str, str] | None = None,
    max_pages_per_repo: int = DEFAULT_MAX_PAGES_PER_REPO,
) -> dict[str, Any]:
    """Extract a stateless, strictly zero-PII Named Failure Mode Ledger across repos."""
    window = compute_telemetry_window(
        since_days=since_days,
        window_offset_days=window_offset_days,
        now=now,
    )
    salt = ephemeral_salt if ephemeral_salt is not None else secrets.token_hex(16)
    target_repos = resolve_telemetry_repos(
        repos,
        env=env,
        discovery_client=discovery_client,
    )
    human_norm_set = frozenset(
        normalize_login(h) for h in resolve_human_logins("", human_reviewers)
    )
    base_known_bots = [str(b).strip() for b in known_bot_logins if str(b).strip()]
    factory = client_factory or _default_client_factory

    repo_hashes: list[str] = []
    skipped_repos_count = 0
    error_count = 0

    merged_prs = 0
    reviewed_prs = 0
    round1_clean_prs = 0
    multi_round_prs = 0
    total_rounds = 0
    red_green_witness_prs = 0
    reopen_events = 0
    stage1_blocking_events = 0
    human_dismissal_events = 0

    modes: dict[tuple[str, str], _ModeAccumulator] = {}

    def _record_mode(mode_id: str, kind: str, stack: str, repo_hash: str, pr_num: int) -> None:
        key = (mode_id, stack)
        acc = modes.get(key)
        if acc is None:
            acc = _ModeAccumulator(kind=kind)
            modes[key] = acc
        acc.record(repo_hash, pr_num)

    for repo in target_repos:
        r_hash = hash_repo_slug(repo, salt)
        try:
            client = factory(repo)
            prs = _fetch_merged_prs_in_window(
                client,
                repo,
                window,
                max_pages=max_pages_per_repo,
            )
        except Exception:
            # Never log or surface raw repo slugs or API error bodies containing repo names.
            skipped_repos_count += 1
            error_count += 1
            continue

        repo_hashes.append(r_hash)
        client_bot_login = ""
        try:
            raw_login = getattr(client, "reviewer_login", "")
            if isinstance(raw_login, str):
                client_bot_login = raw_login.strip()
        except Exception:
            client_bot_login = ""
        repo_known_bots = (
            [*base_known_bots, client_bot_login] if client_bot_login else list(base_known_bots)
        )

        for pr in prs:
            pr_num = int(pr["number"])
            merged_prs += 1
            files, reviews, threads, issue_comments, fetch_errors = _fetch_pr_artifacts(
                client, pr_num
            )
            error_count += fetch_errors
            signals = _extract_pr_signals(
                pr_body=pr.get("body"),
                files=files,
                reviews=reviews,
                threads=threads,
                issue_comments=issue_comments,
                human_norm_set=human_norm_set,
                repo_known_bots=repo_known_bots,
            )
            if signals.has_red_green_witness:
                red_green_witness_prs += 1
            if signals.reviewed:
                reviewed_prs += 1
                total_rounds += signals.max_round
            if signals.round1_clean:
                round1_clean_prs += 1
            if signals.multi_round:
                multi_round_prs += 1
            reopen_events += signals.reopen_events
            stage1_blocking_events += signals.stage1_blocking_events
            human_dismissal_events += signals.human_dismissal_events
            for mode_id, kind, stack in signals.mode_events:
                _record_mode(mode_id, kind, stack, r_hash, pr_num)

    mean_rounds = round(total_rounds / reviewed_prs, 2) if reviewed_prs > 0 else 0.0
    failure_modes = [
        {
            "failure_mode_id": mode_id,
            "kind": acc.kind,
            "stack": stack,
            "occurrences": acc.occurrences,
            "pr_count": len(acc.pr_keys),
            "repo_count": len(acc.repo_hashes),
            "repo_hashes": sorted(acc.repo_hashes),
        }
        for (mode_id, stack), acc in sorted(
            modes.items(),
            key=lambda kv: (-kv[1].occurrences, kv[0][0], kv[0][1]),
        )
    ]

    return {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "window": {
            "since_days": window.since_days,
            "window_offset_days": window.window_offset_days,
            "start_iso": window.start_iso,
            "end_iso": window.end_iso,
        },
        "repo_count": len(repo_hashes),
        "repo_hashes": sorted(repo_hashes),
        "skipped_repos_count": skipped_repos_count,
        "error_count": error_count,
        "kpis": {
            "merged_prs": merged_prs,
            "reviewed_prs": reviewed_prs,
            "round1_clean_prs": round1_clean_prs,
            "multi_round_prs": multi_round_prs,
            "mean_rounds": mean_rounds,
            "red_green_witness_prs": red_green_witness_prs,
            "reopen_events": reopen_events,
            "stage1_blocking_events": stage1_blocking_events,
            "human_dismissal_events": human_dismissal_events,
        },
        "failure_modes": failure_modes,
    }


def compare_ledger_windows(
    current: Mapping[str, Any],
    prior: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare two telemetry ledgers and flag failure modes recurring across >= 2 windows."""

    def _index(ledger: Mapping[str, Any]) -> dict[tuple[str, str], Mapping[str, Any]]:
        out: dict[tuple[str, str], Mapping[str, Any]] = {}
        for entry in ledger.get("failure_modes") or []:
            if not isinstance(entry, Mapping):
                continue
            mode_id = str(entry.get("failure_mode_id") or "").strip()
            stack = str(entry.get("stack") or "other").strip()
            occ = int(entry.get("occurrences") or 0)
            if mode_id and occ > 0:
                out[(mode_id, stack)] = entry
        return out

    cur_idx = _index(current)
    pri_idx = _index(prior)

    recurring: list[dict[str, Any]] = []
    new_modes: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []

    for key, cur_entry in cur_idx.items():
        mode_id, stack = key
        cur_occ = int(cur_entry.get("occurrences") or 0)
        cur_prs = int(cur_entry.get("pr_count") or 0)
        kind = str(cur_entry.get("kind") or "criterion")
        if key in pri_idx:
            pri_entry = pri_idx[key]
            pri_occ = int(pri_entry.get("occurrences") or 0)
            pri_prs = int(pri_entry.get("pr_count") or 0)
            recurring.append(
                {
                    "failure_mode_id": mode_id,
                    "kind": kind,
                    "stack": stack,
                    "current_occurrences": cur_occ,
                    "prior_occurrences": pri_occ,
                    "delta_occurrences": cur_occ - pri_occ,
                    "current_pr_count": cur_prs,
                    "prior_pr_count": pri_prs,
                    "consecutive_windows": 2,
                    "escalate": True,
                }
            )
        else:
            new_modes.append(
                {
                    "failure_mode_id": mode_id,
                    "kind": kind,
                    "stack": stack,
                    "current_occurrences": cur_occ,
                    "current_pr_count": cur_prs,
                }
            )

    for key, pri_entry in pri_idx.items():
        if key not in cur_idx:
            mode_id, stack = key
            resolved.append(
                {
                    "failure_mode_id": mode_id,
                    "kind": str(pri_entry.get("kind") or "criterion"),
                    "stack": stack,
                    "prior_occurrences": int(pri_entry.get("occurrences") or 0),
                    "prior_pr_count": int(pri_entry.get("pr_count") or 0),
                }
            )

    recurring.sort(
        key=lambda x: (-x["current_occurrences"], -x["prior_occurrences"], x["failure_mode_id"], x["stack"])
    )
    new_modes.sort(key=lambda x: (-x["current_occurrences"], x["failure_mode_id"], x["stack"]))
    resolved.sort(key=lambda x: (-x["prior_occurrences"], x["failure_mode_id"], x["stack"]))

    cur_kpis = current.get("kpis") or {}
    pri_kpis = prior.get("kpis") or {}
    kpi_deltas: dict[str, int | float] = {}
    for key in _KPI_KEYS_FOR_DELTA:
        cur_val = cur_kpis.get(key, 0)
        pri_val = pri_kpis.get(key, 0)
        if key == "mean_rounds":
            kpi_deltas[key] = round(float(cur_val) - float(pri_val), 2)
        else:
            kpi_deltas[key] = int(cur_val) - int(pri_val)

    return {
        "schema_version": LEDGER_SCHEMA_VERSION,
        "current_window": dict(current.get("window") or {}),
        "prior_window": dict(prior.get("window") or {}),
        "kpi_deltas": kpi_deltas,
        "recurring_failure_modes": recurring,
        "new_failure_modes": new_modes,
        "resolved_failure_modes": resolved,
    }
