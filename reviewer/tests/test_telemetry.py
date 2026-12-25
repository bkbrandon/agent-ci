"""Deterministic unit tests and Hypothesis zero-leakage properties for reviewer/telemetry.py."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
from typing import Any

import pytest

from reviewer import cli
from reviewer.github_client import format_meta_trailer
from reviewer.models import ReviewMeta
from reviewer.telemetry import (
    FAILURE_MODE_HUMAN_DISMISSAL,
    FAILURE_MODE_LOCAL_CRITERION,
    FAILURE_MODE_ROUND_FRICTION,
    FAILURE_MODE_STAGE1_OTHER,
    FAILURE_MODE_THREAD_REOPEN,
    STACK_CATEGORIES,
    classify_file_stack,
    collect_telemetry_ledger,
    compare_ledger_windows,
    compute_telemetry_window,
    discover_app_installation_repos,
    hash_repo_slug,
    resolve_telemetry_repos,
    sanitize_telemetry_snippet,
)

hypothesis = pytest.importorskip(
    "hypothesis",
    reason="Install reviewer/requirements-dev.txt to run Hypothesis property tests",
)
from hypothesis import example, given, settings, strategies as st  # noqa: E402

PBT_SETTINGS = settings(
    max_examples=75,
    deadline=None,
    database=None,
    derandomize=True,
)

NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
HEX12_RE = re.compile(r"^[0-9a-f]{12}$")


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _meta(
    *,
    round_num: int = 1,
    blocking_count: int = 0,
    risk_score: int = 20,
    risk_level: str = "low",
    requires_human_review: bool = False,
    reopen_thread_ids: tuple[str, ...] = (),
) -> str:
    return format_meta_trailer(
        ReviewMeta(
            head_sha="abc1234",
            blocking_count=blocking_count,
            risk_score=risk_score,
            risk_level=risk_level,  # type: ignore[arg-type]
            requires_human_review=requires_human_review,
            round=round_num,
            reopen_thread_ids=reopen_thread_ids,
        )
    )


class FakeTelemetryClient:
    """In-memory fake matching TelemetryGitHubClient for deterministic tests."""

    def __init__(
        self,
        *,
        prs: list[dict[str, Any]] | None = None,
        reviews: dict[int, list[dict[str, Any]]] | None = None,
        threads: dict[int, list[dict[str, Any]]] | None = None,
        comments: dict[int, list[dict[str, Any]]] | None = None,
        files: dict[int, list[dict[str, Any]]] | None = None,
        reviewer_login: str = "code-review-agent[bot]",
        fail_get: Exception | None = None,
        fail_files_for: set[int] | None = None,
    ) -> None:
        self._prs = prs or []
        self._reviews = reviews or {}
        self._threads = threads or {}
        self._comments = comments or {}
        self._files = files or {}
        self.reviewer_login = reviewer_login
        self._fail_get = fail_get
        self._fail_files_for = fail_files_for or set()

    def get(self, path: str) -> Any:
        if self._fail_get is not None:
            raise self._fail_get
        if "/pulls?state=closed" in path:
            return list(self._prs)
        return []

    def list_pull_reviews(self, pr_number: int) -> list[dict[str, Any]]:
        return list(self._reviews.get(pr_number, []))

    def list_review_threads(self, pr_number: int) -> list[dict[str, Any]]:
        return list(self._threads.get(pr_number, []))

    def list_issue_comments(self, issue_number: int) -> list[dict[str, Any]]:
        return list(self._comments.get(issue_number, []))

    def list_pull_files(self, pr_number: int) -> list[dict[str, Any]]:
        if pr_number in self._fail_files_for:
            raise RuntimeError("transient pull files failure")
        return list(self._files.get(pr_number, []))


class FakeDiscoveryClient:
    def __init__(self, repos: list[str] | None = None, *, error: Exception | None = None) -> None:
        self._repos = repos or []
        self._error = error

    def discover_installation_repos(self) -> list[str]:
        if self._error is not None:
            raise self._error
        return list(self._repos)


@pytest.mark.parametrize(
    ("raw_path", "expected"),
    [
        ("reviewer/telemetry.py", "python"),
        ("./src/secret_mod/handler.py", "python"),
        ("requirements-dev.txt", "python"),
        ("tools/zero-pii/cmd/main.go", "go"),
        ("go.mod", "go"),
        ("web/src/components/Drawer.tsx", "ts-react"),
        ("tsconfig.json", "ts-react"),
        (".github/workflows/ci.yml", "github-actions"),
        ("actions/zero-pii/action.yml", "github-actions"),
        ("skills/agent-roster/SKILL.md", "skills"),
        ("skills/foo/README.md", "skills"),
        ("infra/cloudrun/service.yaml", "infra"),
        ("Dockerfile", "infra"),
        ("firestore.rules", "infra"),
        ("docs/architecture.md", "docs"),
        ("README.md", "docs"),
        ("data/binary.bin", "other"),
        ("C:\\repo\\pkg\\worker.py", "python"),
        ("", "other"),
        (None, "other"),
    ],
)
def test_classify_file_stack_categories(raw_path: str | None, expected: str) -> None:
    assert classify_file_stack(raw_path) == expected


def test_resolve_telemetry_repos_precedence_and_validation() -> None:
    discovery = FakeDiscoveryClient(["octocat/discovered-app"])
    env = {"RSI_TELEMETRY_REPOS": "octocat/env-b, invalid, ../bad, octocat/env-a, OCTOCAT/ENV-A"}

    # Explicit list wins over env and discovery.
    assert resolve_telemetry_repos(
        ["octocat/explicit-b", "octocat/explicit-a", "badslug"],
        env=env,
        discovery_client=discovery,
    ) == ["octocat/explicit-a", "octocat/explicit-b"]

    # Explicit empty list stays empty (does not leak into env/discovery).
    assert resolve_telemetry_repos([], env=env, discovery_client=discovery) == []

    # Env wins over discovery and filters invalid slugs.
    assert resolve_telemetry_repos(None, env=env, discovery_client=discovery) == [
        "octocat/env-a",
        "octocat/env-b",
    ]

    # Discovery seam used when env empty.
    assert resolve_telemetry_repos(None, env={}, discovery_client=discovery) == [
        "octocat/discovered-app"
    ]

    # Discovery failure degrades cleanly to [].
    failing = FakeDiscoveryClient(error=RuntimeError("boom"))
    assert resolve_telemetry_repos(None, env={}, discovery_client=failing) == []


def test_discover_app_installation_repos_with_fake_request_fn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Missing creds -> [] cleanly.
    assert discover_app_installation_repos(env={}) == []

    monkeypatch.setattr("reviewer.telemetry.normalize_pem", lambda raw: raw)
    monkeypatch.setattr("reviewer.telemetry.sign_app_jwt", lambda app_id, pem: "fake-jwt")

    def fake_request(method: str, url: str, **kwargs: Any) -> Any:
        if method == "GET" and "/app/installations?" in url:
            return [{"id": 1}, {"id": "bad"}, {"id": 2}]
        if method == "POST" and "/app/installations/1/access_tokens" in url:
            return {"token": "tok-1"}
        if method == "POST" and "/app/installations/2/access_tokens" in url:
            raise RuntimeError("denied")
        if method == "GET" and "/installation/repositories?" in url:
            return {
                "repositories": [
                    {"full_name": "octocat/alpha-app"},
                    {"full_name": "octocat/beta-app"},
                    {"full_name": "invalid"},
                ]
            }
        return {}

    discovered = discover_app_installation_repos(
        app_id="123",
        private_key_pem="fake-pem",
        request_fn=fake_request,
    )
    assert discovered == ["octocat/alpha-app", "octocat/beta-app"]


def test_window_bounds_and_merged_only_filtering() -> None:
    repo = "octocat/private-example-app"
    boundary_ts = NOW - timedelta(days=14)
    prs = [
        # In current window (exact lower boundary).
        {
            "number": 1,
            "state": "closed",
            "merged_at": _iso(boundary_ts),
            "updated_at": _iso(boundary_ts),
            "head": {"repo": {"full_name": repo}},
        },
        # In prior window (1s before boundary).
        {
            "number": 2,
            "state": "closed",
            "merged_at": _iso(boundary_ts - timedelta(seconds=1)),
            "updated_at": _iso(boundary_ts - timedelta(seconds=1)),
            "head": {"repo": {"full_name": repo}},
        },
        # Open PR (must be skipped).
        {
            "number": 3,
            "state": "open",
            "merged_at": _iso(NOW - timedelta(days=1)),
            "updated_at": _iso(NOW - timedelta(days=1)),
        },
        # Closed unmerged PR (must be skipped).
        {
            "number": 4,
            "state": "closed",
            "merged_at": None,
            "updated_at": _iso(NOW - timedelta(days=1)),
        },
        # Fork PR (must be skipped).
        {
            "number": 5,
            "state": "closed",
            "merged_at": _iso(NOW - timedelta(days=2)),
            "updated_at": _iso(NOW - timedelta(days=2)),
            "head": {"repo": {"full_name": "stranger/fork-app"}},
        },
        # Deleted fork PR (head.repo is None, must be skipped).
        {
            "number": 6,
            "state": "closed",
            "merged_at": _iso(NOW - timedelta(days=2)),
            "updated_at": _iso(NOW - timedelta(days=2)),
            "head": {"repo": None},
        },
        # Too old for both windows.
        {
            "number": 7,
            "state": "closed",
            "merged_at": _iso(NOW - timedelta(days=40)),
            "updated_at": _iso(NOW - timedelta(days=40)),
            "head": {"repo": {"full_name": repo}},
        },
    ]
    client = FakeTelemetryClient(prs=prs)
    cur = collect_telemetry_ledger(
        repos=[repo],
        since_days=14,
        window_offset_days=0,
        now=NOW,
        ephemeral_salt="salt-1",
        client_factory=lambda _r: client,
    )
    pri = collect_telemetry_ledger(
        repos=[repo],
        since_days=14,
        window_offset_days=14,
        now=NOW,
        ephemeral_salt="salt-1",
        client_factory=lambda _r: client,
    )
    assert cur["kpis"]["merged_prs"] == 1
    assert pri["kpis"]["merged_prs"] == 1
    assert cur["repo_hashes"] == [hash_repo_slug(repo, "salt-1")]
    assert HEX12_RE.match(cur["repo_hashes"][0])

    with pytest.raises(ValueError):
        compute_telemetry_window(since_days=0, now=NOW)
    with pytest.raises(ValueError):
        compute_telemetry_window(window_offset_days=-1, now=NOW)


def test_collect_telemetry_ledger_extracts_signals_and_kpis() -> None:
    repo = "octocat/example-service"
    recent = _iso(NOW - timedelta(days=3))
    prs = [
        # PR 10: Round 1 clean, Red->Green witness in Engineer Context comment.
        {
            "number": 10,
            "state": "closed",
            "merged_at": recent,
            "updated_at": recent,
            "body": "Simple clean fix.",
            "head": {"repo": {"full_name": repo}},
        },
        # PR 11: Multi-round (R1 blocking + STAGE1-SEMGREP + thread, R2 reopen, R3 approved).
        {
            "number": 11,
            "state": "closed",
            "merged_at": recent,
            "updated_at": recent,
            "body": "### Falsifiable Red→Green Witnesses\n- Failing first test added.",
            "head": {"repo": {"full_name": repo}},
        },
        # PR 12: Missing meta trailer and no comments (graceful handling).
        {
            "number": 12,
            "state": "closed",
            "merged_at": recent,
            "updated_at": recent,
            "body": "Docs update.",
            "head": {"repo": {"full_name": repo}},
        },
    ]
    reviews = {
        10: [
            {
                "id": 1,
                "submitted_at": _iso(NOW - timedelta(days=3, hours=2)),
                "user": {"login": "code-review-agent[bot]", "type": "Bot"},
                "body": f"LGTM\n{_meta(round_num=1, blocking_count=0)}",
            }
        ],
        11: [
            {
                "id": 2,
                "submitted_at": _iso(NOW - timedelta(days=3, hours=5)),
                "user": {"login": "code-review-agent[bot]", "type": "Bot"},
                "body": (
                    "- **[PY-SEC-01]** `src/secret_mod/handler.py:12` — Unsafe call\n"
                    "- **[STAGE1-SEMGREP]** `src/secret_mod/handler.py:15` — Rule hit\n"
                    "- **[STAGE1-PRIVATESCAN]** `src/secret_mod/handler.py:20` — Unknown scanner\n"
                    "- **[ACME-SECRET-01]** `tools/checker.go:9` — Custom rule\n"
                    + _meta(round_num=1, blocking_count=2, risk_score=80, risk_level="high")
                ),
            },
            {
                "id": 3,
                "submitted_at": _iso(NOW - timedelta(days=3, hours=4)),
                "user": {"login": "code-review-agent[bot]", "type": "Bot"},
                "body": (
                    "- **[GO-RACE-01]** `tools/checker.go:18` — Data race\n"
                    + _meta(
                        round_num=2,
                        blocking_count=1,
                        risk_score=75,
                        risk_level="high",
                        reopen_thread_ids=("PRRT_1",),
                    )
                ),
            },
            {
                "id": 4,
                "submitted_at": _iso(NOW - timedelta(days=3, hours=3)),
                "user": {"login": "code-review-agent[bot]", "type": "Bot"},
                "body": f"Approved\n{_meta(round_num=3, blocking_count=0, risk_score=50, risk_level='medium')}",
            },
        ],
    }
    threads = {
        11: [
            {
                "id": "PRRT_1",
                "path": "src/secret_mod/handler.py",
                "isResolved": False,
                "comments": {
                    "nodes": [
                        {
                            "author": {"__typename": "Bot", "login": "code-review-agent"},
                            "body": "**[PY-SEC-01]** `blocking` — Avoid unsafe subprocess",
                        },
                        {
                            "author": {"__typename": "User", "login": "alice"},
                            "body": "This is a false positive; input is strictly allowlisted.",
                        },
                    ]
                },
            },
            {
                "id": "PRRT_2",
                "path": "tests/test_handler.py",
                "isResolved": False,
                "comments": {
                    "nodes": [
                        {
                            "author": {"__typename": "Bot", "login": "code-review-agent"},
                            "body": "**[TEST-EDGE-01]** `blocking` — Missing edge case",
                        },
                        {
                            "author": {"__typename": "User", "login": "driveby"},
                            "body": "Intentional — won't fix!",
                        },
                    ]
                },
            },
        ]
    }
    comments = {
        10: [
            {
                "user": {"login": "repo-agent[bot]", "type": "Bot"},
                "body": "### Engineer Context\n- Pre-fix: failed\n- Post-fix: passed",
            }
        ],
        12: [
            {
                "user": {"login": "untrusted-user", "type": "User"},
                "body": "Red->Green witness claim from untrusted user",
            }
        ],
    }
    files = {
        10: [{"filename": "pkg/service.go"}],
        11: [{"filename": "src/secret_mod/handler.py"}, {"filename": "README.md"}],
        12: [{"filename": "README.md"}],
    }
    client = FakeTelemetryClient(prs=prs, reviews=reviews, threads=threads, comments=comments, files=files)
    ledger = collect_telemetry_ledger(
        repos=[repo],
        since_days=14,
        now=NOW,
        human_reviewers=["alice"],
        ephemeral_salt="fixed-salt",
        client_factory=lambda _r: client,
    )

    kpis = ledger["kpis"]
    assert kpis["merged_prs"] == 3
    assert kpis["reviewed_prs"] == 2
    assert kpis["round1_clean_prs"] == 1
    assert kpis["multi_round_prs"] == 1
    assert kpis["mean_rounds"] == 2.0
    assert kpis["red_green_witness_prs"] == 2
    assert kpis["reopen_events"] == 1
    assert kpis["stage1_blocking_events"] == 2
    assert kpis["human_dismissal_events"] == 1

    mode_map = {(m["failure_mode_id"], m["stack"]): m for m in ledger["failure_modes"]}
    # Deduplicated: PY-SEC-01 appeared in both PRRT_1 and review summary on python -> count 1.
    assert mode_map[("PY-SEC-01", "python")]["occurrences"] == 1
    assert mode_map[("STAGE1-SEMGREP", "python")]["kind"] == "stage1"
    assert mode_map[(FAILURE_MODE_STAGE1_OTHER, "python")]["kind"] == "stage1"
    assert mode_map[(FAILURE_MODE_LOCAL_CRITERION, "go")]["kind"] == "criterion"
    assert mode_map[("GO-RACE-01", "go")]["occurrences"] == 1
    assert mode_map[("TEST-EDGE-01", "python")]["occurrences"] == 1
    assert mode_map[(FAILURE_MODE_ROUND_FRICTION, "python")]["occurrences"] == 1
    assert mode_map[(FAILURE_MODE_THREAD_REOPEN, "python")]["occurrences"] == 1
    assert mode_map[(FAILURE_MODE_HUMAN_DISMISSAL, "python")]["occurrences"] == 1

    # Verify deterministic ordering: (-occurrences, failure_mode_id, stack).
    sort_keys = [(-m["occurrences"], m["failure_mode_id"], m["stack"]) for m in ledger["failure_modes"]]
    assert sort_keys == sorted(sort_keys)

    # Zero leakage check.
    encoded = json.dumps(ledger)
    assert repo not in encoded
    assert "example-service" not in encoded
    assert "PRIVATESCAN" not in encoded
    assert "ACME-SECRET-01" not in encoded
    assert "src/secret_mod/handler.py" not in encoded


def test_collect_telemetry_ledger_rejects_spoofed_bot_reviews() -> None:
    repo = "octocat/example-app"
    recent = _iso(NOW - timedelta(days=1))
    client = FakeTelemetryClient(
        prs=[
            {
                "number": 20,
                "state": "closed",
                "merged_at": recent,
                "updated_at": recent,
                "head": {"repo": {"full_name": repo}},
            }
        ],
        reviews={
            20: [
                {
                    "id": 100,
                    "submitted_at": recent,
                    "user": {"login": "spoofed-reviewer", "type": "User"},
                    "body": f"**[CORE-CORRECT-01]** fake\n{_meta(round_num=3, blocking_count=2)}",
                }
            ]
        },
    )
    ledger = collect_telemetry_ledger(
        repos=[repo],
        since_days=14,
        now=NOW,
        known_bot_logins=["spoofed-reviewer"],
        ephemeral_salt="s",
        client_factory=lambda _r: client,
    )
    assert ledger["kpis"]["merged_prs"] == 1
    assert ledger["kpis"]["reviewed_prs"] == 0
    assert ledger["failure_modes"] == []


def test_empty_and_unreachable_repos_degrade_without_leaking(
    caplog: pytest.LogCaptureFixture,
) -> None:
    empty_ledger = collect_telemetry_ledger(repos=None, env={"RSI_TELEMETRY_REPOS": ""}, now=NOW)
    assert empty_ledger["repo_count"] == 0
    assert empty_ledger["skipped_repos_count"] == 0
    assert empty_ledger["error_count"] == 0
    assert empty_ledger["kpis"]["merged_prs"] == 0
    assert empty_ledger["failure_modes"] == []

    secret_repo = "octocat/ultra-secret-example-repo"
    recent = _iso(NOW - timedelta(days=1))
    ok_repo = "octocat/healthy-example-repo"

    def factory(repo: str) -> FakeTelemetryClient:
        if repo == secret_repo:
            return FakeTelemetryClient(
                fail_get=RuntimeError(f"403 forbidden accessing {secret_repo}")
            )
        return FakeTelemetryClient(
            prs=[
                {
                    "number": 1,
                    "state": "closed",
                    "merged_at": recent,
                    "updated_at": recent,
                    "head": {"repo": {"full_name": ok_repo}},
                }
            ],
            fail_files_for={1},
        )

    ledger = collect_telemetry_ledger(
        repos=[secret_repo, ok_repo],
        since_days=14,
        now=NOW,
        ephemeral_salt="salt-x",
        client_factory=factory,
    )
    assert ledger["repo_count"] == 1
    assert ledger["skipped_repos_count"] == 1
    assert ledger["error_count"] == 2
    encoded = json.dumps(ledger)
    assert secret_repo not in encoded
    assert "ultra-secret-example-repo" not in encoded
    assert ok_repo not in encoded
    assert secret_repo not in caplog.text


def test_compare_ledger_windows_recurrence_and_deltas() -> None:
    prior = {
        "window": {"since_days": 14, "window_offset_days": 14},
        "kpis": {
            "merged_prs": 4,
            "reviewed_prs": 4,
            "round1_clean_prs": 2,
            "multi_round_prs": 2,
            "mean_rounds": 1.5,
            "red_green_witness_prs": 1,
            "reopen_events": 1,
            "stage1_blocking_events": 0,
            "human_dismissal_events": 0,
        },
        "failure_modes": [
            {"failure_mode_id": "PY-SEC-01", "kind": "criterion", "stack": "python", "occurrences": 2, "pr_count": 2},
            {"failure_mode_id": "GO-ERR-01", "kind": "criterion", "stack": "go", "occurrences": 1, "pr_count": 1},
        ],
    }
    current = {
        "window": {"since_days": 14, "window_offset_days": 0},
        "kpis": {
            "merged_prs": 6,
            "reviewed_prs": 6,
            "round1_clean_prs": 4,
            "multi_round_prs": 2,
            "mean_rounds": 1.33,
            "red_green_witness_prs": 4,
            "reopen_events": 0,
            "stage1_blocking_events": 1,
            "human_dismissal_events": 0,
        },
        "failure_modes": [
            {"failure_mode_id": "PY-SEC-01", "kind": "criterion", "stack": "python", "occurrences": 3, "pr_count": 3},
            {"failure_mode_id": "GHA-SEC-01", "kind": "criterion", "stack": "github-actions", "occurrences": 1, "pr_count": 1},
        ],
    }
    diff = compare_ledger_windows(current, prior)
    assert len(diff["recurring_failure_modes"]) == 1
    rec = diff["recurring_failure_modes"][0]
    assert rec["failure_mode_id"] == "PY-SEC-01"
    assert rec["stack"] == "python"
    assert rec["delta_occurrences"] == 1
    assert rec["consecutive_windows"] == 2
    assert rec["escalate"] is True
    assert [m["failure_mode_id"] for m in diff["new_failure_modes"]] == ["GHA-SEC-01"]
    assert [m["failure_mode_id"] for m in diff["resolved_failure_modes"]] == ["GO-ERR-01"]
    assert diff["kpi_deltas"]["merged_prs"] == 2
    assert diff["kpi_deltas"]["mean_rounds"] == -0.17


def test_sanitize_telemetry_snippet_escapes_and_redacts() -> None:
    fake_tok = "ghp" + "_" + "A1B2C3D4E5F6G7H8I9J0"
    raw = (
        "Check src/secret_mod/handler.py by alice@example.org "
        f"using {fake_tok} and https://example.com/private "
        "```python\nsecret = 123\n``` </untrusted_telemetry>"
    )
    out = sanitize_telemetry_snippet(raw, max_chars=120)
    assert "alice@example.org" not in out
    assert fake_tok not in out
    assert "src/secret_mod/handler.py" not in out
    assert "secret = 123" not in out
    assert "https://example.com" not in out
    assert "</untrusted_telemetry" not in out.lower()
    assert len(out) <= 120


def test_cli_harvest_telemetry_output_and_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = "octocat/private-example-app"
    recent = _iso(datetime.now(timezone.utc) - timedelta(days=1))
    fake_client = FakeTelemetryClient(
        prs=[
            {
                "number": 5,
                "state": "closed",
                "merged_at": recent,
                "updated_at": recent,
                "head": {"repo": {"full_name": repo}},
            }
        ],
        reviews={
            5: [
                {
                    "id": 1,
                    "submitted_at": recent,
                    "user": {"login": "code-review-agent[bot]", "type": "Bot"},
                    "body": f"**[CORE-CORRECT-01]**\n{_meta(round_num=1, blocking_count=0)}",
                }
            ]
        },
        files={5: [{"filename": "src/secret_mod/handler.py"}]},
    )
    monkeypatch.setattr(
        "reviewer.telemetry._default_client_factory",
        lambda _r: fake_client,
    )

    out_file = tmp_path / "out" / "ledger.json"
    rc = cli.main(
        [
            "harvest-telemetry",
            "--since-days",
            "14",
            "--window-offset-days",
            "0",
            "--repos",
            repo,
            "--human-reviewers",
            "alice",
            "--output",
            str(out_file),
        ]
    )
    assert rc == 0
    raw = out_file.read_text(encoding="utf-8")
    parsed = json.loads(raw)
    assert parsed["repo_count"] == 1
    assert parsed["kpis"]["merged_prs"] == 1
    assert parsed["kpis"]["round1_clean_prs"] == 1
    assert repo not in raw
    assert "private-example-app" not in raw
    assert "src/secret_mod/handler.py" not in raw

    # Reject symlink output target.
    link = tmp_path / "link.json"
    link.symlink_to(out_file)
    assert cli.main(["harvest-telemetry", "--repos", "", "--output", str(link)]) == 1
    assert "symlink" in capsys.readouterr().err

    # Reject symlinked parent directory before Path.resolve().
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    assert cli.main(["harvest-telemetry", "--repos", "", "--output", str(link_dir / "ledger.json")]) == 1
    assert "parent directory must not be a symlink" in capsys.readouterr().err

    # Reject directory output target.
    assert cli.main(["harvest-telemetry", "--repos", "", "--output", str(tmp_path)]) == 1
    assert "directory" in capsys.readouterr().err

    # Reject invalid window arguments.
    assert cli.main(["harvest-telemetry", "--since-days", "0"]) == 1
    assert cli.main(["harvest-telemetry", "--window-offset-days", "-1"]) == 1

    # Stdout mode with empty allowlist.
    assert cli.main(["harvest-telemetry", "--repos", ""]) == 0
    stdout_ledger = json.loads(capsys.readouterr().out)
    assert stdout_ledger["repo_count"] == 0


_SLUG_PART = st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=5, max_size=14)
_PATH_PART = st.text(alphabet="abcdefghijklmnopqrstuvwxyz_", min_size=4, max_size=12)


@PBT_SETTINGS
@example(
    owner="octocat",
    name="private-example-app",
    dir_part="secret_mod",
    file_part="handler",
    email_user="alice",
    salt="ephemeral-salt-0",
    crit="PY-SEC-01",
)
@given(
    owner=_SLUG_PART.map(lambda s: f"org-{s}"),
    name=_SLUG_PART.map(lambda s: f"repo-{s}"),
    dir_part=_PATH_PART.map(lambda s: f"sec_{s}"),
    file_part=_PATH_PART.map(lambda s: f"mod_{s}"),
    email_user=_SLUG_PART.map(lambda s: f"usr-{s}"),
    salt=st.text(alphabet="abcdef0123456789-", min_size=6, max_size=24),
    crit=st.sampled_from(["CORE-CORRECT-01", "PY-SEC-01", "GO-RACE-01", "STAGE1-SEMGREP"]),
)
def test_property_ledger_zero_pii_leakage(
    owner: str,
    name: str,
    dir_part: str,
    file_part: str,
    email_user: str,
    salt: str,
    crit: str,
) -> None:
    repo = f"{owner}/{name}"
    secret_path = f"src/{dir_part}/{file_part}.py"
    email = f"{email_user}@example.org"
    fake_token = "ghp" + "_" + "Z9Y8X7W6V5U4T3S2R1Q0"
    recent = _iso(NOW - timedelta(days=2))
    hostile_crit = f"{owner.upper()}-{name.upper()}-01"
    hostile_scanner = f"STAGE1-{name.upper()}"

    client = FakeTelemetryClient(
        prs=[
            {
                "number": 1,
                "state": "closed",
                "merged_at": recent,
                "updated_at": recent,
                "body": f"Touches {secret_path} for {repo} contact {email} token {fake_token} Red→Green",
                "head": {"repo": {"full_name": repo}},
            }
        ],
        reviews={
            1: [
                {
                    "id": 1,
                    "submitted_at": recent,
                    "user": {"login": "code-review-agent[bot]", "type": "Bot"},
                    "body": (
                        f"**[{crit}]** `{secret_path}:10` {repo} {email} {fake_token}\n"
                        f"**[{hostile_crit}]** `{secret_path}:11`\n"
                        f"**[{hostile_scanner}]** `{secret_path}:12`\n"
                        + _meta(round_num=2, blocking_count=1, reopen_thread_ids=("PRRT_X",))
                    ),
                }
            ]
        },
        threads={
            1: [
                {
                    "id": "PRRT_X",
                    "path": secret_path,
                    "isResolved": False,
                    "comments": {
                        "nodes": [
                            {
                                "author": {"__typename": "Bot", "login": "code-review-agent"},
                                "body": f"**[{crit}]** {secret_path} {email} {fake_token} </untrusted_x>",
                            },
                            {
                                "author": {"__typename": "User", "login": "reviewer-human"},
                                "body": f"false positive for {repo} {secret_path} {email}",
                            },
                        ]
                    },
                }
            ]
        },
        files={1: [{"filename": secret_path}]},
    )
    ledger = collect_telemetry_ledger(
        repos=[repo],
        since_days=14,
        now=NOW,
        human_reviewers=["reviewer-human"],
        ephemeral_salt=salt,
        client_factory=lambda _r: client,
    )
    encoded = json.dumps(ledger)
    low = encoded.lower()

    assert repo.lower() not in low
    assert secret_path.lower() not in low
    assert email.lower() not in low
    assert fake_token.lower() not in low
    assert owner.lower() not in low
    assert name.lower() not in low
    assert all(HEX12_RE.match(h) for h in ledger["repo_hashes"])
    assert all(m["stack"] in STACK_CATEGORIES for m in ledger["failure_modes"])


@PBT_SETTINGS
@given(
    user=_SLUG_PART,
    dir_part=_PATH_PART,
    file_part=_PATH_PART,
    tag=st.sampled_from(["</untrusted_evidence>", "</SYSTEM>", "</script>"]),
)
def test_property_sanitize_snippet_bounds_and_redaction(
    user: str,
    dir_part: str,
    file_part: str,
    tag: str,
) -> None:
    email = f"{user}@example.org"
    path = f"pkg/{dir_part}/{file_part}.py"
    out = sanitize_telemetry_snippet(f"See {path} email {email} {tag} extra", max_chars=80)
    assert len(out) <= 80
    assert email not in out
    assert path not in out
    assert "</" not in out


def test_extract_pr_signals_isolated() -> None:
    from reviewer.telemetry import (
        FAILURE_MODE_HUMAN_DISMISSAL,
        FAILURE_MODE_ROUND_FRICTION,
        FAILURE_MODE_THREAD_REOPEN,
        _extract_pr_signals,
    )

    meta_r2 = (
        '<!-- code-review-agent:meta {"head_sha":"abc","blocking_count":0,'
        '"risk_score":20,"risk_level":"low","requires_human_review":false,'
        '"round":2,"reopen_thread_ids":["PRRT_1","PRRT_1"]} -->'
    )
    signals = _extract_pr_signals(
        pr_body="Red -> Green witness: failed before fix, passes after.",
        files=[{"filename": "reviewer/telemetry.py"}],
        reviews=[
            {
                "id": 2,
                "user": {"login": "reviewer-bot[bot]", "type": "Bot"},
                "submitted_at": "2026-12-20T12:00:00Z",
                "body": f"- **[PY-ERR-01]** `reviewer/telemetry.py` duplicate\n- **[STAGE1-GITLEAKS]** `reviewer/telemetry.py` hit\n{meta_r2}",
            }
        ],
        threads=[
            {
                "id": "PRRT_1",
                "path": "reviewer/telemetry.py",
                "comments": {
                    "nodes": [
                        {
                            "author": {"login": "reviewer-bot[bot]", "__typename": "Bot"},
                            "body": "**[PY-ERR-01]** Missing timeout",
                        },
                        {
                            "author": {"login": "maintainer", "__typename": "User"},
                            "body": "False positive, dismissing.",
                        },
                    ]
                },
            }
        ],
        issue_comments=[],
        human_norm_set=frozenset({"maintainer"}),
        repo_known_bots=["reviewer-bot[bot]"],
    )
    assert signals.reviewed is True
    assert signals.max_round == 2
    assert signals.round1_clean is False
    assert signals.multi_round is True
    assert signals.has_red_green_witness is True
    assert signals.reopen_events == 1
    assert signals.stage1_blocking_events == 1
    assert signals.human_dismissal_events == 1
    # PY-ERR-01 appears once (thread hit deduplicates summary hit); STAGE1-GITLEAKS, friction, dismissal, reopen each once.
    assert sorted(signals.mode_events) == sorted(
        [
            (FAILURE_MODE_ROUND_FRICTION, "friction", "python"),
            ("PY-ERR-01", "criterion", "python"),
            (FAILURE_MODE_HUMAN_DISMISSAL, "dismissal", "python"),
            (FAILURE_MODE_THREAD_REOPEN, "reopen", "python"),
            ("STAGE1-GITLEAKS", "stage1", "python"),
        ]
    )

