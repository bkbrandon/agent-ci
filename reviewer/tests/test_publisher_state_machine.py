"""Tests for GitHub review publishing, Check Run conclusions, thread resolution, and merge gating."""

from __future__ import annotations

from typing import Any

from reviewer.github_client import (
    CHECK_RUN_NAME,
    GitHubAppClient,
    LABEL_AGENT_IN_REVIEW,
    LABEL_APPROVED,
    LABEL_CHANGES_REQUESTED,
    LABEL_NEEDS_HUMAN,
    PriorThreadInfo,
    analyze_review_threads,
    cleanup_merged_pr_issues,
    extract_linked_issue_numbers,
    fast_track_merge,
    find_latest_reviewer_meta,
    format_meta_trailer,
    has_human_approval_for_sha,
    parse_meta_trailer,
    publish_review_decision,
    sync_human_approval,
)
from reviewer.diff_mapper import parse_unified_diff
from reviewer.models import (
    DiffStats,
    PRReviewVerdict,
    ReconciledDecision,
    ReviewFinding,
    ReviewMeta,
    RiskAssessment,
    TestAssessment,
)
from reviewer.risk import compute_deterministic_risk, reconcile_verdict_and_risk

SAMPLE_REPO = "example/sample-repo"
SAMPLE_REVIEWER_BOT = "sample-reviewer[bot]"
SAMPLE_AGENT_BOT = "sample-agent[bot]"
TRUSTED_REVIEWERS = ("sample-reviewer", "alt-reviewer")


class FakeGitHubClient(GitHubAppClient):
    """In-memory stub recording GitHub REST/GraphQL calls without network I/O."""

    def __init__(
        self,
        *,
        pr_data: dict[str, Any],
        reviews: list[dict[str, Any]] | None = None,
        unresolve_should_fail: bool = False,
        reply_should_fail: bool = False,
        graphql_reply_pending: bool = False,
    ) -> None:
        super().__init__(
            SAMPLE_REPO,
            token="fake-token",
            reviewer_login=SAMPLE_REVIEWER_BOT,
        )
        self.pr_data = pr_data
        self.reviews = reviews or []
        self.calls: list[tuple[str, str, Any]] = []
        self.resolved_threads: list[str] = []
        self.unresolved_threads: list[str] = []
        self.rest_reply_calls: list[tuple[str, dict[str, Any]]] = []
        self.graphql_queries: list[tuple[str, dict[str, Any]]] = []
        self.unresolve_should_fail = unresolve_should_fail
        self.reply_should_fail = reply_should_fail
        self.graphql_reply_pending = graphql_reply_pending

    def get(self, path: str) -> Any:
        self.calls.append(("GET", path, None))
        if path == f"/repos/{self.repo}/pulls/{self.pr_data['number']}":
            return self.pr_data
        if "/reviews" in path:
            return self.reviews if "page=1" in path else []
        if "/labels/" in path:
            return {"name": "exists"}
        return {}

    def post(self, path: str, body: dict[str, Any] | list[Any]) -> Any:
        self.calls.append(("POST", path, body))
        if path == "/graphql" and isinstance(body, dict):
            query = str(body.get("query") or "")
            variables = dict(body.get("variables") or {})
            self.graphql_queries.append((query, variables))
            if "unresolveReviewThread" in query:
                if self.unresolve_should_fail:
                    raise RuntimeError("GitHub API GraphQL failed (403): Forbidden")
                tid = str(variables["threadId"])
                self.unresolved_threads.append(tid)
                return {
                    "data": {
                        "unresolveReviewThread": {
                            "thread": {"id": tid, "isResolved": False}
                        }
                    }
                }
            if "addPullRequestReviewThreadReply" in query:
                if self.reply_should_fail:
                    raise RuntimeError("GraphQL reply failed")
                review_state = "PENDING" if self.graphql_reply_pending else "SUBMITTED"
                return {
                    "data": {
                        "addPullRequestReviewThreadReply": {
                            "comment": {
                                "id": "PRRC_g1",
                                "pullRequestReview": {
                                    "id": "PRR_g1",
                                    "state": review_state,
                                },
                            }
                        }
                    }
                }
            if "submitPullRequestReview" in query:
                return {
                    "data": {
                        "submitPullRequestReview": {
                            "pullRequestReview": {
                                "id": str(variables.get("reviewId")),
                                "state": "SUBMITTED",
                            }
                        }
                    }
                }
        if "/comments/" in path and path.endswith("/replies") and isinstance(body, dict):
            if self.reply_should_fail:
                raise RuntimeError("REST reply failed")
            self.rest_reply_calls.append((path, dict(body)))
            return {"id": 8801}
        return {"id": 9001}

    def patch(self, path: str, body: dict[str, Any]) -> Any:
        self.calls.append(("PATCH", path, body))
        return {"id": 9002}

    def delete(self, path: str) -> Any:
        self.calls.append(("DELETE", path, None))
        return {}

    def resolve_review_thread(self, thread_id: str) -> None:
        self.resolved_threads.append(thread_id)


def _base_verdict(score: int, requires_human: bool) -> PRReviewVerdict:
    return PRReviewVerdict(
        verdict="APPROVE",
        summary_bluf="All criteria checked and tests verified.",
        criteria_checked=["CORE-CORRECT-01", "TEST-ADEQUACY-01"],
        test_assessment=TestAssessment(adequate=True, summary="Solid coverage.", missing_cases=[]),
        risk_assessment=RiskAssessment(
            score=score,
            level="high" if score >= 75 else ("medium" if score >= 50 else "low"),
            requires_human_review=requires_human,
            rationale="Risk summary.",
            factors=["Signal A"],
        ),
        findings=[],
    )


def test_low_risk_clean_pr_approves_directly_with_summary_only() -> None:
    client = FakeGitHubClient(
        pr_data={
            "number": 12,
            "user": {"login": SAMPLE_AGENT_BOT},
            "head": {"sha": "abc1234"},
            "labels": [],
        }
    )
    decision = ReconciledDecision(
        verdict="APPROVE",
        blocking_count=0,
        non_blocking_count=0,
        final_risk_score=18,
        final_risk_level="low",
        requires_human_review=False,
        risk_reasons=["Localized change"],
        inline_findings=[],
        summary_findings=[],
        non_blocking_findings=[],
    )

    res = publish_review_decision(
        client=client,
        pr_data=client.pr_data,
        reviews=[],
        open_bot_threads=[],
        verdict=_base_verdict(18, False),
        decision=decision,
        human_login="alice",
        round_num=1,
        check_run_id=55,
    )

    assert res["review_event"] == "APPROVE"
    assert res["check_conclusion"] == "success"
    assert res["label"] == LABEL_APPROVED

    review_posts = [c for c in client.calls if c[0] == "POST" and c[1].endswith("/reviews")]
    assert len(review_posts) == 1
    assert "comments" not in review_posts[0][2]
    assert "Non-Blocking" not in review_posts[0][2]["body"]
    assert "Blocking Findings Outside Diff Hunks" not in review_posts[0][2]["body"]
    issue_comment_posts = [
        c for c in client.calls if c[0] == "POST" and c[1].endswith("/issues/12/comments")
    ]
    assert issue_comment_posts == []


def test_all_findings_including_nits_posted_as_separate_actionable_comments() -> None:
    diff_map = parse_unified_diff(
        "diff --git a/web/src/lib/calc.ts b/web/src/lib/calc.ts\n"
        "--- a/web/src/lib/calc.ts\n"
        "+++ b/web/src/lib/calc.ts\n"
        "@@ -10,2 +10,5 @@\n"
        " export function calc() {\n"
        "+  const a = 1;\n"
        "+  const b = 2;\n"
        "+  return a + b;\n"
        " }\n"
    )
    client = FakeGitHubClient(
        pr_data={
            "number": 42,
            "user": {"login": SAMPLE_AGENT_BOT},
            "head": {"sha": "abc1234"},
            "labels": [],
        }
    )
    in_diff_nit = ReviewFinding(
        criterion_id="CORE-READ-01",
        severity="nit",
        category="readability",
        path="web/src/lib/calc.ts",
        line=11,
        title="Rename variable a",
        body="Use a clearer variable name than `a`.",
    )
    in_diff_suggestion = ReviewFinding(
        criterion_id="CORE-COMPLEX-01",
        severity="suggestion",
        category="readability",
        path="web/src/lib/calc.ts",
        line=12,
        title="Inline trivial constant b",
        body="Constant `b` can be simplified.",
    )
    out_of_diff_nit = ReviewFinding(
        criterion_id="CORE-READ-01",
        severity="nit",
        category="readability",
        path="web/src/lib/calc.ts",
        line=250,
        title="Out-of-diff nit title",
        body="Out-of-diff nit body outside diff hunk.",
    )
    out_of_diff_blocking = ReviewFinding(
        criterion_id="CORE-CORRECT-01",
        severity="blocking",
        category="correctness",
        path="web/src/lib/caller.ts",
        line=40,
        title="Caller contract mismatch",
        body="Caller in untouched file expects old return type.",
    )
    reopen_thread_finding = ReviewFinding(
        criterion_id="CORE-READ-01",
        severity="suggestion",
        category="readability",
        path="web/src/lib/calc.ts",
        line=13,
        title="Still unresolved prior suggestion",
        body="Prior thread issue remains unaddressed.",
        thread_id="PRRT_EXISTING_1",
    )
    prior_threads = [
        PriorThreadInfo(
            thread_id="PRRT_EXISTING_1",
            path="web/src/lib/calc.ts",
            line=13,
            is_resolved=True,
            started_by_reviewer=True,
            human_participated=False,
            first_body="**[CORE-READ-01]** prior suggestion",
            criterion_id="CORE-READ-01",
            resolved_by_login=SAMPLE_AGENT_BOT,
            resolved_by_bot=True,
            first_comment_database_id=7701,
        )
    ]

    verdict = PRReviewVerdict(
        verdict="APPROVE",
        summary_bluf="Found actionable readability and caller issues.",
        criteria_checked=["CORE-CORRECT-01", "CORE-READ-01", "CORE-COMPLEX-01"],
        test_assessment=TestAssessment(adequate=True, summary="Tests pass.", missing_cases=[]),
        risk_assessment=RiskAssessment(
            score=18,
            level="low",
            requires_human_review=False,
            rationale="Localized change.",
            factors=["Localized change"],
        ),
        findings=[
            in_diff_nit,
            in_diff_suggestion,
            out_of_diff_nit,
            out_of_diff_blocking,
            reopen_thread_finding,
        ],
    )
    det = compute_deterministic_risk(
        changed_files=["web/src/lib/calc.ts"],
        stats=DiffStats(files_changed=1, non_test_files_changed=1, non_test_loc_changed=3),
    )
    decision = reconcile_verdict_and_risk(verdict, det, diff_map=diff_map)
    assert decision.verdict == "REQUEST_CHANGES"
    assert decision.blocking_count == 5
    assert decision.non_blocking_count == 0
    assert decision.non_blocking_findings == []

    res = publish_review_decision(
        client=client,
        pr_data=client.pr_data,
        reviews=[],
        open_bot_threads=prior_threads,
        verdict=verdict,
        decision=decision,
        human_login="alice",
        round_num=2,
        check_run_id=55,
    )

    assert res["review_event"] == "REQUEST_CHANGES"
    assert res["check_conclusion"] == "failure"
    assert res["label"] == LABEL_CHANGES_REQUESTED
    assert res["reopened_threads"] == ["PRRT_EXISTING_1"]

    # Summary reply must contain only summary metadata, zero embedded finding titles/bodies or optional sections.
    review_posts = [c for c in client.calls if c[0] == "POST" and c[1].endswith("/reviews")]
    assert len(review_posts) == 1
    review_payload = review_posts[0][2]
    summary_body = review_payload["body"]
    assert "Actionable Findings" in summary_body
    assert "`5`" in summary_body
    assert "Non-Blocking" not in summary_body
    assert "Blocking Findings Outside Diff Hunks" not in summary_body
    for forbidden in (
        "Rename variable a",
        "Inline trivial constant b",
        "Out-of-diff nit title",
        "Caller contract mismatch",
        "Still unresolved prior suggestion",
    ):
        assert forbidden not in summary_body

    # In-diff findings (excluding the thread_id-matched one) become separate inline review comments.
    inline_comments = review_payload.get("comments") or []
    assert len(inline_comments) == 2
    assert [c["line"] for c in inline_comments] == [11, 12]
    assert "Rename variable a" in inline_comments[0]["body"]
    assert "Inline trivial constant b" in inline_comments[1]["body"]

    # Out-of-diff findings become individual standalone PR comments via POST /issues/42/comments.
    standalone_posts = [
        c for c in client.calls if c[0] == "POST" and c[1].endswith("/issues/42/comments")
    ]
    assert len(standalone_posts) == 2
    assert "`web/src/lib/calc.ts:250`" in standalone_posts[0][2]["body"]
    assert "Out-of-diff nit title" in standalone_posts[0][2]["body"]
    assert "`web/src/lib/caller.ts:40`" in standalone_posts[1][2]["body"]
    assert "Caller contract mismatch" in standalone_posts[1][2]["body"]

    # Existing thread with matching thread_id replied in-thread without duplicate inline or standalone comment.
    assert len(client.rest_reply_calls) == 1
    assert client.rest_reply_calls[0][0].endswith("/pulls/42/comments/7701/replies")

    # Check run reports all findings as failure annotations and omits Non-Blocking count.
    check_patches = [c for c in client.calls if c[0] == "PATCH" and "/check-runs/" in c[1]]
    assert len(check_patches) == 1
    check_out = check_patches[0][2]["output"]
    assert "Non-Blocking" not in check_out["summary"]
    assert "Actionable Findings" in check_out["summary"]
    assert len(check_out["annotations"]) == 5
    assert all(a["annotation_level"] == "failure" for a in check_out["annotations"])



def test_medium_risk_pr_flags_action_required_and_requests_multiple_humans() -> None:
    client = FakeGitHubClient(
        pr_data={
            "number": 13,
            "user": {"login": SAMPLE_AGENT_BOT},
            "head": {"sha": "def5678"},
            "labels": [{"name": LABEL_CHANGES_REQUESTED}],
        }
    )
    decision = ReconciledDecision(
        verdict="APPROVE",
        blocking_count=0,
        non_blocking_count=0,
        final_risk_score=65,
        final_risk_level="medium",
        requires_human_review=True,
        risk_reasons=["Large production diff"],
        inline_findings=[],
        summary_findings=[],
        non_blocking_findings=[],
    )

    res = publish_review_decision(
        client=client,
        pr_data=client.pr_data,
        reviews=[],
        open_bot_threads=[],
        verdict=_base_verdict(65, True),
        decision=decision,
        human_logins=["alice", "bob"],
        round_num=2,
        check_run_id=77,
    )

    assert res["review_event"] == "COMMENT"
    assert res["check_conclusion"] == "action_required"
    assert res["label"] == LABEL_NEEDS_HUMAN

    req_rev = [c for c in client.calls if c[1].endswith("/requested_reviewers")]
    assert len(req_rev) == 1
    assert req_rev[0][2]["reviewers"] == ["alice", "bob"]


def test_sync_human_approval_unlocks_when_authorized_human_approves() -> None:
    sha = "deadbeef1234"
    meta_body = "Review summary\n\n" + format_meta_trailer(
        ReviewMeta(
            head_sha=sha,
            blocking_count=0,
            risk_score=78,
            risk_level="high",
            requires_human_review=True,
            round=1,
        )
    )
    client = FakeGitHubClient(
        pr_data={
            "number": 20,
            "user": {"login": SAMPLE_AGENT_BOT},
            "head": {"sha": sha},
            "labels": [{"name": LABEL_NEEDS_HUMAN}],
        },
        reviews=[
            {
                "id": 1,
                "user": {"login": SAMPLE_REVIEWER_BOT},
                "state": "COMMENTED",
                "commit_id": sha,
                "submitted_at": "2026-12-11T10:00:00Z",
                "body": meta_body,
            },
            {
                "id": 2,
                "user": {"login": "bob"},
                "state": "APPROVED",
                "commit_id": sha,
                "submitted_at": "2026-12-11T10:05:00Z",
                "body": "LGTM",
            },
        ],
    )

    res = sync_human_approval(
        client=client,
        pr_number=20,
        human_logins=["alice", "bob"],
        expected_head_sha=sha,
    )
    assert res["synced"] is True

    review_posts = [c for c in client.calls if c[0] == "POST" and c[1].endswith("/reviews")]
    assert review_posts[0][2]["event"] == "APPROVE"
    check_posts = [c for c in client.calls if c[0] == "POST" and c[1].endswith("/check-runs")]
    assert check_posts[0][2]["name"] == CHECK_RUN_NAME
    assert check_posts[0][2]["conclusion"] == "success"


def test_sync_human_approval_refuses_when_blocking_findings_remain() -> None:
    sha = "feedface9999"
    meta_body = format_meta_trailer(
        ReviewMeta(
            head_sha=sha,
            blocking_count=2,
            risk_score=80,
            risk_level="high",
            requires_human_review=True,
            round=1,
        )
    )
    client = FakeGitHubClient(
        pr_data={"number": 21, "user": {"login": SAMPLE_AGENT_BOT}, "head": {"sha": sha}, "labels": []},
        reviews=[
            {
                "id": 1,
                "user": {"login": SAMPLE_REVIEWER_BOT},
                "state": "CHANGES_REQUESTED",
                "commit_id": sha,
                "submitted_at": "2026-12-11T10:00:00Z",
                "body": meta_body,
            },
            {
                "id": 2,
                "user": {"login": "alice"},
                "state": "APPROVED",
                "commit_id": sha,
                "submitted_at": "2026-12-11T10:05:00Z",
                "body": "LGTM",
            },
        ],
    )
    res = sync_human_approval(client=client, pr_number=21, human_login="alice")
    assert res["synced"] is False
    assert "blocking" in res["reason"]


def test_meta_roundtrip_issue_extraction_and_thread_override_detection() -> None:
    meta = ReviewMeta(
        head_sha="abc123",
        blocking_count=0,
        risk_score=42,
        risk_level="low",
        requires_human_review=False,
        round=3,
    )
    parsed = parse_meta_trailer("Hello\n\n" + format_meta_trailer(meta))
    assert parsed == meta

    assert extract_linked_issue_numbers("Fixes #12 and Closes #59 (also closes #12)") == [12, 59]

    assert has_human_approval_for_sha(
        [
            {"id": 1, "user": {"login": "alice"}, "state": "APPROVED", "commit_id": "s1", "submitted_at": "2026-12-11T10:00:00Z"},
            {"id": 2, "user": {"login": "alice"}, "state": "CHANGES_REQUESTED", "commit_id": "s1", "submitted_at": "2026-12-11T10:01:00Z"},
        ],
        "alice",
        "s1",
    ) is False

    open_threads, dismissed = analyze_review_threads(
        [
            {
                "id": "T1",
                "isResolved": False,
                "path": "a.go",
                "line": 10,
                "comments": {
                    "nodes": [
                        {"author": {"login": "sample-reviewer"}, "body": "**[GO-CTX-01]** fix"}
                    ]
                },
            },
            {
                "id": "T2",
                "isResolved": False,
                "path": "b.go",
                "line": 20,
                "comments": {
                    "nodes": [
                        {"author": {"login": "sample-reviewer"}, "body": "**[GO-ERR-01]** fix"},
                        {"author": {"login": "alice"}, "body": "Intentional, won't fix"},
                    ]
                },
            },
        ],
        reviewer_login=SAMPLE_REVIEWER_BOT,
        human_login="alice",
    )
    assert [t.thread_id for t in open_threads] == ["T1"]
    assert [t.thread_id for t in dismissed] == ["T2"]


class FakeAgentMergeClient(GitHubAppClient):
    """In-memory stub exercising GitHubAppClient REST/GraphQL merge & cleanup wrappers."""

    def __init__(
        self,
        *,
        pr_data: dict[str, Any],
        pr_data_sequence: list[dict[str, Any]] | None = None,
        reviews: list[dict[str, Any]] | None = None,
        issue_comments: list[dict[str, Any]] | None = None,
        raw_threads: list[dict[str, Any]] | None = None,
        check_runs: list[dict[str, Any]] | None = None,
        merge_outcomes: list[dict[str, Any] | RuntimeError] | None = None,
        auto_merge_errors: list[str] | None = None,
        not_found_label_issues: set[int] | None = None,
        server_error_label_issues: set[int] | None = None,
    ) -> None:
        super().__init__(
            SAMPLE_REPO,
            token="fake-agent-token",
            reviewer_login=SAMPLE_AGENT_BOT,
        )
        self.pr_data = dict(pr_data)
        self.pr_data_sequence = [dict(d) for d in (pr_data_sequence or [])]
        self.reviews = list(reviews or [])
        self.issue_comments = list(issue_comments or [])
        self.raw_threads = list(raw_threads or [])
        self.check_runs = list(check_runs or [])
        self.merge_outcomes = list(
            merge_outcomes
            if merge_outcomes is not None
            else [{"merged": True, "sha": "squashsha999"}]
        )
        self.auto_merge_errors = list(auto_merge_errors or [])
        self.not_found_label_issues = set(not_found_label_issues or ())
        self.server_error_label_issues = set(server_error_label_issues or ())
        self.resolved_threads: list[str] = []
        self.unresolved_threads: list[str] = []
        self.auto_merge_enabled_ids: list[str] = []
        self.auto_merge_calls: list[dict[str, Any]] = []
        self.auto_merge_disabled_ids: list[str] = []
        self.deleted_paths: list[str] = []
        self.merge_calls: list[dict[str, Any]] = []

    def get(self, path: str) -> Any:
        if path == f"/repos/{self.repo}/pulls/{self.pr_data['number']}":
            if self.pr_data_sequence:
                return dict(self.pr_data_sequence.pop(0))
            return dict(self.pr_data)
        if "/reviews?" in path:
            return self.reviews if "page=1" in path else []
        if "/issues/" in path and "/comments?" in path:
            return self.issue_comments if "page=1" in path else []
        if "/check-runs?" in path:
            return {"check_runs": self.check_runs}
        return {}

    def put(self, path: str, body: dict[str, Any]) -> Any:
        if path.endswith("/merge"):
            self.merge_calls.append(dict(body))
            outcome = (
                self.merge_outcomes.pop(0)
                if self.merge_outcomes
                else {"merged": True, "sha": "squashsha999"}
            )
            if isinstance(outcome, RuntimeError):
                raise outcome
            return outcome
        return {}

    def post(self, path: str, body: dict[str, Any] | list[Any]) -> Any:
        if path == "/graphql" and isinstance(body, dict):
            query = str(body.get("query") or "")
            variables = body.get("variables") or {}
            if "reviewThreads" in query:
                return {
                    "data": {
                        "repository": {
                            "pullRequest": {
                                "reviewThreads": {"nodes": self.raw_threads}
                            }
                        }
                    }
                }
            if "unresolveReviewThread" in query:
                tid = str(variables["threadId"])
                self.unresolved_threads.append(tid)
                return {
                    "data": {
                        "unresolveReviewThread": {
                            "thread": {"id": tid, "isResolved": False}
                        }
                    }
                }
            if "resolveReviewThread" in query:
                tid = str(variables["threadId"])
                self.resolved_threads.append(tid)
                return {"data": {"resolveReviewThread": {"thread": {"id": tid, "isResolved": True}}}}
            if "enablePullRequestAutoMerge" in query:
                if self.auto_merge_errors:
                    err = self.auto_merge_errors.pop(0)
                    return {"errors": [{"message": err}]}
                pr_id = str(variables["prId"])
                self.auto_merge_enabled_ids.append(pr_id)
                self.auto_merge_calls.append(
                    {
                        "prId": pr_id,
                        "method": variables["method"],
                        "expectedHeadOid": variables.get("expectedHeadOid"),
                    }
                )
                return {
                    "data": {
                        "enablePullRequestAutoMerge": {
                            "pullRequest": {
                                "id": pr_id,
                                "autoMergeRequest": {
                                    "enabledAt": "2026-12-11T20:00:00Z",
                                    "mergeMethod": variables["method"],
                                },
                            }
                        }
                    }
                }
            if "disablePullRequestAutoMerge" in query:
                pr_id = str(variables["prId"])
                self.auto_merge_disabled_ids.append(pr_id)
                return {"data": {"disablePullRequestAutoMerge": {"pullRequest": {"id": pr_id}}}}
        return {}

    def delete(self, path: str) -> Any:
        self.deleted_paths.append(path)
        for iss in self.not_found_label_issues:
            if f"/issues/{iss}/labels/" in path:
                raise RuntimeError(f"GitHub API DELETE {path} failed (404): Label does not exist")
        for iss in self.server_error_label_issues:
            if f"/issues/{iss}/labels/" in path:
                raise RuntimeError(f"GitHub API DELETE {path} failed (500): Internal Server Error")
        return {}


def _meta_review(
    *,
    sha: str,
    blocking_count: int = 0,
    risk_score: int = 20,
    requires_human_review: bool = False,
    round_num: int = 1,
    login: str = SAMPLE_REVIEWER_BOT,
    user_type: str = "Bot",
    reopen_thread_ids: tuple[str, ...] = (),
) -> dict[str, Any]:
    meta = ReviewMeta(
        head_sha=sha,
        blocking_count=blocking_count,
        risk_score=risk_score,
        risk_level="high" if risk_score >= 75 else ("medium" if risk_score >= 50 else "low"),
        requires_human_review=requires_human_review,
        round=round_num,
        reopen_thread_ids=reopen_thread_ids,
    )
    return {
        "id": 100 + round_num,
        "user": {"login": login, "type": user_type},
        "state": "REQUEST_CHANGES"
        if blocking_count > 0
        else ("COMMENTED" if requires_human_review else "APPROVED"),
        "commit_id": sha,
        "submitted_at": "2026-12-11T19:00:00Z",
        "body": "Review summary\n\n" + format_meta_trailer(meta),
    }


def _success_check_run(app_id: int = 6172048, slug: str = "sample-reviewer") -> dict[str, Any]:
    return {
        "id": 5001,
        "name": CHECK_RUN_NAME,
        "status": "completed",
        "conclusion": "success",
        "app": {"id": app_id, "slug": slug},
    }


def test_fast_track_merge_clean_low_risk_resolves_bot_threads_and_cleans_issue_labels() -> None:
    sha = "sha_clean_001"
    client = FakeAgentMergeClient(
        pr_data={
            "number": 70,
            "node_id": "PR_kw70",
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": True,
            "base": {"ref": "main", "repo": {"default_branch": "main"}},
            "head": {"sha": sha},
            "body": "Small bug fix.\n\nCloses #59",
        },
        reviews=[_meta_review(sha=sha, risk_score=22, requires_human_review=False)],
        raw_threads=[
            {
                "id": "THREAD_BOT_1",
                "isResolved": False,
                "path": "api/main.go",
                "line": 12,
                "comments": {
                    "nodes": [
                        {
                            "author": {"__typename": "Bot", "login": "sample-reviewer"},
                            "body": "**[GO-ERR-01]** handle error",
                        }
                    ]
                },
            }
        ],
        check_runs=[_success_check_run(6172048)],
    )

    res = fast_track_merge(
        agent_client=client,
        pr_number=70,
        human_login="alice",
        reviewer_app_id=6172048,
        sleep_fn=lambda _: None,
    )

    assert res["action"] == "merged"
    assert res["merged"] is True
    assert res["resolved_threads"] == ["THREAD_BOT_1"]
    assert res["cleaned_issues"] == [59]
    assert client.resolved_threads == ["THREAD_BOT_1"]
    assert client.merge_calls == [{"sha": sha, "merge_method": "squash"}]
    assert any("/issues/59/labels/agent%3Ain-review" in p for p in client.deleted_paths)


def test_fast_track_merge_supports_default_trunk_branch() -> None:
    sha = "sha_trunk"
    client = FakeAgentMergeClient(
        pr_data={
            "number": 701,
            "node_id": "PR_kw701",
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": True,
            "base": {"ref": "trunk", "repo": {"default_branch": "trunk"}},
            "head": {"sha": sha},
            "body": "",
        },
        reviews=[_meta_review(sha=sha, risk_score=10, requires_human_review=False)],
        check_runs=[_success_check_run(6172048)],
    )

    res = fast_track_merge(
        agent_client=client,
        pr_number=701,
        human_login="alice",
        reviewer_app_id=6172048,
        sleep_fn=lambda _: None,
    )
    assert res["action"] == "merged"


def test_fast_track_merge_arms_auto_merge_and_recovers_from_toctou() -> None:
    sha = "sha_pending_ci"
    client = FakeAgentMergeClient(
        pr_data={
            "number": 71,
            "node_id": "PR_kw71",
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": True,
            "base": {"ref": "main"},
            "head": {"sha": sha},
            "body": "Closes #60",
        },
        reviews=[_meta_review(sha=sha, risk_score=15, requires_human_review=False)],
        check_runs=[_success_check_run(6172048)],
        merge_outcomes=[RuntimeError("405 Required status check pending.")],
    )

    res = fast_track_merge(
        agent_client=client,
        pr_number=71,
        human_login="alice",
        reviewer_app_id=6172048,
        sleep_fn=lambda _: None,
    )

    assert res["action"] == "auto_merge_enabled"
    assert res["auto_merge_enabled"] is True

    c_toctou = FakeAgentMergeClient(
        pr_data={
            "number": 72,
            "node_id": "PR_kw72",
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": True,
            "base": {"ref": "main"},
            "head": {"sha": sha},
            "body": "Fixes #61",
        },
        reviews=[_meta_review(sha=sha, risk_score=18, requires_human_review=False)],
        check_runs=[_success_check_run(6172048)],
        merge_outcomes=[
            RuntimeError("405 Check pending"),
            {"merged": True, "sha": "merged_after_clean_status"},
        ],
        auto_merge_errors=["Pull request is in clean status"],
    )
    res_t = fast_track_merge(
        agent_client=c_toctou,
        pr_number=72,
        human_login="alice",
        reviewer_app_id=6172048,
        sleep_fn=lambda _: None,
    )
    assert res_t["action"] == "merged"
    assert res_t["merge_sha"] == "merged_after_clean_status"


def test_fast_track_merge_parks_awaiting_human_and_disarms_stale_auto_merge() -> None:
    sha = "sha_med_risk"
    client = FakeAgentMergeClient(
        pr_data={
            "number": 73,
            "node_id": "PR_kw73",
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": True,
            "auto_merge": {"enabled_by": {"login": SAMPLE_AGENT_BOT}},
            "base": {"ref": "main"},
            "head": {"sha": sha},
            "body": "Closes #62",
        },
        reviews=[_meta_review(sha=sha, risk_score=65, requires_human_review=True, round_num=2)],
        raw_threads=[
            {
                "id": "THREAD_R1_FIXED",
                "isResolved": False,
                "path": "web/src/App.tsx",
                "line": 44,
                "comments": {
                    "nodes": [
                        {
                            "author": {"__typename": "Bot", "login": "sample-reviewer"},
                            "body": "**[TS-STRICT-01]** fixed in round 2",
                        }
                    ]
                },
            }
        ],
        check_runs=[{"id": 5002, "name": CHECK_RUN_NAME, "status": "completed", "conclusion": "action_required", "app": {"id": 6172048, "slug": "sample-reviewer"}}],
    )

    res = fast_track_merge(
        agent_client=client,
        pr_number=73,
        human_login="alice",
        reviewer_app_id=6172048,
        sleep_fn=lambda _: None,
    )

    assert res["action"] == "awaiting_human_review"
    assert res["merged"] is False
    assert res["resolved_threads"] == ["THREAD_R1_FIXED"]
    assert client.auto_merge_disabled_ids == ["PR_kw73"]


def test_fast_track_merge_guardrails_human_threads_comments_and_bot_resolved_threads() -> None:
    sha = "sha_guard"

    def _pr() -> dict[str, Any]:
        return {
            "number": 75,
            "node_id": "PR_kw75",
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": True,
            "base": {"ref": "main"},
            "head": {"sha": sha},
            "body": "",
        }

    c_human_thread = FakeAgentMergeClient(
        pr_data=_pr(),
        reviews=[_meta_review(sha=sha)],
        raw_threads=[
            {
                "id": "THREAD_H1",
                "isResolved": False,
                "path": "api/handler.go",
                "line": 9,
                "comments": {"nodes": [{"author": {"__typename": "User", "login": "alice"}, "body": "Why nil here?"}]},
            }
        ],
        check_runs=[_success_check_run(6172048)],
    )
    r1 = fast_track_merge(agent_client=c_human_thread, pr_number=75, human_login="alice", reviewer_app_id=6172048, sleep_fn=lambda _: None)
    assert r1["action"] == "skipped"
    assert "Unresolved human review thread" in r1["reason"]

    bot_resolved_threads = [
        {
            "id": "THREAD_H_BOT_RESOLVED",
            "isResolved": True,
            "resolvedBy": {"__typename": "User", "login": SAMPLE_AGENT_BOT},
            "path": "api/handler.go",
            "line": 22,
            "comments": {
                "nodes": [
                    {"createdAt": "2026-12-11T19:10:00Z", "author": {"__typename": "User", "login": "alice"}, "body": "Check nil error here"},
                    {"createdAt": "2026-12-11T19:12:00Z", "author": {"__typename": "Bot", "login": "sample-agent"}, "body": "[agent-reply] Fixed"},
                ]
            },
        }
    ]
    c_waiting = FakeAgentMergeClient(
        pr_data=_pr(),
        reviews=[_meta_review(sha=sha, risk_score=20, requires_human_review=False)],
        raw_threads=bot_resolved_threads,
        check_runs=[_success_check_run(6172048)],
    )
    r_wait = fast_track_merge(agent_client=c_waiting, pr_number=75, human_login="alice", reviewer_app_id=6172048, sleep_fn=lambda _: None)
    assert r_wait["action"] == "skipped"
    assert "Bot-resolved human review thread" in r_wait["reason"]

    c_approved = FakeAgentMergeClient(
        pr_data=_pr(),
        reviews=[
            _meta_review(sha=sha, risk_score=20, requires_human_review=False),
            {"id": 300, "user": {"login": "alice", "type": "User"}, "state": "APPROVED", "commit_id": sha, "submitted_at": "2026-12-11T19:20:00Z", "body": "Verified"},
        ],
        raw_threads=bot_resolved_threads,
        check_runs=[_success_check_run(6172048)],
    )
    r_ok = fast_track_merge(agent_client=c_approved, pr_number=75, human_login="alice", reviewer_app_id=6172048, sleep_fn=lambda _: None)
    assert r_ok["action"] == "merged"


def test_cleanup_merged_pr_issues_handles_multiple_labels_and_404() -> None:
    merged_client = FakeAgentMergeClient(
        pr_data={"number": 81, "merged": True, "body": "Closes #10\nFixes #11"},
        not_found_label_issues={11},
    )
    res_merged = cleanup_merged_pr_issues(
        agent_client=merged_client,
        pr_data=merged_client.pr_data,
        labels_to_remove=[LABEL_AGENT_IN_REVIEW],
    )
    assert res_merged == {
        "cleaned": True,
        "dry_run": False,
        "linked_issues": [10, 11],
        "removed_from": [10],
    }


def test_cleanup_merged_pr_cli_strips_both_default_labels(monkeypatch: Any, tmp_path: Any) -> None:
    from reviewer import cli as reviewer_cli

    client = FakeAgentMergeClient(
        pr_data={"number": 82, "merged": True, "body": "Closes #15"},
    )
    monkeypatch.setattr(GitHubAppClient, "agent_from_env", classmethod(lambda cls, repo: client))

    expected_paths = [
        f"/repos/{SAMPLE_REPO}/issues/15/labels/agent%3Ain-review",
        f"/repos/{SAMPLE_REPO}/issues/15/labels/agent%3Ain-progress",
    ]
    rc = reviewer_cli.main(["cleanup-merged-pr", "--repo", SAMPLE_REPO, "--pr", "82"])
    assert rc == 0
    assert client.deleted_paths == expected_paths

    # Also verify when a config file exists without specifying cleanup_issue_labels
    cfg_path = tmp_path / "review-agent.yml"
    cfg_path.write_text("merge:\n  enabled: true\n", encoding="utf-8")
    client.deleted_paths.clear()

    rc_cfg = reviewer_cli.main(
        ["cleanup-merged-pr", "--repo", SAMPLE_REPO, "--pr", "82", "--config", str(cfg_path)]
    )
    assert rc_cfg == 0
    assert client.deleted_paths == expected_paths


def test_publish_review_decision_replies_in_thread_and_records_reopen_ids() -> None:
    sha = "sha_round2"
    verdict = PRReviewVerdict(
        verdict="REQUEST_CHANGES",
        summary_bluf="One fix verified; one author-resolved thread still broken.",
        criteria_checked=["GO-ERR-01"],
        test_assessment=TestAssessment(adequate=False, summary="Missing test.", missing_cases=[]),
        risk_assessment=RiskAssessment(
            score=40, level="low", requires_human_review=False, rationale="Low", factors=[]
        ),
        findings=[],
    )
    reopen_finding = ReviewFinding(
        criterion_id="GO-ERR-01",
        severity="blocking",
        category="correctness",
        path="api/handler.go",
        line=44,
        title="Nil error still ignored",
        body="Error is still discarded on retry.",
        thread_id="PRRT_AUTHOR_RES",
    )
    new_finding = ReviewFinding(
        criterion_id="CORE-CORRECT-01",
        severity="blocking",
        category="correctness",
        path="api/other.go",
        line=99,
        title="Fresh bug",
        body="New off-by-one bug.",
    )
    decision = ReconciledDecision(
        verdict="REQUEST_CHANGES",
        blocking_count=2,
        non_blocking_count=0,
        final_risk_score=40,
        final_risk_level="low",
        requires_human_review=False,
        risk_reasons=[],
        inline_findings=[reopen_finding, new_finding],
        summary_findings=[],
        non_blocking_findings=[],
    )
    prior_threads = [
        PriorThreadInfo(
            thread_id="PRRT_AUTHOR_RES",
            path="api/handler.go",
            line=44,
            is_resolved=True,
            started_by_reviewer=True,
            human_participated=False,
            first_body="**[GO-ERR-01]** check error",
            criterion_id="GO-ERR-01",
            resolved_by_login=SAMPLE_AGENT_BOT,
            resolved_by_bot=True,
            latest_reply_body="[agent-reply] Fixed",
            first_comment_database_id=5551,
        ),
        PriorThreadInfo(
            thread_id="PRRT_OPEN_FIXED",
            path="api/clean.go",
            line=10,
            is_resolved=False,
            started_by_reviewer=True,
            human_participated=False,
            first_body="**[GO-CTX-01]** pass ctx",
            criterion_id="GO-CTX-01",
            first_comment_database_id=5552,
        ),
    ]

    client_rest = FakeGitHubClient(
        pr_data={"number": 95, "user": {"login": SAMPLE_AGENT_BOT}, "head": {"sha": sha}, "labels": []},
        unresolve_should_fail=True,
    )
    res1 = publish_review_decision(
        client=client_rest,
        pr_data=client_rest.pr_data,
        reviews=[],
        open_bot_threads=prior_threads,
        verdict=verdict,
        decision=decision,
        human_login="alice",
        round_num=2,
    )
    assert res1["reopened_threads"] == ["PRRT_AUTHOR_RES"]
    assert res1["resolved_threads"] == ["PRRT_OPEN_FIXED"]
    assert client_rest.rest_reply_calls[0][0].endswith("/pulls/95/comments/5551/replies")


def test_find_latest_reviewer_meta_and_fast_track_fail_closed_on_untrusted_apps() -> None:
    sha = "sha_meta_spoof"
    forged_agent = _meta_review(
        sha=sha,
        blocking_count=0,
        risk_score=5,
        requires_human_review=False,
        round_num=2,
        login=SAMPLE_AGENT_BOT,
        user_type="Bot",
    )
    forged_squatter = _meta_review(
        sha=sha,
        blocking_count=0,
        risk_score=8,
        requires_human_review=False,
        round_num=5,
        login="sample-reviewer",
        user_type="User",
    )

    assert find_latest_reviewer_meta([forged_agent, forged_squatter], "") == (None, 0)
    assert find_latest_reviewer_meta(
        [forged_agent, forged_squatter],
        "",
        trusted_reviewer_logins=TRUSTED_REVIEWERS,
    ) == (None, 0)

    genuine = _meta_review(
        sha=sha,
        blocking_count=2,
        risk_score=82,
        requires_human_review=True,
        round_num=1,
        login=SAMPLE_REVIEWER_BOT,
        user_type="Bot",
    )
    latest, max_round = find_latest_reviewer_meta(
        [genuine, forged_agent, forged_squatter],
        "",
        trusted_reviewer_logins=TRUSTED_REVIEWERS,
    )
    assert latest is not None
    assert latest.blocking_count == 2
    assert max_round == 1

    base_pr = {
        "number": 105,
        "node_id": "PR_kw105",
        "state": "open",
        "draft": False,
        "merged": False,
        "mergeable": True,
        "base": {"ref": "main"},
        "head": {"sha": sha},
        "body": "",
    }
    c_third_party_app = FakeAgentMergeClient(
        pr_data=base_pr,
        reviews=[_meta_review(sha=sha, blocking_count=0, risk_score=10, login="third-party-ci[bot]")],
        check_runs=[
            {
                "id": 6020,
                "name": CHECK_RUN_NAME,
                "status": "completed",
                "conclusion": "success",
                "app": {"id": 777777, "slug": "third-party-ci"},
            }
        ],
    )
    res_tp = fast_track_merge(
        agent_client=c_third_party_app,
        pr_number=105,
        human_login="alice",
        reviewer_app_id=None,
        sleep_fn=lambda _: None,
    )
    assert res_tp["action"] == "skipped"
    assert "not a trusted reviewer app" in res_tp["reason"]
