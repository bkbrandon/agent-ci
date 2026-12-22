"""CLI and idempotent GitHub API interaction tests for validate-issue-spec."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from reviewer import cli
from reviewer.config import IssueSpecGateConfig
from reviewer.issue_spec_gate import (
    MARKER,
    apply_issue_spec_decision,
    evaluate_issue_spec,
    format_pass_comment,
)

VALID_BODY = """
## Invariants & Proof Obligations
### Must-Hold Invariants
- Open issues must declare non-hollow proof obligations before dispatch.
### Boundary Cases
- Empty bodies and code-fenced headings must fail closed deterministically.
### Trusted Assumptions (TCB)
- GitHub enforces repository label permissions for `agent:ready`.
### Falsifiable Red→Green Witnesses
- `test_issue_spec_gate_cli.py` verifies idempotent label and comment updates.
"""


class FakeGitHubClient:
    """In-memory fake matching GitHubAppClient's REST surface for deterministic tests."""

    def __init__(self, *, label_delete_404: bool = False) -> None:
        self.comments: list[dict[str, Any]] = []
        self.next_id = 100
        self.calls: list[tuple[str, str, Any]] = []
        self.label_delete_404 = label_delete_404
        self.removed_labels: list[tuple[int, str]] = []

    def get(self, path: str) -> Any:
        self.calls.append(("GET", path, None))
        if "/comments?per_page=100&page=1" in path:
            return list(self.comments)
        return []

    def post(self, path: str, body: dict[str, Any]) -> Any:
        self.calls.append(("POST", path, body))
        cid = self.next_id
        self.next_id += 1
        comment = {"id": cid, "body": body["body"]}
        self.comments.append(comment)
        return comment

    def patch(self, path: str, body: dict[str, Any]) -> Any:
        self.calls.append(("PATCH", path, body))
        cid = int(path.rstrip("/").split("/")[-1])
        for c in self.comments:
            if c["id"] == cid:
                c["body"] = body["body"]
                return c
        raise RuntimeError(f"GitHub API PATCH {path} failed (404): not found")

    def delete(self, path: str) -> Any:
        self.calls.append(("DELETE", path, None))
        if self.label_delete_404:
            raise RuntimeError(f"GitHub API DELETE {path} failed (404): Label does not exist")
        return {}

    def remove_issue_label(self, issue_number: int, label: str) -> bool:
        import urllib.parse

        encoded = urllib.parse.quote(label, safe="")
        self.calls.append(("DELETE", f"/repos/octocat/example-repo/issues/{issue_number}/labels/{encoded}", None))
        if self.label_delete_404:
            return False
        self.removed_labels.append((issue_number, label))
        return True


def _write_event(tmp_path: Path, body: str | None, *, labels: list[str] | None = None) -> Path:
    event_path = tmp_path / "event.json"
    event_path.write_text(
        json.dumps(
            {
                "repository": {"full_name": "octocat/example-repo"},
                "issue": {
                    "number": 7,
                    "state": "open",
                    "body": body,
                    "labels": [{"name": lbl} for lbl in (labels if labels is not None else ["agent:ready"])],
                },
            }
        ),
        encoding="utf-8",
    )
    return event_path


def test_fail_removes_encoded_label_and_upserts_single_comment() -> None:
    cfg = IssueSpecGateConfig()
    client = FakeGitHubClient()
    fail_issue = {"number": 7, "state": "open", "body": "", "labels": [{"name": "agent:ready"}]}
    res = evaluate_issue_spec(fail_issue, cfg)

    first = apply_issue_spec_decision(
        client=client, repo="octocat/example-repo", issue_number=7, result=res, config=cfg
    )
    assert first["label_removed"] is True
    assert first["comment_action"] == "created"
    assert ("DELETE", "/repos/octocat/example-repo/issues/7/labels/agent%3Aready", None) in client.calls
    assert len(client.comments) == 1
    assert client.comments[0]["body"].startswith(MARKER)

    # Second failure PATCHes existing marker comment instead of POSTing a duplicate.
    client.calls.clear()
    second = apply_issue_spec_decision(
        client=client, repo="octocat/example-repo", issue_number=7, result=res, config=cfg
    )
    assert second["comment_action"] == "updated"
    assert len(client.comments) == 1
    assert [c[0] for c in client.calls if c[0] in ("POST", "PATCH")] == ["PATCH"]


def test_pass_updates_existing_failure_comment_without_removing_label() -> None:
    cfg = IssueSpecGateConfig()
    client = FakeGitHubClient()
    client.comments.append({"id": 55, "body": f"{MARKER}\n### ❌ Issue spec gate failed"})

    pass_issue = {"number": 7, "state": "open", "body": VALID_BODY, "labels": [{"name": "agent:ready"}]}
    res = evaluate_issue_spec(pass_issue, cfg)
    out = apply_issue_spec_decision(
        client=client, repo="octocat/example-repo", issue_number=7, result=res, config=cfg
    )
    assert out["label_removed"] is False
    assert out["comment_action"] == "updated"
    assert client.comments[0]["body"] == format_pass_comment(cfg)
    assert not any(c[0] == "DELETE" for c in client.calls)

    # Subsequent pass on already-passed comment makes zero write calls.
    client.calls.clear()
    out2 = apply_issue_spec_decision(
        client=client, repo="octocat/example-repo", issue_number=7, result=res, config=cfg
    )
    assert out2["comment_action"] == "none"
    assert not any(c[0] in ("POST", "PATCH", "DELETE") for c in client.calls)


def test_initial_pass_and_skip_make_zero_write_calls() -> None:
    cfg = IssueSpecGateConfig()
    client = FakeGitHubClient()
    pass_res = evaluate_issue_spec(
        {"number": 7, "state": "open", "body": VALID_BODY, "labels": [{"name": "agent:ready"}]}, cfg
    )
    out = apply_issue_spec_decision(
        client=client, repo="octocat/example-repo", issue_number=7, result=pass_res, config=cfg
    )
    assert out["comment_action"] == "none"
    assert not any(c[0] in ("POST", "PATCH", "DELETE") for c in client.calls)

    client.calls.clear()
    skip_res = evaluate_issue_spec(
        {"number": 7, "state": "open", "body": "", "labels": [{"name": "enhancement"}]}, cfg
    )
    out_skip = apply_issue_spec_decision(
        client=client, repo="octocat/example-repo", issue_number=7, result=skip_res, config=cfg
    )
    assert out_skip["mutated"] is False
    assert client.calls == []


def test_concurrent_404_on_label_delete_is_idempotent() -> None:
    cfg = IssueSpecGateConfig()
    client = FakeGitHubClient(label_delete_404=True)
    fail_res = evaluate_issue_spec(
        {"number": 7, "state": "open", "body": "", "labels": [{"name": "agent:ready"}]}, cfg
    )
    out = apply_issue_spec_decision(
        client=client, repo="octocat/example-repo", issue_number=7, result=fail_res, config=cfg
    )
    assert out["label_removed"] is False
    assert out["comment_action"] == "created"
    assert len(client.comments) == 1


def test_cli_missing_and_malformed_event_file_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert cli.main(["validate-issue-spec", "--dry-run"]) == 1
    assert "GITHUB_EVENT_PATH" in capsys.readouterr().err

    bad = tmp_path / "bad.json"
    bad.write_text("{not-json-secret-ghp_fake_test_token", encoding="utf-8")
    assert cli.main(["validate-issue-spec", "--event-file", str(bad), "--dry-run"]) == 1
    err = capsys.readouterr().err
    assert "ghp_fake_test_token" not in err
    assert "malformed" in err.lower()


def test_cli_falls_back_to_default_config_and_executes_mutations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeGitHubClient()
    captured: dict[str, Any] = {}

    def _fake_client_ctor(repo: str, *, token: str, api_base: str) -> FakeGitHubClient:
        captured["repo"] = repo
        captured["token"] = token
        captured["api_base"] = api_base
        return fake

    monkeypatch.setattr(cli, "GitHubAppClient", _fake_client_ctor)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_fake_test_token")
    event_path = _write_event(tmp_path, "")

    rc = cli.main(
        ["validate-issue-spec", "--event-file", str(event_path), "--repo-root", str(tmp_path)]
    )
    assert rc == 1
    assert captured == {
        "repo": "octocat/example-repo",
        "token": "ghp_fake_test_token",
        "api_base": "https://api.github.com",
    }
    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "fail"
    assert payload["api"]["comment_action"] == "created"
    assert "ghp_fake_test_token" not in json.dumps(payload)

    # --exit-zero-on-fail returns 0 after applying mutations.
    rc2 = cli.main(
        [
            "validate-issue-spec",
            "--event-file",
            str(event_path),
            "--repo-root",
            str(tmp_path),
            "--exit-zero-on-fail",
        ]
    )
    assert rc2 == 0
    payload2 = json.loads(capsys.readouterr().out)
    assert payload2["api"]["comment_action"] == "updated"

    # Valid issue passes cleanly with exit code 0.
    valid_event = _write_event(tmp_path, VALID_BODY)
    rc3 = cli.main(
        ["validate-issue-spec", "--event-file", str(valid_event), "--repo-root", str(tmp_path)]
    )
    assert rc3 == 0
    payload3 = json.loads(capsys.readouterr().out)
    assert payload3["action"] == "pass"
    assert payload3["api"]["comment_action"] == "updated"
