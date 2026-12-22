"""Unit tests for the linear-time, fence-aware Issue Spec Gate validator."""

from __future__ import annotations

import time
from pathlib import Path

import jsonschema
import pytest
from pydantic import ValidationError

from reviewer.config import (
    DEFAULT_CONFIG_SCHEMA_PATH,
    IssueSpecGateConfig,
    load_review_config,
)
from reviewer.issue_spec_gate import (
    MARKER,
    evaluate_issue_spec,
    format_failure_comment,
    format_pass_comment,
)

VALID_FULL_SPEC = """
## Summary
Add a deterministic validator.

## Invariants & Proof Obligations

### Must-Hold Invariants
- Any open issue labeled `agent:ready` MUST include substantive obligations.

### Boundary Cases
- Empty or null bodies fail closed without raising exceptions.

### Trusted Assumptions (TCB)
- GitHub Actions enforces repository label permissions for `agent:ready`.

### Falsifiable Red→Green Witnesses
- `test_missing_heading_fails` fails before the validator is wired in.
"""

VALID_INLINE_BULLET_SPEC = """
## 2. Invariants and Proof Obligations
- **Invariants:** State transitions are idempotent across repeated webhook runs.
- **Edge Cases:** Closed issues and pull requests are skipped with zero writes.
- **TCB:** Workflow token only grants read contents and write issues permissions.
- **Red->Green Witnesses:** Mocked HTTP test proves comment PATCH replaces POST.
"""


def _issue(
    body: str | None,
    *,
    state: str = "open",
    labels: list[str | dict[str, str]] | None = None,
    pull_request: bool = False,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "number": 42,
        "state": state,
        "body": body,
        "labels": [{"name": lbl} if isinstance(lbl, str) else lbl for lbl in (labels if labels is not None else ["agent:ready"])],
    }
    if pull_request:
        payload["pull_request"] = {"url": "https://api.github.com/repos/octocat/example-repo/pulls/42"}
    return payload


@pytest.mark.parametrize(
    ("name", "issue_payload", "config_overrides", "expected_action", "expected_missing", "expected_hollow"),
    [
        ("valid_full_spec_h3", _issue(VALID_FULL_SPEC), {}, "pass", (), ()),
        (
            "valid_h4_subsections",
            _issue(VALID_FULL_SPEC.replace("### ", "#### ")),
            {},
            "pass",
            (),
            (),
        ),
        (
            "valid_inline_bullets_and_aliases",
            _issue(VALID_INLINE_BULLET_SPEC),
            {},
            "pass",
            (),
            (),
        ),
        (
            "valid_h3_required_heading_with_h4_subsections",
            _issue(
                VALID_FULL_SPEC.replace("### ", "#### ")
                .replace("## Invariants & Proof Obligations", "### 🛡️ Invariants & Proof Obligations:")
            ),
            {},
            "pass",
            (),
            (),
        ),
        (
            "valid_numbered_bold_lines_inside_subsection_do_not_truncate",
            _issue(
                """
## Invariants & Proof Obligations
### Must-Hold Invariants
1. **No Unchecked Dispatch:** Open issues must satisfy every rule.
### Boundary Cases
- **Null Body:** Returns failure without raising exceptions.
### Trusted Assumptions (TCB)
- **GitHub Permissions:** Only maintainers can apply the ready label.
### Falsifiable Red→Green Witnesses
- **Unit Test:** Verifies malformed markdown inputs fail closed cleanly.
"""
            ),
            {},
            "pass",
            (),
            (),
        ),
        (
            "missing_main_heading",
            _issue("## Summary\nJust a description without obligations.\n"),
            {},
            "fail",
            ("Invariants & Proof Obligations",),
            (),
        ),
        (
            "missing_single_subsection",
            _issue(
                """
## Invariants & Proof Obligations
### Must-Hold Invariants
- Open issues must always declare clear invariants here.
### Boundary Cases
- Empty body input returns failure without crashing.
### Trusted Assumptions (TCB)
- Repository collaborators control label application rights.
"""
            ),
            {},
            "fail",
            ("Falsifiable Red→Green Witnesses",),
            (),
        ),
        (
            "hollow_tbd_todo_na_none_and_html_comment",
            _issue(
                """
## Invariants & Proof Obligations
### Must-Hold Invariants
- TBD
### Boundary Cases
<!-- TODO: describe edge cases later -->
### Trusted Assumptions (TCB)
N/A
### Falsifiable Red→Green Witnesses
none.
"""
            ),
            {},
            "fail",
            (),
            (
                "Must-Hold Invariants",
                "Boundary Cases",
                "Trusted Assumptions (TCB)",
                "Falsifiable Red→Green Witnesses",
            ),
        ),
        (
            "hollow_multiline_html_comment_and_ellipsis",
            _issue(
                """
## Invariants & Proof Obligations
### Must-Hold Invariants
<!--
This looks long enough if HTML comments were not stripped properly.
-->
...
### Boundary Cases
- ---
### Trusted Assumptions (TCB)
- GitHub Actions runs on trusted default branch configuration.
### Falsifiable Red→Green Witnesses
- `test_issue_spec_gate.py` covers multiline comment stripping.
"""
            ),
            {},
            "fail",
            (),
            ("Must-Hold Invariants", "Boundary Cases"),
        ),
        (
            "heading_inside_backtick_fence_must_fail",
            _issue(f"```markdown\n{VALID_FULL_SPEC}\n```\n"),
            {},
            "fail",
            ("Invariants & Proof Obligations",),
            (),
        ),
        (
            "heading_inside_tilde_fence_must_fail",
            _issue(f"~~~markdown\n{VALID_FULL_SPEC}\n~~~\n"),
            {},
            "fail",
            ("Invariants & Proof Obligations",),
            (),
        ),
        (
            "none_body_fails",
            _issue(None),
            {},
            "fail",
            ("Invariants & Proof Obligations",),
            (),
        ),
        (
            "empty_body_fails",
            _issue(""),
            {},
            "fail",
            ("Invariants & Proof Obligations",),
            (),
        ),
        (
            "exempt_label_wins_over_ready_label",
            _issue("", labels=["agent:ready", "Documentation"]),
            {},
            "skip",
            (),
            (),
        ),
        (
            "trivial_exempt_label_skips",
            _issue("", labels=["trivial", "agent:ready"]),
            {},
            "skip",
            (),
            (),
        ),
        (
            "closed_issue_skips",
            _issue("", state="closed"),
            {},
            "skip",
            (),
            (),
        ),
        (
            "pull_request_payload_skips",
            _issue("", pull_request=True),
            {},
            "skip",
            (),
            (),
        ),
        (
            "missing_ready_label_skips",
            _issue("", labels=["enhancement"]),
            {},
            "skip",
            (),
            (),
        ),
        (
            "disabled_config_skips",
            _issue(""),
            {"enabled": False},
            "skip",
            (),
            (),
        ),
    ],
)
def test_evaluate_issue_spec_matrix(
    name: str,
    issue_payload: dict[str, object],
    config_overrides: dict[str, object],
    expected_action: str,
    expected_missing: tuple[str, ...],
    expected_hollow: tuple[str, ...],
) -> None:
    cfg = IssueSpecGateConfig(**config_overrides)
    res = evaluate_issue_spec(issue_payload, cfg)
    assert res.action == expected_action, f"{name}: {res}"
    assert res.missing_sections == expected_missing, f"{name}: {res}"
    assert res.hollow_sections == expected_hollow, f"{name}: {res}"


def test_commented_out_subsection_heading_does_not_pass() -> None:
    body = """
## Invariants & Proof Obligations
### Must-Hold Invariants
- Open issues must declare real invariants that fail closed.
### Boundary Cases
- Empty body fails deterministically without raising exceptions.
### Trusted Assumptions (TCB)
- GitHub enforces repository write permissions for ready labels.
<!--
### Falsifiable Red→Green Witnesses
- This heading is hidden inside a multiline HTML comment.
-->
"""
    res = evaluate_issue_spec(_issue(body), IssueSpecGateConfig())
    assert res.action == "fail"
    assert res.missing_sections == ("Falsifiable Red→Green Witnesses",)


def test_prose_bold_without_colon_does_not_spoof_subsection() -> None:
    body = """
## 1.2 Invariants & Proof Obligations
### Must-Hold Invariants
- **TCB** assumptions are intentionally left out of the subsection header here.
### Boundary Cases
- Empty body fails deterministically without raising exceptions.
### Falsifiable Red→Green Witnesses
- `test_issue_spec_gate.py` verifies inline bold header delimiter rules.
"""
    res = evaluate_issue_spec(_issue(body), IssueSpecGateConfig())
    assert res.action == "fail"
    assert res.missing_sections == ("Trusted Assumptions (TCB)",)


def test_100kb_adversarial_input_linear_time() -> None:
    adversarial = (
        "## Invariants & Proof Obligations\n"
        + ("<!-- " + "a" * 500 + "\n") * 20
        + "### Must-Hold Invariants\n"
        + ("- **x**" * 4000)
        + "\n"
        + ("~~~md\n## Invariants & Proof Obligations\n~~~\n" * 1000)
        + (" " * 50000)
        + "-->\n"
    )
    assert len(adversarial) > 100_000
    start = time.perf_counter()
    res = evaluate_issue_spec(_issue(adversarial), IssueSpecGateConfig())
    elapsed_ms = (time.perf_counter() - start) * 1000
    assert res.action == "fail"
    assert elapsed_ms < 50.0, f"Parser took {elapsed_ms:.2f} ms on 100 KB input"


def test_comment_formatters_include_marker_and_template() -> None:
    cfg = IssueSpecGateConfig()
    fail_res = evaluate_issue_spec(_issue(""), cfg)
    fail_body = format_failure_comment(fail_res, cfg)
    assert fail_body.startswith(MARKER)
    assert "Invariants & Proof Obligations" in fail_body
    assert "Must-Hold Invariants" in fail_body
    assert "agent:ready" in fail_body

    pass_body = format_pass_comment(cfg)
    assert pass_body.startswith(MARKER)
    assert "Issue spec gate passed" in pass_body


def test_config_backward_compatibility_and_custom_issue_spec_gate(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    for rel in ("examples/review-agent.yml", ".github/review-agent.yml"):
        cfg = load_review_config(repo_root / rel, schema_path=DEFAULT_CONFIG_SCHEMA_PATH, require_exists=True)
        assert cfg.issue_spec_gate.enabled is True
        assert cfg.issue_spec_gate.ready_label == "agent:ready"

    custom = tmp_path / "custom.yml"
    custom.write_text(
        """
issue_spec_gate:
  enabled: true
  ready_label: "triage:ready"
  exempt_labels: ["docs"]
  required_heading: "Design Invariants"
  required_subsections:
    - name: "Safety Rules"
      aliases: ["Safety Rules", "Safety"]
  min_content_chars_per_section: 8
  remove_ready_label_on_fail: false
""",
        encoding="utf-8",
    )
    cfg = load_review_config(custom, schema_path=DEFAULT_CONFIG_SCHEMA_PATH, require_exists=True)
    assert cfg.issue_spec_gate.ready_label == "triage:ready"
    assert cfg.issue_spec_gate.min_content_chars_per_section == 8
    assert cfg.issue_spec_gate.remove_ready_label_on_fail is False

    bad = tmp_path / "bad.yml"
    bad.write_text("issue_spec_gate:\n  unknown_key: true\n", encoding="utf-8")
    with pytest.raises((jsonschema.ValidationError, ValidationError)):
        load_review_config(bad, schema_path=DEFAULT_CONFIG_SCHEMA_PATH, require_exists=True)
