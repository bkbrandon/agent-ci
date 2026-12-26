Review Pull Request #{{pr_number}}: "{{title}}"
Author: `{{author}}` | Target: `{{base_ref}}`

## PR Description
{{body}}

## Linked Issue(s) & Acceptance Criteria
{{issues_section}}
{{repo_context_section}}
## Revision Context
- Head SHA: `{{head_sha}}` | Review Round: `{{round_num}}`

## Changed Files ({{changed_files_count}})
{{changed_files_list}}

## Deterministic Pre-Analysis & Risk Floor
- Non-test files changed: `{{non_test_files_changed}}` | Test files changed: `{{test_files_changed}}`
- Non-test LOC changed: `{{non_test_loc_changed}}` | Test LOC changed: `{{test_loc_changed}}`
- Touches CODEOWNERS protected path: `{{touches_codeowners}}`
- Minimum deterministic risk floor: `{{floor_score}}/100` (Escalation Threshold: `{{risk_threshold}}/100`)
- Deterministic signals: {{deterministic_signals_json}}
{{scanner_evidence_section}}
## Prior Threads Open or Resolved by Author Agent (Verify Fix; Set thread_id to Re-Open If Unfixed)
{{prior_open_txt}}

## Prior Threads Dismissed or Resolved by Human (Do Not Re-Raise Unless New Regression)
{{dismissed_txt}}
{{incremental_section}}{{diff_section}}
## Applicable Structured Criteria ({{matched_criteria_count}})
Evaluate every criterion below (when only IDs are listed, look up each card's full definition in the `repository_review_criteria` system instruction section):
```json
{{criteria_json}}
```

Instructions:
1. {{step_1_instruction}}
2. If Stage 1 Scanner Evidence is present: do NOT duplicate findings already flagged as `blocking` by Stage 1 tools as redundant inline threads; instead inspect `advisory` hits inside the PR diff to verify reachability/exploitability, promoting genuine defects to `blocking` with concrete fixes and dismissing clear false positives.
3. Inspect untouched callers, shared interfaces/types, and sibling test files with `search_repo_code` and `view_file`.
4. Evaluate every applicable criterion listed above. Populate `criteria_checked` with the criterion IDs you evaluated.
5. Never classify findings as optional, non-blocking, or informational: every finding you emit in `findings` (whether tagged `blocking`, `suggestion`, or `nit`) is treated as an actionable comment that requests changes (`REQUEST_CHANGES`) until addressed and is posted as its own separate comment (inline PR review thread when inside a diff hunk, or standalone PR comment when outside diff hunks). Emit every actionable finding individually in `findings` (never bundle findings into `summary_bluf`), and set `verdict = "APPROVE"` only when `findings` is empty.
6. When verifying `Prior Threads Open or Resolved by Author Agent`: if a thread's issue was genuinely fixed, omit it from `findings` (leave it resolved). If the fix is incomplete, buggy, or missed part of the requirement, emit a `ReviewFinding` with `thread_id` set to that exact `thread_id` so your follow-up comment replies inside and re-opens that existing thread instead of creating a duplicate thread.
7. Score `risk_assessment.score` (`0..100`) honestly based on blast radius, data integrity, security, concurrency, and test confidence; set `requires_human_review=true` if score >= {{risk_threshold}} or broader human review is warranted.
8. Return your final `PRReviewVerdict` via `finish`, keeping `summary_bluf` strictly a concise high-level summary without embedded finding lists.
