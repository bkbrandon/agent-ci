---
name: planner-engineer-workflow
description: Orchestrate a context-light Planner conversation using GitHub Issues as the shared canonical Task Store with invariant-first specs and falsifiable Red→Green witnesses, a dedicated Engineer GitHub App [bot] (bundled scripts/bot-gh and scripts/upload-pr-screenshot) for isolated-worktree persistent typed Engineer subagents (via agent-roster), optional rendered UX PR screenshots, and unattended /automation PR-review sweeps across repositories.
---
# Planner ↔ GitHub Issues ↔ Engineer `[bot]` & `/automation` Multi-Repo Workflow

Use this workflow whenever acting as the **Planner / Coordinator** conversation or an unattended **`/automation` PR-review agent** across repositories onboarded to `agent-ci`. GitHub Issues are the **single shared source of truth** across this Planner, persistent typed engineer subagents (defined from `agent-roster`) in local git worktrees, and unattended `/automation` PR-review runs.

## 0. Multi-Repo Discovery (First Step in Every Run)

Resolve target repository settings dynamically instead of hardcoding repo slugs or paths:
1. **Repository (`<OWNER>/<REPO>`) & Root (`<REPO_ROOT>`):** Resolve from explicit `-R <owner/repo>`, `AGENT_GH_REPO`, or `git -C <REPO_ROOT> remote get-url origin`.
2. **Repo Rules & Config:** Read `<REPO_ROOT>/AGENTS.md` and `<REPO_ROOT>/.github/review-agent.yml` (fallback to repository defaults if absent) to discover:
   - `human_reviewers` (for escalation mentions and human-comment filtering)
   - `criteria.packs` (e.g., `core`, `go`, `typescript-react`, `python`, `gcp-cloudrun`, `firebase`, `github-actions`, `ux-screenshots`) and `criteria.local_dir` overlays
   - `risk` thresholds, `shared_contract_paths`, `cross_stack_pairs`, and `required_checks`
   - `merge` settings (`enabled`, `merge_method`, `cleanup_issue_labels`)
   - Whether UI / `ux-screenshots` verification applies to modified paths

## 1. Dedicated GitHub App Identity (`bot-gh`) & Non-Impersonation Rule

All Engineer actions (commits, branch pushes, PR creation, PR review replies, UX screenshot uploads, Issue comments/labels, approved PR merges) MUST run as the Engineer GitHub App `[bot]` (using `AGENT_GH_APP_ID` and `AGENT_GH_APP_PRIVATE_KEY` from the VM environment) via the bundled scripts:

- **In any fresh VM or `/automation` run**, materialize and activate `bot-gh` and `upload-pr-screenshot` once at startup:
  1. Fetch bundled `scripts/bot-gh` and `scripts/upload-pr-screenshot` via `get_skill_resources(name="planner-engineer-workflow", filenames=["scripts/bot-gh", "scripts/upload-pr-screenshot"])`, write both to `/home/antigravity/.gemini/antigravity/bin/` (`chmod +x`), and run inside each target repo:
     ```bash
     /home/antigravity/.gemini/antigravity/bin/bot-gh setup-git <REPO_ROOT>
     ```
  2. Always invoke `bot-gh` instead of `/opt/antigravity/bin/gh` for engineer/agent actions, pass `-R <OWNER>/<REPO>` when operating outside a git clone, and never print `$AGENT_GH_APP_PRIVATE_KEY` or raw installation tokens. `bot-gh` caches installation tokens per `(uid, app_id, owner/repo)` so cross-repo runs never collide.
- **Non-Impersonation Hard Rule:** NEVER run `/opt/antigravity/bin/gh pr review --approve` (or any CLI/API command approving a PR under the human owner's personal OAuth token) and NEVER run `gh pr merge --admin` under any circumstances—even on bootstrap, infra, or workflow PRs. If a PR touches `.github/workflows/*.yml`, `/opt/antigravity/bin/gh` may push the feature branch only, while PR creation (`bot-gh pr create`) and all agent actions remain the Engineer `[bot]` and human sign-off waits for a configured human reviewer on GitHub.

## 2. Conditional Rendered Screenshots (Desktop + Mobile) on UX / Frontend PRs

Whenever a repository enables the `ux-screenshots` criteria pack in `.github/review-agent.yml` **or** a PR introduces/modifies user-facing UI/frontend components, styles, layouts, drawers, modals, or routes, the PR description **MUST include rendered screenshots for BOTH Desktop and Mobile viewports**:

1. **Render & Capture Both Viewports Locally in Headless Chromium:**
   - Start the repo's local dev/preview server inside the worktree using synthetic, strictly zero-PII fixture data (offline preview / mock mode where supported) so every new or modified UI state renders realistically.
   - For **every** added or modified UI state, capture **both**:
     - **Desktop (`1440×900`, 2× DPR)**: `<step>-desktop.png`
     - **Mobile (`390×844`, 2× DPR, mobile viewport/touch)**: `<step>-mobile.png`
   - Save PNGs under `/tmp/pr_shots/issue-<N>/` and **visually inspect every desktop and mobile PNG with `view_file`** to confirm clean layout, zero horizontal overflow, unclipped headers/buttons/drawers, and zero real PII.
   - Shut down the local preview server cleanly after capturing.
2. **Upload to the Orphan `pr-assets` Branch (Zero Binary Bloat on `main`):**
   - Run:
     ```bash
     upload-pr-screenshot --repo <OWNER>/<REPO> issue-<N> /tmp/pr_shots/issue-<N>/*.png
     ```
   - `upload-pr-screenshot` uploads PNGs via GitHub's Contents API to the rootless orphan `pr-assets` branch and outputs `https://github.com/<OWNER>/<REPO>/blob/pr-assets/issue-<N>/<file>.png?raw=true` Markdown embeds.
3. **Embed Side-by-Side in the PR Description (`## Rendered UI Screenshots`):**
   - Format `## Rendered UI Screenshots` in the PR body Markdown file (`--body-file`) using a side-by-side `| Desktop (1440×900) | Mobile (390×844) |` Markdown table. If follow-up review changes the UI, re-capture both viewports, re-upload, and update the PR body (`bot-gh pr edit <PR> --body-file ...`).

## 3. Architecture & Context Boundaries

- **Planner Conversation (Context-Light Coordinator):**
  - Aligns on priorities and scope with the user.
  - Records every approved task as a self-contained **GitHub Issue** (`bot-gh issue create -R <OWNER>/<REPO> --body-file ... --label "agent:ready"`).
  - Tracks **only** high-level status (`agent:ready`, `agent:in-progress`, `agent:in-review`, `CLOSED` / `MERGED`), repo, Issue `#`, PR `#`, role, worktree path, and persistent engineer `conversationId` in `task_board.md`.
  - Never edits code directly, never reads PR diffs or line-level review threads, and never runs build/test suites itself.
- **GitHub Issues (Canonical Shared Store Across All VMs):**
  - **Issue Body:** Full Task Packet (Target Repo, Objective, Context & Architectural Pointers, `## Invariants & Proof Obligations`, Acceptance Criteria, Out of Scope). Include **`## Invariants & Proof Obligations`** for non-trivial logic, security, parser, policy, or stateful tasks (omit for trivial docs/config/UI copy tweaks):
    - **Must-Hold Invariants:** Falsifiable properties translated into durable code/test checks (and optional `CODEOWNERS`-protected `specs/` for critical contracts).
    - **Boundary Cases:** Empty, malformed, hostile, race, or limit-edge inputs that must hold.
    - **Trusted Assumptions (TCB):** External components or checks assumed sound without re-proving.
  - **`### Engineer Context` Issue Comment:** Posted once by the engineer subagent when opening its PR (recording branch name, key design choices, test seams, edge-case invariants, Red→Green witness results, and TCB / residual verification gaps) so any stateless `/automation` VM has 100% of the implementation context.

## 4. Lifecycle Protocol

### Step A.0 — Risk-Bounded Issue Decomposition (Strong Default)
Before dispatching any multi-layer or >250 non-test LOC feature to an engineer subagent, split the work into an ordered **PR Slice Plan** inside the GitHub Issue body so most PRs score below `risk.threshold` (default `< 50`) and qualify for fast-track auto-merge:

| Slice Order | Typical Scope | Target Role (`agent-roster`) | Target Size (Non-Test) | Expected Risk Path |
|---|---|---|---|---|
| **Slice 1 (if needed)** | `.github/CODEOWNERS`, `risk.shared_contract_paths`, or `specs/` only | `infra-engineer` / stack role | `20–80` LOC | `high` (`>= 75`) — tiny, fast human approval |
| **Slice 2 (backend logic)** | Pure domain logic/helpers + deterministic unit tests | `go-engineer` / `python-engineer` | `<= 180` LOC (aim `<= 120`) | `low` (`< 50`) — auto-merge eligible |
| **Slice 3 (backend API)** | Thin HTTP/RPC handlers + integration/mock tests | `go-engineer` / `python-engineer` | `<= 150` LOC | `low` (`< 50`) — auto-merge eligible |
| **Slice 4 (frontend logic)** | Pure client/state helpers + unit tests | `ts-react-engineer` | `<= 180` LOC (aim `<= 120`) | `low` (`< 50`) — auto-merge eligible |
| **Slice 5 (frontend UI)** | UI components + Desktop/Mobile screenshots | `ts-react-engineer` | `<= 180` LOC | `low` (`< 50`) — auto-merge eligible |

- **Pre-Dispatch Spec Red-Team (Risk-Tiered):** Before labeling a high-risk, shared-contract, security, or stateful Issue `agent:ready`, challenge its `## Invariants & Proof Obligations` for missing failure modes, ambiguous boundaries, or unstated TCB assumptions (skip for trivial docs/config/UI tweaks).
- **Issue linking:** Intermediate PRs use **`Part of #<N>`** in the PR body (keeping Issue `#N` open); only the final PR uses **`Closes #<N>`**.
- **Sequencing:** Wait for Slice *k* to merge via `Fast-Track Merge`, fast-forward the default branch, and dispatch/rebase Slice *k+1* cleanly.
- **Strong Default, Not a Hard Stop:** Never split an unbuildable commit just to game LOC counts, and never stall if a change is genuinely indivisible—document the one-sentence rationale in the PR body.

### Step A — Create Task Issue & Dispatch Typed Engineer (via `agent-roster`)
1. Create or transition the Issue to `agent:in-progress`.
2. Select the matching stack role from the **`agent-roster`** skill (`go-engineer`, `ts-react-engineer`, `python-engineer`, `infra-engineer`, or `general-engineer`) based on `.github/review-agent.yml`'s `criteria.packs` and the slice's target stack:
   - Fetch its pre-compiled system prompt in one call:
     ```text
     get_skill_resources(name="agent-roster", filenames=["compiled/<role>.md"])
     ```
   - Register the role once per conversation via `define_subagent(name="<role>", description=..., system_prompt=<compiled prompt>, enable_write_tools=True)`.
3. Invoke the typed subagent (`Workspace: "inherit"`, `Model: "inherit"`) passing `Repository: <OWNER>/<REPO>`, `RepoRoot: <REPO_ROOT>`, `Issue: #<N>`, `Worktree: /home/antigravity/worktrees/<repo>-issue-<N>-<slug>`, `Branch: <type>/issue-<N>-<slug>`, and the specific Slice objective (`Slice k of M`).
4. On `IN_REVIEW` receipt: update `task_board.md` and create a `UserFacing: true` `.url.json` artifact for the PR if it enters `review:needs-human` / requires user sign-off.

### Step B — Idempotent PR Review Follow-Up & Auto-Merge (Shared by Live Subagents & `/automation`)
1. Determine target repository's `<OWNER>/<REPO>`, `human_reviewers` (from `.github/review-agent.yml`), and Engineer/Reviewer `[bot]` logins (`bot-gh -R <OWNER>/<REPO> whoami`). Inspect PR state (`isDraft`, `reviewDecision`, `mergeable`, `mergeStateStatus`, `headRefOid`, `labels`), reviews (including `<!-- code-review-agent:meta ... -->` trailers), issue/line comments, review threads (GraphQL `reviewThreads`), and CI / `code-review-agent` check runs on `headRefOid` via `bot-gh`.
2. **Actionable feedback or failing CI (takes precedence over merging):**
   - Act if there is at least one unanswered human review/comment (not authored by the Engineer `[bot]` or Reviewer `[bot]`), a failing CI check on `headRefOid`, **or** an unaddressed `REQUEST_CHANGES` review / unresolved thread on `headRefOid`.
   - **3-Round Bot Review Cap:** Check `round` inside the latest `<!-- code-review-agent:meta ... -->` trailer. If the reviewer bot requested changes and `round >= 3`, **do NOT push another automated fix**—post a concise `[agent-reply]` summary tagging the configured human reviewer(s) explaining the remaining dispute/failure and leave the PR parked for human intervention.
   - Otherwise, fetch full context from the linked Issue (`Closes #<N>` / `Part of #<N>`), rebase onto the remote default branch, dispatch or resume the matching `agent-roster` role to implement & verify changes (refreshing `## Rendered UI Screenshots` via `upload-pr-screenshot --repo <OWNER>/<REPO>` if UI changed), and push. For blocking bug or logic review-thread fixes, require a Red→Green failing-first regression/property witness before pushing and cite it in the reply.
   - **Author-Resolves / Reviewer-Reopens Thread Rule:** For **every** inline review thread (regardless of whether opened by the reviewer bot or a human reviewer) fixed by the pushed commit:
     1. Reply in-thread via REST prefixed with `[agent-reply]` citing the fix commit SHA (and Red→Green witness test for blocking bug/logic fixes):
        ```bash
        bot-gh api "repos/<OWNER>/<REPO>/pulls/<PR>/comments/<COMMENT_DATABASE_ID>/replies" \
          -f body="[agent-reply] Fixed in <SHA> — <concise explanation + witness test if applicable>"
        ```
     2. Immediately resolve that thread via GraphQL:
        ```bash
        bot-gh api graphql -f query='mutation($tid: ID!) { resolveReviewThread(input: {threadId: $tid}) { thread { id isResolved } } }' -f tid="<THREAD_NODE_ID>"
        ```
     3. Leave a thread **unresolved** only if unfixed or needing human clarification (and post a `[agent-reply]` explaining why).
   - For top-level PR summary/issue comments, post a `[agent-reply]` summary comment via `bot-gh pr comment`. Do **not** merge in the same pass until CI and `code-review-agent` pass on the new `headRefOid`.
3. **Human-Review Escalation Gate (`review:needs-human` / `action_required`):**
   - If a non-draft PR is labeled `review:needs-human` or has `code-review-agent` conclusion `action_required`, treat it as **parked awaiting human review**: do **not** push empty commits, do **not** self-approve via personal OAuth `gh`, and do **not** merge until an authorized human reviewer approves on GitHub and `code-review-agent` transitions to `success`.
4. **Auto-merge approved PRs (Fallback when reusable `Fast-Track Merge` hasn't already merged):**
   - Note that `agent-ci`'s zero-LLM `Fast-Track Merge` job automatically resolves bot-only review threads (or re-opens `reopen_thread_ids` flagged in `ReviewMeta`) and merges eligible PRs. If an approved PR remains open because CI finished later without auto-merge armed:
   - Verify non-draft PR has no unanswered human review/comments (an `APPROVED` review on `headRefOid` from a configured human reviewer clears prior human comments), all required CI checks passing (`success`) on `headRefOid`, `code-review-agent` `conclusion == "success"`, `reviewDecision == "APPROVED"` (or clean `code-review-agent` approval when ruleset `required_approving_review_count: 0`), and `mergeable == "MERGEABLE"`:
     1. Squash-merge (matching `merge.merge_method` in `.github/review-agent.yml`) and delete the feature branch:
        ```bash
        bot-gh pr merge <PR> -R <OWNER>/<REPO> --squash --delete-branch
        ```
     2. Remove `merge.cleanup_issue_labels` (default `agent:in-review`) from linked closed Issues (`Closes #<N>`):
        ```bash
        bot-gh issue edit <N> -R <OWNER>/<REPO> --remove-label "agent:in-review"
        ```
     3. Fast-forward the local default branch and merge sequentially when processing multiple PRs.
5. Skip open PRs that are parked (`review:needs-human` / `action_required`), hit the 3-round reviewer cap, or have no new feedback or failures.

### Step C — High-Level Status Sync & Merge Cleanup
1. Sync status via `bot-gh pr list -R <OWNER>/<REPO> --state all --limit 20 --json number,title,state,mergedAt,reviewDecision,headRefName`.
2. For any `MERGED` PR: mark `COMPLETED` on `task_board.md`, ensure `agent:in-review` is removed from its linked Issue, remove its worktree, fast-forward the default branch, clean up its `.url.json` bookmark, and retire its finished subagent via `manage_subagents(Action: "kill")`.

## 5. Canonical Role Dispatch (`agent-roster`)

Do **not** maintain separate hand-written engineer prompts per repository. Always resolve the role prompt from the shared `agent-roster` skill (`compiled/go-engineer.md`, `compiled/ts-react-engineer.md`, `compiled/python-engineer.md`, `compiled/infra-engineer.md`, `compiled/security-auditor.md`, or `compiled/general-engineer.md`) so every repository shares identical engineering standards and stays aligned with `agent-ci`'s `criteria-packs/*.yaml`.
