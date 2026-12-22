---
name: agent-roster
description: Shared, repo-agnostic catalog of typed engineer and specialist subagents (go-engineer, ts-react-engineer, python-engineer, infra-engineer, security-auditor, general-engineer) synchronized with agent-ci criteria packs. Use whenever spawning a subagent in any repository or Cloud Automation so every repo uses the exact same role definitions and quality invariants.
---
# Shared Agent Roster

Use this skill to spawn identical, stack-specialized subagents across every repository and Cloud Automation. Each role compiles `agents/base-engineer.md` + `agents/<role>.md` + the matching `agent-ci` `criteria-packs/*.yaml` into a single ready-to-use system prompt under `compiled/<role>.md`.

## Available Roles

| Role (`TypeName`) | Best For | Write Tools | Compiled Prompt Resource |
|---|---|---|---|
| `go-engineer` | Go services, CLIs, handlers, concurrency, `go test -race` | `true` | `compiled/go-engineer.md` |
| `ts-react-engineer` | TypeScript/React web UI, hooks, Firebase client, Desktop+Mobile screenshots | `true` | `compiled/ts-react-engineer.md` |
| `python-engineer` | Python services, CLIs, schema/reviewer tooling, deterministic `pytest` | `true` | `compiled/python-engineer.md` |
| `infra-engineer` | GitHub Actions (`zizmor`-clean), Cloud Run, GCP WIF IAM, `firestore.rules` | `true` | `compiled/infra-engineer.md` |
| `security-auditor` | Read-only pre-PR or targeted security, authz, workflow, and Zero-PII audits | `false` | `compiled/security-auditor.md` |
| `general-engineer` | Docs, shell scripts, or slices that do not match a specialized stack | `true` | `compiled/general-engineer.md` |

## Selecting the Right Role

1. Inspect `<REPO_ROOT>/.github/review-agent.yml` (`criteria.packs`) and the files touched by the current task/slice:
   - Go files (`*.go`, `go.mod`) or `go` pack -> `go-engineer`
   - TypeScript/React (`*.ts`, `*.tsx`, `src/components/**`) or `typescript-react`/`ux-screenshots` pack -> `ts-react-engineer`
   - Python files (`*.py`) or `python` pack -> `python-engineer`
   - `.github/workflows/**`, `Dockerfile`, `infra/**`, `firestore.rules`, or `github-actions`/`gcp-cloudrun` pack -> `infra-engineer`
   - Read-only security/privacy review -> `security-auditor`
   - Everything else -> `general-engineer`
2. Prefer **one stack per PR slice**: if an issue spans backend Go and frontend React, dispatch `go-engineer` for the backend slice first, then `ts-react-engineer` for the frontend slice.

## Spawning a Role in Remote Antigravity & Cloud Automations

1. Fetch the pre-compiled system prompt in a single call (no manual stitching):
   ```text
   get_skill_resources(name="agent-roster", filenames=["compiled/<role>.md"])
   ```
   *(If you need machine-readable role metadata or tool flags, fetch `roster.json`.)*
2. Register the role once per conversation with `define_subagent`:
   - `name`: `<role>` (e.g., `"go-engineer"`)
   - `description`: Role description from the table above or `roster.json`
   - `system_prompt`: Exact contents of `compiled/<role>.md`
   - `enable_write_tools`: `true` for engineer roles, `false` for `security-auditor`
3. Invoke via `invoke_subagent` (`Workspace: "inherit"`, `Model: "inherit"`) passing the repository-specific task packet:
   - `Repository: <OWNER>/<REPO>`
   - `RepoRoot: <REPO_ROOT>`
   - `Issue: #<N>` (if applicable)
   - `Worktree: /home/antigravity/worktrees/<repo>-issue-<N>-<slug>` (or working instructions)
   - `Branch: <type>/issue-<N>-<slug>`
   - Concrete Slice objective & acceptance criteria

## Updating This Roster

This skill and its companion auto-triggered stack skills (`go-standards`, `ts-react-standards`, `python-standards`, `infra-standards`) are generated from `bkbrandon/agent-ci` (`skills/agent-roster/` + `criteria-packs/`). Do not hand-edit the live uploaded copies; instead edit the source files in `bkbrandon/agent-ci`, run `python3 scripts/build-skills.py build --out /home/antigravity/.cache/agent-ci-skills`, and refresh each skill via `save_skill(..., overwrite=True)` / `update_skill(...)`.
