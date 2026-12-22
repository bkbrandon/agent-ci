"""CLI entrypoints for the Generalized PR Code Review Agent."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys

from reviewer.config import DEFAULT_CONFIG_SCHEMA_PATH, load_review_config
from reviewer.criteria_loader import (
    DEFAULT_CRITERION_SCHEMA_PATH,
    DEFAULT_PACKS_DIR,
    load_all_criteria,
    load_layered_criteria,
)
from reviewer.diff_mapper import parse_unified_diff, run_git_diff
from reviewer.evidence import load_evidence_dir
from reviewer.github_client import (
    GitHubAppClient,
    cleanup_merged_pr_issues,
    fast_track_merge,
    resolve_human_logins,
    sync_human_approval,
)
from reviewer.prompts import DEFAULT_PROMPTS_DIR, load_prompt_registry
from reviewer.risk import DEFAULT_RISK_THRESHOLD


def _parse_csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m reviewer.cli",
        description="Automated Staged PR Code Review Agent",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser(
        "validate-criteria",
        help="Validate criteria/*.yaml packs, local overlays, and prompt templates",
    )
    p_val.add_argument("--packs-dir", type=Path, default=DEFAULT_PACKS_DIR)
    p_val.add_argument("--packs", default="core", help="Comma-separated pack names")
    p_val.add_argument("--local-dir", type=Path, default=None)
    p_val.add_argument("--criteria-dir", type=Path, default=None)
    p_val.add_argument("--config", type=Path, default=None)
    p_val.add_argument("--schema", type=Path, default=DEFAULT_CRITERION_SCHEMA_PATH)
    p_val.add_argument("--prompts-dir", type=Path, default=DEFAULT_PROMPTS_DIR)

    p_cfg = sub.add_parser(
        "validate-config",
        help="Validate a .github/review-agent.yml configuration file against its JSON Schema",
    )
    p_cfg.add_argument("--config", required=True, type=Path)
    p_cfg.add_argument("--schema", type=Path, default=DEFAULT_CONFIG_SCHEMA_PATH)

    p_ev = sub.add_parser(
        "normalize-evidence",
        help="Parse and normalize a Stage 1 evidence directory into structured JSON",
    )
    p_ev.add_argument("--evidence-dir", required=True, type=Path)
    p_ev.add_argument("--repo-dir", type=Path, default=None)
    p_ev.add_argument("--base-ref", default="origin/main")
    p_ev.add_argument("--head-ref", default="HEAD")
    p_ev.add_argument("--config", type=Path, default=None)

    p_rev = sub.add_parser(
        "review-pr",
        help="Run Stage 2/3 Antigravity PR code review and publish verdict/Check Run",
    )
    p_rev.add_argument("--repo", required=True, help="owner/repo")
    p_rev.add_argument("--pr", required=True, type=int, help="Pull request number")
    p_rev.add_argument(
        "--pr-workspace",
        required=True,
        type=Path,
        help="Checkout directory containing the PR head commit",
    )
    p_rev.add_argument(
        "--trusted-dir",
        type=Path,
        default=None,
        help="Trusted default-branch checkout holding CODEOWNERS, config, and local criteria",
    )
    p_rev.add_argument("--config", type=Path, default=None)
    p_rev.add_argument("--packs-dir", type=Path, default=None)
    p_rev.add_argument("--evidence-dir", type=Path, default=None)
    p_rev.add_argument("--base-ref", default=None)
    p_rev.add_argument("--head-sha", default=None)
    p_rev.add_argument("--skills-dir", type=Path, default=None)
    p_rev.add_argument("--criteria-dir", type=Path, default=None)
    p_rev.add_argument("--risk-threshold", type=int, default=None)
    p_rev.add_argument(
        "--human-login",
        default=os.environ.get("HUMAN_REVIEWER_LOGIN", ""),
    )
    p_rev.add_argument(
        "--human-logins",
        default="",
        help="Comma-separated human reviewer logins",
    )
    p_rev.add_argument("--details-url", default=None)
    p_rev.add_argument("--dry-run", action="store_true")
    p_rev.add_argument("--output-json", type=Path, default=None)

    p_sync = sub.add_parser(
        "sync-human-approval",
        help="Zero-LLM fast-path: unlock code-review-agent check after human approval",
    )
    p_sync.add_argument("--repo", required=True, help="owner/repo")
    p_sync.add_argument("--pr", required=True, type=int, help="Pull request number")
    p_sync.add_argument("--config", type=Path, default=None)
    p_sync.add_argument(
        "--human-login",
        default=os.environ.get("HUMAN_REVIEWER_LOGIN", ""),
    )
    p_sync.add_argument("--human-logins", default="")
    p_sync.add_argument("--head-sha", default=None)
    p_sync.add_argument("--dry-run", action="store_true")

    p_ft = sub.add_parser(
        "fast-track-merge",
        help="Zero-LLM fast-track squash-merge (or auto-merge arm) via Engineer GitHub App",
    )
    p_ft.add_argument("--repo", required=True, help="owner/repo")
    p_ft.add_argument("--pr", required=True, type=int, help="Pull request number")
    p_ft.add_argument("--config", type=Path, default=None)
    p_ft.add_argument(
        "--human-login",
        default=os.environ.get("HUMAN_REVIEWER_LOGIN", ""),
    )
    p_ft.add_argument("--human-logins", default="")
    p_ft.add_argument(
        "--reviewer-login",
        default=os.environ.get("REVIEWER_GH_BOT_LOGIN", ""),
    )
    p_ft.add_argument(
        "--reviewer-app-id",
        default=os.environ.get("REVIEWER_GH_APP_ID", ""),
    )
    p_ft.add_argument("--allowed-base-refs", default="")
    p_ft.add_argument("--head-sha", default=None)
    p_ft.add_argument("--dry-run", action="store_true")
    p_ft.add_argument("--output-json", type=Path, default=None)

    p_clean = sub.add_parser(
        "cleanup-merged-pr",
        help="Remove lifecycle labels (e.g. agent:in-review, agent:in-progress) from issues closed by a merged PR",
    )
    p_clean.add_argument("--repo", required=True, help="owner/repo")
    p_clean.add_argument("--pr", required=True, type=int, help="Pull request number")
    p_clean.add_argument("--config", type=Path, default=None)
    p_clean.add_argument("--labels", default="agent:in-review,agent:in-progress")
    p_clean.add_argument("--dry-run", action="store_true")

    p_harv = sub.add_parser(
        "harvest-criteria",
        help="Collect best practices and human feedback to propose criteria/*.yaml updates",
    )
    p_harv.add_argument("--repo", required=True, help="owner/repo")
    p_harv.add_argument("--repo-dir", type=Path, default=Path("."))
    p_harv.add_argument("--config", type=Path, default=None)
    p_harv.add_argument("--packs-dir", type=Path, default=DEFAULT_PACKS_DIR)
    p_harv.add_argument("--criteria-dir", type=Path, default=None)
    p_harv.add_argument("--schema", type=Path, default=DEFAULT_CRITERION_SCHEMA_PATH)
    p_harv.add_argument(
        "--human-login",
        default=os.environ.get("HUMAN_REVIEWER_LOGIN", ""),
    )
    p_harv.add_argument("--human-logins", default="")
    p_harv.add_argument("--apply", action="store_true")

    p_spec = sub.add_parser(
        "validate-issue-spec",
        help="Validate an issue event payload for required Invariants & Proof Obligations",
    )
    p_spec.add_argument("--event-file", type=Path, default=None, help="Path to GitHub event JSON (defaults to GITHUB_EVENT_PATH)")
    p_spec.add_argument("--repo", default=None, help="owner/repo (defaults to event repository.full_name or GITHUB_REPOSITORY)")
    p_spec.add_argument("--config", type=Path, default=None)
    p_spec.add_argument("--repo-root", type=Path, default=None, help="Trusted default-branch checkout root for .github/review-agent.yml")
    p_spec.add_argument("--dry-run", action="store_true", help="Evaluate without making GitHub API calls")
    p_spec.add_argument("--exit-zero-on-fail", action="store_true", help="Exit 0 after applying fail mutations")

    p_tel = sub.add_parser(
        "harvest-telemetry",
        help="Extract a stateless, zero-PII multi-repo Named Failure Mode Ledger",
    )
    p_tel.add_argument("--since-days", type=int, default=14, help="Sliding window width in days (default: 14)")
    p_tel.add_argument(
        "--window-offset-days",
        type=int,
        default=0,
        help="Window end offset in days before now (default: 0)",
    )
    p_tel.add_argument(
        "--repos",
        default=None,
        help="Optional comma-separated owner/repo allowlist (defaults to RSI_TELEMETRY_REPOS env)",
    )
    p_tel.add_argument(
        "--human-reviewers",
        default=os.environ.get("HUMAN_REVIEWER_LOGIN", ""),
        help="Optional comma-separated human reviewer logins",
    )
    p_tel.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional JSON output file path (defaults to stdout)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate-criteria":
        if args.criteria_dir is not None:
            criteria = load_all_criteria(args.criteria_dir, args.schema)
        elif args.config is not None:
            cfg = load_review_config(args.config, require_exists=True)
            local_dir = (
                args.local_dir
                or (
                    args.config.parent.parent / cfg.criteria.local_dir
                    if cfg.criteria.local_dir
                    else None
                )
            )
            criteria = load_layered_criteria(
                packs_dir=args.packs_dir,
                pack_names=cfg.criteria.packs,
                local_dir=local_dir,
                disable_ids=cfg.criteria.disable_ids,
                schema_path=args.schema,
            )
        else:
            criteria = load_layered_criteria(
                packs_dir=args.packs_dir,
                pack_names=_parse_csv(args.packs) or ["core"],
                local_dir=args.local_dir,
                schema_path=args.schema,
            )
        prompt_reg = load_prompt_registry(args.prompts_dir)
        print(
            json.dumps(
                {
                    "valid": True,
                    "count": len(criteria),
                    "ids": [c.id for c in criteria],
                    "prompt_count": len(prompt_reg.all_names()),
                    "prompt_hashes": prompt_reg.hashes(),
                },
                indent=2,
            )
        )
        return 0

    if args.command == "validate-config":
        cfg = load_review_config(
            args.config, schema_path=args.schema, require_exists=True
        )
        print(
            json.dumps(
                {
                    "valid": True,
                    "config": cfg.model_dump(),
                },
                indent=2,
            )
        )
        return 0

    if args.command == "normalize-evidence":
        cfg = load_review_config(args.config)
        diff_map = {}
        if args.repo_dir is not None:
            diff_text = run_git_diff(args.repo_dir, args.base_ref, args.head_ref)
            diff_map = parse_unified_diff(diff_text)
        ev = load_evidence_dir(args.evidence_dir, diff_map, cfg.evidence)
        print(
            json.dumps(
                {
                    "scanners": [
                        {
                            "scanner": s.scanner,
                            "status": s.status,
                            "enforcement": s.enforcement,
                            "findings_count": s.findings_count,
                            "in_diff_count": s.in_diff_count,
                        }
                        for s in ev.scanners
                    ],
                    "blocking_failures": [s.scanner for s in ev.blocking_failures],
                    "advisory_in_diff_count": ev.advisory_in_diff_count,
                    "short_circuit_scanners_triggered": list(
                        ev.short_circuit_scanners_triggered
                    ),
                    "total_findings": ev.total_findings,
                },
                indent=2,
            )
        )
        return 0

    if args.command == "review-pr":
        from reviewer.run_review import execute_pr_review

        out = asyncio.run(
            execute_pr_review(
                repo=args.repo,
                pr_number=args.pr,
                pr_workspace=args.pr_workspace,
                trusted_dir=args.trusted_dir,
                config_path=args.config,
                packs_dir=args.packs_dir,
                evidence_dir=args.evidence_dir,
                base_ref=args.base_ref,
                head_sha=args.head_sha,
                skills_dir=args.skills_dir,
                criteria_dir=args.criteria_dir,
                risk_threshold=args.risk_threshold,
                human_login=args.human_login,
                human_logins=_parse_csv(args.human_logins),
                dry_run=args.dry_run,
                details_url=args.details_url,
            )
        )
        report = {
            "decision": out.decision_summary,
            "publish_result": out.publish_result,
            "verdict": out.verdict.model_dump(),
        }
        if args.output_json:
            args.output_json.write_text(
                json.dumps(report, indent=2), encoding="utf-8"
            )
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "sync-human-approval":
        cfg = load_review_config(args.config)
        humans = resolve_human_logins(
            args.human_login, [*_parse_csv(args.human_logins), *cfg.human_reviewers]
        )
        client = GitHubAppClient.from_env(args.repo)
        res = sync_human_approval(
            client=client,
            pr_number=args.pr,
            human_logins=humans,
            expected_head_sha=args.head_sha,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "fast-track-merge":
        cfg = load_review_config(args.config)
        if args.config is not None and not cfg.merge.enabled:
            res = {"action": "skipped", "merged": False, "reason": "merge.enabled is false in config"}
            encoded = json.dumps(res, indent=2)
            if args.output_json:
                args.output_json.write_text(encoded, encoding="utf-8")
            print(encoded)
            return 0
        humans = resolve_human_logins(
            args.human_login, [*_parse_csv(args.human_logins), *cfg.human_reviewers]
        )
        allowed_bases = _parse_csv(args.allowed_base_refs) or cfg.merge.allowed_base_refs or None
        agent_client = GitHubAppClient.agent_from_env(args.repo)
        raw_app_id = str(args.reviewer_app_id or "").strip()
        reviewer_app_id = int(raw_app_id) if raw_app_id else None
        res = fast_track_merge(
            agent_client=agent_client,
            pr_number=args.pr,
            human_logins=humans,
            reviewer_login=args.reviewer_login,
            reviewer_app_id=reviewer_app_id,
            expected_head_sha=args.head_sha,
            allowed_base_refs=allowed_bases,
            merge_method=cfg.merge.merge_method,
            cleanup_issue_labels=cfg.merge.cleanup_issue_labels,
            dry_run=args.dry_run,
        )
        encoded = json.dumps(res, indent=2)
        if args.output_json:
            args.output_json.write_text(encoded, encoding="utf-8")
        print(encoded)
        return 0

    if args.command == "cleanup-merged-pr":
        cfg = load_review_config(args.config)
        labels = _parse_csv(args.labels) if args.config is None else (cfg.merge.cleanup_issue_labels or _parse_csv(args.labels))
        agent_client = GitHubAppClient.agent_from_env(args.repo)
        pr_data = agent_client.get_pull_request(args.pr)
        res = cleanup_merged_pr_issues(
            agent_client=agent_client,
            pr_data=pr_data,
            labels_to_remove=labels,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "harvest-criteria":
        from reviewer.harvest_criteria import run_harvest_sync

        proposal = run_harvest_sync(
            repo_dir=args.repo_dir,
            repo_slug=args.repo,
            config_path=args.config,
            packs_dir=args.packs_dir,
            criteria_dir=args.criteria_dir,
            schema_path=args.schema,
            human_login=args.human_login,
            human_logins=_parse_csv(args.human_logins),
            apply=args.apply,
        )
        print(json.dumps(proposal.model_dump(), indent=2))
        return 0

    if args.command == "validate-issue-spec":
        from reviewer.issue_spec_gate import apply_issue_spec_decision, evaluate_issue_spec

        event_path = args.event_file
        if event_path is None:
            raw_env_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
            if not raw_env_path:
                sys.stderr.write("validate-issue-spec error: GITHUB_EVENT_PATH or --event-file is required\n")
                return 1
            event_path = Path(raw_env_path)
        if not event_path.is_file():
            sys.stderr.write("validate-issue-spec error: event file does not exist\n")
            return 1
        try:
            event = json.loads(event_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
            sys.stderr.write("validate-issue-spec error: event file is malformed JSON or unreadable\n")
            return 1
        if not isinstance(event, dict):
            sys.stderr.write("validate-issue-spec error: event JSON must be an object\n")
            return 1
        issue_payload = event.get("issue")
        if issue_payload is None and "pull_request" in event:
            issue_payload = {"pull_request": event["pull_request"]}
        if not isinstance(issue_payload, dict):
            sys.stderr.write("validate-issue-spec error: event JSON is missing an 'issue' object\n")
            return 1

        cfg = load_review_config(config_path=args.config, trusted_root=args.repo_root)
        result = evaluate_issue_spec(issue_payload, cfg.issue_spec_gate)
        api_out: dict[str, object] = {"mutated": False, "label_removed": False, "comment_action": "none", "comment_id": None}

        if not args.dry_run and result.action != "skip":
            token = os.environ.get("GITHUB_TOKEN", "").strip()
            repo = (args.repo or (event.get("repository") or {}).get("full_name") or os.environ.get("GITHUB_REPOSITORY") or "").strip()
            raw_num = issue_payload.get("number")
            if not token or not repo or not isinstance(raw_num, int) or isinstance(raw_num, bool) or raw_num < 1:
                sys.stderr.write("validate-issue-spec error: GITHUB_TOKEN, repo, and integer issue number are required\n")
                return 1
            api_base = os.environ.get("GITHUB_API_URL", "https://api.github.com")
            client = GitHubAppClient(repo, token=token, api_base=api_base)
            api_out = apply_issue_spec_decision(
                client=client, repo=repo, issue_number=raw_num, result=result, config=cfg.issue_spec_gate
            )

        print(
            json.dumps(
                {
                    "action": result.action,
                    "reason": result.reason,
                    "issue_number": issue_payload.get("number"),
                    "missing_sections": list(result.missing_sections),
                    "hollow_sections": list(result.hollow_sections),
                    "api": api_out,
                },
                indent=2,
            )
        )
        return 1 if (result.action == "fail" and not args.exit_zero_on_fail) else 0

    if args.command == "harvest-telemetry":
        from reviewer.telemetry import collect_telemetry_ledger

        if args.since_days < 1 or args.window_offset_days < 0:
            sys.stderr.write(
                "harvest-telemetry error: --since-days must be >= 1 and --window-offset-days must be >= 0\n"
            )
            return 1
        repos_arg = None if args.repos is None else _parse_csv(args.repos)
        output_path: Path | None = None
        if args.output is not None:
            if args.output.is_symlink():
                sys.stderr.write("harvest-telemetry error: --output path must not be a symlink\n")
                return 1
            output_path = args.output.resolve()
            if output_path.is_dir():
                sys.stderr.write("harvest-telemetry error: --output path must be a file, not a directory\n")
                return 1
            if output_path.parent.is_symlink():
                sys.stderr.write("harvest-telemetry error: --output parent directory must not be a symlink\n")
                return 1
        ledger = collect_telemetry_ledger(
            repos=repos_arg,
            since_days=args.since_days,
            window_offset_days=args.window_offset_days,
            human_reviewers=_parse_csv(args.human_reviewers),
        )
        encoded = json.dumps(ledger, indent=2)
        if output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(encoded + "\n", encoding="utf-8")
        else:
            print(encoded)
        return 0

    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        sys.stderr.write(f"reviewer error: {exc}\n")
        raise SystemExit(1)
