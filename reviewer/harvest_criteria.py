"""Collect language/stack best practices and past human review feedback into criteria YAML."""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
import json
import os
from pathlib import Path
from typing import Any

from google.antigravity import (
    BuiltinTools,
    CapabilitiesConfig,
    LocalAgentConfig,
    ThinkingLevel,
)
from google.antigravity.hooks import policy
from google.antigravity.types import (
    SystemInstructionSection,
    TemplatedSystemInstructions,
)
import jsonschema
from pydantic import BaseModel, Field
import yaml

from reviewer.config import load_review_config
from reviewer.criteria_loader import (
    DEFAULT_CRITERION_SCHEMA_PATH,
    DEFAULT_PACKS_DIR,
    load_criterion_schema,
    load_layered_criteria,
)
from reviewer.github_client import GitHubAppClient, normalize_login, resolve_human_logins
from reviewer.models import Criterion
from reviewer.prompts import PromptRegistry, load_prompt_registry
from reviewer.run_review import (
    apply_model_endpoint_kwargs,
    resolve_model_backend_env,
    run_structured_chat_with_fallback,
)

_SKIP_DISCOVERY_DIRS = frozenset(
    {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", ".tox"}
)
_MANIFEST_FILENAMES = frozenset(
    {
        "go.mod",
        "package.json",
        "tsconfig.json",
        "pyproject.toml",
        "requirements.txt",
        "Cargo.toml",
        "firestore.rules",
        "Dockerfile",
        "AGENTS.md",
        "review-agent.yml",
        "review-agent.yaml",
    }
)


class HarvestProposal(BaseModel):
    """Structured rubric update proposed by the Criteria Harvester."""

    summary: str
    rationale: str
    updated_files: dict[str, list[Criterion]] = Field(
        default_factory=dict,
        description="Mapping of criteria filename (e.g. local.yaml) to full updated Criterion list.",
    )


def collect_stack_manifests(
    repo_dir: Path,
    manifest_paths: Iterable[str] = (),
    *,
    max_files: int = 12,
) -> dict[str, str]:
    """Read configured or auto-discovered build, rules, and workflow manifests."""
    root = repo_dir.resolve()
    explicit = [p.strip().lstrip("./") for p in manifest_paths if p and p.strip()]
    out: dict[str, str] = {}

    if explicit:
        for rel in explicit[:max_files]:
            p = (root / rel).resolve()
            if p.is_relative_to(root) and p.is_file() and not p.is_symlink():
                out[rel] = p.read_text(encoding="utf-8", errors="replace")[:6000]
        return out

    discovered: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in _SKIP_DISCOVERY_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        dp = Path(dirpath)
        for fname in sorted(filenames):
            fpath = dp / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(root).as_posix()
            is_workflow = rel.startswith(".github/workflows/") and fname.endswith(
                (".yml", ".yaml")
            )
            if fname in _MANIFEST_FILENAMES or is_workflow:
                discovered.append(rel)

    for rel in sorted(discovered)[:max_files]:
        out[rel] = (root / rel).read_text(encoding="utf-8", errors="replace")[:6000]
    return out


def collect_human_review_comments(
    repo: str, human_logins: Iterable[str], limit: int = 15
) -> list[dict[str, str]]:
    """Fetch recent review comments authored by configured human reviewers."""
    targets = {normalize_login(h) for h in resolve_human_logins("", human_logins)}
    if not targets:
        return []
    try:
        client = GitHubAppClient.from_env(repo)
        prs = client.get(
            f"/repos/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page={limit}"
        )
    except Exception:
        return []

    samples: list[dict[str, str]] = []
    for pr in prs or []:
        if not pr.get("merged_at"):
            continue
        pr_num = pr.get("number")
        try:
            comments = client.get(
                f"/repos/{repo}/pulls/{pr_num}/comments?per_page=50"
            )
        except Exception:
            continue
        for c in comments or []:
            author = normalize_login((c.get("user") or {}).get("login"))
            if author in targets and c.get("body"):
                samples.append(
                    {
                        "pr": str(pr_num),
                        "path": str(c.get("path") or ""),
                        "body": str(c.get("body") or "")[:400],
                    }
                )
                if len(samples) >= 40:
                    return samples
    return samples


def build_harvest_agent_config(
    *,
    repo_dir: Path,
    model_name: str,
    repo_slug: str = "repository",
    gcp_project: str | None = None,
    gcp_location: str = "global",
    gemini_api_key: str | None = None,
    prompt_registry: PromptRegistry | None = None,
) -> LocalAgentConfig:
    """Construct read-only LocalAgentConfig for criteria harvesting."""
    ws_abs = str(repo_dir.resolve())
    reg = prompt_registry or load_prompt_registry()
    cfg_kwargs: dict[str, Any] = {
        "system_instructions": TemplatedSystemInstructions(
            sections=[
                SystemInstructionSection(
                    title="criteria_harvester",
                    content=reg.render("harvest_system", repo=repo_slug),
                )
            ]
        ),
        "workspaces": [ws_abs],
        "response_schema": HarvestProposal,
        "capabilities": CapabilitiesConfig(
            enable_subagents=False,
            enabled_tools=[BuiltinTools.VIEW_FILE],
        ),
        "policies": [
            policy.workspace_only([ws_abs]),
            policy.deny_all(),
            policy.allow(BuiltinTools.VIEW_FILE.value),
            policy.allow(BuiltinTools.FINISH.value),
        ],
    }
    apply_model_endpoint_kwargs(
        cfg_kwargs,
        model_name=model_name,
        thinking=ThinkingLevel.MEDIUM,
        gcp_project=gcp_project,
        gcp_location=gcp_location,
        gemini_api_key=gemini_api_key,
        missing_creds_msg="Configure GCP_PROJECT_ID or GEMINI_API_KEY to run criteria harvester",
    )
    return LocalAgentConfig(**cfg_kwargs)


async def harvest_criteria(
    *,
    repo_dir: Path,
    repo_slug: str,
    config_path: Path | None = None,
    packs_dir: Path = DEFAULT_PACKS_DIR,
    criteria_dir: Path | None = None,
    schema_path: Path = DEFAULT_CRITERION_SCHEMA_PATH,
    human_login: str = "",
    human_logins: Iterable[str] = (),
    apply: bool = False,
    prompt_registry: PromptRegistry | None = None,
) -> HarvestProposal:
    """Invoke Antigravity SDK to propose validated updates to repo-local criteria/*.yaml."""
    repo_root = repo_dir.resolve()
    cfg = load_review_config(config_path, trusted_root=repo_root)
    eff_criteria_dir = (
        criteria_dir.resolve()
        if criteria_dir is not None
        else (repo_root / cfg.harvest.output_dir).resolve()
    )
    eff_humans = resolve_human_logins(human_login, [*human_logins, *cfg.human_reviewers])

    existing = load_layered_criteria(
        packs_dir=packs_dir,
        pack_names=cfg.criteria.packs,
        local_dir=eff_criteria_dir if eff_criteria_dir.is_dir() else None,
        disable_ids=cfg.criteria.disable_ids,
        schema_path=schema_path,
    )
    schema = load_criterion_schema(schema_path)
    manifests = collect_stack_manifests(repo_root, cfg.harvest.manifests)
    human_comments = collect_human_review_comments(repo_slug, eff_humans)

    existing_by_file: dict[str, list[dict[str, Any]]] = {}
    if eff_criteria_dir.is_dir():
        for yf in sorted(eff_criteria_dir.glob("*.yaml")):
            raw = yaml.safe_load(yf.read_text(encoding="utf-8")) or {}
            existing_by_file[yf.name] = raw.get("criteria", [])

    model_name, gcp_project, gcp_location, gemini_api_key = resolve_model_backend_env()
    reg = prompt_registry or load_prompt_registry()

    prompt = reg.render(
        "harvest_turn",
        existing_count=len(existing),
        existing_files_json=json.dumps(existing_by_file, indent=2),
        manifests_json=json.dumps(manifests, indent=2),
        human_login=", ".join(eff_humans) if eff_humans else "maintainers",
        human_comments_json=json.dumps(human_comments, indent=2),
    )

    raw_proposal = await run_structured_chat_with_fallback(
        prompt,
        primary_model=model_name,
        build_cfg_for_model=lambda m: build_harvest_agent_config(
            repo_dir=repo_root,
            model_name=m,
            repo_slug=repo_slug,
            gcp_project=gcp_project,
            gcp_location=gcp_location,
            gemini_api_key=gemini_api_key,
            prompt_registry=reg,
        ),
    )

    if raw_proposal is None:
        raise RuntimeError("Criteria harvester finished without structured_output")

    proposal = (
        raw_proposal
        if isinstance(raw_proposal, HarvestProposal)
        else HarvestProposal.model_validate(raw_proposal)
    )

    for fname, crit_list in proposal.updated_files.items():
        if Path(fname).name != fname or not fname.endswith(".yaml"):
            raise ValueError(f"Invalid criteria filename proposed: {fname!r}")
        for crit in crit_list:
            jsonschema.validate(instance=crit.model_dump(), schema=schema)

    if apply and proposal.updated_files:
        eff_criteria_dir.mkdir(parents=True, exist_ok=True)
        for fname, crit_list in proposal.updated_files.items():
            target = eff_criteria_dir / fname
            payload = {"criteria": [c.model_dump() for c in crit_list]}
            target.write_text(
                yaml.safe_dump(payload, sort_keys=False, allow_unicode=True),
                encoding="utf-8",
            )
        load_layered_criteria(
            packs_dir=packs_dir,
            pack_names=cfg.criteria.packs,
            local_dir=eff_criteria_dir,
            disable_ids=cfg.criteria.disable_ids,
            schema_path=schema_path,
        )

    return proposal


def run_harvest_sync(**kwargs: Any) -> HarvestProposal:
    """Synchronous wrapper for CLI invocation."""
    return asyncio.run(harvest_criteria(**kwargs))
