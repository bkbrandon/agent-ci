#!/usr/bin/env python3
"""Validate and assemble shared Remote Antigravity skills from agent-ci.

Runs with Python 3.12 standard library only (uses PyYAML when installed,
falling back to a strict criteria-pack parser so fresh Remote Antigravity VMs
and Cloud Automations can build and sync skills without pip installs).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

SOFT_SKILL_MD_BYTES = 14_000
MAX_SKILL_MD_BYTES = 24_000
MAX_DESCRIPTION_CHARS = 1_024
MAX_BUNDLE_FILES = 100
MAX_BUNDLE_BYTES = 2 * 1024 * 1024  # 2 MiB Remote Antigravity upload limit
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
IGNORED_NAMES = {"__pycache__", ".DS_Store"}


def resolve_source_commit(repo_root: Path) -> str:
    """Return a validated short git commit SHA for repo_root, or 'unknown'."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    if proc.returncode != 0:
        return "unknown"
    sha = (proc.stdout or "").strip()
    return sha if COMMIT_SHA_RE.fullmatch(sha) else "unknown"


def _check_skill_md_size(label: str, body_bytes: int) -> list[str]:
    """Fail closed above MAX_SKILL_MD_BYTES and warn above SOFT_SKILL_MD_BYTES."""
    if body_bytes > MAX_SKILL_MD_BYTES:
        raise SkillBuildError(
            f"{label}: body size {body_bytes} bytes exceeds {MAX_SKILL_MD_BYTES}-byte limit"
        )
    if body_bytes > SOFT_SKILL_MD_BYTES:
        return [
            f"{label}: body size {body_bytes} bytes exceeds "
            f"{SOFT_SKILL_MD_BYTES}-byte soft cap (hard limit {MAX_SKILL_MD_BYTES} bytes)"
        ]
    return []


class SkillBuildError(ValueError):
    """Raised when a skill manifest, roster, or bundle fails validation."""


def _safe_resolve(base: Path, rel_path: str, *, label: str) -> Path:
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise SkillBuildError(f"{label}: path must be a non-empty string")
    raw = Path(rel_path)
    if raw.is_absolute():
        raise SkillBuildError(f"{label}: absolute paths are forbidden ({rel_path!r})")
    base_resolved = base.resolve()
    target = (base_resolved / raw).resolve()
    if not target.is_relative_to(base_resolved):
        raise SkillBuildError(f"{label}: path escapes base directory ({rel_path!r})")
    return target


def parse_frontmatter(markdown_text: str) -> tuple[dict[str, str], str]:
    """Parse simple YAML frontmatter (key: value / folded scalars) from SKILL.md."""
    if not markdown_text.startswith("---\n"):
        raise SkillBuildError("SKILL.md must start with YAML frontmatter ('---')")
    end_idx = markdown_text.find("\n---\n", 4)
    if end_idx == -1:
        raise SkillBuildError("SKILL.md frontmatter is missing closing '---'")
    header_block = markdown_text[4:end_idx]
    body = markdown_text[end_idx + 5 :]

    meta: dict[str, str] = {}
    current_key: str | None = None
    multiline_lines: list[str] = []

    def _flush() -> None:
        nonlocal current_key, multiline_lines
        if current_key is not None:
            meta[current_key] = " ".join(
                line.strip() for line in multiline_lines if line.strip()
            )
            current_key = None
            multiline_lines = []

    for line in header_block.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if current_key is not None and (line.startswith(" ") or line.startswith("\t")):
            multiline_lines.append(line)
            continue
        _flush()
        if ":" not in line:
            raise SkillBuildError(f"Malformed frontmatter line: {line!r}")
        key, val = line.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val in {">", ">-", "|", "|-"}:
            current_key = key
            multiline_lines = []
        else:
            meta[key] = val.strip('"').strip("'")
    _flush()
    return meta, body


def _parse_criteria_yaml_stdlib(text: str, source: Path) -> list[dict[str, Any]]:
    """Strict stdlib parser for agent-ci criteria-packs/*.yaml files."""
    items: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    multiline_key: str | None = None
    multiline_lines: list[str] = []

    def _flush_multiline() -> None:
        nonlocal multiline_key, multiline_lines
        if current is not None and multiline_key is not None:
            current[multiline_key] = " ".join(
                part.strip() for part in multiline_lines if part.strip()
            )
            multiline_key = None
            multiline_lines = []

    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if raw_line.strip() == "criteria:":
            continue

        stripped = raw_line.lstrip(" ")
        indent = len(raw_line) - len(stripped)

        if multiline_key is not None and indent >= 6:
            multiline_lines.append(stripped)
            continue
        _flush_multiline()

        if stripped.startswith("- "):
            if current is not None:
                items.append(current)
            current = {}
            rest = stripped[2:]
            if ":" not in rest:
                raise SkillBuildError(f"{source}: malformed list item {raw_line!r}")
            k, v = rest.split(":", 1)
            current[k.strip()] = v.strip().strip('"').strip("'")
            continue

        if current is None or ":" not in stripped:
            raise SkillBuildError(f"{source}: unexpected YAML line {raw_line!r}")

        k, v = stripped.split(":", 1)
        key = k.strip()
        val = v.strip()
        if val in {">", ">-", "|", "|-"}:
            multiline_key = key
            multiline_lines = []
        elif val.startswith("[") and val.endswith("]"):
            try:
                current[key] = json.loads(val)
            except json.JSONDecodeError as exc:
                raise SkillBuildError(
                    f"{source}: invalid inline list for {key}: {exc}"
                ) from exc
        else:
            current[key] = val.strip('"').strip("'")

    _flush_multiline()
    if current is not None:
        items.append(current)
    return items


def load_criteria_pack(pack_path: Path) -> list[dict[str, Any]]:
    """Load criteria cards from a YAML pack using PyYAML if available, else stdlib."""
    if not pack_path.is_file():
        raise SkillBuildError(f"Criteria pack not found: {pack_path}")
    text = pack_path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore[import-untyped]
    except ModuleNotFoundError:
        criteria = _parse_criteria_yaml_stdlib(text, pack_path)
    else:
        parsed = yaml.safe_load(text)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("criteria"), list):
            raise SkillBuildError(f"{pack_path}: expected top-level 'criteria' list")
        criteria = parsed["criteria"]

    if not criteria:
        raise SkillBuildError(f"{pack_path}: contains zero criteria entries")
    for idx, item in enumerate(criteria):
        if not isinstance(item, dict):
            raise SkillBuildError(f"{pack_path}: criterion #{idx} must be a mapping")
        for req in ("id", "default_severity", "title", "check"):
            if not item.get(req):
                raise SkillBuildError(
                    f"{pack_path}: criterion #{idx} missing required field {req!r}"
                )
    return criteria


def render_criteria_section(
    pack_names: list[str], criteria_packs_dir: Path
) -> str:
    """Render referenced criteria packs into a compact Markdown checklist."""
    lines: list[str] = [
        "## Mandatory Review Criteria Checklist (Synced from `agent-ci/criteria-packs`)",
        "",
        "Evaluate every applicable rule below against the target diff or files:",
        "",
    ]
    for pack_name in pack_names:
        pack_file = _safe_resolve(
            criteria_packs_dir, f"{pack_name}.yaml", label=f"criteria_packs[{pack_name}]"
        )
        cards = load_criteria_pack(pack_file)
        lines.append(f"### Pack: `{pack_name}`")
        for card in cards:
            cid = str(card["id"]).strip()
            sev = str(card["default_severity"]).strip()
            title = str(card["title"]).strip()
            check = " ".join(str(card["check"]).split())
            why = " ".join(str(card.get("why", "")).split())
            lines.append(f"- **`{cid}`** (`{sev}`) — **{title}**")
            lines.append(f"  - *Check:* {check}")
            if why:
                lines.append(f"  - *Why:* {why}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _validate_skill_md_with_metrics(
    skill_dir: Path, expected_name: str
) -> tuple[dict[str, str], int, list[str]]:
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        raise SkillBuildError(f"{skill_dir}: missing required SKILL.md")
    text = skill_md.read_text(encoding="utf-8")
    meta, body = parse_frontmatter(text)
    name = meta.get("name", "")
    description = meta.get("description", "")
    if not NAME_RE.match(name):
        raise SkillBuildError(f"{skill_md}: invalid skill name {name!r}")
    if name != expected_name:
        raise SkillBuildError(
            f"{skill_md}: frontmatter name {name!r} does not match manifest name {expected_name!r}"
        )
    if not description:
        raise SkillBuildError(f"{skill_md}: missing required description")
    if len(description) > MAX_DESCRIPTION_CHARS:
        raise SkillBuildError(
            f"{skill_md}: description length {len(description)} exceeds {MAX_DESCRIPTION_CHARS} chars"
        )
    body_bytes = len(body.encode("utf-8"))
    warnings = _check_skill_md_size(str(skill_md), body_bytes)
    return meta, body_bytes, warnings


def validate_skill_md(skill_dir: Path, expected_name: str) -> dict[str, str]:
    meta, _, _ = _validate_skill_md_with_metrics(skill_dir, expected_name)
    return meta


def _compile_roster(
    skill_src_dir: Path,
    roster_rel: str,
    criteria_packs_dir: Path,
    *,
    source_commit: str = "unknown",
) -> tuple[dict[str, str], dict[str, str]]:
    """Validate roster.json and compile role prompts + optional standalone stack SKILL.md files."""
    commit_tag = source_commit if COMMIT_SHA_RE.fullmatch(source_commit) else "unknown"
    roster_path = _safe_resolve(skill_src_dir, roster_rel, label="compile_roster")
    if not roster_path.is_file():
        raise SkillBuildError(f"Roster manifest not found: {roster_path}")
    try:
        roster = json.loads(roster_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SkillBuildError(f"{roster_path}: invalid JSON: {exc}") from exc

    if not isinstance(roster, dict) or roster.get("schema_version") != 1:
        raise SkillBuildError(f"{roster_path}: expected schema_version == 1")

    base_rel = roster.get("base_engineer_file")
    base_path = _safe_resolve(
        skill_src_dir, str(base_rel or ""), label="roster.base_engineer_file"
    )
    if not base_path.is_file():
        raise SkillBuildError(f"Base engineer file not found: {base_path}")
    base_text = base_path.read_text(encoding="utf-8").strip()

    roles = roster.get("roles")
    if not isinstance(roles, dict) or not roles:
        raise SkillBuildError(f"{roster_path}: 'roles' must be a non-empty object")

    compiled: dict[str, str] = {}
    standalone_skills: dict[str, str] = {}
    for role_name, cfg in roles.items():
        if not isinstance(role_name, str) or not NAME_RE.match(role_name):
            raise SkillBuildError(f"{roster_path}: invalid role name {role_name!r}")
        if not isinstance(cfg, dict):
            raise SkillBuildError(f"{roster_path}: role {role_name!r} must be an object")
        for req_str in ("title", "description", "prompt_file"):
            if not isinstance(cfg.get(req_str), str) or not cfg[req_str].strip():
                raise SkillBuildError(
                    f"{roster_path}: role {role_name!r} missing string field {req_str!r}"
                )
        for req_bool in (
            "include_base",
            "enable_write_tools",
            "enable_mcp_tools",
            "enable_subagent_tools",
        ):
            if not isinstance(cfg.get(req_bool), bool):
                raise SkillBuildError(
                    f"{roster_path}: role {role_name!r} field {req_bool!r} must be boolean"
                )
        packs = cfg.get("criteria_packs", [])
        if not isinstance(packs, list) or not all(
            isinstance(p, str) and NAME_RE.match(p) for p in packs
        ):
            raise SkillBuildError(
                f"{roster_path}: role {role_name!r} has invalid criteria_packs {packs!r}"
            )

        role_path = _safe_resolve(
            skill_src_dir, cfg["prompt_file"], label=f"roles.{role_name}.prompt_file"
        )
        if not role_path.is_file():
            raise SkillBuildError(
                f"Role prompt file not found for {role_name!r}: {role_path}"
            )
        role_text = role_path.read_text(encoding="utf-8").strip()
        criteria_md = (
            render_criteria_section(packs, criteria_packs_dir).strip() if packs else ""
        )

        header = "\n".join(
            [
                f"<!-- Compiled by scripts/build-skills.py | role={role_name} | "
                f"write_tools={str(cfg['enable_write_tools']).lower()} | "
                f"packs={','.join(packs)} | commit={commit_tag} -->",
                "",
            ]
        )
        sections: list[str] = [header]
        if cfg["include_base"]:
            sections.append(base_text)
            sections.append("\n---\n")
        sections.append(role_text)
        if criteria_md:
            sections.append("\n---\n")
            sections.append(criteria_md)
        compiled[role_name] = "\n".join(sections).rstrip() + "\n"

        standalone_cfg = cfg.get("standalone_skill")
        if standalone_cfg is not None:
            if not isinstance(standalone_cfg, dict):
                raise SkillBuildError(
                    f"{roster_path}: role {role_name!r} standalone_skill must be an object"
                )
            s_name = standalone_cfg.get("name", "")
            s_desc = standalone_cfg.get("description", "")
            if not isinstance(s_name, str) or not NAME_RE.match(s_name):
                raise SkillBuildError(
                    f"{roster_path}: role {role_name!r} has invalid standalone_skill name {s_name!r}"
                )
            if s_name in standalone_skills:
                raise SkillBuildError(
                    f"{roster_path}: duplicate standalone_skill name {s_name!r}"
                )
            if not isinstance(s_desc, str) or not s_desc.strip():
                raise SkillBuildError(
                    f"{roster_path}: standalone_skill {s_name!r} missing description"
                )
            s_desc_clean = " ".join(s_desc.split())
            if len(s_desc_clean) > MAX_DESCRIPTION_CHARS:
                raise SkillBuildError(
                    f"{roster_path}: standalone_skill {s_name!r} description length "
                    f"{len(s_desc_clean)} exceeds {MAX_DESCRIPTION_CHARS} chars"
                )

            body_parts = [
                f"<!-- Generated by scripts/build-skills.py from agent-roster role={role_name} | "
                f"packs={','.join(packs)} | commit={commit_tag} -->",
                "",
                "Before editing code, also read the repository's `AGENTS.md` and "
                "`.github/review-agent.yml` (if present) for repo-specific build commands and invariants. "
                f"For delegated multi-step work, spawn `{role_name}` from `agent-roster`.",
                "",
                role_text,
            ]
            if criteria_md:
                body_parts.extend(["", "---", "", criteria_md])
            body_text = "\n".join(body_parts).rstrip() + "\n"
            body_bytes = len(body_text.encode("utf-8"))
            _check_skill_md_size(f"{roster_path}: standalone_skill {s_name!r}", body_bytes)
            standalone_md = (
                f"---\n"
                f"name: {s_name}\n"
                f"description: >-\n"
                f"  {s_desc_clean}\n"
                f"---\n"
                f"{body_text}"
            )
            standalone_skills[s_name] = standalone_md

    return compiled, standalone_skills


def compile_roster_prompts(
    skill_src_dir: Path,
    roster_rel: str,
    criteria_packs_dir: Path,
    *,
    source_commit: str = "unknown",
) -> dict[str, str]:
    """Validate roster.json and compile one self-contained prompt per role."""
    compiled, _ = _compile_roster(
        skill_src_dir,
        roster_rel,
        criteria_packs_dir,
        source_commit=source_commit,
    )
    return compiled


def load_manifest(repo_root: Path, manifest_rel: str = "skills/manifest.json") -> dict[str, Any]:
    manifest_path = _safe_resolve(repo_root, manifest_rel, label="manifest")
    if not manifest_path.is_file():
        raise SkillBuildError(f"Skills manifest not found: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SkillBuildError(f"{manifest_path}: invalid JSON: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise SkillBuildError(f"{manifest_path}: expected schema_version == 1")
    skills = manifest.get("skills")
    if not isinstance(skills, list) or not skills:
        raise SkillBuildError(f"{manifest_path}: 'skills' must be a non-empty list")
    return manifest


def _check_bundle_limits(bundle_dir: Path) -> tuple[int, int]:
    file_count = 0
    total_bytes = 0
    for path in bundle_dir.rglob("*"):
        if path.is_file():
            file_count += 1
            total_bytes += path.stat().st_size
    if file_count > MAX_BUNDLE_FILES:
        raise SkillBuildError(
            f"{bundle_dir.name}: {file_count} files exceeds {MAX_BUNDLE_FILES}-file Remote Antigravity limit"
        )
    if total_bytes > MAX_BUNDLE_BYTES:
        raise SkillBuildError(
            f"{bundle_dir.name}: {total_bytes} bytes exceeds {MAX_BUNDLE_BYTES}-byte (2 MiB) Remote Antigravity limit"
        )
    return file_count, total_bytes


def build_skills(
    repo_root: Path,
    out_dir: Path | None = None,
    *,
    manifest_rel: str = "skills/manifest.json",
    only: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Validate and optionally materialize all skills declared in manifest.json."""
    manifest = load_manifest(repo_root, manifest_rel=manifest_rel)
    source_commit = resolve_source_commit(repo_root)
    seen_names: set[str] = set()
    results: list[dict[str, Any]] = []

    for entry in manifest["skills"]:
        if not isinstance(entry, dict):
            raise SkillBuildError("Each entry in skills/manifest.json must be an object")
        name = entry.get("name", "")
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise SkillBuildError(f"Invalid skill name in manifest: {name!r}")
        if name in seen_names:
            raise SkillBuildError(f"Duplicate skill name in manifest: {name!r}")
        seen_names.add(name)

        src_dir = _safe_resolve(
            repo_root, str(entry.get("source_dir", "")), label=f"skills.{name}.source_dir"
        )
        if not src_dir.is_dir():
            raise SkillBuildError(f"Skill source directory not found: {src_dir}")

        _, body_bytes, soft_cap_warnings = _validate_skill_md_with_metrics(
            src_dir, expected_name=name
        )

        compiled_roles: dict[str, str] = {}
        standalone_skills: dict[str, str] = {}
        if entry.get("compile_roster"):
            criteria_rel = entry.get("criteria_packs_dir", "criteria-packs")
            criteria_dir = _safe_resolve(
                repo_root, str(criteria_rel), label=f"skills.{name}.criteria_packs_dir"
            )
            compiled_roles, standalone_skills = _compile_roster(
                src_dir,
                str(entry["compile_roster"]),
                criteria_dir,
                source_commit=source_commit,
            )
            for s_name in standalone_skills:
                if s_name in seen_names:
                    raise SkillBuildError(
                        f"Generated standalone skill name collides with existing skill: {s_name!r}"
                    )
                seen_names.add(s_name)

        copy_specs: list[tuple[Path, str, bool]] = []
        for copy_item in entry.get("copy_files", []):
            if not isinstance(copy_item, dict):
                raise SkillBuildError(f"skills.{name}.copy_files entries must be objects")
            src_file = _safe_resolve(
                repo_root, str(copy_item.get("src", "")), label=f"skills.{name}.copy_files.src"
            )
            if not src_file.is_file():
                raise SkillBuildError(f"copy_files source does not exist: {src_file}")
            dest_rel = str(copy_item.get("dest", ""))
            if not dest_rel.strip():
                raise SkillBuildError(f"skills.{name}.copy_files.dest must be non-empty")
            executable = bool(copy_item.get("executable", False))
            copy_specs.append((src_file, dest_rel, executable))

        if only is None or name in only:
            record: dict[str, Any] = {
                "name": name,
                "source_dir": str(src_dir),
                "source_commit": source_commit,
                "skill_md_bytes": body_bytes,
                "over_soft_cap": bool(soft_cap_warnings),
                "soft_cap_warnings": soft_cap_warnings,
                "compiled_roles": sorted(compiled_roles.keys()),
            }

            if out_dir is not None:
                dest_root = out_dir.resolve()
                dest_root.mkdir(parents=True, exist_ok=True)
                bundle_dir = _safe_resolve(dest_root, name, label=f"out.{name}")
                if bundle_dir.exists():
                    shutil.rmtree(bundle_dir)
                shutil.copytree(
                    src_dir,
                    bundle_dir,
                    ignore=shutil.ignore_patterns(*IGNORED_NAMES),
                )
                for src_file, dest_rel, executable in copy_specs:
                    dest_file = _safe_resolve(
                        bundle_dir, dest_rel, label=f"skills.{name}.copy_files.dest"
                    )
                    dest_file.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_file, dest_file)
                    if executable:
                        mode = dest_file.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
                        os.chmod(dest_file, mode)

                if compiled_roles:
                    compiled_dir = bundle_dir / "compiled"
                    compiled_dir.mkdir(parents=True, exist_ok=True)
                    for role_name, prompt_text in compiled_roles.items():
                        (compiled_dir / f"{role_name}.md").write_text(
                            prompt_text, encoding="utf-8"
                        )

                file_count, total_bytes = _check_bundle_limits(bundle_dir)
                record["output_dir"] = str(bundle_dir)
                record["file_count"] = file_count
                record["total_bytes"] = total_bytes

            results.append(record)

        for s_name, standalone_md in standalone_skills.items():
            if only is not None and s_name not in only:
                continue
            _, s_body = parse_frontmatter(standalone_md)
            s_body_bytes = len(s_body.encode("utf-8"))
            s_warnings = _check_skill_md_size(f"standalone_skill {s_name!r}", s_body_bytes)
            s_record: dict[str, Any] = {
                "name": s_name,
                "source_dir": str(src_dir),
                "generated_from": name,
                "source_commit": source_commit,
                "skill_md_bytes": s_body_bytes,
                "over_soft_cap": bool(s_warnings),
                "soft_cap_warnings": s_warnings,
                "compiled_roles": [],
            }
            if out_dir is not None:
                dest_root = out_dir.resolve()
                dest_root.mkdir(parents=True, exist_ok=True)
                s_dir = _safe_resolve(dest_root, s_name, label=f"out.{s_name}")
                if s_dir.exists():
                    shutil.rmtree(s_dir)
                s_dir.mkdir(parents=True, exist_ok=True)
                (s_dir / "SKILL.md").write_text(standalone_md, encoding="utf-8")
                validate_skill_md(s_dir, expected_name=s_name)
                file_count, total_bytes = _check_bundle_limits(s_dir)
                s_record["output_dir"] = str(s_dir)
                s_record["file_count"] = file_count
                s_record["total_bytes"] = total_bytes
            results.append(s_record)

    if only is not None:
        missing = sorted(only - {r["name"] for r in results})
        if missing:
            raise SkillBuildError(f"Unknown skill name(s) requested: {', '.join(missing)}")

    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate and assemble Remote Antigravity skills from agent-ci."
    )
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Path to the agent-ci repository root.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate skill manifests, rosters, and criteria links.")
    p_val.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary.")

    p_build = sub.add_parser("build", help="Assemble ready-to-upload skill directories.")
    p_build.add_argument(
        "--out",
        required=True,
        help="Output directory where assembled <skill-name>/ folders will be written.",
    )
    p_build.add_argument(
        "--skill",
        action="append",
        dest="skills",
        help="Optional skill name(s) to build (defaults to all skills in manifest).",
    )
    p_build.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary.")

    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    try:
        if args.command == "validate":
            summary = build_skills(repo_root, out_dir=None)
        else:
            only = set(args.skills) if args.skills else None
            summary = build_skills(repo_root, out_dir=Path(args.out), only=only)
    except SkillBuildError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    for item in summary:
        for warning in item.get("soft_cap_warnings", []):
            print(f"WARNING: {warning}", file=sys.stderr)

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        for item in summary:
            extra = ""
            if "output_dir" in item:
                extra = f" -> {item['output_dir']} ({item['file_count']} files, {item['total_bytes']} bytes)"
            roles = (
                f" [roles: {', '.join(item['compiled_roles'])}]"
                if item["compiled_roles"]
                else ""
            )
            print(f"OK: {item['name']}{roles}{extra}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
