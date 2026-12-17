"""Externalized Markdown prompt registry and injection-safe template renderer for PR review."""

from __future__ import annotations

from collections.abc import Mapping
import functools
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
from typing import Any

DEFAULT_PROMPTS_DIR = Path(__file__).resolve().parent

PROMPT_SPECS: Mapping[str, tuple[str, frozenset[str]]] = {
    "reviewer_identity": ("shared/reviewer_identity.md", frozenset({"repo"})),
    "trust_boundary": ("shared/trust_boundary.md", frozenset()),
    "single_system": ("single_system.md", frozenset()),
    "scout_system": ("scout_system.md", frozenset()),
    "judge_system": ("judge_system.md", frozenset()),
    "review_turn": (
        "review_turn.md",
        frozenset(
            {
                "pr_number",
                "title",
                "author",
                "base_ref",
                "head_sha",
                "round_num",
                "body",
                "issues_section",
                "changed_files_count",
                "changed_files_list",
                "non_test_files_changed",
                "test_files_changed",
                "non_test_loc_changed",
                "test_loc_changed",
                "touches_codeowners",
                "floor_score",
                "risk_threshold",
                "deterministic_signals_json",
                "prior_open_txt",
                "dismissed_txt",
                "repo_context_section",
                "scanner_evidence_section",
                "incremental_section",
                "diff_section",
                "matched_criteria_count",
                "criteria_json",
                "step_1_instruction",
            }
        ),
    ),
    "scout_turn_override": ("scout_turn_override.md", frozenset({"base_prompt"})),
    "judge_dossier": ("judge_dossier.md", frozenset({"base_prompt", "scout_json"})),
    "finalize_scout": ("finalize_scout.md", frozenset()),
    "finalize_verdict": ("finalize_verdict.md", frozenset()),
    "harvest_system": ("harvest_system.md", frozenset({"repo"})),
    "harvest_turn": (
        "harvest_turn.md",
        frozenset(
            {
                "existing_count",
                "existing_files_json",
                "manifests_json",
                "human_login",
                "human_comments_json",
            }
        ),
    ),
}

_INCLUDE_RE = re.compile(r'\{\{\s*include\s+"([^"]+)"\s*\}\}')
_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}")
_CONTROL_FLOW_RE = re.compile(
    r"(\{\{\s*(?:if|else|end|range|for|with|define|block)\b|\{%)",
    re.IGNORECASE,
)


def read_markdown_files(root: Path) -> dict[str, str]:
    """Read all regular `.md` files beneath root keyed by POSIX relative path."""
    if not root.exists():
        raise FileNotFoundError(f"Prompt directory does not exist: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Prompt path is not a directory: {root}")

    root_resolved = root.resolve()
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dp = Path(dirpath)
        for dname in sorted(dirnames):
            if (dp / dname).is_symlink():
                raise ValueError(f"Symlinked prompt directory not allowed: {dp / dname}")
        for fname in sorted(filenames):
            fpath = dp / fname
            if fpath.is_symlink():
                raise ValueError(f"Symlinked prompt file not allowed: {fpath}")
            if not fpath.is_file() or fpath.suffix.lower() != ".md":
                continue
            resolved = fpath.resolve()
            if not resolved.is_relative_to(root_resolved):
                raise ValueError(f"Prompt file escapes root directory: {fpath}")
            rel = resolved.relative_to(root_resolved).as_posix()
            files[rel] = resolved.read_text(encoding="utf-8")
    return files


def _normalize_include_target(raw_target: str, source_file: str) -> str:
    clean = raw_target.strip()
    if clean.startswith("./"):
        clean = clean[2:]
    if not clean or "\\" in clean:
        raise ValueError(f"Invalid include path {raw_target!r} in {source_file!r}")
    p = PurePosixPath(clean)
    if p.is_absolute() or ".." in p.parts or p.suffix.lower() != ".md":
        raise ValueError(f"Invalid include path {raw_target!r} in {source_file!r}")
    return p.as_posix()


def _validate_no_control_flow(text: str, rel_path: str) -> None:
    if _CONTROL_FLOW_RE.search(text):
        raise ValueError(
            f"Prompt template {rel_path!r} uses forbidden control-flow syntax"
        )


def _expand_template(
    rel_path: str,
    files: Mapping[str, str],
    stack: tuple[str, ...],
) -> str:
    raw = files[rel_path]
    _validate_no_control_flow(raw, rel_path)

    def _replace_include(match: re.Match[str]) -> str:
        target = _normalize_include_target(match.group(1), rel_path)
        if target in stack:
            cycle = " -> ".join([*stack, target])
            raise ValueError(f"Cyclic prompt include detected: {cycle}")
        if target not in files:
            raise ValueError(
                f"Missing include target {target!r} referenced by {rel_path!r}"
            )
        return _expand_template(target, files, (*stack, target))

    expanded = _INCLUDE_RE.sub(_replace_include, raw)
    _validate_no_control_flow(expanded, rel_path)

    stripped = _VAR_RE.sub("", expanded)
    if "{{" in stripped or "}}" in stripped or "<no value>" in stripped:
        raise ValueError(
            f"Prompt template {rel_path!r} contains malformed or unresolved template tokens"
        )
    return expanded.strip()


class PromptRegistry:
    """Immutable registry of validated, SHA-256-fingerprinted prompt templates."""

    def __init__(
        self,
        templates: Mapping[str, str],
        hashes: Mapping[str, str],
        expected_vars: Mapping[str, frozenset[str]],
    ) -> None:
        self._templates = dict(templates)
        self._hashes = dict(hashes)
        self._expected_vars = dict(expected_vars)

    def all_names(self) -> list[str]:
        """Return all registered prompt names in deterministic sorted order."""
        return sorted(self._templates.keys())

    def get(self, name: str) -> str:
        """Return expanded static prompt text for a zero-variable prompt."""
        if name not in self._templates:
            raise KeyError(f"Unknown prompt {name!r}")
        expected = self._expected_vars[name]
        if expected:
            raise ValueError(
                f"Prompt {name!r} requires variables {sorted(expected)}; use render()"
            )
        return self._templates[name]

    def render(self, name: str, **kwargs: Any) -> str:
        """Render a registered prompt in a single non-recursive pass."""
        if name not in self._templates:
            raise KeyError(f"Unknown prompt {name!r}")
        expected = self._expected_vars[name]
        provided = set(kwargs.keys())
        if provided != expected:
            missing = sorted(expected - provided)
            extra = sorted(provided - expected)
            raise ValueError(
                f"Prompt {name!r} variable mismatch (missing={missing}, extra={extra})"
            )
        template_text = self._templates[name]
        return _VAR_RE.sub(lambda m: str(kwargs[m.group(1)]), template_text)

    def hash(self, name: str) -> str:
        """Return short SHA-256 fingerprint (`<name>:<8-hex>`) for a prompt."""
        if name not in self._hashes:
            raise KeyError(f"Unknown prompt {name!r}")
        return self._hashes[name]

    def hashes(self) -> dict[str, str]:
        """Return a fresh copy of all prompt fingerprints keyed by prompt name."""
        return dict(self._hashes)


def build_prompt_registry(files: Mapping[str, str]) -> PromptRegistry:
    """Validate all `.md` files and build an immutable `PromptRegistry`."""
    for rel_path in sorted(files.keys()):
        _expand_template(rel_path, files, (rel_path,))

    templates: dict[str, str] = {}
    hashes: dict[str, str] = {}
    expected_vars: dict[str, frozenset[str]] = {}

    for name in sorted(PROMPT_SPECS.keys()):
        rel_path, declared_vars = PROMPT_SPECS[name]
        if rel_path not in files:
            raise ValueError(f"Missing required prompt file {rel_path!r} for {name!r}")
        expanded = _expand_template(rel_path, files, (rel_path,))
        if not expanded:
            raise ValueError(f"Prompt {name!r} ({rel_path}) rendered empty")
        found_vars = frozenset(_VAR_RE.findall(expanded))
        if found_vars != declared_vars:
            missing = sorted(declared_vars - found_vars)
            extra = sorted(found_vars - declared_vars)
            raise ValueError(
                f"Prompt {name!r} ({rel_path}) placeholder mismatch "
                f"(missing={missing}, undeclared={extra})"
            )
        digest = hashlib.sha256(expanded.encode("utf-8")).hexdigest()[:8]
        templates[name] = expanded
        hashes[name] = f"{name}:{digest}"
        expected_vars[name] = declared_vars

    return PromptRegistry(templates, hashes, expected_vars)


@functools.lru_cache(maxsize=1)
def _load_default_registry() -> PromptRegistry:
    return build_prompt_registry(read_markdown_files(DEFAULT_PROMPTS_DIR))


def load_prompt_registry(
    prompts_dir: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> PromptRegistry:
    """Load prompt registry from default directory, overlaying explicit or local env overrides."""
    if prompts_dir is not None:
        resolved = prompts_dir.resolve()
        if resolved == DEFAULT_PROMPTS_DIR:
            return _load_default_registry()
        files = read_markdown_files(DEFAULT_PROMPTS_DIR)
        files.update(read_markdown_files(prompts_dir))
        return build_prompt_registry(files)

    e = os.environ if env is None else env
    in_ci = (e.get("GITHUB_ACTIONS") or "").strip().lower() == "true"
    override_dir = (e.get("REVIEWER_PROMPTS_DIR") or "").strip()
    if not in_ci and override_dir:
        files = read_markdown_files(DEFAULT_PROMPTS_DIR)
        files.update(read_markdown_files(Path(override_dir)))
        return build_prompt_registry(files)

    return _load_default_registry()


def flatten_system_instructions(sys_inst: Any) -> str:
    """Flatten string, `TemplatedSystemInstructions`, or `CustomSystemInstructions` into text."""
    if sys_inst is None:
        return ""
    if isinstance(sys_inst, str):
        return sys_inst
    parts: list[str] = []
    identity = getattr(sys_inst, "identity", None)
    if isinstance(identity, str) and identity.strip():
        parts.append(identity.strip())
    sections = getattr(sys_inst, "sections", None)
    if sections is not None:
        for sec in sections:
            content = getattr(sec, "content", None)
            if isinstance(content, str) and content.strip():
                parts.append(content.strip())
    text = getattr(sys_inst, "text", None)
    if isinstance(text, str) and text.strip():
        parts.append(text.strip())
    return "\n\n".join(parts)
