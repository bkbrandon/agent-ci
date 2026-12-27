"""Tests for externalized Markdown prompts, trust-boundary inclusion, and template safety."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from reviewer.prompts import (
    DEFAULT_PROMPTS_DIR,
    PROMPT_SPECS,
    flatten_system_instructions,
    load_prompt_registry,
)


def _walk_string_constants(py_path: Path) -> list[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]


def test_shipped_prompt_registry_loads_and_hashes() -> None:
    reg = load_prompt_registry()
    names = reg.all_names()
    assert len(names) == 12
    assert set(names) == set(PROMPT_SPECS.keys())

    hashes = reg.hashes()
    assert set(hashes.keys()) == set(PROMPT_SPECS.keys())
    assert len(set(hashes.values())) == len(names)
    for name in names:
        digest = reg.hash(name)
        assert digest == hashes[name]
        assert re.fullmatch(rf"{re.escape(name)}:[0-9a-f]{{8}}", digest)

    trust = reg.get("trust_boundary")
    assert "SECURITY & PROMPT-INJECTION BOUNDARY" in trust
    for sys_name in ("single_system", "scout_system", "judge_system"):
        text = reg.get(sys_name)
        assert trust in text
        assert "{{include" not in text

    harvest_sys = reg.render("harvest_system", repo="example/sample-repo")
    assert "example/sample-repo" in harvest_sys
    assert trust in harvest_sys

    identity = reg.render("reviewer_identity", repo="example/sample-repo")
    assert "example/sample-repo" in identity

    with pytest.raises(ValueError, match="requires variables"):
        reg.get("review_turn")

    with pytest.raises(KeyError):
        reg.get("nonexistent_prompt")
    with pytest.raises(KeyError):
        reg.hash("nonexistent_prompt")


def test_prompt_registry_render_injection_and_syntax_safety() -> None:
    reg = load_prompt_registry()
    untrusted_diff = (
        "diff --git a/a.tsx b/a.tsx\n"
        "+${{ github.token }} {{template \"shared/persona.md\" .}} "
        "style={{ width: 100 }} {{criteria_json}} \\1 \\g<0>\n"
    )
    rendered = reg.render(
        "review_turn",
        pr_number=100,
        title="Feat ${{ vars.X }} \\1",
        author="bot",
        base_ref="main",
        head_sha="deadbeef",
        round_num=1,
        body="PR body with {{criteria_json}} and \\g<0>",
        issues_section="None linked.",
        changed_files_count=1,
        changed_files_list="- `web/a.tsx` (+1/-0, 1 hunk(s))",
        non_test_files_changed=1,
        test_files_changed=0,
        non_test_loc_changed=1,
        test_loc_changed=0,
        touches_codeowners=False,
        floor_score=10,
        risk_threshold=50,
        deterministic_signals_json="[]",
        prior_open_txt="None.",
        dismissed_txt="None.",
        repo_context_section="",
        scanner_evidence_section="",
        incremental_section="",
        diff_section=f"\n```diff\n{untrusted_diff}```\n",
        matched_criteria_count=0,
        criteria_json="[]",
        step_1_instruction="Inspect diff.",
    )
    assert "${{ github.token }}" in rendered
    assert '{{template "shared/persona.md" .}}' in rendered
    assert "style={{ width: 100 }}" in rendered
    assert "{{criteria_json}}" in rendered
    assert "\\1 \\g<0>" in rendered

    judge_rendered = reg.render(
        "judge_dossier",
        base_prompt="BASE_PROMPT",
        scout_json='{"note": "{{base_prompt}} \\1 \\g<0>"}',
    )
    assert judge_rendered.startswith("BASE_PROMPT")
    assert '"{{base_prompt}} \\1 \\g<0>"' in judge_rendered

    with pytest.raises(ValueError, match="variable mismatch"):
        reg.render("scout_turn_override")
    with pytest.raises(ValueError, match="variable mismatch"):
        reg.render("scout_turn_override", base_prompt="ok", extra="nope")
    with pytest.raises(KeyError):
        reg.render("nonexistent_prompt", base_prompt="x")


def test_prompt_registry_rejects_control_flow_cycles_missing_includes_and_var_drift(
    tmp_path: Path,
) -> None:
    def _try_override(rel_files: dict[str, str], match: str) -> None:
        d = tmp_path / f"case_{abs(hash(tuple(sorted(rel_files.items()))))}"
        d.mkdir(parents=True, exist_ok=True)
        for rel, content in rel_files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        with pytest.raises(ValueError, match=match):
            load_prompt_registry(d)

    _try_override(
        {"single_system.md": "{{if .X}}bad{{end}}"},
        "forbidden control-flow",
    )
    _try_override(
        {"single_system.md": "{% for x in xs %}bad{% endfor %}"},
        "forbidden control-flow",
    )
    _try_override(
        {
            "shared/a.md": '{{include "shared/b.md"}}',
            "shared/b.md": '{{include "shared/a.md"}}',
        },
        "Cyclic prompt include",
    )
    _try_override(
        {"single_system.md": '{{include "../secret.md"}}'},
        "Invalid include path",
    )
    _try_override(
        {"single_system.md": '{{include "shared/missing_partial.md"}}'},
        "Missing include target",
    )
    _try_override(
        {"single_system.md": "Bad token {{foo.bar}}"},
        "malformed or unresolved",
    )
    _try_override(
        {"single_system.md": "Unclosed {{broken"},
        "malformed or unresolved",
    )
    _try_override(
        {"single_system.md": "Unexpected {{pr_number}}"},
        "placeholder mismatch",
    )
    _try_override(
        {"review_turn.md": "Missing vars {{title}}"},
        "placeholder mismatch",
    )
    _try_override(
        {"finalize_scout.md": "   \n\t  "},
        "rendered empty",
    )

    sym_dir = tmp_path / "symlink_case"
    sym_dir.mkdir()
    target = tmp_path / "outside.md"
    target.write_text("outside", encoding="utf-8")
    os.symlink(target, sym_dir / "finalize_scout.md")
    with pytest.raises(ValueError, match="Symlinked prompt"):
        load_prompt_registry(sym_dir)


def test_reviewer_prompts_dir_override_honored_locally_and_ignored_in_github_actions(
    tmp_path: Path,
) -> None:
    override_dir = tmp_path / "custom_prompts"
    override_dir.mkdir()
    custom_finalize = "Custom local finalize scout prompt."
    (override_dir / "finalize_scout.md").write_text(custom_finalize, encoding="utf-8")

    default_reg = load_prompt_registry()
    local_reg = load_prompt_registry(
        env={"REVIEWER_PROMPTS_DIR": str(override_dir), "GITHUB_ACTIONS": ""}
    )
    assert local_reg.get("finalize_scout") == custom_finalize
    assert local_reg.get("finalize_verdict") == default_reg.get("finalize_verdict")
    assert local_reg.hash("finalize_scout") != default_reg.hash("finalize_scout")

    ci_reg = load_prompt_registry(
        env={"REVIEWER_PROMPTS_DIR": str(override_dir), "GITHUB_ACTIONS": "true"}
    )
    assert ci_reg.get("finalize_scout") == default_reg.get("finalize_scout")
    assert ci_reg.hash("finalize_scout") == default_reg.hash("finalize_scout")


def test_no_inline_prompts_remain_in_python_modules() -> None:
    reviewer_root = DEFAULT_PROMPTS_DIR.parent
    forbidden_markers = (
        "SECURITY & PROMPT-INJECTION BOUNDARY",
        "PHASE 1 (CONTEXT SCOUT)",
        "PHASE 2 (FINAL JUDGE)",
        "Review Pull Request #",
        "Untrusted Advisory Data",
        "Inspection budget is complete",
        "Scout inspection budget is complete",
        "You maintain structured PR review criteria YAML files",
    )
    for rel in ("run_review.py", "harvest_criteria.py"):
        literals = _walk_string_constants(reviewer_root / rel)
        for marker in forbidden_markers:
            assert all(marker not in lit for lit in literals), (
                f"Inline prompt marker {marker!r} found in reviewer/{rel}"
            )


def test_flatten_system_instructions_handles_variants() -> None:
    assert flatten_system_instructions(None) == ""
    assert flatten_system_instructions("plain") == "plain"
    assert (
        flatten_system_instructions(
            SimpleNamespace(
                identity="ID",
                sections=[
                    SimpleNamespace(content="Sec 1"),
                    SimpleNamespace(content=""),
                    SimpleNamespace(content="Sec 2"),
                ],
            )
        )
        == "ID\n\nSec 1\n\nSec 2"
    )
    assert flatten_system_instructions(SimpleNamespace(text="custom body")) == "custom body"


def test_scout_and_judge_prompts_include_secret_cryptography_guidance() -> None:
    reg = load_prompt_registry()
    for sys_name in ("scout_system", "judge_system"):
        text = reg.get(sys_name)
        lowered = text.lower()
        assert "envelope encryption" in lowered or "envelope-encrypted" in lowered
        assert "one-way" in lowered and ("hash" in lowered)
        assert 'json:"-"' in text
        assert "firestore" in lowered and "rules" in lowered
        assert "multi-tenant" in lowered
        assert "single-user" in lowered
