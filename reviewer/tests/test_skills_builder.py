"""Unit tests for scripts/build-skills.py and the shared Remote Antigravity skill catalog."""

from __future__ import annotations

import importlib.util
import json
import stat
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "build-skills.py"


def _load_builder() -> Any:
    spec = importlib.util.spec_from_file_location("build_skills", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = _load_builder()


def test_validate_repo_skills_manifest_succeeds() -> None:
    summary = builder.build_skills(REPO_ROOT, out_dir=None)
    names = {item["name"] for item in summary}
    assert names == {
        "agent-roster",
        "go-standards",
        "infra-standards",
        "planner-engineer-workflow",
        "python-standards",
        "ts-react-standards",
        "zero-pii-release",
    }

    roster_entry = next(i for i in summary if i["name"] == "agent-roster")
    assert set(roster_entry["compiled_roles"]) == {
        "general-engineer",
        "go-engineer",
        "infra-engineer",
        "python-engineer",
        "security-auditor",
        "ts-react-engineer",
    }


def test_build_skills_assembles_compiled_roles_and_scripts(tmp_path: Path) -> None:
    summary = builder.build_skills(REPO_ROOT, out_dir=tmp_path)
    assert len(summary) == 7

    # 1. Verify agent-roster compiled go-engineer merges base + role + criteria-packs/go.yaml
    go_compiled = (tmp_path / "agent-roster" / "compiled" / "go-engineer.md").read_text(
        encoding="utf-8"
    )
    assert "role=go-engineer" in go_compiled
    assert "Shared Autonomous Senior Engineer Protocol" in go_compiled
    assert "Role Specialization: `go-engineer`" in go_compiled
    for expected_id in ("CORE-CORRECT-01", "GO-CTX-01", "GO-ERR-01", "GO-RACE-01", "GO-TEST-01"):
        assert expected_id in go_compiled

    # 2. Verify standalone direct-coding stack skills omit subagent base protocol and include criteria
    go_skill = (tmp_path / "go-standards" / "SKILL.md").read_text(encoding="utf-8")
    meta, body = builder.parse_frontmatter(go_skill)
    assert meta["name"] == "go-standards"
    assert "Go (*.go)" in meta["description"]
    assert "Shared Autonomous Senior Engineer Protocol" not in body
    assert "Role Specialization: `go-engineer`" in body
    for expected_id in ("CORE-CORRECT-01", "GO-CTX-01", "GO-ERR-01", "GO-RACE-01", "GO-TEST-01"):
        assert expected_id in body

    for skill_name, expected_id in (
        ("ts-react-standards", "REACT-HOOKS-01"),
        ("python-standards", "PY-SEC-01"),
        ("infra-standards", "GHA-SEC-01"),
    ):
        text = (tmp_path / skill_name / "SKILL.md").read_text(encoding="utf-8")
        s_meta, s_body = builder.parse_frontmatter(text)
        assert s_meta["name"] == skill_name
        assert expected_id in s_body
        assert "Shared Autonomous Senior Engineer Protocol" not in s_body

    # 3. Verify read-only security-auditor omits writable base engineer protocol
    auditor_compiled = (
        tmp_path / "agent-roster" / "compiled" / "security-auditor.md"
    ).read_text(encoding="utf-8")
    assert "write_tools=false" in auditor_compiled
    assert "Shared Autonomous Senior Engineer Protocol" not in auditor_compiled
    assert "GHA-SEC-01" in auditor_compiled
    assert "INFRA-SCALEZERO-01" in auditor_compiled
    assert "FB-RULES-01" in auditor_compiled

    # 4. Verify planner-engineer-workflow bundles executable root bot scripts byte-for-byte
    for script_name in ("bot-gh", "upload-pr-screenshot"):
        bundled = tmp_path / "planner-engineer-workflow" / "scripts" / script_name
        original = REPO_ROOT / "scripts" / script_name
        assert bundled.is_file()
        assert bundled.read_bytes() == original.read_bytes()
        assert bundled.stat().st_mode & stat.S_IXUSR


def test_stdlib_criteria_parser_matches_pyyaml_for_all_packs() -> None:
    packs_dir = REPO_ROOT / "criteria-packs"
    pack_files = sorted(packs_dir.glob("*.yaml"))
    assert pack_files, "Expected at least one criteria pack"

    for pack_file in pack_files:
        text = pack_file.read_text(encoding="utf-8")
        stdlib_cards = builder._parse_criteria_yaml_stdlib(text, pack_file)
        pyyaml_cards = builder.load_criteria_pack(pack_file)
        assert [c["id"] for c in stdlib_cards] == [c["id"] for c in pyyaml_cards]
        for s_card, y_card in zip(stdlib_cards, pyyaml_cards, strict=True):
            assert s_card["default_severity"] == y_card["default_severity"]
            assert s_card["title"] == y_card["title"]
            assert " ".join(s_card["check"].split()) == " ".join(str(y_card["check"]).split())


def test_rejects_path_traversal_in_manifest(tmp_path: Path) -> None:
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "skills": [{"name": "evil", "source_dir": "../outside"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(builder.SkillBuildError, match="escapes base directory"):
        builder.build_skills(tmp_path, out_dir=None)


def test_rejects_missing_criteria_pack_and_oversized_skill_md(tmp_path: Path) -> None:
    skill_dir = tmp_path / "skills" / "demo"
    (skill_dir / "agents").mkdir(parents=True)
    (tmp_path / "criteria-packs").mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Demo skill\n---\n" + ("x" * 24_001),
        encoding="utf-8",
    )
    (tmp_path / "skills" / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "skills": [{"name": "demo", "source_dir": "skills/demo"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(builder.SkillBuildError, match="24000-byte limit"):
        builder.build_skills(tmp_path, out_dir=None)

    # Fix SKILL.md size, test missing criteria pack error
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Demo skill\n---\n# Demo\n",
        encoding="utf-8",
    )
    (skill_dir / "agents" / "base.md").write_text("# Base\n", encoding="utf-8")
    (skill_dir / "agents" / "role.md").write_text("# Role\n", encoding="utf-8")
    (skill_dir / "roster.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "base_engineer_file": "agents/base.md",
                "roles": {
                    "go-engineer": {
                        "title": "Go",
                        "description": "Go engineer",
                        "prompt_file": "agents/role.md",
                        "include_base": True,
                        "criteria_packs": ["nonexistent-pack"],
                        "enable_write_tools": True,
                        "enable_mcp_tools": False,
                        "enable_subagent_tools": False,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "skills" / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "skills": [
                    {
                        "name": "demo",
                        "source_dir": "skills/demo",
                        "compile_roster": "roster.json",
                        "criteria_packs_dir": "criteria-packs",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(builder.SkillBuildError, match="Criteria pack not found"):
        builder.build_skills(tmp_path, out_dir=None)


def test_cli_build_and_validate_exit_codes(tmp_path: Path) -> None:
    assert builder.main(["--repo-root", str(REPO_ROOT), "validate", "--json"]) == 0
    assert (
        builder.main(
            [
                "--repo-root",
                str(REPO_ROOT),
                "build",
                "--out",
                str(tmp_path),
                "--skill",
                "go-standards",
            ]
        )
        == 0
    )
    assert (tmp_path / "go-standards" / "SKILL.md").is_file()
    assert not (tmp_path / "agent-roster").exists()
    assert not (tmp_path / "planner-engineer-workflow").exists()
    assert (
        builder.main(
            [
                "--repo-root",
                str(REPO_ROOT),
                "build",
                "--out",
                str(tmp_path),
                "--skill",
                "does-not-exist",
            ]
        )
        == 1
    )


def test_rejects_standalone_skill_name_collision(tmp_path: Path) -> None:
    skill_dir = tmp_path / "skills" / "demo"
    (skill_dir / "agents").mkdir(parents=True)
    (tmp_path / "criteria-packs").mkdir()
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Demo skill\n---\n# Demo\n",
        encoding="utf-8",
    )
    (skill_dir / "agents" / "base.md").write_text("# Base\n", encoding="utf-8")
    (skill_dir / "agents" / "role.md").write_text("# Role\n", encoding="utf-8")
    (skill_dir / "roster.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "base_engineer_file": "agents/base.md",
                "roles": {
                    "go-engineer": {
                        "title": "Go",
                        "description": "Go engineer",
                        "prompt_file": "agents/role.md",
                        "include_base": True,
                        "criteria_packs": [],
                        "enable_write_tools": True,
                        "enable_mcp_tools": False,
                        "enable_subagent_tools": False,
                        "standalone_skill": {
                            "name": "demo",
                            "description": "Collides with parent skill name",
                        },
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "skills" / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "skills": [
                    {
                        "name": "demo",
                        "source_dir": "skills/demo",
                        "compile_roster": "roster.json",
                        "criteria_packs_dir": "criteria-packs",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(builder.SkillBuildError, match="collides with existing skill"):
        builder.build_skills(tmp_path, out_dir=None)


def test_proof_based_protocol_propagates_to_compiled_skills(tmp_path: Path) -> None:
    builder.build_skills(REPO_ROOT, out_dir=tmp_path)

    write_roles = (
        "general-engineer",
        "go-engineer",
        "infra-engineer",
        "python-engineer",
        "ts-react-engineer",
    )
    for role in write_roles:
        compiled = (tmp_path / "agent-roster" / "compiled" / f"{role}.md").read_text(
            encoding="utf-8"
        )
        for marker in (
            "## Invariants & Proof Obligations",
            "Falsifiable Witness Rule",
            "Anti-Gaming Invariant",
            "Invariants & witnesses",
            "`specs/`",
        ):
            assert marker in compiled, f"{role} missing {marker!r}"

    auditor = (
        tmp_path / "agent-roster" / "compiled" / "security-auditor.md"
    ).read_text(encoding="utf-8")
    assert "Anti-Gaming & Verification Gaps" in auditor
    assert "`specs/`" in auditor
    assert "Falsifiable Witness Rule" not in auditor

    expected_stack_markers = {
        "python-standards": ("Hypothesis", "CrossHair", ".hypothesis/"),
        "go-standards": ("testing.F", "rapid"),
        "ts-react-standards": ("fast-check",),
    }
    for skill_name, markers in expected_stack_markers.items():
        skill_text = (tmp_path / skill_name / "SKILL.md").read_text(encoding="utf-8")
        for marker in markers:
            assert marker in skill_text, f"{skill_name} missing {marker!r}"

    workflow_text = (
        tmp_path / "planner-engineer-workflow" / "SKILL.md"
    ).read_text(encoding="utf-8")
    for marker in (
        "## Invariants & Proof Obligations",
        "Pre-Dispatch Spec Red-Team",
        "`specs/`",
        "Red→Green",
    ):
        assert marker in workflow_text, f"planner-engineer-workflow missing {marker!r}"
