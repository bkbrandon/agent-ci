"""Unit tests for scripts/build-skills.py and the shared Remote Antigravity skill catalog."""

from __future__ import annotations

import importlib.util
import json
import stat
import subprocess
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
    for expected_id in (
        "CORE-CORRECT-01",
        "SEC-SECRETS-01",
        "SEC-TENANT-01",
        "GO-CTX-01",
        "GO-ERR-01",
        "GO-RACE-01",
        "GO-TEST-01",
    ):
        assert expected_id in go_compiled

    # 2. Verify standalone direct-coding stack skills omit subagent base protocol and include criteria
    go_skill = (tmp_path / "go-standards" / "SKILL.md").read_text(encoding="utf-8")
    meta, body = builder.parse_frontmatter(go_skill)
    assert meta["name"] == "go-standards"
    assert "Go (*.go)" in meta["description"]
    assert "Shared Autonomous Senior Engineer Protocol" not in body
    assert "Role Specialization: `go-engineer`" in body
    for expected_id in (
        "CORE-CORRECT-01",
        "SEC-SECRETS-01",
        "SEC-TENANT-01",
        "GO-CTX-01",
        "GO-ERR-01",
        "GO-RACE-01",
        "GO-TEST-01",
    ):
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
        assert "SEC-SECRETS-01" in s_body
        assert "SEC-TENANT-01" in s_body
        assert "Shared Autonomous Senior Engineer Protocol" not in s_body

    # 3. Verify read-only security-auditor omits writable base engineer protocol
    auditor_compiled = (
        tmp_path / "agent-roster" / "compiled" / "security-auditor.md"
    ).read_text(encoding="utf-8")
    assert "write_tools=false" in auditor_compiled
    assert "Shared Autonomous Senior Engineer Protocol" not in auditor_compiled
    assert "SEC-SECRETS-01" in auditor_compiled
    assert "SEC-TENANT-01" in auditor_compiled
    assert "GHA-SEC-01" in auditor_compiled
    assert "INFRA-SCALEZERO-01" in auditor_compiled
    assert "TOFU-CLOUDRUN-01" in auditor_compiled
    assert "TOFU-HYGIENE-01" in auditor_compiled
    assert "FB-RULES-01" in auditor_compiled

    by_name = {item["name"]: item for item in summary}
    for skill_name in (
        "agent-roster",
        "go-standards",
        "ts-react-standards",
        "python-standards",
        "infra-standards",
    ):
        assert by_name[skill_name]["over_soft_cap"] is False, (
            f"{skill_name} exceeded soft cap: {by_name[skill_name]['soft_cap_warnings']}"
        )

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


def _write_minimal_skill_repo(
    root: Path,
    *,
    body_text: str = "# Demo\n",
    role_text: str | None = None,
) -> None:
    skill_dir = root / "skills" / "demo"
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Demo skill\n---\n" + body_text,
        encoding="utf-8",
    )
    entry: dict[str, Any] = {"name": "demo", "source_dir": "skills/demo"}
    if role_text is not None:
        (skill_dir / "agents").mkdir(exist_ok=True)
        (root / "criteria-packs").mkdir(exist_ok=True)
        (skill_dir / "agents" / "base.md").write_text("# Base\n", encoding="utf-8")
        (skill_dir / "agents" / "role.md").write_text(role_text, encoding="utf-8")
        (skill_dir / "roster.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "base_engineer_file": "agents/base.md",
                    "roles": {
                        "demo-engineer": {
                            "title": "Demo",
                            "description": "Demo engineer",
                            "prompt_file": "agents/role.md",
                            "include_base": True,
                            "criteria_packs": [],
                            "enable_write_tools": True,
                            "enable_mcp_tools": False,
                            "enable_subagent_tools": False,
                            "standalone_skill": {
                                "name": "demo-standards",
                                "description": "Demo standalone standards",
                            },
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        entry["compile_roster"] = "roster.json"
        entry["criteria_packs_dir"] = "criteria-packs"
    (root / "skills" / "manifest.json").write_text(
        json.dumps({"schema_version": 1, "skills": [entry]}),
        encoding="utf-8",
    )


def test_resolve_source_commit_valid_and_fallbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Unmocked directory outside any git repo degrades cleanly to "unknown".
    assert builder.resolve_source_commit(tmp_path) == "unknown"

    calls: list[tuple[list[str], dict[str, Any]]] = []

    def _fake_ok(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="0a8b020abcde\n", stderr=""
        )

    monkeypatch.setattr(builder.subprocess, "run", _fake_ok)
    assert builder.resolve_source_commit(tmp_path) == "0a8b020abcde"
    assert len(calls) == 1
    cmd, kwargs = calls[0]
    assert cmd == ["git", "-C", str(tmp_path), "rev-parse", "--short=12", "HEAD"]
    assert kwargs["timeout"] == 5
    assert kwargs["check"] is False
    assert not kwargs.get("shell", False)

    # Non-zero exit (e.g. unborn/empty repo) falls back to "unknown".
    monkeypatch.setattr(
        builder.subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(
            args=cmd, returncode=128, stdout="fatal: bad revision\n", stderr=""
        ),
    )
    assert builder.resolve_source_commit(tmp_path) == "unknown"

    # TimeoutExpired and OSError fall back to "unknown".
    def _raise_timeout(cmd: list[str], **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)

    monkeypatch.setattr(builder.subprocess, "run", _raise_timeout)
    assert builder.resolve_source_commit(tmp_path) == "unknown"

    def _raise_oserror(cmd: list[str], **kwargs: Any) -> Any:
        raise OSError("git not found")

    monkeypatch.setattr(builder.subprocess, "run", _raise_oserror)
    assert builder.resolve_source_commit(tmp_path) == "unknown"

    # Malformed / non-hex / uppercase / comment-injection outputs fall back to "unknown".
    for bad_stdout in (
        "",
        "not-a-sha\n",
        "abc123\n",
        "0A8B020ABCDE\n",
        "0a8b020 -->\n",
        ("a" * 41) + "\n",
    ):
        monkeypatch.setattr(
            builder.subprocess,
            "run",
            lambda cmd, out=bad_stdout, **kwargs: subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout=out, stderr=""
            ),
        )
        assert builder.resolve_source_commit(tmp_path) == "unknown"


def test_build_skills_stamps_commit_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_sha = builder.resolve_source_commit(REPO_ROOT)
    assert builder.COMMIT_SHA_RE.fullmatch(real_sha)

    real_out = tmp_path / "real_out"
    real_summary = builder.build_skills(REPO_ROOT, out_dir=real_out)
    assert all(item["source_commit"] == real_sha for item in real_summary)
    go_compiled = (real_out / "agent-roster" / "compiled" / "go-engineer.md").read_text(
        encoding="utf-8"
    )
    assert f"commit={real_sha} -->" in go_compiled
    go_skill = (real_out / "go-standards" / "SKILL.md").read_text(encoding="utf-8")
    assert f"commit={real_sha} -->" in go_skill

    # Repo outside git stamps commit=unknown in headers and summary.
    nogit_root = tmp_path / "nogit"
    nogit_out = tmp_path / "nogit_out"
    _write_minimal_skill_repo(nogit_root, role_text="# Role\n")
    nogit_summary = builder.build_skills(nogit_root, out_dir=nogit_out)
    assert all(item["source_commit"] == "unknown" for item in nogit_summary)
    compiled_role = (
        nogit_out / "demo" / "compiled" / "demo-engineer.md"
    ).read_text(encoding="utf-8")
    assert "commit=unknown -->" in compiled_role
    standalone_md = (nogit_out / "demo-standards" / "SKILL.md").read_text(encoding="utf-8")
    assert "commit=unknown -->" in standalone_md

    # Direct callers passing an unsafe string cannot break out of the HTML comment.
    direct = builder.compile_roster_prompts(
        nogit_root / "skills" / "demo",
        "roster.json",
        nogit_root / "criteria-packs",
        source_commit="bad --> injected",
    )
    assert "commit=unknown -->" in direct["demo-engineer"]
    assert "injected" not in direct["demo-engineer"]

    # Mocked SHA propagates cleanly into headers and summary.
    monkeypatch.setattr(builder, "resolve_source_commit", lambda _root: "deadbeef1234")
    mocked_out = tmp_path / "mocked_out"
    mocked_summary = builder.build_skills(nogit_root, out_dir=mocked_out)
    assert all(item["source_commit"] == "deadbeef1234" for item in mocked_summary)
    assert "commit=deadbeef1234 -->" in (
        mocked_out / "demo" / "compiled" / "demo-engineer.md"
    ).read_text(encoding="utf-8")
    assert "commit=deadbeef1234 -->" in (
        mocked_out / "demo-standards" / "SKILL.md"
    ).read_text(encoding="utf-8")


def test_skill_md_soft_cap_boundaries_and_cli_warning(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"

    # Exactly 14,000 bytes: no soft-cap warning, exit 0.
    _write_minimal_skill_repo(repo, body_text="x" * 14_000)
    summary = builder.build_skills(repo, out_dir=None)
    assert summary[0]["skill_md_bytes"] == 14_000
    assert summary[0]["over_soft_cap"] is False
    assert summary[0]["soft_cap_warnings"] == []
    assert builder.main(["--repo-root", str(repo), "validate"]) == 0
    captured = capsys.readouterr()
    assert "WARNING:" not in captured.err

    # 14,001 bytes: warning emitted on stderr, JSON stdout stays valid, exit 0.
    _write_minimal_skill_repo(repo, body_text="x" * 14_001)
    summary = builder.build_skills(repo, out_dir=None)
    assert summary[0]["skill_md_bytes"] == 14_001
    assert summary[0]["over_soft_cap"] is True
    assert len(summary[0]["soft_cap_warnings"]) == 1
    assert builder.main(["--repo-root", str(repo), "validate", "--json"]) == 0
    captured = capsys.readouterr()
    assert "WARNING:" in captured.err
    assert "14000-byte soft cap" in captured.err
    parsed = json.loads(captured.out)
    assert parsed[0]["over_soft_cap"] is True
    assert len(parsed[0]["soft_cap_warnings"]) == 1

    # Exactly 24,000 bytes: still passes with soft-cap warning.
    _write_minimal_skill_repo(repo, body_text="x" * 24_000)
    assert builder.main(["--repo-root", str(repo), "validate"]) == 0
    assert "WARNING:" in capsys.readouterr().err

    # 24,001 bytes: fails closed above hard cap.
    _write_minimal_skill_repo(repo, body_text="x" * 24_001)
    with pytest.raises(builder.SkillBuildError, match="24000-byte limit"):
        builder.build_skills(repo, out_dir=None)
    assert builder.main(["--repo-root", str(repo), "validate"]) == 1
    assert "ERROR:" in capsys.readouterr().err

    # Standalone skill exceeding 14,000 bytes reports warning in both validate and build.
    _write_minimal_skill_repo(repo, body_text="# Demo\n", role_text="r" * 14_001)
    for out_dir in (None, tmp_path / "standalone_out"):
        s_summary = builder.build_skills(repo, out_dir=out_dir)
        standalone_entry = next(i for i in s_summary if i["name"] == "demo-standards")
        assert standalone_entry["over_soft_cap"] is True
        assert len(standalone_entry["soft_cap_warnings"]) == 1
        assert standalone_entry["skill_md_bytes"] > 14_000

    # Real repo planner-engineer-workflow triggers soft cap without breaking validate.
    assert builder.main(["--repo-root", str(REPO_ROOT), "validate", "--json"]) == 0
    real_captured = capsys.readouterr()
    assert "planner-engineer-workflow" in real_captured.err
    real_parsed = json.loads(real_captured.out)
    workflow = next(i for i in real_parsed if i["name"] == "planner-engineer-workflow")
    assert workflow["over_soft_cap"] is True
    assert workflow["skill_md_bytes"] > builder.SOFT_SKILL_MD_BYTES


def test_security_hardening_propagates_to_roster_and_standalone_skills(
    tmp_path: Path,
) -> None:
    summary = builder.build_skills(REPO_ROOT, out_dir=tmp_path)
    by_name = {item["name"]: item for item in summary}

    for skill_name in (
        "agent-roster",
        "go-standards",
        "ts-react-standards",
        "python-standards",
        "infra-standards",
    ):
        assert by_name[skill_name]["over_soft_cap"] is False, (
            f"{skill_name} exceeded soft cap: {by_name[skill_name]['soft_cap_warnings']}"
        )

    auditor = (
        tmp_path / "agent-roster" / "compiled" / "security-auditor.md"
    ).read_text(encoding="utf-8")
    assert "packs=core,go,python,typescript-react,github-actions,gcp-cloudrun,opentofu,firebase" in auditor
    for cid in (
        "CORE-CORRECT-01",
        "GO-CTX-01",
        "PY-SEC-01",
        "TS-STRICT-01",
        "GHA-SEC-01",
        "INFRA-SCALEZERO-01",
        "TOFU-CLOUDRUN-01",
        "TOFU-HYGIENE-01",
        "FB-RULES-01",
    ):
        assert cid in auditor, f"security-auditor missing criterion {cid}"
    for marker in (
        "At-Rest Credential Cryptography & Multi-Tenant Isolation",
        "`Set`",
        "`Insert`",
        "`Update`",
        "AES-256-GCM",
        "uid:secretId",
        "absence-of-control",
    ):
        assert marker in auditor, f"security-auditor missing marker {marker!r}"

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
        assert "Multi-Tenant-First & At-Rest Secret Cryptography" in compiled
        assert "envelope-encrypt" in compiled

    go_skill = (tmp_path / "go-standards" / "SKILL.md").read_text(encoding="utf-8")
    assert "Multi-Tenant Isolation & Secret Persistence" in go_skill
    assert "uid:secretId" in go_skill

    infra_skill = (tmp_path / "infra-standards" / "SKILL.md").read_text(encoding="utf-8")
    assert "SEC-SECRETS-01" in infra_skill
    assert "TOFU-CLOUDRUN-01" in infra_skill
    assert "TOFU-HYGIENE-01" in infra_skill
    assert "least-privilege KMS keys" in infra_skill
