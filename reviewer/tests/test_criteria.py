"""Tests for structured criteria YAML loading, layering, JSON Schema validation, and path matching."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

from reviewer.criteria_loader import (
    DEFAULT_CRITERION_SCHEMA_PATH,
    DEFAULT_PACKS_DIR,
    filter_criteria_for_paths,
    load_all_criteria,
    load_layered_criteria,
    matches_glob,
)


def test_shipped_criteria_packs_validate_cleanly() -> None:
    criteria = load_layered_criteria(
        packs_dir=DEFAULT_PACKS_DIR,
        pack_names=[
            "core",
            "go",
            "typescript-react",
            "python",
            "gcp-cloudrun",
            "opentofu",
            "firebase",
            "github-actions",
            "ux-screenshots",
        ],
        schema_path=DEFAULT_CRITERION_SCHEMA_PATH,
    )
    assert len(criteria) >= 20
    by_id = {c.id: c for c in criteria}
    ids = set(by_id.keys())
    assert {
        "CORE-CORRECT-01",
        "TEST-ADEQUACY-01",
        "SEC-SECRETS-01",
        "SEC-TENANT-01",
        "GO-CTX-01",
        "TS-STRICT-01",
        "REACT-HOOKS-01",
        "PY-ERR-01",
        "PY-SEC-01",
        "INFRA-SCALEZERO-01",
        "TOFU-CLOUDRUN-01",
        "TOFU-HYGIENE-01",
        "FB-RULES-01",
        "GHA-SEC-01",
        "UX-SCREENSHOT-01",
    }.issubset(ids)
    for sec_id in ("SEC-SECRETS-01", "SEC-TENANT-01"):
        assert by_id[sec_id].default_severity == "blocking"
        assert by_id[sec_id].category == "security_privacy"
    assert by_id["TOFU-CLOUDRUN-01"].default_severity == "blocking"
    assert by_id["TOFU-CLOUDRUN-01"].category == "architecture"
    assert by_id["TOFU-HYGIENE-01"].default_severity == "blocking"
    assert by_id["TOFU-HYGIENE-01"].category == "security_privacy"


def test_security_secrets_and_tenant_criteria_matching_and_hygiene() -> None:
    criteria = load_layered_criteria(
        packs_dir=DEFAULT_PACKS_DIR,
        pack_names=["core", "go", "firebase"],
        schema_path=DEFAULT_CRITERION_SCHEMA_PATH,
    )
    by_id = {c.id: c for c in criteria}

    for target_path in (
        "api/internal/store/secrets.go",
        "services/auth/tokens.py",
        "web/src/lib/storage.ts",
        "migrations/001_secrets.sql",
        "firebase/firestore.rules",
    ):
        matched_ids = {c.id for c in filter_criteria_for_paths(criteria, [target_path])}
        assert "SEC-SECRETS-01" in matched_ids, f"SEC-SECRETS-01 missed {target_path}"
        assert "SEC-TENANT-01" in matched_ids, f"SEC-TENANT-01 missed {target_path}"

    for excluded_path in (
        "README.md",
        "docs/diagram.png",
        "go.sum",
        "package-lock.json",
        "api/internal/store/secrets_test.go",
        "web/src/lib/storage.test.ts",
        "tests/test_tokens.py",
    ):
        matched_ids = {c.id for c in filter_criteria_for_paths(criteria, [excluded_path])}
        assert "SEC-SECRETS-01" not in matched_ids, f"SEC-SECRETS-01 matched {excluded_path}"
        assert "SEC-TENANT-01" not in matched_ids, f"SEC-TENANT-01 matched {excluded_path}"

    fb_rules = by_id["FB-RULES-01"]
    assert "SEC-SECRETS-01" in fb_rules.check
    assert "envelope encryption" in fb_rules.check.lower()
    assert "multi-tenant-first" in fb_rules.check.lower()
    assert "per-uid" in fb_rules.check.lower()

    fb_offline = by_id["FB-OFFLINE-01"]
    assert "localStorage" in fb_offline.check
    assert "per UID" in fb_offline.check

    for pack_file in ("firebase.yaml", "go.yaml"):
        text = (DEFAULT_PACKS_DIR / pack_file).read_text(encoding="utf-8").lower()
        assert "rules alone are sufficient" not in text
        assert "single-user mode" not in text
        assert "single-user app" not in text


def test_filter_criteria_matches_language_and_excludes_test_only_rules() -> None:
    criteria = load_layered_criteria(
        packs_dir=DEFAULT_PACKS_DIR,
        pack_names=["core", "go", "typescript-react", "python", "firebase", "ux-screenshots"],
        schema_path=DEFAULT_CRITERION_SCHEMA_PATH,
    )

    go_prod = {c.id for c in filter_criteria_for_paths(criteria, ["api/internal/httpapi/handlers.go"])}
    assert "GO-CTX-01" in go_prod
    assert "GO-TEST-01" in go_prod
    assert "REACT-HOOKS-01" not in go_prod
    assert "FB-RULES-01" not in go_prod

    go_test_only = {c.id for c in filter_criteria_for_paths(criteria, ["pkg/service/handler_test.go"])}
    assert "TEST-EDGE-01" in go_test_only
    assert "GO-CTX-01" not in go_test_only
    assert "TEST-ADEQUACY-01" not in go_test_only

    ts_ui = {c.id for c in filter_criteria_for_paths(criteria, ["web/src/components/TodayView.tsx"])}
    assert "REACT-HOOKS-01" in ts_ui
    assert "UX-SCREENSHOT-01" in ts_ui
    assert "GO-CTX-01" not in ts_ui

    py_prod = {c.id for c in filter_criteria_for_paths(criteria, ["reviewer/risk.py"])}
    assert "PY-ERR-01" in py_prod
    assert "PY-SEC-01" in py_prod

    fb_paths = {c.id for c in filter_criteria_for_paths(criteria, ["firebase/firestore.rules"])}
    assert "FB-RULES-01" in fb_paths


def test_opentofu_criteria_matching() -> None:
    criteria = load_layered_criteria(
        packs_dir=DEFAULT_PACKS_DIR,
        pack_names=["opentofu"],
        schema_path=DEFAULT_CRITERION_SCHEMA_PATH,
    )
    assert {c.id for c in criteria} == {"TOFU-CLOUDRUN-01", "TOFU-HYGIENE-01"}

    tf_ids = {
        c.id
        for c in filter_criteria_for_paths(
            criteria, ["infra/tofu/modules/env/cloud_run.tf"]
        )
    }
    assert tf_ids == {"TOFU-CLOUDRUN-01", "TOFU-HYGIENE-01"}

    deploy_wf_ids = {
        c.id
        for c in filter_criteria_for_paths(
            criteria, [".github/workflows/deploy-api.yml"]
        )
    }
    assert deploy_wf_ids == {"TOFU-CLOUDRUN-01"}

    makefile_ids = {
        c.id for c in filter_criteria_for_paths(criteria, ["infra/Makefile"])
    }
    assert makefile_ids == {"TOFU-CLOUDRUN-01"}

    tfvars_ids = {
        c.id
        for c in filter_criteria_for_paths(
            criteria, ["envs/prod/terraform.tfvars.example"]
        )
    }
    assert tfvars_ids == {"TOFU-HYGIENE-01"}

    for hygiene_only_path in (
        "envs/prod/terraform.tfstate",
        "envs/prod/terraform.tfstate.backup",
        "envs/prod/.terraform.lock.hcl",
    ):
        matched_ids = {
            c.id for c in filter_criteria_for_paths(criteria, [hygiene_only_path])
        }
        assert matched_ids == {"TOFU-HYGIENE-01"}, f"unexpected match for {hygiene_only_path}: {matched_ids}"

    assert filter_criteria_for_paths(criteria, ["README.md"]) == []
    assert filter_criteria_for_paths(criteria, [".github/workflows/ci.yml"]) == []


def test_layered_criteria_override_and_disable_ids(tmp_path: Path) -> None:
    local_dir = tmp_path / "local"
    local_dir.mkdir()
    (local_dir / "custom.yaml").write_text(
        """
criteria:
  - id: GO-CTX-01
    applies_to: ["services/**/*.go"]
    exclude: ["**/*_test.go"]
    category: correctness
    default_severity: blocking
    title: Overridden Go context rule for services directory
    check: Propagate context.Context across service handlers cleanly.
    why: Prevents leaked background work across RPC boundaries.
  - id: DOMAIN-CUSTOM-01
    applies_to: ["services/**/*.go"]
    category: architecture
    default_severity: blocking
    title: Custom domain invariant check
    check: Validate ledger double-entry totals before commit.
    why: Guarantees accounting balance invariants on writes.
""",
        encoding="utf-8",
    )

    merged = load_layered_criteria(
        packs_dir=DEFAULT_PACKS_DIR,
        pack_names=["core", "go"],
        local_dir=local_dir,
        disable_ids=["CORE-READ-01"],
        schema_path=DEFAULT_CRITERION_SCHEMA_PATH,
    )
    by_id = {c.id: c for c in merged}
    assert "CORE-READ-01" not in by_id
    assert by_id["GO-CTX-01"].applies_to == ["services/**/*.go"]
    assert "DOMAIN-CUSTOM-01" in by_id


def test_glob_matching_recursive_and_root_files() -> None:
    assert matches_glob("api/internal/auth/middleware.go", "api/**/*.go")
    assert matches_glob("api/main.go", "api/**/*.go")
    assert matches_glob("main.go", "**/*.go")
    assert not matches_glob("web/src/App.tsx", "**/*.go")
    assert matches_glob("README.md", "**/*")


def test_duplicate_criterion_id_rejected(tmp_path: Path) -> None:
    cdir = tmp_path / "criteria"
    cdir.mkdir()
    dup = """
criteria:
  - id: GO-DUP-01
    applies_to: ["**/*.go"]
    category: correctness
    default_severity: blocking
    title: Valid criterion title
    check: Detailed check explanation exceeding ten chars.
    why: Detailed rationale explanation exceeding ten chars.
"""
    (cdir / "a.yaml").write_text(dup, encoding="utf-8")
    (cdir / "b.yaml").write_text(dup, encoding="utf-8")

    with pytest.raises(ValueError, match="Duplicate criterion id"):
        load_all_criteria(cdir, DEFAULT_CRITERION_SCHEMA_PATH)


def test_verdict_schema_file_is_valid_json() -> None:
    from reviewer.models import ReviewFinding

    schema_path = (
        DEFAULT_CRITERION_SCHEMA_PATH.parent / "review_verdict.schema.json"
    )
    data = json.loads(schema_path.read_text(encoding="utf-8"))
    assert data["title"] == "PRReviewVerdict"
    assert "risk_assessment" in data["required"]
    finding_props = data["properties"]["findings"]["items"]["properties"]
    assert finding_props["thread_id"] == {"type": ["string", "null"]}
    f = ReviewFinding(
        criterion_id="CORE-CORRECT-01",
        severity="blocking",
        category="correctness",
        path="api/main.go",
        line=10,
        title="Still unfixed",
        body="Bug remains after reply.",
        thread_id="PRRT_123",
    )
    assert f.thread_id == "PRRT_123"


def test_cli_validate_criteria_does_not_import_sdk() -> None:
    code = (
        "import sys; "
        "import reviewer.cli as c; "
        "assert c.main(['validate-criteria', '--packs', 'core,go,python']) == 0; "
        "assert 'google.antigravity' not in sys.modules; "
        "assert 'reviewer.prompts' in sys.modules; "
        "assert 'reviewer.run_review' not in sys.modules; "
        "assert 'reviewer.harvest_criteria' not in sys.modules"
    )
    subprocess.run([sys.executable, "-c", code], check=True)


def test_cli_fast_track_and_cleanup_do_not_import_sdk() -> None:
    code = textwrap.dedent(
        """\
        import sys
        from reviewer.github_client import GitHubAppClient
        import reviewer.cli as c

        class _Stub(GitHubAppClient):
            def __init__(self):
                super().__init__(
                    "example/sample-repo",
                    token="tok",
                    reviewer_login="sample-agent[bot]",
                )

            def get_pull_request(self, pr_number):
                return {
                    "number": pr_number,
                    "state": "closed",
                    "merged": True,
                    "body": "Closes #77",
                }

            def remove_issue_label(self, issue_number, label):
                return issue_number == 77

        GitHubAppClient.agent_from_env = classmethod(lambda cls, repo: _Stub())
        assert c.main(["fast-track-merge", "--repo", "example/sample-repo", "--pr", "12"]) == 0
        assert c.main(["cleanup-merged-pr", "--repo", "example/sample-repo", "--pr", "12"]) == 0
        assert "google.antigravity" not in sys.modules
        assert "reviewer.run_review" not in sys.modules
        assert "reviewer.harvest_criteria" not in sys.modules
        """
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    assert '"already_merged"' in proc.stdout
    assert "77" in proc.stdout
