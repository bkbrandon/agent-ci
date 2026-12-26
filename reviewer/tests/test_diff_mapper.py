"""Tests for unified git diff parsing and GitHub inline comment partitioning."""

from __future__ import annotations

from reviewer.diff_mapper import (
    compute_diff_stats,
    is_lockfile_path,
    is_test_path,
    parse_unified_diff,
    partition_findings_for_github,
)
from reviewer.models import ReviewFinding

SAMPLE_DIFF = """diff --git a/api/internal/httpapi/handlers.go b/api/internal/httpapi/handlers.go
index 1111111..2222222 100644
--- a/api/internal/httpapi/handlers.go
+++ b/api/internal/httpapi/handlers.go
@@ -10,4 +10,6 @@ func handleSync() {
 \tctx := r.Context()
+\tif ctx == nil {
+\t\treturn
+\t}
 \tdoWork()
@@ -40,2 +42,3 @@ func handleHealth() {
 \twriteOK()
+\tlogDone()
 }
diff --git a/api/internal/httpapi/handlers_test.go b/api/internal/httpapi/handlers_test.go
new file mode 100644
index 0000000..3333333
--- /dev/null
+++ b/api/internal/httpapi/handlers_test.go
@@ -0,0 +1,4 @@
+package httpapi
+func TestSync() {
+  // assert
+}
"""


def test_parse_unified_diff_and_stats() -> None:
    diff_map = parse_unified_diff(SAMPLE_DIFF)
    assert set(diff_map.keys()) == {
        "api/internal/httpapi/handlers.go",
        "api/internal/httpapi/handlers_test.go",
    }

    h = diff_map["api/internal/httpapi/handlers.go"]
    assert len(h.hunks) == 2
    assert h.added_lines == 4
    assert 11 in h.valid_right_lines
    assert 43 in h.valid_right_lines
    assert 25 not in h.valid_right_lines

    stats = compute_diff_stats(diff_map)
    assert stats.non_test_files_changed == 1
    assert stats.test_files_changed == 1
    assert stats.non_test_loc_changed == 4
    assert stats.test_loc_changed == 4


def test_partition_findings_prevents_422_and_routes_all_severities() -> None:
    diff_with_deleted_and_binary = (
        SAMPLE_DIFF
        + "diff --git a/old.py b/old.py\n"
        + "deleted file mode 100644\n"
        + "--- a/old.py\n"
        + "+++ /dev/null\n"
        + "@@ -1,2 +0,0 @@\n"
        + "-x = 1\n"
        + "-y = 2\n"
        + "diff --git a/logo.png b/logo.png\n"
        + "Binary files a/logo.png and b/logo.png differ\n"
    )
    diff_map = parse_unified_diff(diff_with_deleted_and_binary)
    findings = [
        ReviewFinding(
            criterion_id="GO-CTX-01",
            severity="blocking",
            category="correctness",
            path="api/internal/httpapi/handlers.go",
            start_line=11,
            line=13,
            title="Nil context check",
            body="Request context is never nil; check ctx.Err() instead.",
        ),
        ReviewFinding(
            criterion_id="GO-ERR-01",
            severity="blocking",
            category="correctness",
            path="api/internal/httpapi/handlers.go",
            start_line=11,
            line=43,
            title="Missing error return",
            body="logDone failure is ignored.",
        ),
        ReviewFinding(
            criterion_id="CORE-CORRECT-01",
            severity="blocking",
            category="correctness",
            path="api/internal/httpapi/handlers.go",
            line=999,
            title="Out-of-hunk caller issue",
            body="Caller at line 999 assumes old return signature.",
        ),
        ReviewFinding(
            criterion_id="CORE-READ-01",
            severity="suggestion",
            category="readability",
            path="api/internal/httpapi/handlers.go",
            line=888,
            title="Out-of-hunk suggestion",
            body="Extract shared helper outside current hunk.",
        ),
        ReviewFinding(
            criterion_id="CORE-CORRECT-01",
            severity="nit",
            category="readability",
            path="old.py",
            line=1,
            title="Deleted file finding",
            body="Update callers referencing deleted file.",
        ),
        ReviewFinding(
            criterion_id="CORE-CORRECT-01",
            severity="suggestion",
            category="readability",
            path="logo.png",
            line=1,
            title="Binary file finding",
            body="Optimize binary asset size.",
        ),
        *[
            ReviewFinding(
                criterion_id="CORE-READ-01",
                severity="nit",
                category="readability",
                path="api/internal/httpapi/handlers.go",
                line=12,
                title=f"Minor naming tweak {i}",
                body="Consider clarifying variable name.",
            )
            for i in range(7)
        ],
    ]

    part = partition_findings_for_github(findings, diff_map, max_non_blocking=5)
    assert len(part.inline_blocking) == 9
    assert part.inline_blocking[0].start_line == 11
    assert part.inline_blocking[1].start_line is None
    assert [f.title for f in part.inline_blocking[2:]] == [
        f"Minor naming tweak {i}" for i in range(7)
    ]
    assert len(part.summary_blocking) == 4
    assert [f.title for f in part.summary_blocking] == [
        "Out-of-hunk caller issue",
        "Out-of-hunk suggestion",
        "Deleted file finding",
        "Binary file finding",
    ]
    assert part.non_blocking == []



def test_compute_diff_stats_excludes_lockfiles_and_supports_custom_patterns() -> None:
    assert is_lockfile_path("web/package-lock.json") is True
    assert is_lockfile_path("api/go.sum") is True
    assert is_lockfile_path("Cargo.lock") is True
    assert is_lockfile_path("bun.lockb", extra_lockfiles=("bun.lockb",)) is True
    assert is_lockfile_path("web/package.json") is False

    assert is_test_path("pkg/foo_test.go") is True
    assert is_test_path("eval/case1.go", extra_test_paths=("eval/**",)) is True
    assert is_test_path("pkg/foo.go") is False

    lock_adds = "\n".join(f'+"pkg-{i}": "1.0.0"' for i in range(400))
    diff_text = (
        "diff --git a/web/package.json b/web/package.json\n"
        "--- a/web/package.json\n"
        "+++ b/web/package.json\n"
        '@@ -10,1 +10,3 @@\n+"vitest": "^2.0.0"\n+"jsdom": "^25.0.0"\n'
        "diff --git a/web/package-lock.json b/web/package-lock.json\n"
        "--- a/web/package-lock.json\n"
        "+++ b/web/package-lock.json\n"
        f"@@ -1,1 +1,401 @@\n{lock_adds}\n"
    )
    diff_map = parse_unified_diff(diff_text)
    stats = compute_diff_stats(diff_map, extra_paths=["api/go.sum", "web/package.json"])
    assert stats.files_changed == 3
    assert stats.added_lines == 402
    assert stats.non_test_files_changed == 1
    assert stats.non_test_loc_changed == 2
