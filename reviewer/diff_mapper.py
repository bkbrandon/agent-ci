"""Unified git diff parser and GitHub line-mapping / finding-partitioning helpers."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
import subprocess
from typing import Iterable

from reviewer.criteria_loader import matches_glob
from reviewer.models import DiffFile, DiffHunk, DiffStats, ReviewFinding

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_LOCKFILE_NAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "go.sum",
        "poetry.lock",
        "uv.lock",
        "Cargo.lock",
        "Gemfile.lock",
        "composer.lock",
        "flake.lock",
        "Pipfile.lock",
    }
)


def is_lockfile_path(
    rel_path: str, extra_lockfiles: Iterable[str] = ()
) -> bool:
    """Return True if rel_path is an auto-generated dependency lockfile."""
    clean = PurePosixPath(rel_path.lstrip("./")).as_posix()
    base = clean.rsplit("/", 1)[-1]
    extra = {x.strip() for x in extra_lockfiles if x.strip()}
    if base in _LOCKFILE_NAMES or base in extra or clean in extra:
        return True
    return any(
        ("*" in pat or "/" in pat) and matches_glob(clean, pat)
        for pat in extra
    )


def is_test_path(
    rel_path: str, extra_test_paths: Iterable[str] = ()
) -> bool:
    """Return True if rel_path is a test or fixture file rather than production code."""
    norm = PurePosixPath(rel_path.lstrip("./")).as_posix()
    parts = norm.split("/")
    base = parts[-1]
    if (
        any(seg in {"tests", "test", "__tests__"} for seg in parts[:-1])
        or base.endswith("_test.go")
        or base.endswith("_test.py")
        or base.endswith("_test.rs")
        or ".test." in base
        or ".spec." in base
        or base.startswith("test_")
    ):
        return True

    for pat in extra_test_paths:
        clean_pat = pat.strip()
        if not clean_pat:
            continue
        if clean_pat.endswith("/") and norm.startswith(clean_pat.lstrip("./")):
            return True
        if matches_glob(norm, clean_pat):
            return True
    return False


def parse_unified_diff(diff_text: str) -> dict[str, DiffFile]:
    """Parse `git diff --unified=...` output into a path-indexed DiffFile map."""
    files: dict[str, DiffFile] = {}
    current: DiffFile | None = None

    cur_new_line = 0
    cur_old_count = 0
    cur_new_start = 0
    cur_new_count = 0
    cur_old_start = 0
    hunk_lines: set[int] = set()
    in_hunk = False

    def flush_hunk() -> None:
        nonlocal in_hunk, hunk_lines
        if current is not None and in_hunk:
            current.hunks.append(
                DiffHunk(
                    old_start=cur_old_start,
                    old_count=cur_old_count,
                    new_start=cur_new_start,
                    new_count=cur_new_count,
                    valid_right_lines=frozenset(hunk_lines),
                )
            )
        in_hunk = False
        hunk_lines = set()

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            flush_hunk()
            parts = raw_line.split(" ")
            b_path = parts[-1][2:] if len(parts) >= 4 and parts[-1].startswith("b/") else ""
            a_path = parts[2][2:] if len(parts) >= 4 and parts[2].startswith("a/") else ""
            current = DiffFile(path=b_path or a_path, old_path=a_path or None)
            if current.path:
                files[current.path] = current
            continue

        if current is None:
            continue

        if not in_hunk:
            if raw_line.startswith("new file mode "):
                current.is_new = True
                continue
            if raw_line.startswith("deleted file mode "):
                current.is_deleted = True
                continue
            if raw_line.startswith("Binary files "):
                current.is_binary = True
                continue
            if raw_line.startswith("--- "):
                old_p = raw_line[4:].strip()
                if old_p == "/dev/null":
                    current.is_new = True
                    current.old_path = None
                elif old_p.startswith("a/"):
                    current.old_path = old_p[2:]
                continue
            if raw_line.startswith("+++ "):
                new_p = raw_line[4:].strip()
                if new_p == "/dev/null":
                    current.is_deleted = True
                else:
                    clean_new = new_p[2:] if new_p.startswith("b/") else new_p
                    if current.path and current.path != clean_new and current.path in files:
                        del files[current.path]
                    current.path = clean_new
                    files[clean_new] = current
                continue

        m = _HUNK_RE.match(raw_line)
        if m:
            flush_hunk()
            cur_old_start = int(m.group(1))
            cur_old_count = int(m.group(2) or "1")
            cur_new_start = int(m.group(3))
            cur_new_count = int(m.group(4) or "1")
            cur_new_line = cur_new_start
            in_hunk = True
            continue

        if not in_hunk:
            continue

        if raw_line.startswith("+"):
            hunk_lines.add(cur_new_line)
            current.added_lines += 1
            cur_new_line += 1
        elif raw_line.startswith("-"):
            current.deleted_lines += 1
        elif raw_line.startswith(" "):
            hunk_lines.add(cur_new_line)
            cur_new_line += 1
        elif raw_line.startswith("\\ No newline at end of file"):
            continue

    flush_hunk()
    return files


def compute_diff_stats(
    diff_map: dict[str, DiffFile],
    extra_paths: Iterable[str] = (),
    *,
    extra_test_paths: Iterable[str] = (),
    extra_lockfiles: Iterable[str] = (),
) -> DiffStats:
    """Compute churn and test vs non-test counts from parsed DiffFiles."""
    seen: set[str] = set()
    stats = DiffStats()
    for path, df in diff_map.items():
        seen.add(path)
        churn = df.added_lines + df.deleted_lines
        stats.files_changed += 1
        stats.added_lines += df.added_lines
        stats.deleted_lines += df.deleted_lines
        if is_test_path(path, extra_test_paths=extra_test_paths):
            stats.test_files_changed += 1
            stats.test_loc_changed += churn
        elif not is_lockfile_path(path, extra_lockfiles=extra_lockfiles):
            stats.non_test_files_changed += 1
            stats.non_test_loc_changed += churn

    for p in extra_paths:
        norm = p.lstrip("./")
        if norm and norm not in seen:
            seen.add(norm)
            stats.files_changed += 1
            if is_test_path(norm, extra_test_paths=extra_test_paths):
                stats.test_files_changed += 1
            elif not is_lockfile_path(norm, extra_lockfiles=extra_lockfiles):
                stats.non_test_files_changed += 1
    return stats


def run_git_diff(repo_dir: Path, base_ref: str, head_ref: str = "HEAD") -> str:
    """Execute read-only git diff between base_ref and head_ref inside repo_dir."""
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "diff", "--unified=3", f"{base_ref}...{head_ref}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        proc2 = subprocess.run(
            ["git", "-C", str(repo_dir), "diff", "--unified=3", base_ref, head_ref],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc2.returncode != 0:
            raise RuntimeError(
                f"git diff failed: {proc2.stderr.strip() or proc.stderr.strip()}"
            )
        return proc2.stdout
    return proc.stdout


@dataclass
class PartitionedFindings:
    """Actionable findings routed between inline PR threads and standalone PR comments."""

    inline_blocking: list[ReviewFinding]
    summary_blocking: list[ReviewFinding]
    non_blocking: list[ReviewFinding]


def partition_findings_for_github(
    findings: Iterable[ReviewFinding],
    diff_map: dict[str, DiffFile],
    max_non_blocking: int = 5,
) -> PartitionedFindings:
    """Validate diff hunk bounds for all findings so GitHub Review API never rejects with HTTP 422.

    Every finding regardless of severity (`blocking`, `suggestion`, `nit`) is routed as an
    actionable comment: in-diff findings go to `inline_blocking` and out-of-diff / deleted /
    binary findings go to `summary_blocking`. `non_blocking` is always empty; `max_non_blocking`
    is retained strictly for call-site backward compatibility.
    """
    _ = max_non_blocking
    inline_blocking: list[ReviewFinding] = []
    summary_blocking: list[ReviewFinding] = []

    for f in findings:
        df = diff_map.get(f.path.lstrip("./"))
        if df is None or df.is_deleted or df.is_binary:
            summary_blocking.append(f)
            continue

        hunk = df.find_hunk_for_line(f.line)
        if hunk is None:
            summary_blocking.append(f)
            continue

        clean_start = f.start_line
        if clean_start is not None:
            if clean_start >= f.line or clean_start not in hunk.valid_right_lines:
                clean_start = None

        inline_blocking.append(f.model_copy(update={"start_line": clean_start}))

    return PartitionedFindings(
        inline_blocking=inline_blocking,
        summary_blocking=summary_blocking,
        non_blocking=[],
    )

