"""Loader, validator, layered pack resolver, and path-matcher for review criteria YAML."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
import re
from typing import Iterable

import jsonschema
import yaml

from reviewer.models import Criterion

DEFAULT_PACKS_DIR = Path(__file__).resolve().parent.parent / "criteria-packs"
DEFAULT_CRITERIA_DIR = DEFAULT_PACKS_DIR
DEFAULT_CRITERION_SCHEMA_PATH = DEFAULT_PACKS_DIR / "schemas" / "criterion.schema.json"


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a POSIX path glob (supporting ** recursive segments) into regex."""
    norm = pattern.lstrip("./")
    parts: list[str] = ["^"]
    i = 0
    n = len(norm)
    while i < n:
        ch = norm[i]
        if ch == "*":
            if i + 1 < n and norm[i + 1] == "*":
                if i + 2 < n and norm[i + 2] == "/":
                    parts.append("(?:.+/)?")
                    i += 3
                    continue
                parts.append(".*")
                i += 2
                continue
            parts.append("[^/]*")
            i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def matches_glob(rel_path: str, pattern: str) -> bool:
    """Return True if POSIX relative path matches glob pattern (supports **)."""
    clean_path = PurePosixPath(rel_path.lstrip("./")).as_posix()
    if clean_path == ".":
        return False
    return bool(_glob_to_regex(pattern).match(clean_path))


def matches_any_glob(rel_path: str, patterns: Iterable[str]) -> bool:
    """Return True if rel_path matches any glob in patterns."""
    return any(matches_glob(rel_path, p) for p in patterns)


def load_criterion_schema(schema_path: Path = DEFAULT_CRITERION_SCHEMA_PATH) -> dict:
    """Load the JSON Schema used to validate criteria YAML entries."""
    with schema_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def _load_criteria_from_yaml_files(
    yaml_files: Iterable[Path],
    schema: dict,
) -> list[Criterion]:
    seen_ids: set[str] = set()
    criteria: list[Criterion] = []
    for yf in yaml_files:
        with yf.open("r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
        if not isinstance(raw, dict) or not isinstance(raw.get("criteria"), list):
            raise ValueError(
                f"{yf} must be a YAML mapping with a top-level 'criteria' list"
            )
        for entry in raw["criteria"]:
            jsonschema.validate(instance=entry, schema=schema)
            crit = Criterion.model_validate(entry)
            if crit.id in seen_ids:
                raise ValueError(f"Duplicate criterion id {crit.id!r} in {yf}")
            seen_ids.add(crit.id)
            criteria.append(crit)
    return criteria


def load_all_criteria(
    criteria_dir: Path = DEFAULT_CRITERIA_DIR,
    schema_path: Path = DEFAULT_CRITERION_SCHEMA_PATH,
) -> list[Criterion]:
    """Load and schema-validate every *.yaml criteria file in criteria_dir."""
    if not criteria_dir.is_dir():
        raise FileNotFoundError(f"Criteria directory does not exist: {criteria_dir}")

    yaml_files = sorted(
        list(criteria_dir.glob("*.yaml")) + list(criteria_dir.glob("*.yml"))
    )
    if not yaml_files:
        raise ValueError(f"No criteria YAML files found in {criteria_dir}")

    schema = load_criterion_schema(schema_path)
    return _load_criteria_from_yaml_files(yaml_files, schema)


def load_layered_criteria(
    *,
    packs_dir: Path = DEFAULT_PACKS_DIR,
    pack_names: Iterable[str] = ("core",),
    local_dir: Path | None = None,
    disable_ids: Iterable[str] = (),
    schema_path: Path = DEFAULT_CRITERION_SCHEMA_PATH,
) -> list[Criterion]:
    """Load shared criteria packs and layer repo-local overrides/additions on top.

    - Duplicate criterion IDs within shared packs or within local_dir raise ValueError.
    - A criterion in local_dir with the same ID as a shared-pack criterion cleanly
      overrides the shared-pack entry in-place.
    - Any criterion whose ID is listed in disable_ids is omitted from the returned list.
    """
    schema = load_criterion_schema(schema_path)
    merged: dict[str, Criterion] = {}
    ordered_ids: list[str] = []

    pack_files: list[Path] = []
    for raw_name in pack_names:
        name = raw_name.strip()
        if not name:
            continue
        if Path(name).name != name:
            raise ValueError(f"Invalid criteria pack name {raw_name!r}")
        yml_candidate = packs_dir / f"{name}.yaml"
        if not yml_candidate.is_file():
            alt = packs_dir / f"{name}.yml"
            if alt.is_file():
                yml_candidate = alt
            else:
                raise FileNotFoundError(
                    f"Criteria pack {name!r} not found in {packs_dir}"
                )
        pack_files.append(yml_candidate)

    if pack_files:
        for crit in _load_criteria_from_yaml_files(pack_files, schema):
            merged[crit.id] = crit
            ordered_ids.append(crit.id)

    if local_dir is not None and local_dir.is_dir():
        local_files = sorted(
            list(local_dir.glob("*.yaml")) + list(local_dir.glob("*.yml"))
        )
        if local_files:
            for crit in _load_criteria_from_yaml_files(local_files, schema):
                if crit.id not in merged:
                    ordered_ids.append(crit.id)
                merged[crit.id] = crit

    disabled = {cid.strip() for cid in disable_ids if cid.strip()}
    return [merged[cid] for cid in ordered_ids if cid not in disabled]


def filter_criteria_for_paths(
    criteria: Iterable[Criterion], changed_paths: Iterable[str]
) -> list[Criterion]:
    """Return criteria applicable to at least one changed file path."""
    paths = [PurePosixPath(p.lstrip("./")).as_posix() for p in changed_paths if p]
    if not paths:
        return []

    matched: list[Criterion] = []
    for crit in criteria:
        for p in paths:
            if matches_any_glob(p, crit.applies_to) and not matches_any_glob(
                p, crit.exclude
            ):
                matched.append(crit)
                break
    return matched
