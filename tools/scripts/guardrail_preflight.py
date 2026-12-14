#!/usr/bin/env python3
"""Unified fast local preflight gate for rafael-arkhe/arkhe-os.

Validates every tracked Cargo.toml with Python 3.12+ stdlib `tomllib` (exact
file and line errors on duplicate keys or syntax errors) and runs all fast
Python repository guardrails in a single command.

Uses only the Python 3.10+ standard library.
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOML_ERR_LINE_RE = re.compile(r"\(at line (\d+)")
CONFLICT_SKIP_DIRS = frozenset(
    {
        ".git",
        "target",
        "node_modules",
        ".guardrail-hub-tools",
        ".venv",
        "venv",
        ".lake",
        "dist",
        "build",
        ".next",
        "__pycache__",
        "archive",
    }
)

# Construct conflict marker patterns dynamically so this script does not contain
# literal 7-character conflict markers.
_LEFT_MARKER = "<" * 7
_MID_MARKER = "=" * 7
_BASE_MARKER = "|" * 7
_RIGHT_MARKER = ">" * 7

_CONFLICT_START_RE = re.compile(rf"^{re.escape(_LEFT_MARKER)}(?: .*)?$")
_CONFLICT_BASE_RE = re.compile(rf"^{re.escape(_BASE_MARKER)}(?: .*)?$")
_CONFLICT_MID_RE = re.compile(rf"^{re.escape(_MID_MARKER)}$")
_CONFLICT_END_RE = re.compile(rf"^{re.escape(_RIGHT_MARKER)}(?: .*)?$")

PREFLIGHT_STEPS: list[tuple[str, list[str]]] = [
    ("telemetry-deps", [sys.executable, "scripts/ci/check_telemetry_deps.py"]),
    ("ptbr-hygiene", [sys.executable, "tools/scripts/check_ptbr_hygiene.py"]),
    ("pt-br-locale", [sys.executable, "scripts/ci/check_pt_br_locale.py"]),
    (
        "architecture-registry",
        [
            sys.executable,
            "scripts/check_architecture_registry.py",
            "--repo",
            "rafael-arkhe/arkhe-os",
        ],
    ),
    (
        "docs-i18n-parity",
        [sys.executable, "scripts/check_docs_i18n_parity.py", "--mode", "strict"],
    ),
]


def _find_line_number(text: str, needle: str, default: int = 1) -> int:
    if not needle:
        return default
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return idx
    return default


def _expand_workspace_members(
    workspace_dir: Path,
    members: list[str],
    excludes: list[str],
) -> tuple[list[Path], list[tuple[str, str]]]:
    resolved: list[Path] = []
    errors: list[tuple[str, str]] = []
    seen: set[Path] = set()

    def is_excluded(rel_posix: str) -> bool:
        for pat in excludes:
            norm = pat.rstrip("/")
            if fnmatch.fnmatch(rel_posix, norm) or rel_posix.startswith(norm + "/"):
                return True
        return False

    for pattern in members:
        norm_pattern = pattern.rstrip("/")
        if any(ch in norm_pattern for ch in "*?["):
            matches = sorted(workspace_dir.glob(norm_pattern))
            dir_matches = [m for m in matches if m.is_dir()]
            if not dir_matches:
                errors.append(
                    (pattern, f"workspace member glob {pattern!r} matched no directories")
                )
                continue
            for match in dir_matches:
                rel_posix = match.relative_to(workspace_dir).as_posix()
                if is_excluded(rel_posix):
                    continue
                manifest = match / "Cargo.toml"
                if manifest.is_file() and manifest not in seen:
                    seen.add(manifest)
                    resolved.append(manifest)
        else:
            member_dir = workspace_dir / norm_pattern
            rel_posix = Path(norm_pattern).as_posix()
            if is_excluded(rel_posix):
                continue
            manifest = member_dir / "Cargo.toml"
            if not manifest.is_file():
                errors.append(
                    (
                        pattern,
                        f"workspace member {pattern!r} is missing "
                        f"'{manifest.relative_to(workspace_dir).as_posix()}'",
                    )
                )
                continue
            if manifest not in seen:
                seen.add(manifest)
                resolved.append(manifest)

    return resolved, errors


def _collect_optional_dependencies(data: dict[str, object]) -> set[str]:
    optional_deps: set[str] = set()

    def _scan_table(table: object) -> None:
        if not isinstance(table, dict):
            return
        for dep_name, dep_spec in table.items():
            if isinstance(dep_spec, dict) and dep_spec.get("optional") is True:
                optional_deps.add(str(dep_name))

    _scan_table(data.get("dependencies"))
    _scan_table(data.get("build-dependencies"))

    targets = data.get("target")
    if isinstance(targets, dict):
        for target_table in targets.values():
            if isinstance(target_table, dict):
                _scan_table(target_table.get("dependencies"))
                _scan_table(target_table.get("build-dependencies"))

    return optional_deps


def _iter_tracked_files(root: Path) -> list[Path]:
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            files: list[Path] = []
            for entry in proc.stdout.split(b"\x00"):
                if not entry:
                    continue
                rel_str = entry.decode("utf-8", errors="surrogateescape")
                parts = Path(rel_str).parts
                if any(part in CONFLICT_SKIP_DIRS for part in parts):
                    continue
                path = root / rel_str
                if path.is_file() and not path.is_symlink():
                    files.append(path)
            return files

    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in CONFLICT_SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                files.append(path)
    return files


def validate_conflict_markers(root: Path) -> int:
    errors = 0
    left_bytes = _LEFT_MARKER.encode("ascii")
    right_bytes = _RIGHT_MARKER.encode("ascii")
    tracked = _iter_tracked_files(root)

    for path in tracked:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        if left_bytes not in raw and right_bytes not in raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue

        rel = path.relative_to(root).as_posix()
        in_conflict = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _CONFLICT_START_RE.match(line):
                in_conflict = True
                print(
                    f"::error file={rel},line={lineno}::[conflict-markers] "
                    f"unresolved git conflict start marker ({_LEFT_MARKER})",
                    file=sys.stderr,
                )
                errors += 1
            elif in_conflict and _CONFLICT_BASE_RE.match(line):
                print(
                    f"::error file={rel},line={lineno}::[conflict-markers] "
                    f"unresolved git conflict base marker ({_BASE_MARKER})",
                    file=sys.stderr,
                )
                errors += 1
            elif in_conflict and _CONFLICT_MID_RE.match(line):
                print(
                    f"::error file={rel},line={lineno}::[conflict-markers] "
                    f"unresolved git conflict separator ({_MID_MARKER})",
                    file=sys.stderr,
                )
                errors += 1
            elif _CONFLICT_END_RE.match(line):
                in_conflict = False
                print(
                    f"::error file={rel},line={lineno}::[conflict-markers] "
                    f"unresolved git conflict end marker ({_RIGHT_MARKER})",
                    file=sys.stderr,
                )
                errors += 1

    if errors:
        print(
            f"FAIL: conflict-markers found {errors} unresolved conflict marker(s).",
            file=sys.stderr,
        )
        return 1
    print(f"ok: conflict-markers scanned {len(tracked)} tracked file(s).")
    return 0


def validate_cargo_tomls(root: Path) -> int:
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        check=True,
    )
    manifests = sorted(
        p.decode("utf-8")
        for p in proc.stdout.split(b"\0")
        if p and Path(p.decode("utf-8")).name == "Cargo.toml"
    )
    errors = 0
    parsed: dict[Path, tuple[str, str, dict[str, object]]] = {}

    for rel in manifests:
        full = root / rel
        if not full.is_file():
            continue
        try:
            text = full.read_text(encoding="utf-8")
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            match = TOML_ERR_LINE_RE.search(str(exc))
            line_no = int(match.group(1)) if match else 1
            print(
                f"::error file={rel},line={line_no}::[toml-preflight] {exc}",
                file=sys.stderr,
            )
            errors += 1
            continue

        parsed[full] = (rel, text, data)

        features = data.get("features")
        if isinstance(features, dict):
            optional_deps = _collect_optional_dependencies(data)
            for feat_name, feat_values in features.items():
                if not isinstance(feat_values, list):
                    continue
                for item in feat_values:
                    if not isinstance(item, str) or not item.startswith("dep:"):
                        continue
                    dep_name = item[4:]
                    if dep_name not in optional_deps:
                        line_no = _find_line_number(text, f'"{item}"')
                        if line_no == 1:
                            line_no = _find_line_number(text, item)
                        print(
                            f"::error file={rel},line={line_no}::[toml-preflight] "
                            f"feature '{feat_name}' references '{item}', but '{dep_name}' "
                            "is not declared as an optional dependency",
                            file=sys.stderr,
                        )
                        errors += 1

    for manifest_path, (rel_ws, ws_text, data) in parsed.items():
        workspace = data.get("workspace")
        if not isinstance(workspace, dict):
            continue
        members = workspace.get("members")
        if not isinstance(members, list):
            continue
        excludes = workspace.get("exclude", [])
        if not isinstance(excludes, list):
            excludes = []

        workspace_dir = manifest_path.parent
        member_manifests, expand_errors = _expand_workspace_members(
            workspace_dir,
            [str(m) for m in members],
            [str(e) for e in excludes],
        )
        for member_pattern, err_msg in expand_errors:
            line_no = _find_line_number(ws_text, f'"{member_pattern}"')
            if line_no == 1:
                line_no = _find_line_number(ws_text, member_pattern)
            print(
                f"::error file={rel_ws},line={line_no}::[toml-preflight] {err_msg}",
                file=sys.stderr,
            )
            errors += 1

        pkg_owners: dict[str, str] = {}
        root_pkg = data.get("package")
        if isinstance(root_pkg, dict) and isinstance(root_pkg.get("name"), str):
            pkg_owners[root_pkg["name"]] = rel_ws

        for member_manifest in member_manifests:
            rel_member = member_manifest.relative_to(root).as_posix()
            member_entry = parsed.get(member_manifest)
            if member_entry is not None:
                member_data = member_entry[2]
            else:
                try:
                    member_data = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
                except (OSError, tomllib.TOMLDecodeError):
                    continue
            pkg = member_data.get("package")
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                print(
                    f"::error file={rel_member},line=1::[toml-preflight] "
                    f"workspace member '{rel_member}' has no [package].name",
                    file=sys.stderr,
                )
                errors += 1
                continue
            pkg_name = pkg["name"]
            if pkg_name in pkg_owners and pkg_owners[pkg_name] != rel_member:
                print(
                    f"::error file={rel_member},line=1::[toml-preflight] "
                    f"duplicate workspace package name '{pkg_name}' "
                    f"(already declared in '{pkg_owners[pkg_name]}')",
                    file=sys.stderr,
                )
                errors += 1
            else:
                pkg_owners[pkg_name] = rel_member

    if errors:
        print(
            f"FAIL: toml-preflight found {errors} Cargo.toml violation(s).",
            file=sys.stderr,
        )
        return 1
    print(f"ok: toml-preflight validated {len(manifests)} Cargo.toml manifest(s).")
    return 0


def main() -> int:
    print("[guardrail-preflight] running toml-preflight...")
    if validate_cargo_tomls(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running conflict-markers...")
    if validate_conflict_markers(ROOT) != 0:
        return 1

    failed: list[str] = []
    for name, cmd in PREFLIGHT_STEPS:
        print(f"[guardrail-preflight] running {name}...")
        proc = subprocess.run(cmd, cwd=ROOT, check=False)
        if proc.returncode != 0:
            failed.append(name)

    if failed:
        print(
            f"FAIL: guardrail-preflight failed ({len(failed)} step(s): {', '.join(failed)}).",
            file=sys.stderr,
        )
        return 1

    print(
        f"ok: guardrail-preflight passed (toml-preflight + {len(PREFLIGHT_STEPS)} check(s))."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
