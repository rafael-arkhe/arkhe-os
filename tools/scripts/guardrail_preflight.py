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
from pathlib import Path

import tomllib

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


def _find_member_line(raw_text: str, member: str) -> int:
    quoted_double = f'"{member}"'
    quoted_single = f"'{member}'"
    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        if quoted_double in line or quoted_single in line:
            return lineno
    return 1


def _is_excluded(rel_posix: str, excludes: list[str]) -> bool:
    for pat in excludes:
        norm = pat.rstrip("/")
        if fnmatch.fnmatch(rel_posix, norm) or rel_posix.startswith(norm + "/"):
            return True
    return False


def _validate_workspace_members(
    rel: str, full: Path, raw_text: str, data: dict[str, object]
) -> int:
    workspace = data.get("workspace")
    if not isinstance(workspace, dict):
        return 0
    members = workspace.get("members")
    if members is None:
        return 0
    if not isinstance(members, list):
        print(
            f"::error file={rel},line=1::[toml-preflight] [workspace].members must be a list",
            file=sys.stderr,
        )
        return 1

    raw_excludes = workspace.get("exclude", [])
    excludes = [str(e) for e in raw_excludes] if isinstance(raw_excludes, list) else []
    workspace_dir = full.parent
    errors = 0

    for entry in members:
        if not isinstance(entry, str) or not entry.strip():
            print(
                f"::error file={rel},line=1::[toml-preflight] invalid [workspace].members entry: {entry!r}",
                file=sys.stderr,
            )
            errors += 1
            continue

        norm_pattern = entry.rstrip("/")
        line_no = _find_member_line(raw_text, entry)
        if any(ch in norm_pattern for ch in "*?["):
            matches = sorted(workspace_dir.glob(norm_pattern))
            valid_matches = [
                m
                for m in matches
                if m.is_dir()
                and not _is_excluded(m.relative_to(workspace_dir).as_posix(), excludes)
                and (m / "Cargo.toml").is_file()
            ]
            if not valid_matches:
                print(
                    f"::error file={rel},line={line_no}::[toml-preflight] "
                    f"workspace member glob {entry!r} matched no directories with Cargo.toml",
                    file=sys.stderr,
                )
                errors += 1
        else:
            rel_posix = Path(norm_pattern).as_posix()
            if _is_excluded(rel_posix, excludes):
                continue
            member_dir = workspace_dir / norm_pattern
            member_manifest = member_dir / "Cargo.toml"
            if not member_dir.is_dir():
                print(
                    f"::error file={rel},line={line_no}::[toml-preflight] "
                    f"workspace member directory does not exist: {entry!r}",
                    file=sys.stderr,
                )
                errors += 1
            elif not member_manifest.is_file():
                print(
                    f"::error file={rel},line={line_no}::[toml-preflight] "
                    f"workspace member {entry!r} is missing Cargo.toml",
                    file=sys.stderr,
                )
                errors += 1

    return errors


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

    for rel in manifests:
        full = root / rel
        if not full.is_file():
            continue
        raw_text = full.read_text(encoding="utf-8")
        try:
            data = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            match = TOML_ERR_LINE_RE.search(str(exc))
            line_no = int(match.group(1)) if match else 1
            print(
                f"::error file={rel},line={line_no}::[toml-preflight] {exc}",
                file=sys.stderr,
            )
            errors += 1
            continue
        errors += _validate_workspace_members(rel, full, raw_text, data)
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

    print(f"ok: guardrail-preflight passed (toml-preflight + {len(PREFLIGHT_STEPS)} check(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
