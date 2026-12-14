#!/usr/bin/env python3
"""Unified fast local preflight gate for rafael-arkhe/arkhe-os.

Validates every tracked Cargo.toml with Python 3.12+ stdlib `tomllib` (exact
file and line errors on duplicate keys or syntax errors) and runs all fast
Python repository guardrails in a single command.

Uses only the Python 3.10+ standard library.
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOML_ERR_LINE_RE = re.compile(r"\(at line (\d+)")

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
            f"FAIL: toml-preflight found {errors} invalid Cargo.toml manifest(s).",
            file=sys.stderr,
        )
        return 1
    print(f"ok: toml-preflight validated {len(manifests)} Cargo.toml manifest(s).")
    return 0


def main() -> int:
    print("[guardrail-preflight] running toml-preflight...")
    if validate_cargo_tomls(ROOT) != 0:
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
