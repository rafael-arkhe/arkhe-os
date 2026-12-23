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
    ("pt-br-locale", [sys.executable, "scripts/ci/check_pt_br_locale.py"]),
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

        workspace = data.get("workspace")
        if isinstance(workspace, dict):
            members = workspace.get("members")
            if isinstance(members, list):
                for member in members:
                    if not isinstance(member, str):
                        print(
                            f"::error file={rel}::[toml-preflight] invalid non-string workspace member: {member!r}",
                            file=sys.stderr,
                        )
                        errors += 1
                        continue
                    if any(ch in member for ch in "*?["):
                        matches = [
                            p
                            for p in full.parent.glob(member)
                            if p.is_dir() and (p / "Cargo.toml").is_file()
                        ]
                        if not matches:
                            print(
                                f"::error file={rel}::[toml-preflight] workspace member glob '{member}' matches no directory containing Cargo.toml.",
                                file=sys.stderr,
                            )
                            errors += 1
                        continue
                    member_dir = full.parent / member
                    member_manifest = member_dir / "Cargo.toml"
                    if not member_dir.is_dir():
                        print(
                            f"::error file={rel}::[toml-preflight] workspace member '{member}' directory does not exist.",
                            file=sys.stderr,
                        )
                        errors += 1
                    elif not member_manifest.is_file():
                        print(
                            f"::error file={rel}::[toml-preflight] workspace member '{member}' is missing Cargo.toml.",
                            file=sys.stderr,
                        )
                        errors += 1
    if errors:
        print(
            f"FAIL: toml-preflight found {errors} Cargo.toml violation(s).",
            file=sys.stderr,
        )
        return 1
    print(f"ok: toml-preflight validated {len(manifests)} Cargo.toml manifest(s).")
    return 0


JUSTFILE_REQUIRED_STAGES: tuple[str, ...] = (
    "validate",
    "compile",
    "test",
    "package",
    "verify",
    "install",
)
JUSTFILE_RECIPE_RE = re.compile(r"^([a-zA-Z0-9_-]+):(.*)$")


def _parse_justfile_recipes(text: str) -> dict[str, tuple[str, list[str]]]:
    """Return mapping of recipe name -> (dependencies_str, body_lines)."""
    recipes: dict[str, tuple[str, list[str]]] = {}
    current_name: str | None = None
    for raw_line in text.splitlines():
        if not raw_line or raw_line.startswith("#"):
            if current_name is not None and not raw_line:
                current_name = None
            continue
        if raw_line[0].isspace():
            if current_name is not None:
                recipes[current_name][1].append(raw_line.strip())
            continue
        match = JUSTFILE_RECIPE_RE.match(raw_line)
        if match:
            name = match.group(1)
            deps = match.group(2).strip()
            recipes[name] = (deps, [])
            current_name = name
        else:
            current_name = None
    return recipes


def validate_justfile_pipeline(root: Path) -> int:
    justfile_path = root / "justfile"
    if not justfile_path.is_file():
        print(
            "::error file=justfile::[justfile-pipeline] justfile não encontrado na raiz do repositório.",
            file=sys.stderr,
        )
        return 1

    recipes = _parse_justfile_recipes(justfile_path.read_text(encoding="utf-8"))
    errors = 0

    def _err(msg: str) -> None:
        nonlocal errors
        print(f"::error file=justfile::[justfile-pipeline] {msg}", file=sys.stderr)
        errors += 1

    for recipe_name in (*JUSTFILE_REQUIRED_STAGES, "pipeline-local"):
        if recipe_name not in recipes:
            _err(f"receita obrigatória '{recipe_name}' ausente em justfile.")

    if "pipeline-local" in recipes:
        deps_tokens = recipes["pipeline-local"][0].split()
        expected = list(JUSTFILE_REQUIRED_STAGES)
        if deps_tokens != expected:
            _err(
                f"receita 'pipeline-local' deve declarar dependências na ordem {expected}, "
                f"encontrado: {deps_tokens}."
            )

    def _body_text(name: str) -> str:
        if name not in recipes:
            return ""
        deps, body_lines = recipes[name]
        return "\n".join([deps, *body_lines])

    if "validate" in recipes:
        validate_body = _body_text("validate")
        for token in (
            "tools/scripts/guardrail_preflight.py",
            "ruff check",
            "ruff format --check",
            "cargo metadata",
            "cargo fmt",
            "cargo clippy",
            "--locked",
        ):
            if token not in validate_body:
                _err(f"estágio 'validate' deve invocar '{token}'.")

    if "compile" in recipes:
        compile_body = _body_text("compile")
        if "cargo build" not in compile_body or "--locked" not in compile_body:
            _err("estágio 'compile' deve executar 'cargo build' com '--locked'.")

    if "test" in recipes:
        test_body = _body_text("test")
        if "cargo test" not in test_body or "--locked" not in test_body:
            _err("estágio 'test' deve executar 'cargo test' com '--locked'.")

    if "package" in recipes:
        package_body = _body_text("package")
        if (
            "scripts/generate-release-manifest.sh" not in package_body
            and "cargo package --list" not in package_body
        ):
            _err(
                "estágio 'package' deve invocar 'scripts/generate-release-manifest.sh' "
                "ou 'cargo package --list'."
            )

    if "verify" in recipes:
        verify_body = _body_text("verify")
        for script_ref in (
            "architecture/test.sh",
            "scripts/verify-meta-invariants.sh",
            "scripts/verify-escape-hatch.sh",
            "scripts/verify-threat-model-coverage.sh",
        ):
            if script_ref not in verify_body:
                _err(f"estágio 'verify' deve invocar '{script_ref}'.")

    if "install" in recipes:
        install_body = _body_text("install")
        if "pre-commit validate-config" not in install_body:
            _err("estágio 'install' deve invocar 'pre-commit validate-config'.")
        if "cargo fetch" not in install_body or "--locked" not in install_body:
            _err("estágio 'install' deve executar 'cargo fetch' com '--locked'.")

    if errors:
        print(
            f"FAIL: justfile-pipeline found {errors} contract violation(s).",
            file=sys.stderr,
        )
        return 1
    print("ok: justfile-pipeline validated 6 canonical stages + pipeline-local.")
    return 0


def main() -> int:
    print("[guardrail-preflight] running toml-preflight...")
    if validate_cargo_tomls(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running conflict-markers...")
    if validate_conflict_markers(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running justfile-pipeline...")
    if validate_justfile_pipeline(ROOT) != 0:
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
