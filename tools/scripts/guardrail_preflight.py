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
import shutil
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

PIPELINE_LOCAL_STAGES: tuple[str, ...] = (
    "validate",
    "compile",
    "test",
    "package",
    "verify",
    "install",
)
PIPELINE_LOCAL_TARGET = "pipeline-local"
PIPELINE_REQUIRED_TARGETS: tuple[str, ...] = (*PIPELINE_LOCAL_STAGES, PIPELINE_LOCAL_TARGET)
PIPELINE_STAGE_REQUIRED_TOKENS: dict[str, tuple[str, ...]] = {
    "validate": (
        "tools/scripts/guardrail_preflight.py",
        "ruff check .",
        "ruff format --check .",
        "cargo metadata",
        "cargo fmt",
        "cargo clippy",
        "--locked",
    ),
    "compile": ("cargo build", "--locked"),
    "test": (
        "cargo test",
        "--locked",
        "uv run --frozen --no-sync",
        "pytest",
        "tests/test_ledger_v0616_consumer.py",
    ),
    "package": ("cargo", "--locked", "scripts/generate-release-manifest.sh"),
    "verify": (
        "architecture/test.sh",
        "scripts/verify-meta-invariants.sh",
        "scripts/verify-escape-hatch.sh",
        "scripts/verify-threat-model-coverage.sh",
    ),
    "install": ("cargo fetch", "--locked"),
}
_JUST_RECIPE_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*)\s*:(?!=)\s*(.*)$")
_CHECKOUT_USES_RE = re.compile(
    r"""^uses:\s*['"]?(actions/checkout(?:@[^\s#'"]+)?)['"]?(?:\s+#.*)?$"""
)
_CHECKOUT_SHA40_RE = re.compile(r"^actions/checkout@[0-9a-f]{40}$")
_INLINE_PERSIST_FALSE_RE = re.compile(
    r"^with:\s*\{[^}]*\bpersist-credentials\s*:\s*false\b[^}]*\}(?:\s+#.*)?$"
)
_PERSIST_CREDENTIALS_FALSE_RE = re.compile(r"^persist-credentials:\s*false(?:\s+#.*)?$")
_HUB_WORKFLOW_PREFIX = "rafael-arkhe/arkhe/.github/workflows/"
_HUB_WORKFLOW_USES_RE = re.compile(
    r"""^uses:\s*['"]?(rafael-arkhe/arkhe/\.github/workflows/[^@\s#'"]+)(?:@([^\s#'"]+))?['"]?(?:\s+#.*)?$"""
)
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_HUB_REF_INPUT_KEYS: tuple[str, ...] = (
    "guard_ref",
    "tools_ref",
    "hub_ref",
    "glossary_ref",
    "harness_ref",
)
_HUB_REF_INPUT_LINE_RE = re.compile(r"^(" + "|".join(_HUB_REF_INPUT_KEYS) + r")\s*:\s*(.*)$")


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


def _parse_justfile_recipes(
    text: str,
) -> tuple[dict[str, tuple[int, list[str], list[str]]], list[tuple[int, str]]]:
    recipes: dict[str, tuple[int, list[str], list[str]]] = {}
    duplicates: list[tuple[int, str]] = []
    current_name: str | None = None

    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        if line[0] in (" ", "\t"):
            if current_name is not None:
                recipes[current_name][2].append(line.strip())
            continue

        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("["):
            current_name = None
            continue

        match = _JUST_RECIPE_RE.match(line)
        if not match:
            current_name = None
            continue

        name = match.group(1)
        deps_raw = match.group(2).split("#", 1)[0].strip()
        deps = deps_raw.split() if deps_raw else []
        if name in recipes:
            duplicates.append((lineno, name))
            current_name = None
            continue
        recipes[name] = (lineno, deps, [])
        current_name = name

    return recipes, duplicates


def validate_justfile_pipeline_contract(root: Path) -> int:
    justfile_path = root / "justfile"
    if not justfile_path.is_file():
        print(
            "::error file=justfile,line=1::[justfile-pipeline] justfile não encontrado na raiz do repositório.",
            file=sys.stderr,
        )
        return 1

    text = justfile_path.read_text(encoding="utf-8")
    recipes, duplicates = _parse_justfile_recipes(text)
    errors = 0

    for lineno, name in duplicates:
        if name in PIPELINE_REQUIRED_TARGETS:
            print(
                f"::error file=justfile,line={lineno}::[justfile-pipeline] alvo obrigatório duplicado: '{name}'.",
                file=sys.stderr,
            )
            errors += 1

    for target in PIPELINE_REQUIRED_TARGETS:
        if target not in recipes:
            print(
                f"::error file=justfile,line=1::[justfile-pipeline] alvo obrigatório ausente no justfile: '{target}'.",
                file=sys.stderr,
            )
            errors += 1

    if PIPELINE_LOCAL_TARGET in recipes:
        lineno, deps, _body = recipes[PIPELINE_LOCAL_TARGET]
        expected_deps = list(PIPELINE_LOCAL_STAGES)
        if deps != expected_deps:
            print(
                f"::error file=justfile,line={lineno}::[justfile-pipeline] "
                f"'{PIPELINE_LOCAL_TARGET}' deve encadear os estágios 1–6 na ordem "
                f"{' '.join(expected_deps)} (encontrado: {' '.join(deps) or '<vazio>'}).",
                file=sys.stderr,
            )
            errors += 1

    for stage in PIPELINE_LOCAL_STAGES:
        if stage not in recipes:
            continue
        lineno, _deps, body = recipes[stage]
        body_text = "\n".join(body)
        if not body:
            print(
                f"::error file=justfile,line={lineno}::[justfile-pipeline] estágio '{stage}' não possui comandos fail-closed.",
                file=sys.stderr,
            )
            errors += 1
            continue
        if "FAIL_CLOSED:" in body_text:
            print(
                f"::error file=justfile,line={lineno}::[justfile-pipeline] estágio '{stage}' ainda contém stub FAIL_CLOSED pendente de implementação.",
                file=sys.stderr,
            )
            errors += 1
            continue
        for token in PIPELINE_STAGE_REQUIRED_TOKENS[stage]:
            if token not in body_text:
                print(
                    f"::error file=justfile,line={lineno}::[justfile-pipeline] "
                    f"estágio '{stage}' deve invocar '{token}' de forma fail-closed.",
                    file=sys.stderr,
                )
                errors += 1

    if errors:
        print(
            f"FAIL: justfile-pipeline found {errors} contract violation(s).",
            file=sys.stderr,
        )
        return 1

    python_lint_wf = root / ".github" / "workflows" / "python-lint.yml"
    if not python_lint_wf.is_file():
        print(
            "::error file=.github/workflows/python-lint.yml,line=1::[justfile-pipeline] "
            "workflow .github/workflows/python-lint.yml ausente.",
            file=sys.stderr,
        )
        return 1
    python_lint_text = python_lint_wf.read_text(encoding="utf-8")
    for token in (
        "ruff check .",
        "ruff format --check .",
        "uv run --frozen --no-sync",
        "pytest",
        "tests/test_ledger_v0616_consumer.py",
    ):
        if token not in python_lint_text:
            print(
                f"::error file=.github/workflows/python-lint.yml,line=1::[justfile-pipeline] "
                f"workflow python-lint.yml deve invocar '{token}' em paridade com o pipeline local (just validate / just test).",
                file=sys.stderr,
            )
            errors += 1

    if errors:
        print(
            f"FAIL: justfile-pipeline found {errors} CI parity contract violation(s).",
            file=sys.stderr,
        )
        return 1
    print(
        f"ok: justfile-pipeline verified {len(PIPELINE_LOCAL_STAGES)} stages + '{PIPELINE_LOCAL_TARGET}' + python-lint.yml parity."
    )
    return 0


def _collect_checkout_persist_credentials_violations(
    workflow_path: Path,
    rel_path: str,
) -> tuple[int, list[tuple[int, str]]]:
    """Scan a GitHub Actions workflow file (stdlib-only) for actions/checkout steps.

    Returns `(checkout_steps_count, violations)` where each violation is `(lineno, reason)`.
    """
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    violations: list[tuple[int, str]] = []
    checkout_count = 0
    idx = 0
    total = len(lines)

    while idx < total:
        raw = lines[idx]
        stripped = raw.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        item_match = re.match(r"^(\s*)-\s+(.*)$", raw)
        if not item_match:
            idx += 1
            continue

        item_indent = len(item_match.group(1))
        first_content = item_match.group(2).strip()
        block: list[tuple[int, int, str]] = [(idx + 1, item_indent + 2, first_content)]
        idx += 1

        while idx < total:
            nxt = lines[idx]
            nxt_stripped = nxt.lstrip(" ")
            if not nxt_stripped or nxt_stripped.startswith("#"):
                idx += 1
                continue
            nxt_indent = len(nxt) - len(nxt_stripped)
            if nxt_indent <= item_indent:
                break
            block.append((idx + 1, nxt_indent, nxt_stripped.strip()))
            idx += 1

        uses_val: str | None = None
        uses_lineno: int = block[0][0]
        uses_indent: int | None = None
        for lineno, indent, content in block:
            m = _CHECKOUT_USES_RE.match(content)
            if m:
                uses_val = m.group(1)
                uses_lineno = lineno
                uses_indent = indent
                break

        if uses_val is None or uses_indent is None:
            continue

        checkout_count += 1
        if not _CHECKOUT_SHA40_RE.match(uses_val):
            violations.append(
                (
                    uses_lineno,
                    f"passo '{uses_val}' em '{rel_path}' deve ser fixado em SHA-40 (actions/checkout@<sha-40>).",
                )
            )

        has_persist_false = False
        in_with = False
        with_indent = -1
        for _lineno, indent, content in block:
            if in_with:
                if indent <= with_indent:
                    in_with = False
                elif _PERSIST_CREDENTIALS_FALSE_RE.match(content):
                    has_persist_false = True
                    break
            if not in_with and indent == uses_indent:
                if _INLINE_PERSIST_FALSE_RE.match(content):
                    has_persist_false = True
                    break
                if re.match(r"^with:\s*(?:#.*)?$", content):
                    in_with = True
                    with_indent = indent

        if not has_persist_false:
            violations.append(
                (
                    uses_lineno,
                    f"passo '{uses_val}' em '{rel_path}' deve declarar 'with: persist-credentials: false'.",
                )
            )

    return checkout_count, violations


def validate_workflow_checkout_persist_credentials(root: Path) -> int:
    workflows_dir = root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        print(
            "::error file=.github/workflows,line=1::[checkout-persist-credentials] diretório .github/workflows ausente.",
            file=sys.stderr,
        )
        return 1

    workflow_files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    if not workflow_files:
        print(
            "::error file=.github/workflows,line=1::[checkout-persist-credentials] nenhum workflow encontrado em .github/workflows.",
            file=sys.stderr,
        )
        return 1

    total_checkouts = 0
    total_errors = 0
    for wf in workflow_files:
        rel = wf.relative_to(root).as_posix()
        count, violations = _collect_checkout_persist_credentials_violations(wf, rel)
        total_checkouts += count
        for lineno, msg in violations:
            print(
                f"::error file={rel},line={lineno}::[checkout-persist-credentials] {msg}",
                file=sys.stderr,
            )
            total_errors += 1

    if total_checkouts == 0:
        print(
            "::error file=.github/workflows,line=1::[checkout-persist-credentials] nenhum passo actions/checkout encontrado nos workflows.",
            file=sys.stderr,
        )
        return 1

    if total_errors:
        print(
            f"FAIL: checkout-persist-credentials found {total_errors} violation(s) across {total_checkouts} actions/checkout step(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"ok: checkout-persist-credentials verified {total_checkouts} actions/checkout step(s) across {len(workflow_files)} workflow(s)."
    )
    return 0


def _strip_yaml_scalar(raw: str) -> str:
    """Extract a single YAML scalar string, stripping quotes and trailing comments."""
    text = raw.strip()
    if not text:
        return ""
    if text[0] in {"'", '"'}:
        quote = text[0]
        end = text.find(quote, 1)
        if end != -1:
            return text[1:end].strip()
        return text[1:].strip()
    if " #" in text:
        text = text.split(" #", 1)[0].strip()
    elif text.startswith("#"):
        return ""
    return text.strip()


def _parse_inline_yaml_list(raw: str) -> list[str]:
    """Parse an inline YAML flow sequence such as `["a/**", "b.yml"]`."""
    text = raw.strip()
    if not text.startswith("["):
        return []
    close = text.rfind("]")
    if close == -1:
        return []
    inner = text[1:close].strip()
    if not inner:
        return []
    items: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    for ch in inner:
        if in_quote is not None:
            buf.append(ch)
            if ch == in_quote:
                in_quote = None
        elif ch in {"'", '"'}:
            in_quote = ch
            buf.append(ch)
        elif ch == ",":
            val = _strip_yaml_scalar("".join(buf))
            if val:
                items.append(val)
            buf = []
        else:
            buf.append(ch)
    tail = _strip_yaml_scalar("".join(buf))
    if tail:
        items.append(tail)
    return items


def _github_path_pattern_matches(pattern: str, rel_path: str) -> bool:
    """Match a GitHub Actions `paths` glob pattern against a POSIX relative path."""
    regex_parts: list[str] = ["^"]
    idx = 0
    length = len(pattern)
    while idx < length:
        if pattern[idx : idx + 3] == "**/":
            regex_parts.append("(?:.*/)?")
            idx += 3
        elif pattern[idx : idx + 2] == "**":
            regex_parts.append(".*")
            idx += 2
        elif pattern[idx] == "*":
            regex_parts.append("[^/]*")
            idx += 1
        elif pattern[idx] == "?":
            regex_parts.append("[^/]")
            idx += 1
        else:
            regex_parts.append(re.escape(pattern[idx]))
            idx += 1
    regex_parts.append("$")
    return re.match("".join(regex_parts), rel_path) is not None


def _paths_include_self(patterns: list[str], rel_path: str) -> bool:
    """Evaluate GitHub Actions `paths` entries in order to check self-path inclusion."""
    matched = False
    for raw_pat in patterns:
        negated = raw_pat.startswith("!")
        pat = raw_pat[1:] if negated else raw_pat
        pat = pat.lstrip("/")
        if pat.startswith("./"):
            pat = pat[2:]
        if not pat:
            continue
        if _github_path_pattern_matches(pat, rel_path):
            matched = not negated
    return matched


def _collect_workflow_self_path_violations(
    workflow_path: Path,
    rel_path: str,
) -> tuple[int, list[tuple[int, str]]]:
    """Scan a workflow's `on:` block (stdlib-only) for `push.paths` / `pull_request.paths`.

    Returns `(checked_triggers_count, violations)` where each violation is `(lineno, reason)`.
    """
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    total = len(lines)
    idx = 0

    # Locate the top-level `on:` block.
    in_on = False
    while idx < total:
        raw = lines[idx]
        stripped = raw.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(raw) - len(stripped)
        if indent == 0 and re.match(r"""^(?:on|'on'|"on")\s*:\s*(?:#.*)?$""", stripped):
            in_on = True
            idx += 1
            break
        idx += 1

    if not in_on:
        return 0, []

    on_lines: list[tuple[int, int, str]] = []
    while idx < total:
        raw = lines[idx]
        stripped = raw.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(raw) - len(stripped)
        if indent == 0:
            break
        on_lines.append((idx + 1, indent, stripped))
        idx += 1

    if not on_lines:
        return 0, []

    event_indent = min(indent for _lineno, indent, _text in on_lines)
    triggers: list[tuple[str, int, list[str]]] = []

    pos = 0
    on_total = len(on_lines)
    while pos < on_total:
        lineno, indent, text = on_lines[pos]
        if indent != event_indent:
            pos += 1
            continue

        ev_match = re.match(r"""^(?:['"]?(push|pull_request)['"]?)\s*:\s*(?:#.*)?$""", text)
        pos += 1
        if not ev_match:
            continue

        event_name = ev_match.group(1)
        while pos < on_total and on_lines[pos][1] > event_indent:
            p_lineno, p_indent, p_text = on_lines[pos]
            paths_match = re.match(r"""^['"]?paths['"]?\s*:\s*(.*)$""", p_text)
            if not paths_match:
                pos += 1
                continue

            rest = paths_match.group(1).strip()
            patterns: list[str] = []
            if rest.startswith("["):
                patterns = _parse_inline_yaml_list(rest)
                pos += 1
            else:
                pos += 1
                while pos < on_total:
                    item_lineno, item_indent, item_text = on_lines[pos]
                    if item_indent < p_indent:
                        break
                    if item_indent == p_indent and not item_text.startswith("- "):
                        break
                    if item_text.startswith("- "):
                        val = _strip_yaml_scalar(item_text[2:])
                        if val:
                            patterns.append(val)
                    elif item_indent <= p_indent:
                        break
                    pos += 1

            triggers.append((event_name, p_lineno, patterns))

    violations: list[tuple[int, str]] = []
    for event_name, paths_lineno, patterns in triggers:
        if not _paths_include_self(patterns, rel_path):
            violations.append(
                (
                    paths_lineno,
                    f"gatilho '{event_name}.paths' em '{rel_path}' deve incluir "
                    f"'{rel_path}' (ou glob abrangente) para auto-validação.",
                )
            )

    return len(triggers), violations


def validate_workflow_self_paths(root: Path) -> int:
    workflows_dir = root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        print(
            "::error file=.github/workflows,line=1::[workflow-self-paths] diretório .github/workflows ausente.",
            file=sys.stderr,
        )
        return 1

    workflow_files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    if not workflow_files:
        print(
            "::error file=.github/workflows,line=1::[workflow-self-paths] nenhum workflow encontrado em .github/workflows.",
            file=sys.stderr,
        )
        return 1

    checked_triggers = 0
    total_errors = 0
    for wf in workflow_files:
        rel = wf.relative_to(root).as_posix()
        count, violations = _collect_workflow_self_path_violations(wf, rel)
        checked_triggers += count
        for lineno, msg in violations:
            print(
                f"::error file={rel},line={lineno}::[workflow-self-paths] {msg}",
                file=sys.stderr,
            )
            total_errors += 1

    if total_errors:
        print(
            f"FAIL: workflow-self-paths found {total_errors} violation(s) across {checked_triggers} path-filtered trigger(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"ok: workflow-self-paths verified {checked_triggers} path-filtered trigger(s) across {len(workflow_files)} workflow(s)."
    )
    return 0


def _parse_inline_yaml_mapping(raw: str) -> dict[str, str]:
    """Parse a simple inline YAML flow mapping such as `{ guard_ref: abc, foo: bar }`."""
    text = raw.strip()
    if not text.startswith("{"):
        return {}
    close = text.rfind("}")
    if close == -1:
        return {}
    inner = text[1:close].strip()
    if not inner:
        return {}
    result: dict[str, str] = {}
    parts: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    for ch in inner:
        if in_quote is not None:
            buf.append(ch)
            if ch == in_quote:
                in_quote = None
        elif ch in {"'", '"'}:
            in_quote = ch
            buf.append(ch)
        elif ch == ",":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    for part in parts:
        if ":" not in part:
            continue
        key_raw, val_raw = part.split(":", 1)
        key = _strip_yaml_scalar(key_raw)
        if key:
            result[key] = _strip_yaml_scalar(val_raw)
    return result


def _collect_hub_uses_ref_parity_violations_from_text(
    text: str,
    rel_path: str,
) -> tuple[int, list[tuple[int, str]]]:
    """Scan a workflow's `jobs:` block (stdlib-only) for Guardrail Hub reusable callers.

    Verifies that every `uses: rafael-arkhe/arkhe/.github/workflows/<name>.yml@<sha40>`
    job keeps its SHA-40 identical to any declared ref input (`guard_ref`, `tools_ref`,
    `hub_ref`, `glossary_ref`, `harness_ref`) under `with:`.
    """
    lines = text.splitlines()
    total = len(lines)
    idx = 0

    in_jobs = False
    while idx < total:
        raw = lines[idx]
        stripped = raw.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(raw) - len(stripped)
        if indent == 0 and re.match(r"""^(?:jobs|'jobs'|"jobs")\s*:\s*(?:#.*)?$""", stripped):
            in_jobs = True
            idx += 1
            break
        idx += 1

    if not in_jobs:
        return 0, []

    jobs_lines: list[tuple[int, int, str]] = []
    while idx < total:
        raw = lines[idx]
        stripped = raw.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(raw) - len(stripped)
        if indent == 0:
            break
        jobs_lines.append((idx + 1, indent, stripped))
        idx += 1

    if not jobs_lines:
        return 0, []

    job_indent = min(indent for _lineno, indent, _content in jobs_lines)
    checked_pairs = 0
    violations: list[tuple[int, str]] = []

    pos = 0
    jobs_total = len(jobs_lines)
    while pos < jobs_total:
        job_lineno, indent, content = jobs_lines[pos]
        if indent != job_indent:
            pos += 1
            continue

        job_match = re.match(r"""^['"]?([A-Za-z0-9_.-]+)['"]?\s*:\s*(?:#.*)?$""", content)
        pos += 1
        if not job_match:
            continue
        job_name = job_match.group(1)

        job_body: list[tuple[int, int, str]] = []
        while pos < jobs_total and jobs_lines[pos][1] > job_indent:
            job_body.append(jobs_lines[pos])
            pos += 1

        if not job_body:
            continue

        field_indent = min(f_indent for _ln, f_indent, _txt in job_body)
        uses_sha: str | None = None
        uses_lineno = job_lineno
        is_hub_caller = False

        for ln, f_indent, f_text in job_body:
            if f_indent != field_indent:
                continue
            uses_match = _HUB_WORKFLOW_USES_RE.match(f_text)
            if not uses_match:
                continue
            is_hub_caller = True
            uses_lineno = ln
            target, ref_raw = uses_match.group(1), uses_match.group(2) or ""
            if not _SHA40_RE.match(ref_raw):
                violations.append(
                    (
                        ln,
                        f"job '{job_name}' em '{rel_path}' referencia '{target}' sem SHA-40 ('{ref_raw or '<ausente>'}').",
                    )
                )
            else:
                uses_sha = ref_raw
            break

        if not is_hub_caller or uses_sha is None:
            continue

        body_pos = 0
        body_total = len(job_body)
        while body_pos < body_total:
            ln, f_indent, f_text = job_body[body_pos]
            if f_indent != field_indent:
                body_pos += 1
                continue
            with_match = re.match(r"^with\s*:\s*(.*)$", f_text)
            if not with_match:
                body_pos += 1
                continue

            rest = with_match.group(1).strip()
            ref_entries: list[tuple[int, str, str]] = []
            if rest.startswith("{"):
                inline_map = _parse_inline_yaml_mapping(rest)
                for key in _HUB_REF_INPUT_KEYS:
                    if key in inline_map:
                        ref_entries.append((ln, key, inline_map[key]))
                body_pos += 1
            else:
                body_pos += 1
                while body_pos < body_total and job_body[body_pos][1] > field_indent:
                    w_ln, _w_indent, w_text = job_body[body_pos]
                    ref_match = _HUB_REF_INPUT_LINE_RE.match(w_text)
                    if ref_match:
                        ref_entries.append(
                            (w_ln, ref_match.group(1), _strip_yaml_scalar(ref_match.group(2)))
                        )
                    body_pos += 1

            for ref_ln, key, ref_val in ref_entries:
                checked_pairs += 1
                if not _SHA40_RE.match(ref_val):
                    violations.append(
                        (
                            ref_ln,
                            f"job '{job_name}' em '{rel_path}' declara '{key}: {ref_val or '<vazio>'}' sem SHA-40.",
                        )
                    )
                elif ref_val != uses_sha:
                    violations.append(
                        (
                            ref_ln,
                            f"job '{job_name}' em '{rel_path}' tem divergência entre uses@{uses_sha} (linha {uses_lineno}) e {key}={ref_val}.",
                        )
                    )

    return checked_pairs, violations


def _collect_hub_uses_ref_parity_violations(
    workflow_path: Path,
    rel_path: str,
) -> tuple[int, list[tuple[int, str]]]:
    return _collect_hub_uses_ref_parity_violations_from_text(
        workflow_path.read_text(encoding="utf-8"),
        rel_path,
    )


def _verify_hub_uses_ref_parity_adversarial() -> list[str]:
    """Run in-memory adversarial negative check proving divergent guard_ref fails closed."""
    errors: list[str] = []
    divergent_yaml = """
name: CI Supply Chain Guard
on: [pull_request]
jobs:
  supply-chain-guard:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml@9772ff843095f57b760c62e21a8f2f50b50f62d0 # main
    with:
      guard_ref: a32075c1280c2286e04db67289cc027dd6e7800b
  workflow-lint:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml@1111a4c3730df6df42d535daab04ddbcd3f0e5cb
    with:
      tools_ref: 9772ff843095f57b760c62e21a8f2f50b50f62d0
  guardrail-audit:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml@82d2ff76c551d7d1caf29adddf77fe1c1bdc9634
    with:
      hub_ref: main
"""
    pairs, violations = _collect_hub_uses_ref_parity_violations_from_text(
        divergent_yaml,
        ".github/workflows/_adversarial.yml",
    )
    if pairs != 3 or len(violations) != 3:
        errors.append(
            f"auto-teste adversarial hub-uses-ref-parity esperava (pairs=3, violations=3), obtido (pairs={pairs}, violations={len(violations)})."
        )

    aligned_yaml = """
name: CI Supply Chain Guard
on: [pull_request]
jobs:
  supply-chain-guard:
    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml@9772ff843095f57b760c62e21a8f2f50b50f62d0 # main
    with:
      guard_ref: 9772ff843095f57b760c62e21a8f2f50b50f62d0
"""
    ok_pairs, ok_violations = _collect_hub_uses_ref_parity_violations_from_text(
        aligned_yaml,
        ".github/workflows/_aligned.yml",
    )
    if ok_pairs != 1 or ok_violations:
        errors.append(
            f"auto-teste positivo hub-uses-ref-parity esperava (pairs=1, violations=0), obtido (pairs={ok_pairs}, violations={len(ok_violations)})."
        )
    return errors


def validate_hub_uses_ref_parity(root: Path) -> int:
    selftest_errors = _verify_hub_uses_ref_parity_adversarial()
    if selftest_errors:
        for msg in selftest_errors:
            print(
                f"::error file=tools/scripts/guardrail_preflight.py,line=1::[hub-uses-ref-parity] {msg}",
                file=sys.stderr,
            )
        print("FAIL: hub-uses-ref-parity adversarial self-test failed.", file=sys.stderr)
        return 1

    workflows_dir = root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        print(
            "::error file=.github/workflows,line=1::[hub-uses-ref-parity] diretório .github/workflows ausente.",
            file=sys.stderr,
        )
        return 1

    workflow_files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    if not workflow_files:
        print(
            "::error file=.github/workflows,line=1::[hub-uses-ref-parity] nenhum workflow encontrado em .github/workflows.",
            file=sys.stderr,
        )
        return 1

    checked_pairs = 0
    total_errors = 0
    for wf in workflow_files:
        rel = wf.relative_to(root).as_posix()
        count, violations = _collect_hub_uses_ref_parity_violations(wf, rel)
        checked_pairs += count
        for lineno, msg in violations:
            print(
                f"::error file={rel},line={lineno}::[hub-uses-ref-parity] {msg}",
                file=sys.stderr,
            )
            total_errors += 1

    if checked_pairs == 0:
        print(
            "::error file=.github/workflows,line=1::[hub-uses-ref-parity] nenhum caller do Guardrail Hub com guard_ref/tools_ref/hub_ref encontrado.",
            file=sys.stderr,
        )
        return 1

    if total_errors:
        print(
            f"FAIL: hub-uses-ref-parity found {total_errors} violation(s) across {checked_pairs} hub ref pair(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"ok: hub-uses-ref-parity verified {checked_pairs} hub ref pair(s) across {len(workflow_files)} workflow(s)."
    )
    return 0


def validate_ruff_format_contract(root: Path) -> int:
    ruff_toml = root / "ruff.toml"
    if not ruff_toml.is_file():
        print(
            "::error file=ruff.toml,line=1::[ruff-format-contract] arquivo ruff.toml ausente na raiz.",
            file=sys.stderr,
        )
        return 1

    try:
        data = tomllib.loads(ruff_toml.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        print(
            f"::error file=ruff.toml,line=1::[ruff-format-contract] falha ao analisar ruff.toml: {exc}",
            file=sys.stderr,
        )
        return 1

    errors = 0
    forbidden_py = {"*.py", "*.pyi", "**/*.py", "**/*.pyi"}

    if "exclude" in data:
        print(
            "::error file=ruff.toml,line=1::[ruff-format-contract] "
            "ruff.toml não deve redefinir `exclude` global para não desabilitar `*.py`.",
            file=sys.stderr,
        )
        errors += 1

    extend_exclude = data.get("extend-exclude")
    if isinstance(extend_exclude, list):
        extend_overlap = sorted(forbidden_py.intersection(extend_exclude))
        if extend_overlap:
            print(
                "::error file=ruff.toml,line=1::[ruff-format-contract] "
                f"`extend-exclude` não pode excluir arquivos Python: {extend_overlap}",
                file=sys.stderr,
            )
            errors += 1

    format_cfg = data.get("format")
    exclude = format_cfg.get("exclude") if isinstance(format_cfg, dict) else None
    if not isinstance(exclude, list) or "*.md" not in exclude:
        print(
            "::error file=ruff.toml,line=1::[ruff-format-contract] "
            "`ruff.toml` deve declarar `[format]` com `exclude` contendo `*.md` "
            "para preservar documentação Markdown sem relaxar `.py`/`.pyi`.",
            file=sys.stderr,
        )
        errors += 1
    else:
        overlap = sorted(forbidden_py.intersection(exclude))
        if overlap:
            print(
                "::error file=ruff.toml,line=1::[ruff-format-contract] "
                f"`[format].exclude` não pode excluir arquivos Python: {overlap}",
                file=sys.stderr,
            )
            errors += 1

    if errors:
        print(
            f"FAIL: ruff-format-contract found {errors} violation(s) in ruff.toml.",
            file=sys.stderr,
        )
        return 1

    print(
        "ok: ruff-format-contract verified `*.md` exclusion and `.py`/`.pyi` coverage in ruff.toml."
    )
    return 0


def validate_ruff_format_check(root: Path) -> int:
    ruff_bin = shutil.which("ruff")
    if not ruff_bin:
        print(
            "skip: ruff-format-check skipped (`ruff` não encontrado no PATH; "
            "instale `ruff==0.17.6` para validar formatação localmente)."
        )
        return 0

    try:
        proc = subprocess.run(
            [ruff_bin, "format", "--check", "."],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        print(
            f"::error file=ruff.toml,line=1::[ruff-format-check] "
            f"falha ao executar `ruff format --check .`: {exc}",
            file=sys.stderr,
        )
        print(f"FAIL: ruff-format-check failed to invoke ruff: {exc}", file=sys.stderr)
        return 1

    if proc.returncode != 0:
        reformatted_entries: list[tuple[str, int]] = []
        seen_entries: set[tuple[str, int]] = set()
        arrow_re = re.compile(r"^\s*-->\s+(.+?):(\d+)(?::\d+)?\s*$")
        combined_output = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
        for raw_line in combined_output.splitlines():
            line = raw_line.strip()
            match = arrow_re.match(raw_line)
            if match:
                rel_path = match.group(1).strip().replace("\\", "/")
                lineno = int(match.group(2))
                entry = (rel_path, lineno)
                if rel_path and entry not in seen_entries:
                    seen_entries.add(entry)
                    reformatted_entries.append(entry)
            elif line.startswith("Would reformat:"):
                rel_path = line.split(":", 1)[1].strip().replace("\\", "/")
                entry = (rel_path, 1)
                if rel_path and entry not in seen_entries:
                    seen_entries.add(entry)
                    reformatted_entries.append(entry)

        if reformatted_entries:
            for rel_path, lineno in reformatted_entries:
                print(
                    f"::error file={rel_path},line={lineno}::[ruff-format-check] "
                    f"drift de formatação detectado por `ruff format --check .` em '{rel_path}'. "
                    f"Execute `ruff format {rel_path}`.",
                    file=sys.stderr,
                )
        else:
            details = (proc.stderr or proc.stdout).strip().splitlines()
            summary = details[0] if details else f"exit code {proc.returncode}"
            print(
                f"::error file=ruff.toml,line=1::[ruff-format-check] "
                f"`ruff format --check .` falhou ({summary}).",
                file=sys.stderr,
            )

        if proc.stdout.strip():
            print(proc.stdout.strip(), file=sys.stderr)
        if proc.stderr.strip():
            print(proc.stderr.strip(), file=sys.stderr)

        print(
            f"FAIL: ruff-format-check failed (`ruff format --check .` exited with code {proc.returncode}).",
            file=sys.stderr,
        )
        return 1

    print("ok: ruff-format-check verified all Python files conform to `ruff format --check .`.")
    return 0


_FORBIDDEN_ROOT_FROZEN_ARTIFACT_GLOBS: tuple[str, ...] = (
    "orch_m1_m4_recovery_v*.py",
    "test_v*_homologation_supplement*.py",
    "homologation-supplement-report-*.json",
)


def _find_loose_root_frozen_artifacts(entry_names: list[str]) -> list[str]:
    matched: list[str] = []
    for name in sorted(entry_names):
        if any(fnmatch.fnmatchcase(name, pat) for pat in _FORBIDDEN_ROOT_FROZEN_ARTIFACT_GLOBS):
            matched.append(name)
    return matched


def validate_no_loose_root_frozen_artifacts(root: Path) -> int:
    root_files = [entry.name for entry in root.iterdir() if entry.is_file()]
    violations = _find_loose_root_frozen_artifacts(root_files)
    if violations:
        for name in violations:
            print(
                f"::error file={name},line=1::[root-frozen-artifacts] "
                f"artefato congelado/duplicado '{name}' não deve permanecer solto na raiz de arkhe-os "
                "(a fonte única canônica de homologação é rafael-arkhe/arkhe-chain).",
                file=sys.stderr,
            )
        print(
            f"FAIL: root-frozen-artifacts found {len(violations)} forbidden frozen artifact(s) in repository root.",
            file=sys.stderr,
        )
        return 1

    print("ok: root-frozen-artifacts verified no loose frozen homologation artifacts in root.")
    return 0


_ARKHE_CHAIN_REUSABLE_GUARD_USES_RE = re.compile(
    r"""^uses:\s*['"]?(rafael-arkhe/arkhe-chain/\.github/workflows/reusable-architecture-guard\.yml)(?:@([^\s#'"]+))?['"]?(?:\s+#.*)?$"""
)
_REGISTRY_REF_LINE_RE = re.compile(r"^registry_ref\s*:\s*(.*)$")


def _is_arkhe_chain_git_url(url: str) -> bool:
    normalized = url.strip().rstrip("/")
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    normalized = normalized.lower()
    return normalized in {
        "https://github.com/rafael-arkhe/arkhe-chain",
        "ssh://git@github.com/rafael-arkhe/arkhe-chain",
        "git@github.com:rafael-arkhe/arkhe-chain",
    }


def _collect_arkhe_chain_cargo_pins(
    repo_root: Path,
) -> tuple[list[tuple[str, str, str]], list[str]]:
    pins: list[tuple[str, str, str]] = []
    errors: list[str] = []

    manifests: list[Path] = []
    root_manifest = repo_root / "Cargo.toml"
    if root_manifest.is_file():
        manifests.append(root_manifest)
    else:
        errors.append("[RP-I06] Cargo.toml ausente na raiz do repositório.")
    manifests.extend(sorted(repo_root.glob("crates/*/Cargo.toml")))

    def _scan_dep_table(rel_path: str, table: object) -> None:
        if not isinstance(table, dict):
            return
        for dep_name, dep_spec in table.items():
            if not isinstance(dep_spec, dict):
                continue
            git_url = dep_spec.get("git")
            if not isinstance(git_url, str) or not _is_arkhe_chain_git_url(git_url):
                continue
            rev = dep_spec.get("rev")
            if not isinstance(rev, str) or not _SHA40_RE.match(rev):
                errors.append(
                    f"[RP-I06] {rel_path} ({dep_name}) referencia rafael-arkhe/arkhe-chain "
                    f"sem rev SHA-40 imutável ({rev!r})."
                )
            else:
                pins.append((rel_path, str(dep_name), rev))

    for manifest in manifests:
        rel_path = manifest.relative_to(repo_root).as_posix()
        try:
            data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"[RP-I06] falha ao analisar {rel_path}: {exc}")
            continue

        workspace = data.get("workspace")
        if isinstance(workspace, dict):
            _scan_dep_table(rel_path, workspace.get("dependencies"))

        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            _scan_dep_table(rel_path, data.get(section))

        targets = data.get("target")
        if isinstance(targets, dict):
            for target_table in targets.values():
                if isinstance(target_table, dict):
                    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                        _scan_dep_table(rel_path, target_table.get(section))

    return pins, errors


def _extract_architecture_registry_guard_refs(
    workflow_path: Path,
) -> tuple[str | None, str | None, list[str]]:
    rel_path = ".github/workflows/architecture-registry-guard.yml"
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    errors: list[str] = []

    uses_sha: str | None = None
    uses_found = False
    uses_indent: int | None = None
    registry_ref: str | None = None
    registry_ref_found = False

    idx = 0
    total = len(lines)
    while idx < total:
        raw = lines[idx]
        stripped = raw.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(raw) - len(stripped)

        if not uses_found:
            uses_match = _ARKHE_CHAIN_REUSABLE_GUARD_USES_RE.match(stripped)
            if uses_match:
                uses_found = True
                uses_indent = indent
                ref_raw = uses_match.group(2) or ""
                if _SHA40_RE.match(ref_raw):
                    uses_sha = ref_raw
                else:
                    errors.append(
                        f"[RP-I06] {rel_path}:{idx + 1} referencia reusable-architecture-guard.yml "
                        f"sem SHA-40 imutável ('{ref_raw or '<ausente>'}')."
                    )
            idx += 1
            continue

        if uses_indent is None or indent < uses_indent:
            break

        if indent == uses_indent:
            with_match = re.match(r"^with\s*:\s*(.*)$", stripped)
            if with_match:
                rest = with_match.group(1).strip()
                if rest.startswith("{"):
                    inline_map = _parse_inline_yaml_mapping(rest)
                    if "registry_ref" in inline_map:
                        registry_ref_found = True
                        val = inline_map["registry_ref"]
                        if _SHA40_RE.match(val):
                            registry_ref = val
                        else:
                            errors.append(
                                f"[RP-I06] {rel_path}:{idx + 1} declara registry_ref sem SHA-40 "
                                f"('{val or '<vazio>'}')."
                            )
                    idx += 1
                    continue

                idx += 1
                while idx < total:
                    w_raw = lines[idx]
                    w_stripped = w_raw.lstrip(" ")
                    if not w_stripped or w_stripped.startswith("#"):
                        idx += 1
                        continue
                    w_indent = len(w_raw) - len(w_stripped)
                    if w_indent <= uses_indent:
                        break
                    ref_match = _REGISTRY_REF_LINE_RE.match(w_stripped)
                    if ref_match:
                        registry_ref_found = True
                        val = _strip_yaml_scalar(ref_match.group(1))
                        if _SHA40_RE.match(val):
                            registry_ref = val
                        else:
                            errors.append(
                                f"[RP-I06] {rel_path}:{idx + 1} declara registry_ref sem SHA-40 "
                                f"('{val or '<vazio>'}')."
                            )
                    idx += 1
                continue

        idx += 1

    if not uses_found:
        errors.append(
            f"[RP-I06] {rel_path} não declara caller 'uses: rafael-arkhe/arkhe-chain/"
            ".github/workflows/reusable-architecture-guard.yml@<sha-40>'."
        )
    if not registry_ref_found:
        errors.append(f"[RP-I06] {rel_path} não declara 'with.registry_ref' com SHA-40 imutável.")

    return uses_sha, registry_ref, errors


def check_registry_ref_parity(repo_root: Path) -> list[str]:
    """Verifica a paridade RP-I06 entre os pinos Cargo de arkhe-chain e architecture-registry-guard.yml."""
    pins, errors = _collect_arkhe_chain_cargo_pins(repo_root)
    if not pins and not errors:
        errors.append(
            "[RP-I06] nenhum pino git de rafael-arkhe/arkhe-chain encontrado em "
            "Cargo.toml ou crates/*/Cargo.toml."
        )

    manifests_by_rev: dict[str, list[str]] = {}
    for rel_path, dep_name, rev in pins:
        manifests_by_rev.setdefault(rev, []).append(f"{rel_path}:{dep_name}")

    distinct_revs = sorted(manifests_by_rev)
    if len(distinct_revs) > 1:
        details = "; ".join(f"{rev} ({', '.join(manifests_by_rev[rev])})" for rev in distinct_revs)
        errors.append(
            f"[RP-I06] pinos Cargo divergentes para rafael-arkhe/arkhe-chain entre manifestos: {details}."
        )

    workflow_path = repo_root / ".github" / "workflows" / "architecture-registry-guard.yml"
    if not workflow_path.is_file():
        errors.append(
            "[RP-I06] workflow .github/workflows/architecture-registry-guard.yml ausente."
        )
        return errors

    uses_sha, registry_ref, wf_errors = _extract_architecture_registry_guard_refs(workflow_path)
    errors.extend(wf_errors)

    if uses_sha and registry_ref and uses_sha != registry_ref:
        errors.append(
            "[RP-I06] divergência interna em .github/workflows/architecture-registry-guard.yml: "
            f"uses@{uses_sha} != registry_ref={registry_ref}."
        )

    for cargo_rev in distinct_revs:
        manifests_str = ", ".join(sorted({m.split(":", 1)[0] for m in manifests_by_rev[cargo_rev]}))
        if uses_sha and uses_sha != cargo_rev:
            errors.append(
                "[RP-I06] drift entre .github/workflows/architecture-registry-guard.yml "
                f"(uses@{uses_sha}) e pinos Cargo arkhe-chain (rev={cargo_rev} em {manifests_str})."
            )
        if registry_ref and registry_ref != cargo_rev:
            errors.append(
                "[RP-I06] drift entre .github/workflows/architecture-registry-guard.yml "
                f"(registry_ref={registry_ref}) e pinos Cargo arkhe-chain (rev={cargo_rev} em {manifests_str})."
            )

    return errors


def validate_registry_ref_parity(root: Path) -> int:
    violations = check_registry_ref_parity(root)
    if violations:
        for msg in violations:
            print(
                f"::error file=.github/workflows/architecture-registry-guard.yml,line=1::[registry-ref-parity] {msg}",
                file=sys.stderr,
            )
        print(
            f"FAIL: registry-ref-parity found {len(violations)} RP-I06 violation(s).",
            file=sys.stderr,
        )
        return 1

    print(
        "ok: registry-ref-parity verified Cargo arkhe-chain pins match architecture-registry-guard.yml (RP-I06)."
    )
    return 0


def main() -> int:
    print("[guardrail-preflight] running toml-preflight...")
    if validate_cargo_tomls(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running conflict-markers...")
    if validate_conflict_markers(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running justfile-pipeline...")
    if validate_justfile_pipeline_contract(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running ruff-format-contract...")
    if validate_ruff_format_contract(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running ruff-format-check...")
    if validate_ruff_format_check(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running root-frozen-artifacts...")
    if validate_no_loose_root_frozen_artifacts(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running checkout-persist-credentials...")
    if validate_workflow_checkout_persist_credentials(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running workflow-self-paths...")
    if validate_workflow_self_paths(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running hub-uses-ref-parity...")
    if validate_hub_uses_ref_parity(ROOT) != 0:
        return 1

    print("[guardrail-preflight] running registry-ref-parity...")
    if validate_registry_ref_parity(ROOT) != 0:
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
        f"ok: guardrail-preflight passed (toml-preflight + conflict-markers + justfile-pipeline + ruff-format-contract + ruff-format-check + root-frozen-artifacts + checkout-persist-credentials + workflow-self-paths + hub-uses-ref-parity + registry-ref-parity + {len(PREFLIGHT_STEPS)} check(s))."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
