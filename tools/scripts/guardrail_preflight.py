#!/usr/bin/env python3
"""Unified fast local preflight gate for rafael-arkhe/arkhe-os.

Validates every tracked Cargo.toml with Python 3.12+ stdlib `tomllib` (exact
file and line errors on duplicate keys or syntax errors) and runs all fast
Python repository guardrails in a single command.

Uses only the Python 3.10+ standard library.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import tomllib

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
        try:
            data = tomllib.loads(full.read_text(encoding="utf-8"))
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

    print(f"ok: guardrail-preflight passed (toml-preflight + {len(PREFLIGHT_STEPS)} check(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
