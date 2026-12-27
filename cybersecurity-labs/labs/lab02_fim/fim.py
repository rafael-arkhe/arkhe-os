"""Lab 02 — File Integrity Monitor (FIM) com SQLite e SHA-256.

Invariantes fail-closed:
- Canonicalização estrita de caminhos (anti-path traversal e bloqueio de symlinks fora da raiz).
- Comparação de hashes em tempo constante com hmac.compare_digest.
- Falha fechada (BaselineCorruptedError) se o banco baseline estiver ausente ou corrompido.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
from pathlib import Path

from contracts.errors import BaselineCorruptedError, PathTraversalError
from contracts.schemas import FimBaselineEntry, FimDiffReport

_SQL_DIR = Path(__file__).resolve().parents[2] / "contracts" / "sql"
_DDL_PATH = _SQL_DIR / "fim_sqlite.sql"
_CHUNK_SIZE = 65_536


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_confined_path(root_real: Path, candidate: Path) -> Path:
    """Canonicaliza o caminho e bloqueia traversal ou symlinks que escapem da raiz."""
    if candidate.is_symlink():
        target_real = Path(os.path.realpath(candidate))
        try:
            target_real.relative_to(root_real)
        except ValueError as exc:
            raise PathTraversalError(
                f"Symlink fora da raiz monitorada bloqueado (fail-closed): {candidate}"
            ) from exc

    resolved = Path(os.path.realpath(candidate))
    try:
        resolved.relative_to(root_real)
    except ValueError as exc:
        raise PathTraversalError(
            f"Caminho fora da raiz monitorada bloqueado (fail-closed): {candidate}"
        ) from exc
    return resolved


class FileIntegrityMonitor:
    """Monitora integridade de arquivos em uma raiz Linux usando baseline SQLite."""

    def _scan_directory(self, root_dir: Path) -> dict[str, FimBaselineEntry]:
        if not root_dir.exists() or not root_dir.is_dir():
            raise PathTraversalError(f"Diretório raiz inválido: {root_dir}")

        root_real = Path(os.path.realpath(root_dir))
        entries: dict[str, FimBaselineEntry] = {}

        for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
            current_dir = Path(dirpath)
            # Valida subdiretórios (incluindo symlinks de diretório) antes de descer
            for dirname in list(dirnames):
                sub = current_dir / dirname
                _resolve_confined_path(root_real, sub)

            for filename in sorted(filenames):
                file_path = current_dir / filename
                resolved = _resolve_confined_path(root_real, file_path)
                if not resolved.is_file():
                    continue
                rel = resolved.relative_to(root_real).as_posix()
                stat = resolved.stat()
                entries[rel] = FimBaselineEntry(
                    relative_path=rel,
                    sha256_hex=_sha256_file(resolved),
                    size_bytes=stat.st_size,
                    mtime_ns=stat.st_mtime_ns,
                )
        return entries

    def resolve_safe_subpath(self, root_dir: Path, relative_target: str) -> Path:
        """Valida explicitamente um subcaminho relativo contra path traversal."""
        root_real = Path(os.path.realpath(root_dir))
        candidate = root_real / relative_target
        return _resolve_confined_path(root_real, candidate)

    def create_baseline(self, root_dir: Path, db_path: Path) -> int:
        entries = self._scan_directory(root_dir)
        ddl = _DDL_PATH.read_text(encoding="utf-8")

        db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(db_path) as conn:
            conn.executescript(ddl)
            conn.execute("DELETE FROM fim_baseline")
            conn.execute("DELETE FROM fim_metadata")
            conn.execute(
                "INSERT INTO fim_metadata (key, value) VALUES (?, ?)",
                ("root_dir", os.path.realpath(root_dir)),
            )
            conn.execute(
                "INSERT INTO fim_metadata (key, value) VALUES (?, ?)",
                ("entry_count", str(len(entries))),
            )
            conn.executemany(
                "INSERT INTO fim_baseline (relative_path, sha256_hex, size_bytes, mtime_ns) "
                "VALUES (?, ?, ?, ?)",
                [
                    (e.relative_path, e.sha256_hex, e.size_bytes, e.mtime_ns)
                    for e in entries.values()
                ],
            )
            conn.commit()
        return len(entries)

    def _load_baseline(self, db_path: Path) -> dict[str, FimBaselineEntry]:
        if not db_path.exists() or not db_path.is_file():
            raise BaselineCorruptedError(f"Base de baseline ausente (fail-closed): {db_path}")
        try:
            with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
                integrity_row = conn.execute("PRAGMA integrity_check").fetchone()
                if not integrity_row or integrity_row[0] != "ok":
                    raise BaselineCorruptedError("Falha no PRAGMA integrity_check da baseline.")

                tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                if not {"fim_baseline", "fim_metadata"}.issubset(tables):
                    raise BaselineCorruptedError("Schema da baseline FIM incompleto ou corrompido.")

                meta_row = conn.execute(
                    "SELECT value FROM fim_metadata WHERE key = ?", ("entry_count",)
                ).fetchone()
                if meta_row is None:
                    raise BaselineCorruptedError("Metadado entry_count ausente na baseline.")

                rows = conn.execute(
                    "SELECT relative_path, sha256_hex, size_bytes, mtime_ns FROM fim_baseline"
                ).fetchall()
        except sqlite3.DatabaseError as exc:
            raise BaselineCorruptedError(
                f"Base de baseline SQLite corrompida ou ilegível: {exc}"
            ) from exc

        try:
            expected_count = int(meta_row[0])
        except ValueError as exc:
            raise BaselineCorruptedError("Metadado entry_count inválido na baseline.") from exc

        if len(rows) != expected_count:
            raise BaselineCorruptedError(
                "Contagem de registros divergente dos metadados da baseline (possível adulteração)."
            )

        baseline: dict[str, FimBaselineEntry] = {}
        for rel_path, sha256_hex, size_bytes, mtime_ns in rows:
            if not isinstance(sha256_hex, str) or len(sha256_hex) != 64:
                raise BaselineCorruptedError(f"Hash SHA-256 inválido na baseline para {rel_path}.")
            baseline[rel_path] = FimBaselineEntry(
                relative_path=rel_path,
                sha256_hex=sha256_hex,
                size_bytes=int(size_bytes),
                mtime_ns=int(mtime_ns),
            )
        return baseline

    def verify(self, root_dir: Path, db_path: Path) -> FimDiffReport:
        baseline = self._load_baseline(db_path)
        current = self._scan_directory(root_dir)

        added = sorted(set(current.keys()) - set(baseline.keys()))
        removed = sorted(set(baseline.keys()) - set(current.keys()))
        modified: list[str] = []

        for rel_path in sorted(set(current.keys()) & set(baseline.keys())):
            if not hmac.compare_digest(baseline[rel_path].sha256_hex, current[rel_path].sha256_hex):
                modified.append(rel_path)

        return FimDiffReport(
            root_dir=os.path.realpath(root_dir),
            checked_files=len(current),
            added=tuple(added),
            modified=tuple(modified),
            removed=tuple(removed),
        )
