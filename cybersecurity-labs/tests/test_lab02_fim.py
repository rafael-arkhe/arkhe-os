"""Testes unitários e negativos fail-closed do Lab 02 — File Integrity Monitor (FIM)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from contracts.errors import BaselineCorruptedError, PathTraversalError
from labs.lab02_fim.fim import FileIntegrityMonitor


def test_lab02_detects_added_modified_and_removed_files(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "a.txt").write_text("conteudo-a", encoding="utf-8")
    (monitored / "b.txt").write_text("conteudo-b", encoding="utf-8")
    db_path = tmp_path / "fim.db"

    fim = FileIntegrityMonitor()
    indexed = fim.create_baseline(monitored, db_path)
    assert indexed == 2

    clean_report = fim.verify(monitored, db_path)
    assert clean_report.is_clean

    (monitored / "a.txt").write_text("conteudo-a-modificado", encoding="utf-8")
    (monitored / "b.txt").unlink()
    (monitored / "c.txt").write_text("novo-arquivo", encoding="utf-8")

    diff = fim.verify(monitored, db_path)
    assert not diff.is_clean
    assert diff.modified == ("a.txt",)
    assert diff.removed == ("b.txt",)
    assert diff.added == ("c.txt",)


def test_lab02_negative_blocks_path_traversal_and_escaping_symlink(tmp_path: Path) -> None:
    """Teste negativo fail-closed: path traversal e symlink escapando da raiz são bloqueados."""
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    outside = tmp_path / "secret_outside.txt"
    outside.write_text("confidencial", encoding="utf-8")

    fim = FileIntegrityMonitor()
    with pytest.raises(PathTraversalError):
        fim.resolve_safe_subpath(monitored, "../secret_outside.txt")

    os.symlink(outside, monitored / "escape_link.txt")
    with pytest.raises(PathTraversalError, match="Symlink fora da raiz"):
        fim.create_baseline(monitored, tmp_path / "fim.db")


def test_lab02_negative_fails_closed_on_missing_or_corrupted_baseline(tmp_path: Path) -> None:
    """Teste negativo fail-closed: baseline ausente ou corrompida aborta verificação."""
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "ok.txt").write_text("ok", encoding="utf-8")

    fim = FileIntegrityMonitor()
    missing_db = tmp_path / "nao_existe.db"
    with pytest.raises(BaselineCorruptedError, match="ausente"):
        fim.verify(monitored, missing_db)

    corrupted_db = tmp_path / "corrupted.db"
    corrupted_db.write_bytes(b"NAO_EH_UM_BANCO_SQLITE_VALIDO")
    with pytest.raises(BaselineCorruptedError):
        fim.verify(monitored, corrupted_db)
