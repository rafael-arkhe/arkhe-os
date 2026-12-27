"""Testes de integridade e validação anti-stub para `arkhe-t0/verify_t0.sh`."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_T0_SCRIPT = REPO_ROOT / "arkhe-t0" / "verify_t0.sh"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _setup_t0_package(
    tmp_path: Path,
    files: dict[str, tuple[str, str]],
) -> Path:
    """Cria um pacote T0 isolado com `verify_t0.sh`, arquivos e `T0.json`.

    Cada entrada em `files` mapeia `caminho_relativo -> (conteudo, tau)`.
    """
    pkg_dir = tmp_path / "arkhe-t0"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    script_copy = pkg_dir / "verify_t0.sh"
    shutil.copy2(VERIFY_T0_SCRIPT, script_copy)

    artifacts = []
    for rel_path, (content, tau) in sorted(files.items()):
        target = pkg_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8")
        target.write_bytes(raw)
        artifacts.append(
            {
                "path": rel_path,
                "sha256": _sha256_bytes(raw),
                "tau": tau,
                "normative": True,
                "note": "pré-registro",
            }
        )

    manifest = {
        "schema_version": "arkhe-t0-v1",
        "hash_algorithm": "sha256-hex-lowercase",
        "artifacts": artifacts,
    }
    (pkg_dir / "T0.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return script_copy


def _run_verify(script_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(script_path)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_verify_t0_rejects_empty_lemma_stub(tmp_path: Path) -> None:
    """Stub vazio (.json '{}' ou .md somente título) marcado como LEMMA deve falhar fechado."""
    script = _setup_t0_package(
        tmp_path,
        {
            "criteria/inv-bb.json": ("{}\n", "LEMMA"),
            "method/tau.md": ("# Tau\n", "LEMMA"),
        },
    )

    result = _run_verify(script)
    assert result.returncode == 1
    assert "criteria/inv-bb.json" in result.stdout
    assert "method/tau.md" in result.stdout
    assert "empty stub" in result.stdout


def test_verify_t0_accepts_pending_stubs_and_substantive_lemma(tmp_path: Path) -> None:
    """Stubs rebaixados para PENDING e documentos substantivos LEMMA devem passar."""
    script = _setup_t0_package(
        tmp_path,
        {
            "README.md": (
                "# Arkhe T0\n\nDocumento substantivo com conteúdo verificável.\n",
                "LEMMA",
            ),
            "criteria/inv-bb.json": ("{}\n", "PENDING"),
            "criteria/l13.json": ('{"invariant": "L13"}\n', "LEMMA"),
            "method/tau.md": ("# Tau\n", "PENDING"),
        },
    )

    result = _run_verify(script)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "All hashes match successfully." in result.stdout


def test_verify_t0_rejects_hash_mismatch(tmp_path: Path) -> None:
    """Alteração de arquivo sem resselar T0.json deve falhar com EXIT=1."""
    script = _setup_t0_package(
        tmp_path,
        {
            "README.md": ("# Arkhe T0\n\nConteúdo original.\n", "LEMMA"),
        },
    )
    (script.parent / "README.md").write_text(
        "# Arkhe T0\n\nConteúdo adulterado.\n", encoding="utf-8"
    )

    result = _run_verify(script)
    assert result.returncode == 1
    assert "Hash mismatch for README.md" in result.stdout


def test_verify_t0_rejects_invalid_json_lemma(tmp_path: Path) -> None:
    """JSON malformado marcado como LEMMA deve ser rejeitado de forma fail-closed."""
    script = _setup_t0_package(
        tmp_path,
        {
            "criteria/broken.json": ("{invalid json", "LEMMA"),
        },
    )

    result = _run_verify(script)
    assert result.returncode == 1
    assert "criteria/broken.json" in result.stdout
    assert "empty stub" in result.stdout


def test_repo_arkhe_t0_passes_verify_t0() -> None:
    """O pacote real `arkhe-t0/` do repositório deve passar `verify_t0.sh` sem falhas."""
    result = _run_verify(VERIFY_T0_SCRIPT)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "All hashes match successfully." in result.stdout
