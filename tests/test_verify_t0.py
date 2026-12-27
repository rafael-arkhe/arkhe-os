"""Testes consumidores e de regressão para o verificador `arkhe-t0/verify_t0.sh`.

Valida o contrato fail-closed de integridade SHA-256 e disciplina epistêmica τ:
- rejeita stubs vazios (`<= 30 bytes`, JSON `{}` ou título Markdown de 1 linha)
  marcados como `normative: true` e `tau: "LEMMA"`;
- rejeita placeholder `"<hash>"` em `signatures.git_commit`;
- aceita pacotes íntegros com stubs honestamente classificados como `tau: "PENDING"`;
- valida o pacote real `arkhe-t0/` do repositório.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_SCRIPT = REPO_ROOT / "arkhe-t0" / "verify_t0.sh"
LIVE_T0_DIR = REPO_ROOT / "arkhe-t0"
VALID_GIT_COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_t0_package(
    pkg_dir: Path,
    files: dict[str, tuple[bytes, str, bool]],
    *,
    git_commit: str = VALID_GIT_COMMIT,
) -> None:
    artifacts = []
    for rel_path, (content, tau, normative) in sorted(files.items()):
        target = pkg_dir / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        artifacts.append(
            {
                "path": rel_path,
                "sha256": _sha256_bytes(content),
                "tau": tau,
                "normative": normative,
                "note": "teste",
            }
        )

    manifest = {
        "schema_version": "arkhe-t0-v1",
        "t0_date": "2026-10-31T00:00:00Z",
        "hash_algorithm": "sha256-hex-lowercase",
        "artifacts": artifacts,
        "signatures": {
            "git_commit": git_commit,
            "sigstore_bundle": "T0.json.bundle",
        },
    }
    (pkg_dir / "T0.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )


def _run_verify(target_dir: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(VERIFY_SCRIPT), str(target_dir)],
        capture_output=True,
        text=True,
        check=False,
    )


def test_verify_t0_rejects_empty_lemma_stub(tmp_path: Path) -> None:
    """Rejeita stubs ({}, <= 30B ou título de 1 linha) marcados como normative + LEMMA."""
    # Caso 1: arquivo JSON vazio '{}' marcado como normative=true e tau="LEMMA"
    json_case = tmp_path / "empty_json"
    _write_t0_package(
        json_case,
        {
            "criteria/stub.json": (b"{}\n", "LEMMA", True),
        },
    )
    res_json = _run_verify(json_case)
    assert res_json.returncode != 0, res_json.stdout + res_json.stderr
    assert "FAIL:" in res_json.stdout

    # Caso 2: JSON vazio com espaçamento (> 30 bytes) ainda deve ser rejeitado
    padded_json_case = tmp_path / "padded_empty_json"
    _write_t0_package(
        padded_json_case,
        {
            "criteria/padded.json": (b"{\n" + b" " * 40 + b"\n}\n", "LEMMA", True),
        },
    )
    res_padded = _run_verify(padded_json_case)
    assert res_padded.returncode != 0, res_padded.stdout + res_padded.stderr
    assert "FAIL:" in res_padded.stdout

    # Caso 3: stub Markdown curto (<= 30 bytes) marcado como normative=true e tau="LEMMA"
    short_md_case = tmp_path / "short_md"
    _write_t0_package(
        short_md_case,
        {
            "method/tau.md": (b"# Tau\n", "LEMMA", True),
        },
    )
    res_short = _run_verify(short_md_case)
    assert res_short.returncode != 0, res_short.stdout + res_short.stderr
    assert "FAIL:" in res_short.stdout

    # Caso 4: título Markdown de 1 linha (> 30 bytes) marcado como normative=true e tau="LEMMA"
    single_line_md_case = tmp_path / "single_line_md"
    _write_t0_package(
        single_line_md_case,
        {
            "specs/long-title-stub.md": (
                b"# Especificacao Completa Apenas Titulo Sem Corpo v0.2\n",
                "LEMMA",
                True,
            ),
        },
    )
    res_single = _run_verify(single_line_md_case)
    assert res_single.returncode != 0, res_single.stdout + res_single.stderr
    assert "FAIL:" in res_single.stdout


def test_verify_t0_rejects_placeholder_git_commit(tmp_path: Path) -> None:
    """Rejeita signatures.git_commit com placeholder '<hash>'."""
    pkg = tmp_path / "placeholder_commit"
    body = b"# Metodo Tau\n\nEspecificacao normativa completa com mais de trinta bytes.\n"
    _write_t0_package(
        pkg,
        {
            "method/tau.md": (body, "LEMMA", True),
        },
        git_commit="<hash>",
    )
    res = _run_verify(pkg)
    assert res.returncode != 0, res.stdout + res.stderr
    assert "git_commit" in res.stdout


def test_verify_t0_accepts_valid_package_with_pending_stubs(tmp_path: Path) -> None:
    """Aceita pacote íntegro onde LEMMA tem conteúdo real e stubs são PENDING."""
    pkg = tmp_path / "valid_pkg"
    body = b"# Metodo Tau\n\nDefinicao formal da disciplina epistemica tau no pacote T0.\n"
    _write_t0_package(
        pkg,
        {
            "method/tau.md": (body, "LEMMA", True),
            "criteria/l13.json": (b"{}\n", "PENDING", True),
            "specs/draft.md": (b"# Draft\n", "PENDING", True),
        },
    )
    res = _run_verify(pkg)
    assert res.returncode == 0, res.stdout + res.stderr


def test_verify_t0_live_package_integrity() -> None:
    """Valida que o pacote real arkhe-t0/ passa 100% em verify_t0.sh."""
    res = _run_verify(LIVE_T0_DIR)
    assert res.returncode == 0, res.stdout + res.stderr
