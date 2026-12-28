"""Testes consumidores e de regressão para o verificador `arkhe-t0/verify_t0.sh`.

Valida o contrato fail-closed de integridade SHA-256 e disciplina epistêmica τ:
- rejeita stubs vazios (`<= 30 bytes`, JSON `{}`/inválido ou Markdown apenas cabeçalho)
  marcados como `normative: true` e `tau: "LEMMA"`;
- rejeita divergência de digest SHA-256 sem resselagem de `T0.json`;
- rejeita placeholder `"<hash>"` em `signatures.git_commit`;
- rejeita `signatures.sigstore_bundle` apontando para arquivo ausente ou inválido;
- aceita pacotes íntegros com stubs honestamente classificados como `tau: "PENDING"`;
- valida o pacote real `arkhe-t0/` do repositório.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_SCRIPT = REPO_ROOT / "arkhe-t0" / "verify_t0.sh"
LIVE_T0_DIR = REPO_ROOT / "arkhe-t0"
UNIFIED_VECTORS_PATH = REPO_ROOT / "tests" / "vectors" / "akg_unified_v1.json"
VALID_GIT_COMMIT = "0123456789abcdef0123456789abcdef01234567"
WAVE1_ARTIFACTS = (
    "specs/AKG-META-0001-v0.2.md",
    "specs/arkhe-b-order-spec-v0.2.md",
    "criteria/meta-verify.json",
    "criteria/inv-bb.json",
    "criteria/l13.json",
    "golden_vectors/manifest.json",
    "golden_vectors/example.json",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_t0_package(
    pkg_dir: Path,
    files: dict[str, tuple[bytes, str, bool]],
    *,
    git_commit: str = VALID_GIT_COMMIT,
    sigstore_bundle: object = None,
    claims: list[dict[str, str]] | None = None,
    scope: dict[str, list[str]] | None = None,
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

    signatures: dict[str, object] = {
        "git_commit": git_commit,
        "sigstore_bundle": sigstore_bundle,
    }
    if sigstore_bundle is None:
        signatures["sigstore_bundle_note"] = "Assinatura Sigstore pendente em ambiente de teste."

    manifest: dict[str, object] = {
        "schema_version": "arkhe-t0-v1",
        "t0_date": "2026-10-31T00:00:00Z",
        "hash_algorithm": "sha256-hex-lowercase",
        "artifacts": artifacts,
        "signatures": signatures,
    }
    if scope is not None:
        manifest["scope"] = scope
    if claims is not None:
        manifest["claims"] = claims
    (pkg_dir / "T0.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _run_verify(target_dir: Path | None = None) -> subprocess.CompletedProcess[str]:
    cmd = ["bash", str(VERIFY_SCRIPT)]
    if target_dir is not None:
        cmd.append(str(target_dir))
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
    )


def test_verify_t0_rejects_empty_lemma_stub(tmp_path: Path) -> None:
    """Rejeita stubs ({}, <= 30B ou Markdown somente título) marcados como LEMMA."""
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

    # Caso 5: Markdown com múltiplos cabeçalhos mas sem corpo substantivo
    headers_only_case = tmp_path / "headers_only_md"
    _write_t0_package(
        headers_only_case,
        {
            "specs/headers-only.md": (
                b"# Titulo Principal\n\n## Secao Vazia Sem Corpo Algum\n",
                "LEMMA",
                True,
            ),
        },
    )
    res_headers = _run_verify(headers_only_case)
    assert res_headers.returncode != 0, res_headers.stdout + res_headers.stderr
    assert "empty stub" in res_headers.stdout

    # Caso 6: texto curto (<= 30 bytes) com 2 linhas não-cabeçalho marcado como LEMMA
    tiny_body_case = tmp_path / "tiny_body_stub"
    _write_t0_package(
        tiny_body_case,
        {
            "specs/tiny-stub.md": (b"linha 1\nlinha 2\n", "LEMMA", True),
        },
    )
    res_tiny = _run_verify(tiny_body_case)
    assert res_tiny.returncode == 1, res_tiny.stdout + res_tiny.stderr
    assert "<= 30 bytes" in res_tiny.stdout


def test_verify_t0_rejects_invalid_json_lemma(tmp_path: Path) -> None:
    """JSON malformado marcado como LEMMA deve ser rejeitado de forma fail-closed."""
    pkg = tmp_path / "broken_json"
    _write_t0_package(
        pkg,
        {
            "criteria/broken.json": (
                b"{invalid json payload with more than thirty bytes",
                "LEMMA",
                True,
            ),
        },
    )
    res = _run_verify(pkg)
    assert res.returncode != 0, res.stdout + res.stderr
    assert "criteria/broken.json" in res.stdout
    assert "empty stub" in res.stdout


def test_verify_t0_rejects_hash_mismatch(tmp_path: Path) -> None:
    """Alteração de arquivo sem resselar T0.json deve falhar com EXIT != 0."""
    pkg = tmp_path / "hash_mismatch"
    _write_t0_package(
        pkg,
        {
            "README.md": (
                b"# Arkhe T0\n\nConteudo original verificavel com mais de trinta bytes.\n",
                "LEMMA",
                True,
            ),
        },
    )
    (pkg / "README.md").write_text(
        "# Arkhe T0\n\nConteudo adulterado sem resselar o manifesto.\n",
        encoding="utf-8",
    )
    res = _run_verify(pkg)
    assert res.returncode != 0, res.stdout + res.stderr
    assert "Hash mismatch for README.md" in res.stdout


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
    substantive_json = b'{"invariant": "L13", "status": "normative_criterion"}\n'
    _write_t0_package(
        pkg,
        {
            "method/tau.md": (body, "LEMMA", True),
            "criteria/inv-bb.json": (b"{}\n", "PENDING", True),
            "criteria/l13.json": (substantive_json, "LEMMA", True),
            "specs/draft.md": (b"# Draft\n", "PENDING", True),
        },
    )
    res = _run_verify(pkg)
    assert res.returncode == 0, res.stdout + res.stderr


def test_verify_t0_rejects_missing_sigstore_bundle(tmp_path: Path) -> None:
    """Rejeita signatures.sigstore_bundle quando aponta para arquivo inexistente."""
    pkg = tmp_path / "missing_sigstore_bundle"
    body = b"# Metodo Tau\n\nEspecificacao normativa completa com mais de trinta bytes.\n"
    _write_t0_package(
        pkg,
        {
            "method/tau.md": (body, "LEMMA", True),
        },
        sigstore_bundle="T0.json.bundle",
    )
    res = _run_verify(pkg)
    assert res.returncode == 1, res.stdout + res.stderr
    assert "sigstore_bundle" in res.stdout
    assert "missing file" in res.stdout


def test_verify_t0_accepts_existing_sigstore_bundle(tmp_path: Path) -> None:
    """Aceita signatures.sigstore_bundle quando o arquivo referenciado existe no pacote."""
    pkg = tmp_path / "existing_sigstore_bundle"
    body = b"# Metodo Tau\n\nEspecificacao normativa completa com mais de trinta bytes.\n"
    _write_t0_package(
        pkg,
        {
            "method/tau.md": (body, "LEMMA", True),
        },
        sigstore_bundle="T0.json.bundle",
    )
    (pkg / "T0.json.bundle").write_text(
        '{"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1"}\n',
        encoding="utf-8",
    )
    res = _run_verify(pkg)
    assert res.returncode == 0, res.stdout + res.stderr


def test_verify_t0_rejects_invalid_sigstore_bundle_value(tmp_path: Path) -> None:
    """Rejeita caminhos vazios, travessia de diretório ou tipos inválidos em sigstore_bundle."""
    body = b"# Metodo Tau\n\nEspecificacao normativa completa com mais de trinta bytes.\n"
    for case_name, invalid_value in (
        ("empty_string", ""),
        ("path_traversal", "../outside.bundle"),
        ("invalid_type", 123),
    ):
        pkg = tmp_path / f"invalid_sigstore_{case_name}"
        _write_t0_package(
            pkg,
            {
                "method/tau.md": (body, "LEMMA", True),
            },
            sigstore_bundle=invalid_value,
        )
        res = _run_verify(pkg)
        assert res.returncode == 1, f"{case_name}: {res.stdout + res.stderr}"
        assert "sigstore_bundle" in res.stdout


def test_verify_t0_live_package_integrity() -> None:
    """Valida que o pacote real arkhe-t0/ passa 100% em verify_t0.sh."""
    manifest = json.loads((LIVE_T0_DIR / "T0.json").read_text(encoding="utf-8"))
    signatures = manifest["signatures"]
    bundle = signatures.get("sigstore_bundle")
    if bundle is None:
        assert signatures.get("sigstore_bundle_note"), (
            "T0.json com sigstore_bundle=null deve declarar sigstore_bundle_note explícita"
        )
    else:
        assert (LIVE_T0_DIR / bundle).is_file(), f"Bundle ausente: {bundle}"

    res_default = _run_verify()
    assert res_default.returncode == 0, res_default.stdout + res_default.stderr
    res_explicit = _run_verify(LIVE_T0_DIR)
    assert res_explicit.returncode == 0, res_explicit.stdout + res_explicit.stderr


def test_claims_evidence_sections_exist(tmp_path: Path) -> None:
    """Rejeita âncoras §N inexistentes em claims[].evidence e valida as citações reais de T0.json."""
    spec_body = (
        b"# Especificacao de Exemplo\n\n"
        b"## \xc2\xa71 \xe2\x80\x94 Escopo\n\nTexto normativo da secao 1.\n\n"
        b"## \xc2\xa72 \xe2\x80\x94 IntentBinding\n\nTexto normativo da secao 2.\n"
    )

    # Caso negativo 1: seção §9 inexistente no arquivo citado
    missing_sec_pkg = tmp_path / "missing_section"
    _write_t0_package(
        missing_sec_pkg,
        {"specs/sample.md": (spec_body, "LEMMA", True)},
        claims=[
            {
                "id": "T0-C-NEG-1",
                "text": "Reivindicacao com secao ausente.",
                "tau": "CONJECTURE",
                "evidence": "specs/sample.md §9",
                "falsifier": "alterar payload e verificar rejeicao",
            }
        ],
    )
    res_missing_sec = _run_verify(missing_sec_pkg)
    assert res_missing_sec.returncode == 1, res_missing_sec.stdout + res_missing_sec.stderr
    assert "missing section §9" in res_missing_sec.stdout

    # Caso negativo 2: arquivo citado ausente
    missing_file_pkg = tmp_path / "missing_file"
    _write_t0_package(
        missing_file_pkg,
        {"specs/sample.md": (spec_body, "LEMMA", True)},
        claims=[
            {
                "id": "T0-C-NEG-2",
                "text": "Reivindicacao com arquivo ausente.",
                "tau": "CONJECTURE",
                "evidence": "specs/inexistente.md §2",
                "falsifier": "alterar payload e verificar rejeicao",
            }
        ],
    )
    res_missing_file = _run_verify(missing_file_pkg)
    assert res_missing_file.returncode == 1, res_missing_file.stdout + res_missing_file.stderr
    assert "missing file" in res_missing_file.stdout

    # Caso positivo: referência externa + seção §2 existente
    valid_anchor_pkg = tmp_path / "valid_anchor"
    _write_t0_package(
        valid_anchor_pkg,
        {"specs/sample.md": (spec_body, "LEMMA", True)},
        claims=[
            {
                "id": "T0-C-POS-1",
                "text": "Reivindicacao com ancora valida.",
                "tau": "CONJECTURE",
                "evidence": "RFC 8032; specs/sample.md §2",
                "falsifier": "alterar payload e verificar rejeicao",
            }
        ],
    )
    res_valid = _run_verify(valid_anchor_pkg)
    assert res_valid.returncode == 0, res_valid.stdout + res_valid.stderr

    # Validação no pacote real arkhe-t0/T0.json (T0-C-001 e T0-C-002)
    manifest = json.loads((LIVE_T0_DIR / "T0.json").read_text(encoding="utf-8"))
    claims = manifest.get("claims", [])
    claim_ids = {c["id"] for c in claims}
    assert {"T0-C-001", "T0-C-002"}.issubset(claim_ids)

    for claim in claims:
        evidence = claim.get("evidence", "")
        for raw_clause in evidence.split(";"):
            clause = raw_clause.strip()
            match = re.match(r"^(.*)\s+§([0-9]+(?:\.[0-9]+)*)$", clause)
            if not match:
                continue
            ref_target = match.group(1).strip()
            sec_num = match.group(2)
            if re.match(r"^(RFC|FIPS|ISO|NIST|IEEE)\s+", ref_target):
                continue
            spec_path = LIVE_T0_DIR / ref_target
            assert spec_path.is_file(), (
                f"Claim {claim['id']} cita arquivo inexistente: {ref_target} (para §{sec_num})"
            )
            content = spec_path.read_text(encoding="utf-8")
            sec_pattern = re.compile(
                rf"^#{{1,6}}\s+(?:§\s*)?{re.escape(sec_num)}(?:[\s.:—–-]|$)",
                re.MULTILINE,
            )
            assert sec_pattern.search(content), (
                f"Claim {claim['id']} cita seção §{sec_num} ausente em {ref_target}"
            )


def test_wave1_artifacts_non_stub_and_sha_verified() -> None:
    """Garante que artefatos da Onda 1 e todos os LEMMA não são stubs <=30B e têm SHA-256 válido."""
    manifest = json.loads((LIVE_T0_DIR / "T0.json").read_text(encoding="utf-8"))
    by_path = {entry["path"]: entry for entry in manifest["artifacts"]}

    for rel_path in WAVE1_ARTIFACTS:
        assert rel_path in by_path, f"Artefato da Onda 1 ausente em T0.json: {rel_path}"
        entry = by_path[rel_path]
        assert entry["tau"] == "LEMMA", (
            f"Artefato da Onda 1 deve estar promovido para LEMMA: {rel_path} (atual: {entry['tau']})"
        )
        file_path = LIVE_T0_DIR / rel_path
        assert file_path.is_file(), f"Arquivo ausente em disco: {rel_path}"
        raw = file_path.read_bytes()
        assert len(raw) > 30, f"Artefato {rel_path} voltou a ser stub ({len(raw)} bytes <= 30)"
        assert _sha256_bytes(raw) == entry["sha256"], f"SHA-256 divergente para {rel_path}"

    # Todo artefato marcado como LEMMA em T0.json deve ter > 30B e SHA-256 íntegro
    for entry in manifest["artifacts"]:
        if entry["tau"] == "LEMMA":
            raw = (LIVE_T0_DIR / entry["path"]).read_bytes()
            assert len(raw) > 30, f"Artefato LEMMA {entry['path']} é stub ({len(raw)} bytes)"
            assert _sha256_bytes(raw) == entry["sha256"]

    # Validação de lastro executável dos golden vectors
    expected_vectors_sha = _sha256_bytes(UNIFIED_VECTORS_PATH.read_bytes())
    for gv_rel, expected_schema in (
        ("golden_vectors/manifest.json", "arkhe-t0-golden-manifest-v1"),
        ("golden_vectors/example.json", "arkhe-t0-golden-example-v1"),
    ):
        payload = json.loads((LIVE_T0_DIR / gv_rel).read_text(encoding="utf-8"))
        assert payload["schema_version"] == expected_schema
        assert payload["source_vectors_path"] == "tests/vectors/akg_unified_v1.json"
        assert payload["source_vectors_sha256"] == expected_vectors_sha


def test_verify_t0_rejects_invalid_json_contracts(tmp_path: Path) -> None:
    """Rejeita criteria/*.json ou golden_vectors/manifest.json que violem o contrato JSON."""
    spec_body = (
        b"# Spec de Teste\n\n## \xc2\xa71 \xe2\x80\x94 Escopo\n\nConteudo normativo completo.\n"
    )

    bad_criteria_pkg = tmp_path / "bad_criteria"
    bad_criteria = json.dumps(
        {
            "schema_version": "arkhe-t0-criteria-v1",
            "criterion_id": "TEST-CRIT",
            "spec_ref": "specs/sample.md",
            "rules": [
                {
                    "id": "R-1",
                    "requirement": "Regra sem fail-closed.",
                    "falsifier": "entrada invalida",
                    "fail_closed": False,
                }
            ],
        }
    ).encode("utf-8")
    _write_t0_package(
        bad_criteria_pkg,
        {
            "specs/sample.md": (spec_body, "LEMMA", True),
            "criteria/test.json": (bad_criteria, "LEMMA", True),
        },
    )
    res_bad_crit = _run_verify(bad_criteria_pkg)
    assert res_bad_crit.returncode == 1, res_bad_crit.stdout + res_bad_crit.stderr
    assert "arkhe-t0-criteria-v1" in res_bad_crit.stdout

    bad_manifest_pkg = tmp_path / "bad_manifest"
    bad_manifest = json.dumps(
        {
            "schema_version": "arkhe-t0-golden-manifest-v1",
            "source_vectors_path": "tests/vectors/akg_unified_v1.json",
            "source_vectors_sha256": "not-a-sha256",
            "profiles": {"signature": "ML-DSA-65"},
            "vectors": [],
        }
    ).encode("utf-8")
    _write_t0_package(
        bad_manifest_pkg,
        {
            "golden_vectors/manifest.json": (bad_manifest, "LEMMA", True),
        },
    )
    res_bad_manifest = _run_verify(bad_manifest_pkg)
    assert res_bad_manifest.returncode == 1, res_bad_manifest.stdout + res_bad_manifest.stderr
    assert "arkhe-t0-golden-manifest-v1" in res_bad_manifest.stdout


def test_verify_t0_guard6_rejects_descriptive_marked_normative(tmp_path: Path) -> None:
    """Guarda 6 rejeita artefato sob scope.descriptive marcado com normative=true."""
    pkg = tmp_path / "descriptive_marked_normative"
    _write_t0_package(
        pkg,
        {
            "CHANGELOG.md": (
                b"## Historico\n\nRegistro descritivo com mais de trinta bytes.\n",
                "LEMMA",
                True,
            ),
            "specs/sample.md": (
                b"# Spec\n\nConteudo normativo completo com mais de trinta bytes.\n",
                "LEMMA",
                True,
            ),
        },
        scope={
            "normative": ["specs/"],
            "descriptive": ["CHANGELOG.md"],
            "excluded": ["implementations/", "executions/"],
        },
    )
    res = _run_verify(pkg)
    assert res.returncode != 0, res.stdout + res.stderr
    assert "CHANGELOG.md" in res.stdout
    assert "scope.descriptive" in res.stdout


def test_verify_t0_guard6_rejects_excluded_artifact(tmp_path: Path) -> None:
    """Guarda 6 rejeita artefato listado sob scope.excluded."""
    pkg = tmp_path / "excluded_artifact"
    _write_t0_package(
        pkg,
        {
            "implementations/runtime.rs": (
                b"// Codigo de runtime fora do escopo T0 com mais de trinta bytes.\n",
                "PENDING",
                False,
            ),
        },
        scope={
            "normative": ["specs/"],
            "descriptive": ["CHANGELOG.md"],
            "excluded": ["implementations/", "executions/"],
        },
    )
    res = _run_verify(pkg)
    assert res.returncode != 0, res.stdout + res.stderr
    assert "implementations/runtime.rs" in res.stdout
    assert "scope.excluded" in res.stdout


def test_verify_t0_guard6_rejects_normative_false_and_uncategorized(tmp_path: Path) -> None:
    """Guarda 6 rejeita artefato normativo com normative=false e artefato sem categoria."""
    norm_false_pkg = tmp_path / "normative_marked_false"
    _write_t0_package(
        norm_false_pkg,
        {
            "specs/sample.md": (
                b"# Spec\n\nConteudo normativo completo com mais de trinta bytes.\n",
                "LEMMA",
                False,
            ),
        },
        scope={
            "normative": ["specs/"],
            "descriptive": ["CHANGELOG.md"],
            "excluded": ["implementations/", "executions/"],
        },
    )
    res_norm_false = _run_verify(norm_false_pkg)
    assert res_norm_false.returncode != 0, res_norm_false.stdout + res_norm_false.stderr
    assert "specs/sample.md" in res_norm_false.stdout
    assert "scope.normative" in res_norm_false.stdout

    uncategorized_pkg = tmp_path / "uncategorized_artifact"
    _write_t0_package(
        uncategorized_pkg,
        {
            "notes.md": (
                b"# Notas\n\nArquivo fora de scope.normative e scope.descriptive.\n",
                "LEMMA",
                False,
            ),
        },
        scope={
            "normative": ["specs/"],
            "descriptive": ["CHANGELOG.md"],
            "excluded": ["implementations/", "executions/"],
        },
    )
    res_uncat = _run_verify(uncategorized_pkg)
    assert res_uncat.returncode != 0, res_uncat.stdout + res_uncat.stderr
    assert "notes.md" in res_uncat.stdout
    assert "not covered" in res_uncat.stdout


def test_verify_t0_live_scope_alignment_and_exit_zero() -> None:
    """Confirma alinhamento de scope vs artifacts[].normative no T0.json real com EXIT=0."""
    manifest = json.loads((LIVE_T0_DIR / "T0.json").read_text(encoding="utf-8"))
    scope = manifest["scope"]
    assert "non-claims.md" in scope["normative"]
    assert "README.md" in scope["descriptive"]

    by_path = {entry["path"]: entry for entry in manifest["artifacts"]}
    for desc_path in (
        "CHANGELOG.md",
        "README.md",
        "golden_vectors/example.json",
        "golden_vectors/manifest.json",
    ):
        assert by_path[desc_path]["normative"] is False, (
            f"Artefato descritivo deve ter normative=false: {desc_path}"
        )
        assert by_path[desc_path]["tau"] == "LEMMA"

    assert by_path["non-claims.md"]["normative"] is True

    res = _run_verify(LIVE_T0_DIR)
    assert res.returncode == 0, res.stdout + res.stderr


_DORA_USES_RE = re.compile(
    r"^[ \t]+uses:\s*rafael-arkhe/arkhe/\.github/workflows/reusable-dora-metrics\.yml@([0-9a-f]{40})\b",
    re.MULTILINE,
)
_DORA_HUB_REF_RE = re.compile(
    r"^[ \t]+hub_ref:\s*['\"]?([0-9a-f]{40})['\"]?\s*(?:#.*)?$",
    re.MULTILINE,
)
DENYLIST_DORA_SHAS = frozenset({"da5bb1e39158a8cec5cb6ea2aff2dd05344d6c49"})


def test_dora_workflow_pin_matches_hub_ref_and_excludes_buggy_revision() -> None:
    """Garante paridade intra-workflow (uses@SHA == hub_ref) e exclusão de SHAs DORA com viés."""
    workflow_path = REPO_ROOT / ".github" / "workflows" / "dora-metrics.yml"
    assert workflow_path.is_file(), f"Workflow ausente: {workflow_path}"
    content = workflow_path.read_text(encoding="utf-8")

    uses_match = _DORA_USES_RE.search(content)
    assert uses_match is not None, (
        "dora-metrics.yml deve fixar reusable-dora-metrics.yml por SHA hexadecimal completo de 40 caracteres."
    )
    hub_ref_match = _DORA_HUB_REF_RE.search(content)
    assert hub_ref_match is not None, (
        "dora-metrics.yml deve declarar with.hub_ref com SHA hexadecimal completo de 40 caracteres."
    )

    uses_sha = uses_match.group(1)
    hub_ref_sha = hub_ref_match.group(1)
    assert uses_sha == hub_ref_sha, (
        f"Drift detectado em dora-metrics.yml: uses@{uses_sha} != hub_ref={hub_ref_sha}"
    )
    assert uses_sha not in DENYLIST_DORA_SHAS, (
        f"dora-metrics.yml referencia SHA DORA obsoleto com viés multi-workflow: {uses_sha}"
    )
