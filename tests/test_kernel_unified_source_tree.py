"""Suíte consumidora fail-closed para ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.

Valida o inventário arquitetural e a matriz de mapeamento upstream em
`docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` (loop `dHi93Ie89Sc`) e falha
imediatamente se o documento for removido, truncado ou adulterado — incluindo travas
obrigatórias de não-autorização, invariantes `AK-I01..AK-I10`, separação estrutural entre
base Linux upstream, 12 módulos `arkhe/` e `arkhe-os/{userspace,protocols,contracts}/`,
16 documentos pré-implementação (`KDOC-01..KDOC-16`), 15 decisões de plataforma pendentes
(`AK-PD-01..AK-PD-15`), taxonomia fechada da matriz
`ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1` ou existência de arquivos não autorizados
de kernel (`.c`, `.h`, `.rs`, `Kconfig`, `Makefile`, `.config`) na árvore alvo proposta.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md")

REQUIRED_HEADER_AND_LOCK_TOKENS: tuple[str, ...] = (
    "ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1",
    "ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1",
    "v0.1.0",
    "ARCHITECTURE_PROPOSAL",
    "rafael-arkhe/arkhe-os",
    "dHi93Ie89Sc",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "PRODUCTION_CONFIG = NOT_GENERATED",
    "BUILD = NOT_AUTHORIZED",
    "TESTS = NOT_RUN",
    "HOMOLOGATION = NOT_ESTABLISHED",
    "FREEZE = NOT_AUTHORIZED",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AK-I{i:02d}" for i in range(1, 11))

REQUIRED_ARKHE_MODULES: tuple[tuple[str, str], ...] = (
    ("ARKHE-MOD-01", "arkhe/core/"),
    ("ARKHE-MOD-02", "arkhe/lsm/"),
    ("ARKHE-MOD-03", "arkhe/capability/"),
    ("ARKHE-MOD-04", "arkhe/identity/"),
    ("ARKHE-MOD-05", "arkhe/policy_hook/"),
    ("ARKHE-MOD-06", "arkhe/audit_ring/"),
    ("ARKHE-MOD-07", "arkhe/containment/"),
    ("ARKHE-MOD-08", "arkhe/killswitch/"),
    ("ARKHE-MOD-09", "arkhe/boot_measure/"),
    ("ARKHE-MOD-10", "arkhe/ipc_guard/"),
    ("ARKHE-MOD-11", "arkhe/resource_guard/"),
    ("ARKHE-MOD-12", "arkhe/attestation_bridge/"),
)

REQUIRED_SEPARATION_TOKENS: tuple[str, ...] = (
    "Base Linux Upstream",
    "Linux LTS",
    "arkhe/",
    "arkhe-os/{userspace,protocols,contracts}/",
    "arkhe-os/userspace/",
    "arkhe-os/protocols/",
    "arkhe-os/contracts/",
)

REQUIRED_PRE_IMPL_DOCS: tuple[str, ...] = tuple(f"KDOC-{i:02d}" for i in range(1, 17))

REQUIRED_KERNEL_FAMILY_REFS: tuple[str, ...] = (
    "ARKHE-OS-KERNEL-THREAT-MODEL-v0.1",
    "ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1",
    "ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1",
    "ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1",
    "ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1",
)

REQUIRED_PENDING_DECISIONS: tuple[str, ...] = tuple(f"AK-PD-{i:02d}" for i in range(1, 16))

ALLOWED_TAXONOMY: frozenset[str] = frozenset(
    {
        "UPSTREAM_REUSE",
        "UPSTREAM_EXTENSION",
        "ARKHE_NEW",
        "USERSPACE_COMPONENT",
        "CONTRACT_ONLY",
        "PLATFORM_DEPENDENT",
        "DEFERRED",
    }
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION = AUTHORIZED",
    "PRODUCTION_CONFIG = GENERATED",
    "BUILD = AUTHORIZED",
    "FREEZE = AUTHORIZED",
    "Kernel Arkhe",
    "Arkhe Kernel",
)

FORBIDDEN_KERNEL_EXTENSIONS: frozenset[str] = frozenset({".c", ".h", ".rs"})
FORBIDDEN_KERNEL_FILENAMES: frozenset[str] = frozenset({"Kconfig", "Makefile", ".config"})

STALE_KDOC_PR_MARKERS: tuple[str, ...] = (
    "Materializado neste PR",
    "Frente paralela",
    "não editado neste PR",
)

MATRIX_BEGIN_MARKER = "<!-- BEGIN: ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1 -->"
MATRIX_END_MARKER = "<!-- END: ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1 -->"


def _find_forbidden_kernel_artifacts(repo_root: Path) -> list[str]:
    """Detecta arquivos não autorizados de kernel ou `.config` na árvore alvo proposta."""
    found: list[str] = []

    for dot_config in (repo_root / ".config", repo_root / "docs" / "contracts" / ".config"):
        if dot_config.exists():
            found.append(dot_config.relative_to(repo_root).as_posix())

    for proposed_root in (repo_root / "arkhe", repo_root / "arkhe-os"):
        if not proposed_root.exists():
            continue
        for path in proposed_root.rglob("*"):
            if not path.is_file():
                continue
            if (
                path.suffix in FORBIDDEN_KERNEL_EXTENSIONS
                or path.name in FORBIDDEN_KERNEL_FILENAMES
            ):
                found.append(path.relative_to(repo_root).as_posix())

    return sorted(set(found))


def _parse_upstream_mapping_matrix(content: str) -> list[tuple[str, str, str]]:
    """Extrai linhas (id, caminho, classificação) da tabela da matriz de mapeamento upstream."""
    begin_idx = content.find(MATRIX_BEGIN_MARKER)
    end_idx = content.find(MATRIX_END_MARKER)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(
            "marcadores BEGIN/END de ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1 ausentes ou inválidos"
        )

    block = content[begin_idx + len(MATRIX_BEGIN_MARKER) : end_idx]
    rows: list[tuple[str, str, str]] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 6:
            continue
        row_id = cells[0].strip("`")
        if row_id == "ID" or set(row_id) <= {"-", ":"}:
            continue
        path_cell = cells[2].strip("`")
        classification = cells[4].strip("`")
        rows.append((row_id, path_cell, classification))
    return rows


def validate_kernel_unified_source_tree_contract(repo_root: Path) -> None:
    """Valida ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1 em modo fail-closed.

    Lança ValueError detalhado se o contrato estiver ausente, truncado, adulterado,
    contiver classificação fora da taxonomia canônica ou se existir artefato de kernel
    não autorizado na árvore alvo proposta.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    errors: list[str] = []

    for token in REQUIRED_HEADER_AND_LOCK_TOKENS:
        if token not in content:
            errors.append(f"trava ou marcador normativo obrigatório ausente: {token}")

    for inv_id in REQUIRED_INVARIANTS:
        if f"| `{inv_id}` |" not in content:
            errors.append(f"invariante arquitetural obrigatório ausente na tabela: {inv_id}")

    if len(REQUIRED_ARKHE_MODULES) != 12:
        errors.append(
            f"catálogo interno inválido: esperados 12 módulos arkhe/, encontrados {len(REQUIRED_ARKHE_MODULES)}"
        )
    for mod_id, mod_path in REQUIRED_ARKHE_MODULES:
        if not re.search(
            rf"\|\s*`{re.escape(mod_id)}`\s*\|\s*`{re.escape(mod_path)}`\s*\|",
            content,
        ):
            errors.append(f"módulo obrigatório ausente na tabela arkhe/: {mod_id} ({mod_path})")

    for sep_token in REQUIRED_SEPARATION_TOKENS:
        if sep_token not in content:
            errors.append(f"separação estrutural obrigatória ausente: {sep_token}")

    for doc_id in REQUIRED_PRE_IMPL_DOCS:
        if f"| `{doc_id}` |" not in content:
            errors.append(f"documento pré-implementação obrigatório ausente: {doc_id}")

    for family_ref in REQUIRED_KERNEL_FAMILY_REFS:
        if family_ref not in content:
            errors.append(
                f"referência obrigatória da família ARKHE-OS-KERNEL-* ausente: {family_ref}"
            )

    for pd_id in REQUIRED_PENDING_DECISIONS:
        if not re.search(
            rf"\|\s*`{re.escape(pd_id)}`\s*\|[^\n]*\|\s*`PENDING`\s*\|",
            content,
        ):
            errors.append(
                f"decisão de plataforma pendente {pd_id} ausente ou sem status explícito PENDING"
            )

    for category in sorted(ALLOWED_TAXONOMY):
        if f"| `{category}` |" not in content:
            errors.append(f"definição obrigatória da taxonomia canônica ausente: {category}")

    try:
        matrix_rows = _parse_upstream_mapping_matrix(content)
    except ValueError as exc:
        errors.append(str(exc))
        matrix_rows = []

    if len(matrix_rows) < 28:
        errors.append(
            f"matriz ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1 truncada: apenas {len(matrix_rows)} linhas"
        )

    seen_categories: set[str] = set()
    matrix_paths: set[str] = set()
    for row_id, path_cell, classification in matrix_rows:
        matrix_paths.add(path_cell)
        if classification not in ALLOWED_TAXONOMY:
            errors.append(
                f"classificação fora da taxonomia canônica na linha {row_id}: {classification!r}"
            )
        else:
            seen_categories.add(classification)

    missing_categories = sorted(ALLOWED_TAXONOMY - seen_categories)
    if missing_categories:
        errors.append(f"categorias da taxonomia sem cobertura na matriz: {missing_categories}")

    for _, mod_path in REQUIRED_ARKHE_MODULES:
        if mod_path not in matrix_paths:
            errors.append(f"módulo {mod_path} ausente na matriz de mapeamento upstream")

    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação ou termo proibido detectado no contrato: {forbidden}")

    forbidden_artifacts = _find_forbidden_kernel_artifacts(repo_root)
    if forbidden_artifacts:
        errors.append(
            f"arquivos de kernel ou .config não autorizados detectados: {forbidden_artifacts}"
        )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1:\n - {joined}"
        )


def _parse_kdoc_catalog_rows(content: str) -> list[tuple[str, str, str]]:
    """Extrai linhas (kdoc_id, artefato, status) da tabela KDOC-01..KDOC-16."""
    rows: list[tuple[str, str, str]] = []
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 5:
            continue
        kdoc_id = cells[0].strip("`")
        if not re.fullmatch(r"KDOC-\d{2}", kdoc_id):
            continue
        rows.append((kdoc_id, cells[2], cells[4]))
    return rows


def _resolve_kdoc_row_paths(kdoc_id: str, artifact_cell: str, status_cell: str) -> list[Path]:
    """Resolve os caminhos relativos em disco declarados para uma entrada KDOC-01..16."""
    backtick_tokens = re.findall(r"`([^`]+)`", artifact_cell)
    explicit_paths = [
        Path(token)
        for token in backtick_tokens
        if token.startswith("docs/") and token.endswith((".md", ".json"))
    ]
    if explicit_paths:
        return explicit_paths

    if "Existente em `docs/contracts/`" in status_cell and backtick_tokens:
        canonical_id = backtick_tokens[0]
        if re.fullmatch(r"[A-Z0-9][A-Za-z0-9._-]*", canonical_id):
            return [Path("docs/contracts") / f"{canonical_id}.md"]

    raise ValueError(
        f"não foi possível resolver caminho em disco para {kdoc_id}: "
        f"artefato={artifact_cell!r}, status={status_cell!r}"
    )


def validate_kdoc_01_to_16_table_paths_and_status(repo_root: Path) -> None:
    """Valida em modo fail-closed que KDOC-01..16 têm caminhos existentes e sem marcadores de PR."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    rows = _parse_kdoc_catalog_rows(content)
    errors: list[str] = []

    seen_ids: list[str] = []
    for kdoc_id, artifact_cell, status_cell in rows:
        seen_ids.append(kdoc_id)

        combined_lower = f"{artifact_cell} {status_cell}".casefold()
        for stale_marker in STALE_KDOC_PR_MARKERS:
            if stale_marker.casefold() in combined_lower:
                errors.append(
                    f"{kdoc_id} contém marcador obsoleto de PR na tabela: {stale_marker!r}"
                )

        try:
            resolved_paths = _resolve_kdoc_row_paths(kdoc_id, artifact_cell, status_cell)
        except ValueError as exc:
            errors.append(str(exc))
            continue

        for rel_path in resolved_paths:
            if not (repo_root / rel_path).is_file():
                errors.append(
                    f"{kdoc_id} referencia caminho ausente em disco: {rel_path.as_posix()}"
                )

    if len(seen_ids) != len(set(seen_ids)):
        errors.append(f"identificadores KDOC duplicados na tabela: {seen_ids}")

    missing_ids = sorted(set(REQUIRED_PRE_IMPL_DOCS) - set(seen_ids))
    extra_ids = sorted(set(seen_ids) - set(REQUIRED_PRE_IMPL_DOCS))
    if missing_ids:
        errors.append(f"entradas KDOC ausentes na tabela: {missing_ids}")
    if extra_ids:
        errors.append(f"entradas KDOC inesperadas na tabela: {extra_ids}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação da tabela KDOC-01..16 em {CONTRACT_REL_PATH.as_posix()}:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_kernel_unified_source_tree_contract_fail_closed() -> None:
    """Teste consumidor principal: falha imediatamente se o contrato real for removido ou adulterado."""
    validate_kernel_unified_source_tree_contract(REPO_ROOT)


def test_kernel_unified_source_tree_fails_closed_when_document_removed(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_kernel_unified_source_tree_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "ARCHITECTURE_PROPOSAL",
        "IMPLEMENTATION = NOT_AUTHORIZED",
        "PRODUCTION_CONFIG = NOT_GENERATED",
        "BUILD = NOT_AUTHORIZED",
        "TESTS = NOT_RUN",
        "HOMOLOGATION = NOT_ESTABLISHED",
        "FREEZE = NOT_AUTHORIZED",
        "AK-I01",
        "AK-I10",
        "ARKHE-MOD-01",
        "ARKHE-MOD-12",
        "arkhe/core/",
        "arkhe/attestation_bridge/",
        "arkhe-os/{userspace,protocols,contracts}/",
        "arkhe-os/userspace/",
        "arkhe-os/protocols/",
        "arkhe-os/contracts/",
        "KDOC-01",
        "KDOC-16",
        "AK-PD-01",
        "AK-PD-15",
        "ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1",
        "UPSTREAM_REUSE",
        "DEFERRED",
    ],
)
def test_kernel_unified_source_tree_fails_closed_when_critical_clause_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção ou adulteração de qualquer trava, invariante, módulo ou decisão deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_kernel_unified_source_tree_contract(tmp_path)


def test_kernel_unified_source_tree_fails_closed_when_pending_decision_prematurely_decided(
    tmp_path: Path,
) -> None:
    """Alterar uma decisão pendente AK-PD-* de PENDING para DECIDED deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`AK-PD-04`\s*\|[^\n]*\|\s*)`PENDING`(\s*\|)",
        r"\1`DECIDED`\2",
        original,
        count=1,
    )
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="AK-PD-04"):
        validate_kernel_unified_source_tree_contract(tmp_path)


def test_kernel_unified_source_tree_fails_closed_on_invalid_matrix_classification(
    tmp_path: Path,
) -> None:
    """Classificação fora das 7 categorias canônicas na matriz deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(
        "| `UMX-02` | Camada de blocos, `dm-verity` e `dm-crypt` | `block/` | Base Linux Upstream | `UPSTREAM_REUSE` |",
        "| `UMX-02` | Camada de blocos, `dm-verity` e `dm-crypt` | `block/` | Base Linux Upstream | `CUSTOM_FORK` |",
        1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="classificação fora da taxonomia canônica"):
        validate_kernel_unified_source_tree_contract(tmp_path)


@pytest.mark.parametrize(
    "forbidden_rel_path",
    [
        "arkhe/core/init.c",
        "arkhe/lsm/arkhe_lsm.h",
        "arkhe/capability/mod.rs",
        "arkhe/Kconfig",
        "arkhe/Makefile",
        "arkhe/.config",
        "arkhe-os/.config",
        ".config",
    ],
)
def test_kernel_unified_source_tree_fails_closed_when_forbidden_kernel_file_exists(
    tmp_path: Path,
    forbidden_rel_path: str,
) -> None:
    """Existência de .c, .h, .rs, Kconfig, Makefile ou .config na árvore alvo deve falhar fechado."""
    _clone_contract_to_tmp(tmp_path)
    forbidden_file = tmp_path / forbidden_rel_path
    forbidden_file.parent.mkdir(parents=True, exist_ok=True)
    forbidden_file.write_text("unauthorized kernel artifact\n", encoding="utf-8")

    with pytest.raises(ValueError, match="arquivos de kernel ou .config não autorizados"):
        validate_kernel_unified_source_tree_contract(tmp_path)


def _populate_kdoc_files_in_tmp(tmp_path: Path) -> Path:
    """Copia o contrato e cria arquivos de destino para todos os 16 caminhos KDOC em tmp_path."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    content = contract_copy.read_text(encoding="utf-8")
    for kdoc_id, artifact_cell, status_cell in _parse_kdoc_catalog_rows(content):
        for rel_path in _resolve_kdoc_row_paths(kdoc_id, artifact_cell, status_cell):
            target = tmp_path / rel_path
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f"# stub {kdoc_id}\n", encoding="utf-8")
    return contract_copy


def test_kdoc_01_to_16_table_paths_exist_and_have_no_stale_pr_markers() -> None:
    """Teste consumidor: todos os 16 caminhos KDOC-01..16 existem em disco e sem marcadores de PR."""
    validate_kdoc_01_to_16_table_paths_and_status(REPO_ROOT)


@pytest.mark.parametrize(
    "stale_status",
    [
        "Materializado neste PR (`ARCHITECTURE_PROPOSAL`)",
        "Frente paralela (não editado neste PR)",
    ],
)
def test_kdoc_01_to_16_table_fails_closed_on_stale_pr_markers(
    tmp_path: Path,
    stale_status: str,
) -> None:
    """Reintroduzir marcadores obsoletos de PR na tabela KDOC-01..16 deve falhar fechado."""
    contract_copy = _populate_kdoc_files_in_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(
        "Existente em `docs/` (`THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW`)",
        stale_status,
        1,
    )
    if tampered == original:
        raise AssertionError("substituição de teste negativo não alterou o documento")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="marcador obsoleto de PR"):
        validate_kdoc_01_to_16_table_paths_and_status(tmp_path)


def test_kdoc_01_to_16_table_fails_closed_when_kdoc_file_missing(tmp_path: Path) -> None:
    """Ausência em disco de qualquer caminho KDOC-01..16 deve falhar fechado."""
    _populate_kdoc_files_in_tmp(tmp_path)
    missing_file = tmp_path / "docs" / "ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"
    missing_file.unlink()

    with pytest.raises(ValueError, match="caminho ausente em disco"):
        validate_kdoc_01_to_16_table_paths_and_status(tmp_path)
