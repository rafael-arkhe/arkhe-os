"""Suíte consumidora fail-closed para o protocolo e o manifesto de bloqueios Windows 11 E1.

Valida integralmente em modo fail-closed:
1. O protocolo normativo `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` — falha
   imediatamente se o documento estiver ausente, vazio ou adulterado, incluindo remoção ou
   alteração de qualquer um dos 9 bloqueios de promoção (`W11-BR-01..W11-BR-09`), parâmetros do
   ambiente descartável fechado `ARKHE-WIN11-WSL2-E1-001`, 9 travas literais preservadas, 9
   estados de quarentena (`RECEIVING..INDETERMINATE`), oráculo fechado de 16 campos para
   `CAT-T001..T020` e `HG-AT-001..036`, aprovação separada de `E1-G`, `E1-H` e `E1-X`, injeção
   indevida de hash SHA-256 hexadecimal de 64 caracteres ou alegação prematura de
   execução/homologação.
2. O manifesto JSON mínimo de status dos 9 bloqueios `docs/contracts/windows11-blockers-status-v0.1.json`
   (`CAT-B01..CAT-B09`, todos em `OPEN_BLOCKING`) e a métrica automatizável
   `win11-blockers-open-count` — falha imediatamente se o manifesto for removido, truncado,
   contiver JSON inválido, chaves duplicadas ou campos desconhecidos, se qualquer bloqueio sair
   de `OPEN_BLOCKING`, se houver divergência em `win11-blockers-open-count`, se qualquer trava
   epistêmica ou `deferred_scope` for adulterado, se houver SHA-256 fabricado ou alegação
   prematura, ou se quebrar paridade 1-para-1 com `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md")
MANIFEST_REL_PATH = Path("docs/contracts/windows11-blockers-status-v0.1.json")
CATALOG_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md")
ORACLE_SCHEMA_REL_PATH = Path("docs/contracts/windows11-host-guest-oracle-v0.3.schema.json")

CANONICAL_ORACLE_16_FIELDS: tuple[str, ...] = (
    "schema_version",
    "contract_id",
    "evidence_origin",
    "test_case_id",
    "environment_id",
    "surface",
    "direction",
    "operation_id",
    "decision",
    "protected_effect_executed",
    "protected_effect_count",
    "protected_effect_outcome",
    "quarantine_state",
    "reason_code",
    "fail_closed_preserved",
    "execution_status",
)

# --- Constantes do protocolo normativo ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1 ---

REQUIRED_BLOCKER_IDS: tuple[str, ...] = tuple(f"W11-BR-{i:02d}" for i in range(1, 10))

REQUIRED_QUARANTINE_STATES: tuple[str, ...] = (
    "RECEIVING",
    "STAGED",
    "VALIDATING_SCHEMA",
    "VERIFYING_DIGEST",
    "SCANNING_POLICY",
    "APPROVED_FOR_RELEASE",
    "RELEASED",
    "REJECTED_PURGED",
    "INDETERMINATE",
)

REQUIRED_APPROVAL_SURFACES: tuple[str, ...] = ("E1-G", "E1-H", "E1-X")

REQUIRED_ENVIRONMENT_TOKENS: tuple[str, ...] = (
    "ARKHE-WIN11-WSL2-E1-001",
    "environment_lock_status=NOT_GENERATED",
    "26H2",
    "x64",
    "26300.10253",
    "Pro",
    "Enterprise",
    "PRO_OR_ENTERPRISE",
    "3.1.0",
    "6.18.58.1",
    "24.04.5 LTS",
    "Noble Numbat",
    "amd64",
    "ArkheExec",
    "arkhe-runner",
    "network_profile=DISABLED",
    "/etc/wsl.conf",
    "automount.enabled=false",
    "mountFsTab=false",
    "interop.enabled=false",
    "appendWindowsPath=false",
    "user.default=arkhe-runner",
    "boot.systemd=false",
)

REQUIRED_PROTOCOL_TOKENS: tuple[str, ...] = (
    "ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1",
    "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1",
    "VM descartável",
    "HASH_PENDING",
    "G-001..G-008",
    "13 campos",
    "dependências dinâmicas",
    "plugins",
    "Job Objects",
    "cgroups",
    "E1-H",
    "user-mode",
    "ShellExecute",
    "ShellExecuteEx",
    "E1-X",
    "StagingManifest",
    "CreateFile",
    "FILE_ID_INFO",
    "GetFileInformationByHandleEx",
    "openat2",
    "RESOLVE_NO_SYMLINKS",
    "RESOLVE_BENEATH",
    "O_NOFOLLOW",
    "CAT-T001..T020",
    "HG-AT-001..036",
    "16 campos",
    "E1-G",
)

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    "ENVIRONMENT_INSTALLED=NOT_VERIFIED",
    "E1_G_BINARY_HASHES=HASH_PENDING",
    "BINARY_MANIFEST=NOT_GENERATED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "E1_PRODUCTION=NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS=BLOCKED",
    "FREEZE=NOT_AUTHORIZED",
)

# --- Constantes do manifesto JSON windows11-blockers-status-v0.1.json ---

EXPECTED_SCHEMA_VERSION = "aos.windows11.blockers-status.v0.1"
EXPECTED_MANIFEST_ID = "ARKHE-WINDOWS11-BLOCKERS-STATUS-v0.1"
EXPECTED_CATALOG_ID = "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1"
EXPECTED_ENVIRONMENT_ID = "ARKHE-WIN11-WSL2-E1-001"
EXPECTED_METRIC_ID = "win11-blockers-open-count"
EXPECTED_BLOCKER_STATUS = "OPEN_BLOCKING"

REQUIRED_MANIFEST_BLOCKER_IDS: tuple[str, ...] = tuple(f"CAT-B{i:02d}" for i in range(1, 10))

REQUIRED_TOP_LEVEL_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "manifest_id",
        "catalog_id",
        "catalog_reference",
        "repository",
        "environment_id",
        "environment_lock_status",
        "stage",
        "consumer_test",
        "deferred_scope",
        "metrics",
        "epistemic_locks",
        "promotion_policy",
        "blockers",
    }
)

REQUIRED_BLOCKER_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "status",
        "resolution_blocker_refs",
        "summary",
        "associated_locks",
        "resolution_condition",
        "evidence_status",
        "evidence_ref",
    }
)

EXPECTED_BLOCKER_RESOLUTION_REFS: dict[str, tuple[str, ...]] = {
    "CAT-B01": ("W11-BR-01", "W11-BR-02"),
    "CAT-B02": ("W11-BR-02",),
    "CAT-B03": ("W11-BR-03", "W11-BR-04"),
    "CAT-B04": ("W11-BR-03", "W11-BR-04"),
    "CAT-B05": ("W11-BR-05", "W11-BR-06", "W11-BR-07"),
    "CAT-B06": ("W11-BR-08",),
    "CAT-B07": ("W11-BR-05", "W11-BR-06", "W11-BR-07", "W11-BR-09"),
    "CAT-B08": ("W11-BR-09",),
    "CAT-B09": ("W11-BR-09",),
}

EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "E1_PRODUCTION": "NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS": "BLOCKED",
    "FREEZE": "NOT_AUTHORIZED",
}

EXPECTED_BLOCKER_LOCKS: dict[str, tuple[str, ...]] = {
    "CAT-B01": ("ENVIRONMENT_INSTALLED=NOT_VERIFIED",),
    "CAT-B02": ("ENVIRONMENT_INSTALLED=NOT_VERIFIED",),
    "CAT-B03": ("E1_G_BINARY_HASHES=HASH_PENDING",),
    "CAT-B04": ("BINARY_MANIFEST=NOT_GENERATED",),
    "CAT-B05": ("IMPLEMENTATION=NOT_AUTHORIZED",),
    "CAT-B06": ("TESTS=NOT_RUN",),
    "CAT-B07": ("HOMOLOGATION=NOT_ESTABLISHED",),
    "CAT-B08": ("E1_PRODUCTION=NOT_AUTHORIZED", "E2_PRIVILEGED_EFFECTS=BLOCKED"),
    "CAT-B09": ("FREEZE=NOT_AUTHORIZED",),
}

# --- Constantes compartilhadas ---

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "IMPLEMENTATION=AUTHORIZED",
    "E1_PRODUCTION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "ENVIRONMENT_INSTALLED=VERIFIED",
    "BINARY_MANIFEST=GENERATED",
    "E2_PRIVILEGED_EFFECTS=AUTHORIZED",
    "E1_G_BINARY_HASHES=VERIFIED",
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


# =============================================================================
# Parte 1: Validação do protocolo ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md
# =============================================================================


def _extract_marked_table_rows(content: str, block_name: str) -> list[list[str]]:
    """Extrai linhas de tabela Markdown delimitadas por marcadores BEGIN/END."""
    begin_marker = f"<!-- BEGIN: {block_name} -->"
    end_marker = f"<!-- END: {block_name} -->"
    begin_idx = content.find(begin_marker)
    end_idx = content.find(end_marker)
    if begin_idx == -1 or end_idx == -1 or end_idx <= begin_idx:
        raise ValueError(f"marcadores BEGIN/END ausentes ou inválidos para {block_name}")

    block = content[begin_idx + len(begin_marker) : end_idx]
    rows: list[list[str]] = []
    header_seen = False
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        if all(set(cell) <= {"-", ":", " "} and "-" in cell for cell in cells):
            continue
        if not header_seen:
            header_seen = True
            continue
        rows.append(cells)
    return rows


def validate_windows11_blocker_resolution_contract(repo_root: Path) -> None:
    """Valida ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1 em modo fail-closed.

    Lança ValueError detalhado se o protocolo estiver ausente, vazio ou se qualquer um
    dos 9 bloqueios, parâmetros do ambiente descartável fechado, 9 travas preservadas,
    9 estados de quarentena, 16 campos do oráculo ou aprovações separadas for removido
    ou adulterado — ou se houver SHA-256 hexadecimal de 64 caracteres injetado antes da
    coleta real em VM descartável.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: protocolo normativo ausente: {CONTRACT_REL_PATH.as_posix()}"
        )

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: protocolo normativo vazio: {CONTRACT_REL_PATH.as_posix()}")

    errors: list[str] = []

    if not re.search(r"(?i)WSL2[^\n]*não[^\n]*sandbox", content):
        errors.append("declaração explícita de que WSL2 não é sandbox adversarial ausente")

    for token in REQUIRED_ENVIRONMENT_TOKENS:
        if token not in content:
            errors.append(f"parâmetro obrigatório do ambiente fechado ausente: {token}")

    for token in REQUIRED_PROTOCOL_TOKENS:
        if token not in content:
            errors.append(f"elemento normativo obrigatório do protocolo ausente: {token}")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava literal preservada obrigatória ausente: {lock}")

    # 9 Bloqueios de promoção W11-BR-01..W11-BR-09 (todos BLOCKED)
    try:
        blocker_rows = _extract_marked_table_rows(content, "W11-BLOCKER-RESOLUTION-MATRIX")
    except ValueError as exc:
        errors.append(str(exc))
        blocker_rows = []
    blocker_ids = [row[0].strip("`") for row in blocker_rows]
    if blocker_ids != list(REQUIRED_BLOCKER_IDS):
        errors.append(
            f"bloqueios esperados {list(REQUIRED_BLOCKER_IDS)}, encontrados {blocker_ids}"
        )
    for row in blocker_rows:
        blk_id = row[0].strip("`")
        status_cell = row[-1].strip("`")
        if status_cell != "BLOCKED":
            errors.append(
                f"bloqueio {blk_id} deve permanecer com status BLOCKED (encontrado: {status_cell!r})"
            )

    # 9 Estados de quarentena E1-X (RECEIVING..INDETERMINATE)
    try:
        state_rows = _extract_marked_table_rows(content, "W11-QUARANTINE-STATES")
    except ValueError as exc:
        errors.append(str(exc))
        state_rows = []
    state_names = [row[1].strip("`") for row in state_rows if len(row) > 1]
    if state_names != list(REQUIRED_QUARANTINE_STATES):
        errors.append(
            f"estados de quarentena esperados {list(REQUIRED_QUARANTINE_STATES)}, "
            f"encontrados {state_names}"
        )

    # Oráculo fechado de exatamente 16 campos canônicos para CAT-T001..T020 e HG-AT-001..036
    try:
        oracle_rows = _extract_marked_table_rows(content, "W11-ORACLE-16-FIELDS")
    except ValueError as exc:
        errors.append(str(exc))
        oracle_rows = []
    if len(oracle_rows) != 16:
        errors.append(
            f"oráculo de execução deve ter exatamente 16 campos, encontrados {len(oracle_rows)}"
        )
    oracle_field_names = [row[1].strip("`") for row in oracle_rows if len(row) > 1]
    if oracle_field_names != list(CANONICAL_ORACLE_16_FIELDS):
        errors.append(
            f"campos do oráculo esperados {list(CANONICAL_ORACLE_16_FIELDS)}, "
            f"encontrados {oracle_field_names}"
        )

    # Aprovação separada e explícita de E1-G, E1-H e E1-X (todas NOT_APPROVED)
    try:
        approval_rows = _extract_marked_table_rows(content, "W11-SEPARATE-SURFACE-APPROVALS")
    except ValueError as exc:
        errors.append(str(exc))
        approval_rows = []
    approval_surfaces = [row[0].strip("`") for row in approval_rows]
    if approval_surfaces != list(REQUIRED_APPROVAL_SURFACES):
        errors.append(
            f"aprovações separadas esperadas {list(REQUIRED_APPROVAL_SURFACES)}, "
            f"encontradas {approval_surfaces}"
        )
    for row in approval_rows:
        surface = row[0].strip("`")
        status_cell = row[-1].strip("`")
        if status_cell != "NOT_APPROVED":
            errors.append(
                f"superfície {surface} deve permanecer com status NOT_APPROVED "
                f"(encontrado: {status_cell!r})"
            )

    # Proibição estrita de hash SHA-256 de 64 hex chars antes da coleta real em VM descartável
    fabricated_hashes = SHA256_HEX_RE.findall(content)
    if fabricated_hashes:
        errors.append(
            f"hash SHA-256 hexadecimal de 64 caracteres proibido detectado no protocolo: "
            f"{fabricated_hashes[:3]}"
        )

    # Proibição absoluta de alegações prematuras de instalação/execução/homologação/autorização
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação proibida detectada no protocolo: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do protocolo em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_windows11_blocker_resolution_contract_fail_closed() -> None:
    """Teste consumidor principal: falha se o protocolo real estiver ausente ou adulterado."""
    validate_windows11_blocker_resolution_contract(REPO_ROOT)


def test_fails_closed_when_document_missing(tmp_path: Path) -> None:
    """Remoção do protocolo normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="protocolo normativo ausente"):
        validate_windows11_blocker_resolution_contract(tmp_path)


def test_fails_closed_when_document_empty(tmp_path: Path) -> None:
    """Protocolo vazio deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("  \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="protocolo normativo vazio"):
        validate_windows11_blocker_resolution_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        *REQUIRED_BLOCKER_IDS,
        "ARKHE-WIN11-WSL2-E1-001",
        "26H2",
        "26300.10253",
        "PRO_OR_ENTERPRISE",
        "3.1.0",
        "6.18.58.1",
        "24.04.5 LTS",
        "Noble Numbat",
        "amd64",
        "ArkheExec",
        "arkhe-runner",
        "network_profile=DISABLED",
        "/etc/wsl.conf",
        "automount.enabled=false",
        "mountFsTab=false",
        "interop.enabled=false",
        "appendWindowsPath=false",
        "user.default=arkhe-runner",
        "boot.systemd=false",
        "G-001..G-008",
        "13 campos",
        "Job Objects",
        "cgroups",
        "ShellExecute",
        "CreateFile",
        "FILE_ID_INFO",
        "openat2",
        "O_NOFOLLOW",
        "RECEIVING",
        "INDETERMINATE",
        "CAT-T001..T020",
        "HG-AT-001..036",
        "16 campos",
        *REQUIRED_STATUS_LOCKS,
    ],
)
def test_fails_closed_when_critical_token_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção de qualquer um dos 9 bloqueios, parâmetros do ambiente ou travas deve falhar."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_windows11_blocker_resolution_contract(tmp_path)


def test_fails_closed_when_fabricated_sha256_injected(tmp_path: Path) -> None:
    """Injeção indevida de hash SHA-256 de 64 hex chars antes da coleta real deve falhar."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    fake_sha256 = "0123456789abcdef" * 4
    tampered = f"{original}\n<!-- {fake_sha256} -->\n"
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_windows11_blocker_resolution_contract(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_CLAIM_TOKENS)
def test_fails_closed_when_premature_claim_injected(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Alegação prematura de execução, instalação, homologação ou autorização deve falhar."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n{forbidden_claim}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação proibida detectada"):
        validate_windows11_blocker_resolution_contract(tmp_path)


def test_fails_closed_when_blocker_marked_closed_prematurely(tmp_path: Path) -> None:
    """Alterar status de W11-BR-01 de BLOCKED para CLOSED deve falhar em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`W11-BR-01`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
        r"\1`CLOSED`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="W11-BR-01"):
        validate_windows11_blocker_resolution_contract(tmp_path)


def test_fails_closed_when_oracle_field_removed(tmp_path: Path) -> None:
    """Remover um dos 16 campos canônicos do oráculo de evidência deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = "\n".join(line for line in original.splitlines() if "`execution_status`" not in line)
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="exatamente 16 campos"):
        validate_windows11_blocker_resolution_contract(tmp_path)


def test_cross_contract_parity_with_windows11_oracle_schema() -> None:
    """Garante paridade 1-para-1 de W11-ORACLE-16-FIELDS com windows11-host-guest-oracle-v0.3.schema.json."""
    content = (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8")
    oracle_rows = _extract_marked_table_rows(content, "W11-ORACLE-16-FIELDS")
    doc_fields = [row[1].strip("`") for row in oracle_rows if len(row) > 1]

    schema = json.loads((REPO_ROOT / ORACLE_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    assert doc_fields == list(CANONICAL_ORACLE_16_FIELDS)
    assert schema["required"] == doc_fields
    assert list(schema["properties"].keys()) == doc_fields


def test_fails_closed_when_surface_approved_prematurely(tmp_path: Path) -> None:
    """Aprovar prematuramente E1-G, E1-H ou E1-X deve falhar em modo fail-closed."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`E1-G`\s*\|[^\n]*\|\s*)`NOT_APPROVED`(\s*\|)",
        r"\1`APPROVED`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="E1-G"):
        validate_windows11_blocker_resolution_contract(tmp_path)


# =============================================================================
# Parte 2: Validação do manifesto JSON windows11-blockers-status-v0.1.json
# =============================================================================


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Parser JSON estrito que falha fechado em caso de chaves duplicadas no mesmo objeto."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_strict_json(path: Path) -> tuple[str, dict[str, Any]]:
    """Lê e valida um arquivo JSON sem aceitar chaves duplicadas ou raiz não-objeto."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"FAIL_CLOSED: erro ao ler arquivo JSON {path.as_posix()}: {exc}") from exc

    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: manifesto JSON vazio: {path.as_posix()}")

    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError(
            f"FAIL_CLOSED: raiz do manifesto deve ser um objeto JSON em {path.as_posix()}"
        )
    return raw_text, parsed


def _is_strict_int(value: Any) -> bool:
    """Retorna True somente para inteiros puros (excluindo bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def compute_win11_blockers_open_count(manifest: dict[str, Any]) -> int:
    """Calcula a métrica `win11-blockers-open-count` diretamente da lista de bloqueios."""
    blockers = manifest.get("blockers")
    if not isinstance(blockers, list):
        raise ValueError("FAIL_CLOSED: campo 'blockers' ausente ou inválido")
    return sum(
        1
        for item in blockers
        if isinstance(item, dict) and item.get("status") == EXPECTED_BLOCKER_STATUS
    )


def validate_windows11_blockers_status_manifest(repo_root: Path) -> dict[str, Any]:
    """Valida `docs/contracts/windows11-blockers-status-v0.1.json` em modo fail-closed."""
    manifest_path = repo_root / MANIFEST_REL_PATH
    if not manifest_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: manifesto de bloqueios ausente: {MANIFEST_REL_PATH.as_posix()}"
        )

    raw_text, manifest = _load_strict_json(manifest_path)
    errors: list[str] = []

    top_keys = set(manifest.keys())
    missing_top = sorted(REQUIRED_TOP_LEVEL_KEYS - top_keys)
    unknown_top = sorted(top_keys - REQUIRED_TOP_LEVEL_KEYS)
    if missing_top:
        errors.append(f"campos obrigatórios ausentes na raiz: {missing_top}")
    if unknown_top:
        errors.append(f"campos desconhecidos na raiz (schema fechado): {unknown_top}")

    if manifest.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(f"schema_version divergente: {manifest.get('schema_version')!r}")
    if manifest.get("manifest_id") != EXPECTED_MANIFEST_ID:
        errors.append(f"manifest_id divergente: {manifest.get('manifest_id')!r}")
    if manifest.get("catalog_id") != EXPECTED_CATALOG_ID:
        errors.append(f"catalog_id divergente: {manifest.get('catalog_id')!r}")
    if manifest.get("catalog_reference") != CATALOG_REL_PATH.as_posix():
        errors.append(f"catalog_reference divergente: {manifest.get('catalog_reference')!r}")
    if manifest.get("repository") != "rafael-arkhe/arkhe-os":
        errors.append(f"repository divergente: {manifest.get('repository')!r}")
    if manifest.get("environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(f"environment_id divergente: {manifest.get('environment_id')!r}")
    if manifest.get("environment_lock_status") != "NOT_GENERATED":
        errors.append(
            f"environment_lock_status deve ser 'NOT_GENERATED', obtido "
            f"{manifest.get('environment_lock_status')!r}"
        )
    if manifest.get("stage") != "PR2_BLOCKER_RESOLUTION_LINKED":
        errors.append(f"stage divergente: {manifest.get('stage')!r}")
    if manifest.get("consumer_test") != "tests/test_windows11_blocker_resolution.py":
        errors.append(f"consumer_test divergente: {manifest.get('consumer_test')!r}")

    # Referência fechada ao protocolo normativo publicado no PR #560 existente em disco
    deferred = manifest.get("deferred_scope")
    if not isinstance(deferred, dict):
        errors.append("seção obrigatória deferred_scope ausente ou inválida")
    else:
        if deferred.get("target_pr") != "PR2 (#560)":
            errors.append(
                f"deferred_scope.target_pr deve ser 'PR2 (#560)', "
                f"obtido {deferred.get('target_pr')!r}"
            )
        if deferred.get("status") != "RESOLVED_IN_PR560":
            errors.append(
                f"deferred_scope.status deve ser 'RESOLVED_IN_PR560', "
                f"obtido {deferred.get('status')!r}"
            )
        artifact_ref = deferred.get("artifact")
        if artifact_ref != CONTRACT_REL_PATH.as_posix():
            errors.append(
                f"deferred_scope.artifact deve referenciar exatamente "
                f"{CONTRACT_REL_PATH.as_posix()!r}, obtido {artifact_ref!r}"
            )
        elif not (repo_root / artifact_ref).is_file():
            errors.append(
                f"documento referenciado em deferred_scope.artifact ausente em disco: {artifact_ref}"
            )
        if not isinstance(deferred.get("rationale"), str) or not deferred["rationale"].strip():
            errors.append("deferred_scope.rationale deve ser string não vazia")

    # Travas epistêmicas literais (9 travas)
    locks = manifest.get("epistemic_locks")
    if not isinstance(locks, dict):
        errors.append("seção obrigatória epistemic_locks ausente ou inválida")
    else:
        extra_locks = sorted(set(locks.keys()) - set(EXPECTED_EPISTEMIC_LOCKS.keys()))
        if extra_locks:
            errors.append(f"travas desconhecidas em epistemic_locks: {extra_locks}")
        for lock_key, expected_val in EXPECTED_EPISTEMIC_LOCKS.items():
            actual_val = locks.get(lock_key)
            if actual_val != expected_val:
                errors.append(
                    f"trava epistêmica {lock_key} deve ser {expected_val!r}, obtido {actual_val!r}"
                )

    # Política de promoção fail-closed
    policy = manifest.get("promotion_policy")
    if not isinstance(policy, dict):
        errors.append("seção obrigatória promotion_policy ausente ou inválida")
    else:
        if policy.get("fail_closed") is not True:
            errors.append("promotion_policy.fail_closed deve ser true")
        if policy.get("current_required_status") != EXPECTED_BLOCKER_STATUS:
            errors.append("promotion_policy.current_required_status deve ser 'OPEN_BLOCKING'")
        allowed_statuses = policy.get("allowed_statuses")
        if (
            not isinstance(allowed_statuses, list)
            or EXPECTED_BLOCKER_STATUS not in allowed_statuses
        ):
            errors.append("promotion_policy.allowed_statuses deve incluir 'OPEN_BLOCKING'")
        if not isinstance(policy.get("closure_rule"), str) or not policy["closure_rule"].strip():
            errors.append("promotion_policy.closure_rule deve ser string não vazia")

    # 9 Bloqueios ordenados CAT-B01..CAT-B09, todos em OPEN_BLOCKING
    blockers = manifest.get("blockers")
    if not isinstance(blockers, list):
        errors.append("seção obrigatória blockers ausente ou inválida")
        computed_open_count = -1
    else:
        blocker_ids = [item.get("id") for item in blockers if isinstance(item, dict)]
        if blocker_ids != list(REQUIRED_MANIFEST_BLOCKER_IDS):
            errors.append(
                f"blockers deve conter exatamente {list(REQUIRED_MANIFEST_BLOCKER_IDS)}, "
                f"obtido {blocker_ids}"
            )

        for idx, item in enumerate(blockers):
            if not isinstance(item, dict):
                errors.append(f"blockers[{idx}] deve ser objeto JSON")
                continue

            item_keys = set(item.keys())
            missing_item = sorted(REQUIRED_BLOCKER_KEYS - item_keys)
            unknown_item = sorted(item_keys - REQUIRED_BLOCKER_KEYS)
            if missing_item:
                errors.append(f"blockers[{idx}] com campos ausentes: {missing_item}")
            if unknown_item:
                errors.append(f"blockers[{idx}] com campos desconhecidos: {unknown_item}")

            blk_id = item.get("id")
            if item.get("status") != EXPECTED_BLOCKER_STATUS:
                errors.append(
                    f"bloqueio {blk_id!r} deve permanecer em {EXPECTED_BLOCKER_STATUS!r} "
                    f"(obtido: {item.get('status')!r})"
                )
            if not isinstance(item.get("summary"), str) or not item["summary"].strip():
                errors.append(f"bloqueio {blk_id!r} deve ter summary não vazio")
            if (
                not isinstance(item.get("resolution_condition"), str)
                or not item["resolution_condition"].strip()
            ):
                errors.append(f"bloqueio {blk_id!r} deve ter resolution_condition não vazio")
            if item.get("evidence_status") != "NOT_COLLECTED":
                errors.append(
                    f"bloqueio {blk_id!r} deve ter evidence_status='NOT_COLLECTED' "
                    f"(obtido: {item.get('evidence_status')!r})"
                )
            if item.get("evidence_ref") is not None:
                errors.append(
                    f"bloqueio {blk_id!r} deve ter evidence_ref=null "
                    f"(obtido: {item.get('evidence_ref')!r})"
                )

            expected_locks = EXPECTED_BLOCKER_LOCKS.get(str(blk_id))
            actual_locks = item.get("associated_locks")
            if expected_locks is not None and actual_locks != list(expected_locks):
                errors.append(
                    f"bloqueio {blk_id!r} deve vincular associated_locks={list(expected_locks)!r}, "
                    f"obtido {actual_locks!r}"
                )

            expected_res_refs = EXPECTED_BLOCKER_RESOLUTION_REFS.get(str(blk_id))
            actual_res_refs = item.get("resolution_blocker_refs")
            if expected_res_refs is not None and actual_res_refs != list(expected_res_refs):
                errors.append(
                    f"bloqueio {blk_id!r} deve vincular "
                    f"resolution_blocker_refs={list(expected_res_refs)!r}, "
                    f"obtido {actual_res_refs!r}"
                )

        computed_open_count = compute_win11_blockers_open_count(manifest)

    # Métrica automatizada win11-blockers-open-count
    metrics = manifest.get("metrics")
    if not isinstance(metrics, dict):
        errors.append("seção obrigatória metrics ausente ou inválida")
    else:
        if metrics.get("metric_id") != EXPECTED_METRIC_ID:
            errors.append(
                f"metrics.metric_id deve ser {EXPECTED_METRIC_ID!r}, obtido {metrics.get('metric_id')!r}"
            )
        total_b = metrics.get("total_blockers")
        open_b = metrics.get("open_blocking_count")
        closed_b = metrics.get("closed_count")
        if not _is_strict_int(total_b) or total_b != 9:
            errors.append(f"metrics.total_blockers deve ser inteiro 9, obtido {total_b!r}")
        if not _is_strict_int(open_b) or open_b != 9:
            errors.append(f"metrics.open_blocking_count deve ser inteiro 9, obtido {open_b!r}")
        if not _is_strict_int(closed_b) or closed_b != 0:
            errors.append(f"metrics.closed_count deve ser inteiro 0, obtido {closed_b!r}")
        if metrics.get("all_blockers_open") is not True:
            errors.append("metrics.all_blockers_open deve ser true")
        if _is_strict_int(open_b) and computed_open_count >= 0 and open_b != computed_open_count:
            errors.append(
                f"divergência em {EXPECTED_METRIC_ID}: declarado={open_b}, "
                f"calculado={computed_open_count}"
            )

    # Proibição absoluta de SHA-256 fabricado (64 hex) e alegações prematuras
    fabricated_hashes = SHA256_HEX_RE.findall(raw_text)
    if fabricated_hashes:
        errors.append(
            f"hash SHA-256 hexadecimal de 64 caracteres proibido detectado no manifesto: "
            f"{fabricated_hashes[:3]}"
        )
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in raw_text:
            errors.append(f"alegação proibida detectada no manifesto: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_MANIFEST_ID}:\n - {joined}")

    return manifest


def _clone_manifest_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do manifesto e do protocolo referenciado em tmp_path."""
    target = tmp_path / MANIFEST_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / MANIFEST_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    _clone_contract_to_tmp(tmp_path)
    return target


def _write_json(path: Path, data: dict[str, Any]) -> None:
    """Persiste dicionário como JSON UTF-8 formatado."""
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def test_windows11_blockers_status_manifest_valid_and_open_count_is_9() -> None:
    """Teste consumidor principal: valida o manifesto real e confirma win11-blockers-open-count=9."""
    manifest = validate_windows11_blockers_status_manifest(REPO_ROOT)
    assert compute_win11_blockers_open_count(manifest) == 9
    assert manifest["metrics"]["metric_id"] == EXPECTED_METRIC_ID
    assert manifest["metrics"]["open_blocking_count"] == 9


def test_cross_contract_parity_with_windows11_e1_catalog() -> None:
    """Garante paridade 1-para-1 dos 9 bloqueios e 9 travas com ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1."""
    manifest = validate_windows11_blockers_status_manifest(REPO_ROOT)
    catalog_path = REPO_ROOT / manifest["catalog_reference"]
    assert catalog_path.is_file(), f"catálogo referenciado ausente: {catalog_path.as_posix()}"

    catalog_text = catalog_path.read_text(encoding="utf-8")
    for blk in manifest["blockers"]:
        assert f"`{blk['id']}`" in catalog_text, f"bloqueio {blk['id']} ausente no catálogo"
        for lock_literal in blk["associated_locks"]:
            assert lock_literal in catalog_text, (
                f"trava {lock_literal} de {blk['id']} ausente no catálogo"
            )

    for lock_key, lock_val in manifest["epistemic_locks"].items():
        literal = f"{lock_key}={lock_val}"
        assert literal in catalog_text, f"trava epistêmica {literal} ausente no catálogo"


def test_fails_closed_when_manifest_missing(tmp_path: Path) -> None:
    """Remoção do manifesto JSON deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="manifesto de bloqueios ausente"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_manifest_invalid_json(tmp_path: Path) -> None:
    """JSON corrompido ou truncado deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / MANIFEST_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('{"schema_version": "broken"', encoding="utf-8")

    with pytest.raises(ValueError, match="JSON inválido"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_on_duplicate_json_keys(tmp_path: Path) -> None:
    """Parser estrito deve rejeitar chaves duplicadas no manifesto."""
    target = _clone_manifest_to_tmp(tmp_path)
    target.write_text('{"stage": "a", "stage": "b"}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="chave JSON duplicada"):
        validate_windows11_blockers_status_manifest(tmp_path)


@pytest.mark.parametrize("blocker_id", REQUIRED_MANIFEST_BLOCKER_IDS)
def test_fails_closed_when_any_blocker_leaves_open_blocking(
    tmp_path: Path,
    blocker_id: str,
) -> None:
    """Qualquer bloqueio CAT-B01..CAT-B09 alterado para fora de OPEN_BLOCKING deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    for item in data["blockers"]:
        if item["id"] == blocker_id:
            item["status"] = "CLOSED_VERIFIED"
            break
    _write_json(target, data)

    with pytest.raises(ValueError, match=blocker_id):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_blocker_removed(tmp_path: Path) -> None:
    """Remoção de qualquer um dos 9 bloqueios deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["blockers"] = data["blockers"][:-1]
    _write_json(target, data)

    with pytest.raises(ValueError, match="blockers deve conter exatamente"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_open_count_metric_diverges(tmp_path: Path) -> None:
    """Adulteração de metrics.open_blocking_count (ex.: 8 ou 0) deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["metrics"]["open_blocking_count"] = 8
    _write_json(target, data)

    with pytest.raises(ValueError, match="open_blocking_count"):
        validate_windows11_blockers_status_manifest(tmp_path)


@pytest.mark.parametrize("lock_key", tuple(EXPECTED_EPISTEMIC_LOCKS.keys()))
def test_fails_closed_when_epistemic_lock_weakened(
    tmp_path: Path,
    lock_key: str,
) -> None:
    """Enfraquecimento de qualquer uma das 9 travas epistêmicas deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["epistemic_locks"][lock_key] = "AUTHORIZED"
    _write_json(target, data)

    with pytest.raises(ValueError, match=lock_key):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_evidence_forged(tmp_path: Path) -> None:
    """Forjar evidence_ref não nulo ou evidence_status != NOT_COLLECTED deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["blockers"][0]["evidence_status"] = "VERIFIED"
    data["blockers"][0]["evidence_ref"] = "audit/fake-win11-vm-evidence.json"
    _write_json(target, data)

    with pytest.raises(ValueError, match="CAT-B01"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_unknown_field_added(tmp_path: Path) -> None:
    """Campos extras não especificados na raiz ou em bloqueio devem ser rejeitados fail-closed."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["unexpected_extra_field"] = "forbidden"
    _write_json(target, data)

    with pytest.raises(ValueError, match="campos desconhecidos na raiz"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_manifest_fabricated_sha256_injected(tmp_path: Path) -> None:
    """Injeção de hash SHA-256 hexadecimal de 64 caracteres deve falhar imediatamente."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["blockers"][2]["summary"] = f"{data['blockers'][2]['summary']} {'a' * 64}"
    _write_json(target, data)

    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_deferred_scope_tampered(tmp_path: Path) -> None:
    """Alterar a referência fechada ao protocolo de resolução deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["deferred_scope"]["status"] = "DEFERRED_TO_PR2"
    _write_json(target, data)

    with pytest.raises(ValueError, match="RESOLVED_IN_PR560"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_deferred_scope_artifact_missing_on_disk(tmp_path: Path) -> None:
    """Ausência em disco do documento referenciado em deferred_scope.artifact deve falhar fechado."""
    _clone_manifest_to_tmp(tmp_path)
    (tmp_path / CONTRACT_REL_PATH).unlink()

    with pytest.raises(ValueError, match="ausente em disco"):
        validate_windows11_blockers_status_manifest(tmp_path)


def test_fails_closed_when_resolution_blocker_refs_tampered(tmp_path: Path) -> None:
    """Adulterar o mapeamento CAT-B01..CAT-B09 -> W11-BR-01..W11-BR-09 deve falhar fechado."""
    target = _clone_manifest_to_tmp(tmp_path)
    data = json.loads(target.read_text(encoding="utf-8"))
    data["blockers"][0]["resolution_blocker_refs"] = ["W11-BR-99"]
    _write_json(target, data)

    with pytest.raises(ValueError, match="resolution_blocker_refs"):
        validate_windows11_blockers_status_manifest(tmp_path)
