"""Suíte consumidora fail-closed para ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.

Valida o contrato normativo `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`
(loop `NXocXGO8Ww4`) e falha imediatamente se o documento estiver ausente, vazio ou adulterado —
incluindo remoção ou alteração dos 12 invariantes (`CAT-I01..CAT-I12`), critério global de
autorização, parâmetros do ambiente fechado `ARKHE-WIN11-WSL2-E1-001`, operações `G-001..G-008`
(todas `HASH_PENDING`), operações `H-001..H-008`, 4 perfis (`G-READ..G-WORKSPACE`), 13 campos do
manifesto de binários, binários proibidos, 20 campos de `StagingManifest`, protocolo de 11 etapas,
limites `1 MiB` e `250 MiB`, controles anti-TOCTOU, 9 estados de quarentena (`RECEIVING..INDETERMINATE`),
matriz de autorização, 20 critérios `CAT-T001..CAT-T020` (`NOT_RUN`), 9 travas de status, 9 bloqueios
para promoção (`CAT-B01..CAT-B09`), presença de SHA-256 fabricado (64 hex) ou alegação prematura de
homologação/execução/autorização.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md")

GLOBAL_AUTH_CRITERION = (
    "ALLOW = IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ "
    "OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady"
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"CAT-I{i:02d}" for i in range(1, 13))
REQUIRED_G_OPS: tuple[str, ...] = tuple(f"G-{i:03d}" for i in range(1, 9))
REQUIRED_H_OPS: tuple[str, ...] = tuple(f"H-{i:03d}" for i in range(1, 9))
REQUIRED_X_STEPS: tuple[str, ...] = tuple(f"X-STEP-{i:02d}" for i in range(1, 12))
REQUIRED_VERIFICATION_CRITERIA: tuple[str, ...] = tuple(f"CAT-T{i:03d}" for i in range(1, 21))
REQUIRED_PROMOTION_BLOCKERS: tuple[str, ...] = tuple(f"CAT-B{i:02d}" for i in range(1, 10))

REQUIRED_G_PROFILES: tuple[str, ...] = (
    "G-READ",
    "G-TRANSFORM",
    "G-PACKAGE",
    "G-WORKSPACE",
)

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

REQUIRED_ENVIRONMENT_TOKENS: tuple[str, ...] = (
    "ARKHE-WIN11-WSL2-E1-001",
    "environment_lock_status=NOT_GENERATED",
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
)

REQUIRED_SURFACE_AND_SECURITY_TOKENS: tuple[str, ...] = (
    "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1",
    "E1-G",
    "E1-H",
    "E1-X",
    "HASH_PENDING",
    "ShellExecute",
    "ShellExecuteEx",
    "StagingManifest",
    "1 MiB",
    "250 MiB",
    "CreateFile",
    "FILE_ID_INFO",
    "GetFileInformationByHandleEx",
    "openat2",
    "RESOLVE_NO_SYMLINKS",
    "RESOLVE_BENEATH",
    "O_NOFOLLOW",
)

REQUIRED_FORBIDDEN_BINARIES_TOKENS: tuple[str, ...] = (
    "/bin/bash",
    "curl",
    "sudo",
    "ptrace",
    "*.exe",
)

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    "E1_G_BINARY_HASHES=HASH_PENDING",
    "ENVIRONMENT_INSTALLED=NOT_VERIFIED",
    "BINARY_MANIFEST=NOT_GENERATED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "E1_PRODUCTION=NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS=BLOCKED",
    "FREEZE=NOT_AUTHORIZED",
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "IMPLEMENTATION=AUTHORIZED",
    "E1_PRODUCTION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "ENVIRONMENT_INSTALLED=VERIFIED",
    "BINARY_MANIFEST=GENERATED",
    "E2_PRIVILEGED_EFFECTS=AUTHORIZED",
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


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


def validate_windows11_e1_operation_catalog_contract(repo_root: Path) -> None:
    """Valida ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1 em modo fail-closed.

    Lança ValueError detalhado se o contrato estiver ausente, vazio ou se qualquer
    invariante, critério, parâmetro de ambiente, operação, perfil, campo de manifesto,
    etapa, estado de quarentena, critério de verificação, trava de status ou bloqueio
    for removido ou adulterado — ou se houver SHA-256 fabricado ou alegação proibida.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {CONTRACT_REL_PATH.as_posix()}")

    errors: list[str] = []

    if GLOBAL_AUTH_CRITERION not in content:
        errors.append("critério global de autorização exato ausente ou alterado")

    if not re.search(r"(?i)WSL2[^\n]*não[^\n]*sandbox", content):
        errors.append("declaração explícita de que WSL2 não é sandbox adversarial ausente")

    for token in REQUIRED_ENVIRONMENT_TOKENS:
        if token not in content:
            errors.append(f"parâmetro obrigatório do ambiente fechado ausente: {token}")

    for token in REQUIRED_SURFACE_AND_SECURITY_TOKENS:
        if token not in content:
            errors.append(f"marcador normativo/segurança obrigatório ausente: {token}")

    for token in REQUIRED_FORBIDDEN_BINARIES_TOKENS:
        if token not in content:
            errors.append(f"item obrigatório da lista de binários proibidos ausente: {token}")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava literal de status obrigatória ausente: {lock}")

    # 12 Invariantes CAT-I01..CAT-I12
    try:
        inv_rows = _extract_marked_table_rows(content, "CAT-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    inv_ids = [row[0].strip("`") for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        errors.append(f"invariantes esperados {list(REQUIRED_INVARIANTS)}, encontrados {inv_ids}")

    # 8 Operações E1-G (G-001..G-008) todas com HASH_PENDING
    try:
        g_rows = _extract_marked_table_rows(content, "E1-G-OPERATIONS")
    except ValueError as exc:
        errors.append(str(exc))
        g_rows = []
    g_ids = [row[0].strip("`") for row in g_rows]
    if g_ids != list(REQUIRED_G_OPS):
        errors.append(f"operações E1-G esperadas {list(REQUIRED_G_OPS)}, encontradas {g_ids}")
    for row in g_rows:
        op_id = row[0].strip("`")
        digest_cell = row[4].strip("`") if len(row) > 4 else ""
        if digest_cell != "HASH_PENDING":
            errors.append(
                f"operação {op_id} deve manter digest HASH_PENDING (encontrado: {digest_cell!r})"
            )

    # 4 Perfis de capacidade E1-G (G-READ..G-WORKSPACE)
    try:
        profile_rows = _extract_marked_table_rows(content, "E1-G-PROFILES")
    except ValueError as exc:
        errors.append(str(exc))
        profile_rows = []
    profile_names = [row[1].strip("`") for row in profile_rows if len(row) > 1]
    if profile_names != list(REQUIRED_G_PROFILES):
        errors.append(
            f"perfis E1-G esperados {list(REQUIRED_G_PROFILES)}, encontrados {profile_names}"
        )

    # 13 campos obrigatórios do manifesto de binários E1-G
    try:
        bin_manifest_rows = _extract_marked_table_rows(content, "E1-G-BINARY-MANIFEST-FIELDS")
    except ValueError as exc:
        errors.append(str(exc))
        bin_manifest_rows = []
    if len(bin_manifest_rows) != 13:
        errors.append(
            f"manifesto de binários E1-G deve ter exatamente 13 campos, encontrados {len(bin_manifest_rows)}"
        )

    # 8 Operações E1-H (H-001..H-008)
    try:
        h_rows = _extract_marked_table_rows(content, "E1-H-OPERATIONS")
    except ValueError as exc:
        errors.append(str(exc))
        h_rows = []
    h_ids = [row[0].strip("`") for row in h_rows]
    if h_ids != list(REQUIRED_H_OPS):
        errors.append(f"operações E1-H esperadas {list(REQUIRED_H_OPS)}, encontradas {h_ids}")

    # 20 campos normativos de StagingManifest
    try:
        staging_rows = _extract_marked_table_rows(content, "E1-X-STAGING-MANIFEST-FIELDS")
    except ValueError as exc:
        errors.append(str(exc))
        staging_rows = []
    if len(staging_rows) != 20:
        errors.append(
            f"StagingManifest deve ter exatamente 20 campos, encontrados {len(staging_rows)}"
        )

    # Protocolo de transferência em exatamente 11 etapas ordenadas
    try:
        step_rows = _extract_marked_table_rows(content, "E1-X-TRANSFER-PROTOCOL")
    except ValueError as exc:
        errors.append(str(exc))
        step_rows = []
    step_ids = [row[0].strip("`") for row in step_rows]
    if step_ids != list(REQUIRED_X_STEPS):
        errors.append(
            f"etapas do protocolo E1-X esperadas {list(REQUIRED_X_STEPS)}, encontradas {step_ids}"
        )

    # Máquina de estados de quarentena com exatamente 9 estados (RECEIVING..INDETERMINATE)
    try:
        state_rows = _extract_marked_table_rows(content, "E1-X-QUARANTINE-STATES")
    except ValueError as exc:
        errors.append(str(exc))
        state_rows = []
    state_names = [row[1].strip("`") for row in state_rows if len(row) > 1]
    if state_names != list(REQUIRED_QUARANTINE_STATES):
        errors.append(
            f"estados de quarentena esperados {list(REQUIRED_QUARANTINE_STATES)}, "
            f"encontrados {state_names}"
        )

    # Matriz de Autorização Consolidada cobrindo E1-G, E1-H e E1-X
    try:
        matrix_rows = _extract_marked_table_rows(content, "AUTHORIZATION-MATRIX")
    except ValueError as exc:
        errors.append(str(exc))
        matrix_rows = []
    matrix_surfaces = {row[0].strip("`") for row in matrix_rows}
    missing_surfaces = sorted({"E1-G", "E1-H", "E1-X"} - matrix_surfaces)
    if missing_surfaces:
        errors.append(f"superfícies ausentes na matriz de autorização: {missing_surfaces}")

    # 20 Critérios de Verificação CAT-T001..CAT-T020 (todos NOT_RUN)
    try:
        criteria_rows = _extract_marked_table_rows(content, "CAT-VERIFICATION-CRITERIA")
    except ValueError as exc:
        errors.append(str(exc))
        criteria_rows = []
    criteria_ids = [row[0].strip("`") for row in criteria_rows]
    if criteria_ids != list(REQUIRED_VERIFICATION_CRITERIA):
        errors.append(
            f"critérios esperados {list(REQUIRED_VERIFICATION_CRITERIA)}, "
            f"encontrados {criteria_ids}"
        )
    for row in criteria_rows:
        crit_id = row[0].strip("`")
        status_cell = row[-1].strip("`")
        if status_cell != "NOT_RUN":
            errors.append(
                f"critério {crit_id} deve permanecer com status NOT_RUN (encontrado: {status_cell!r})"
            )

    # 9 Bloqueios explícitos para promoção CAT-B01..CAT-B09 (todos BLOCKED)
    try:
        blocker_rows = _extract_marked_table_rows(content, "CAT-PROMOTION-BLOCKERS")
    except ValueError as exc:
        errors.append(str(exc))
        blocker_rows = []
    blocker_ids = [row[0].strip("`") for row in blocker_rows]
    if blocker_ids != list(REQUIRED_PROMOTION_BLOCKERS):
        errors.append(
            f"bloqueios para promoção esperados {list(REQUIRED_PROMOTION_BLOCKERS)}, "
            f"encontrados {blocker_ids}"
        )
    for row in blocker_rows:
        blk_id = row[0].strip("`")
        status_cell = row[-1].strip("`")
        if status_cell != "BLOCKED":
            errors.append(
                f"bloqueio {blk_id} deve permanecer com status BLOCKED (encontrado: {status_cell!r})"
            )

    # Proibição absoluta de SHA-256 hexadecimal de 64 caracteres preenchido no documento
    fabricated_hashes = SHA256_HEX_RE.findall(content)
    if fabricated_hashes:
        errors.append(
            f"hash SHA-256 hexadecimal de 64 caracteres proibido detectado no contrato: "
            f"{fabricated_hashes[:3]}"
        )

    # Proibição absoluta de alegações prematuras de execução/homologação/autorização
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação proibida detectada no contrato: {forbidden}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_windows11_e1_operation_catalog_contract_fail_closed() -> None:
    """Teste consumidor principal: falha se o contrato real estiver ausente ou adulterado."""
    validate_windows11_e1_operation_catalog_contract(REPO_ROOT)


def test_fails_closed_when_document_missing(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_windows11_e1_operation_catalog_contract(tmp_path)


def test_fails_closed_when_document_empty(tmp_path: Path) -> None:
    """Documento vazio deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("   \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato normativo vazio"):
        validate_windows11_e1_operation_catalog_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        GLOBAL_AUTH_CRITERION,
        "CAT-I01",
        "CAT-I12",
        "ARKHE-WIN11-WSL2-E1-001",
        "environment_lock_status=NOT_GENERATED",
        "26300.10253",
        "PRO_OR_ENTERPRISE",
        "6.18.58.1",
        "ArkheExec",
        "arkhe-runner",
        "network_profile=DISABLED",
        "automount.enabled=false",
        "interop.enabled=false",
        "boot.systemd=false",
        "G-001",
        "G-008",
        "H-001",
        "H-008",
        "G-READ",
        "G-WORKSPACE",
        "HASH_PENDING",
        "StagingManifest",
        "1 MiB",
        "250 MiB",
        "CreateFile",
        "FILE_ID_INFO",
        "openat2",
        "O_NOFOLLOW",
        "RECEIVING",
        "INDETERMINATE",
        "X-STEP-01",
        "X-STEP-11",
        "CAT-T001",
        "CAT-T020",
        "CAT-B01",
        "CAT-B09",
        "E1_G_BINARY_HASHES=HASH_PENDING",
        "ENVIRONMENT_INSTALLED=NOT_VERIFIED",
        "BINARY_MANIFEST=NOT_GENERATED",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "TESTS=NOT_RUN",
        "HOMOLOGATION=NOT_ESTABLISHED",
        "E1_PRODUCTION=NOT_AUTHORIZED",
        "E2_PRIVILEGED_EFFECTS=BLOCKED",
        "FREEZE=NOT_AUTHORIZED",
    ],
)
def test_fails_closed_when_critical_token_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção de qualquer invariante, trava, parâmetro, operação ou controle deve falhar."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_windows11_e1_operation_catalog_contract(tmp_path)


def test_fails_closed_when_fabricated_sha256_injected(tmp_path: Path) -> None:
    """Injeção de hash SHA-256 hexadecimal de 64 caracteres deve falhar imediatamente."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    fake_sha256 = "a" * 64
    tampered = original.replace("| `G-001` |", f"| `G-001` | <!-- {fake_sha256} -->", 1)
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_windows11_e1_operation_catalog_contract(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_CLAIM_TOKENS)
def test_fails_closed_when_premature_claim_injected(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Alegação indevida de execução/homologação/instalação/autorização deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n{forbidden_claim}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação proibida detectada"):
        validate_windows11_e1_operation_catalog_contract(tmp_path)


def test_fails_closed_when_verification_criterion_claims_pass(tmp_path: Path) -> None:
    """Trocar status de CAT-T001 de NOT_RUN para PASS deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`CAT-T001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="CAT-T001"):
        validate_windows11_e1_operation_catalog_contract(tmp_path)


def test_fails_closed_when_manifest_field_removed(tmp_path: Path) -> None:
    """Remover um dos 20 campos de StagingManifest deve falhar na checagem de contagem exata."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = "\n".join(
        line for line in original.splitlines() if "`manifest_signature_ref`" not in line
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="StagingManifest deve ter exatamente 20 campos"):
        validate_windows11_e1_operation_catalog_contract(tmp_path)
