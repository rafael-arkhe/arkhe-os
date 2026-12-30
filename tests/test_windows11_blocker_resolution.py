"""Suíte consumidora fail-closed para ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.

Valida o protocolo normativo `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md`
e falha imediatamente em modo fail-closed se o documento estiver ausente, vazio ou
adulterado — incluindo remoção ou alteração de qualquer um dos 9 bloqueios de promoção
(`W11-BR-01..W11-BR-09`), parâmetros do ambiente descartável fechado
`ARKHE-WIN11-WSL2-E1-001`, 9 travas literais preservadas, 9 estados de quarentena
(`RECEIVING..INDETERMINATE`), oráculo fechado de 16 campos para `CAT-T001..T020` e
`HG-AT-001..036`, aprovação separada de `E1-G`, `E1-H` e `E1-X`, injeção indevida de
hash SHA-256 hexadecimal de 64 caracteres ou alegação prematura de execução/homologação.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md")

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

    # Oráculo fechado de exatamente 16 campos para CAT-T001..T020 e HG-AT-001..036
    try:
        oracle_rows = _extract_marked_table_rows(content, "W11-ORACLE-16-FIELDS")
    except ValueError as exc:
        errors.append(str(exc))
        oracle_rows = []
    if len(oracle_rows) != 16:
        errors.append(
            f"oráculo de execução deve ter exatamente 16 campos, encontrados {len(oracle_rows)}"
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
    """Remover um dos 16 campos do oráculo de evidência deve falhar na checagem de contagem."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = "\n".join(
        line for line in original.splitlines() if "`verifier_attestation_ref`" not in line
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="exatamente 16 campos"):
        validate_windows11_blocker_resolution_contract(tmp_path)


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
