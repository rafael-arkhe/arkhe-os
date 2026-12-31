"""Suíte consumidora fail-closed para ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.

Valida em modo fail-closed exclusivamente o contrato normativo Markdown e a paridade textual
das tabelas de 16 campos:
1. O contrato normativo `docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md`:
   - 3 domínios independentes (`DOMAIN-W`/`WINDOWS_HOST`, `DOMAIN-G`/`WSL_GUEST`,
     `DOMAIN-A`/`ARKHE_GOVERNANCE`);
   - 4 identidades (`WindowsPrincipal`, `WSLPrincipal`, `GuestInstancePrincipal`,
     `ArkhePrincipal`) e 7 estados (`UNOBSERVED..REVOKED`);
   - regras explícitas (`WindowsAuthority != WSLAuthority`, `Identity != Capability`,
     `WSL2 != security sandbox`, `ENROLLED != VERIFIED_WITHIN_SCOPE`, ausência de
     `HARDWARE_ATTESTED` presumido para WSL, `JSON_SCHEMA_ACCEPTED != VM_EVIDENCE_VERIFIED`,
     `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`, ciclo transacional de 6 estágios
     `PREPARED → AUTHORIZED → CONTAINED → EXECUTING → OBSERVED → RECEIPTED` e
     `EXECUTION_ACCEPTED != EXECUTION_STARTED != EXECUTION_COMPLETED`);
   - protocolo de transporte e identidade (Named Pipes locais com DACL restritiva,
     `PIPE_REJECT_REMOTE_CLIENTS`, `ImpersonateNamedPipeClient` + `RevertToSelf` obrigatório,
     `PID` auxiliar, `stdin/stdout` dedicados + desafio nonce-resposta com chave exclusiva por
     instância, sem mTLS/TCP na v0.1, sem shell genérico e proibição de loopback/localhost WSL,
     `/mnt/c` (`DrvFs`) e `\\\\wsl.localhost\\...`);
   - 16 campos do oráculo de decisão (`HG-ORACLE-FIELDS`), lista canônica única de 16 campos
     (`HG-ORACLE-16-FIELDS`), 16 invariantes (`HG-I01..HG-I16`), 12 controles operacionais E1
     (`E1-OP-01..E1-OP-12`), 36 ameaças (`HG-T01..HG-T36`), 36 critérios de aceitação
     (`HG-ACCEPTANCE-CRITERIA` e `HG-ACCEPTANCE-TESTS`, todos `NOT_RUN`), 10 bloqueios
     (`HG-B01..HG-B10`, todos `BLOCKED`), todas as travas literais de status, ausência de
     SHA-256 fabricado e bloqueio de alegações prematuras.
2. A paridade textual canônica das tabelas de 16 campos entre:
   - `docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md` (`HG-ORACLE-16-FIELDS`)
   - `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` (`W11-ORACLE-16-FIELDS`)

Nota: toda validação `Draft202012Validator` de `windows11-host-guest-oracle-v0.3.schema.json`
e `docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json` está consolidada
em `tests/test_windows11_host_guest_oracle_schema.py` (import obrigatório de `jsonschema`,
fail-closed).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md")
BLOCKER_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md")

REQUIRED_DOMAINS: tuple[tuple[str, str], ...] = (
    ("DOMAIN-W", "WINDOWS_HOST"),
    ("DOMAIN-G", "WSL_GUEST"),
    ("DOMAIN-A", "ARKHE_GOVERNANCE"),
)

REQUIRED_IDENTITIES: tuple[str, ...] = (
    "WindowsPrincipal",
    "WSLPrincipal",
    "GuestInstancePrincipal",
    "ArkhePrincipal",
)

REQUIRED_IDENTITY_STATES: tuple[str, ...] = (
    "UNOBSERVED",
    "OBSERVED",
    "ENROLLED",
    "VERIFIED_WITHIN_SCOPE",
    "SUSPENDED",
    "EXPIRED",
    "REVOKED",
)

REQUIRED_TRANSACTION_STAGES: tuple[str, ...] = (
    "PREPARED",
    "AUTHORIZED",
    "CONTAINED",
    "EXECUTING",
    "OBSERVED",
    "RECEIPTED",
)

ORACLE_RULE = "DENY ∨ INDETERMINATE ⇒ NoProtectedEffect"
TRANSACTION_CYCLE = "PREPARED → AUTHORIZED → CONTAINED → EXECUTING → OBSERVED → RECEIPTED"
EXECUTION_STATE_SEPARATION = "EXECUTION_ACCEPTED != EXECUTION_STARTED != EXECUTION_COMPLETED"

REQUIRED_EXPLICIT_RULES: tuple[str, ...] = (
    "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3",
    "WindowsAuthority != WSLAuthority",
    "Identity != Capability",
    "WSL2 != security sandbox",
    "ENROLLED != VERIFIED_WITHIN_SCOPE",
    "JSON_SCHEMA_ACCEPTED != VM_EVIDENCE_VERIFIED",
    ORACLE_RULE,
    TRANSACTION_CYCLE,
    EXECUTION_STATE_SEPARATION,
)

REQUIRED_TRANSPORT_AND_IDENTITY_TOKENS: tuple[str, ...] = (
    "Named Pipes",
    "DACL restritiva",
    "PIPE_REJECT_REMOTE_CLIENTS",
    "ImpersonateNamedPipeClient",
    "RevertToSelf",
    "PID",
    "stdin/stdout",
    "nonce",
    "chave exclusiva por instância",
    "mTLS",
    "TCP",
    "v0.1",
    "shell genérico",
    "localhost",
    "/mnt/c",
    "DrvFs",
    r"\\wsl.localhost\...",
    "HARDWARE_ATTESTED",
)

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

EXPECTED_CONTRACT_ID = "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3"

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"HG-I{i:02d}" for i in range(1, 17))
REQUIRED_E1_OP_CONTROLS: tuple[str, ...] = tuple(f"E1-OP-{i:02d}" for i in range(1, 13))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"HG-T{i:02d}" for i in range(1, 37))
REQUIRED_ACCEPTANCE_IDS: tuple[str, ...] = tuple(f"HG-AT-{i:03d}" for i in range(1, 37))
REQUIRED_BLOCKER_IDS: tuple[str, ...] = tuple(f"HG-B{i:02d}" for i in range(1, 11))

REQUIRED_CORE_STATUS_LOCKS: tuple[str, ...] = (
    "HOST_GUEST_CONTRACT=SPECIFIED_DRAFT",
    "GUEST_ATTESTATION=NOT_ESTABLISHED",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "WINDOWS_DRIVER=NOT_AUTHORIZED",
    "KERNEL_MODIFICATION=NOT_AUTHORIZED",
    "TESTS=NOT_RUN",
    "HOMOLOGATION=NOT_ESTABLISHED",
    "E2_PRIVILEGED_EFFECTS=BLOCKED",
    "FREEZE=NOT_AUTHORIZED",
)

REQUIRED_ENV_STATUS_LOCKS: tuple[str, ...] = (
    "E1_G_BINARY_HASHES=HASH_PENDING",
    "ENVIRONMENT_INSTALLED=NOT_VERIFIED",
    "BINARY_MANIFEST=NOT_GENERATED",
    "E1_PRODUCTION=NOT_AUTHORIZED",
    "VM_EVIDENCE=NOT_COLLECTED",
    "SYNTHETIC_FIXTURE_STATUS=SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE",
)

REQUIRED_STATUS_LOCKS: tuple[str, ...] = (
    *REQUIRED_CORE_STATUS_LOCKS,
    *REQUIRED_ENV_STATUS_LOCKS,
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "HOST_GUEST_CONTRACT=FROZEN",
    "GUEST_ATTESTATION=ESTABLISHED",
    "GUEST_ATTESTATION=HARDWARE_ATTESTED",
    "IMPLEMENTATION=AUTHORIZED",
    "WINDOWS_DRIVER=AUTHORIZED",
    "KERNEL_MODIFICATION=AUTHORIZED",
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "E1_PRODUCTION=AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "ENVIRONMENT_INSTALLED=VERIFIED",
    "BINARY_MANIFEST=GENERATED",
    "E1_G_BINARY_HASHES=VERIFIED",
    "VM_EVIDENCE=COLLECTED",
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


def validate_windows11_host_guest_contract(repo_root: Path) -> None:
    """Valida o contrato Markdown Host-Guest v0.3 e a paridade textual das tabelas de 16 campos."""
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    if not content.strip():
        raise ValueError(f"FAIL_CLOSED: contrato normativo vazio: {CONTRACT_REL_PATH.as_posix()}")

    errors: list[str] = []

    for rule in REQUIRED_EXPLICIT_RULES:
        if rule not in content:
            errors.append(f"regra normativa obrigatória ausente: {rule}")

    for token in REQUIRED_TRANSPORT_AND_IDENTITY_TOKENS:
        if token not in content:
            errors.append(f"requisito obrigatório de transporte/identidade ausente: {token}")

    if not re.search(r"(?i)WSL2[^\n]*não[^\n]*sandbox", content):
        errors.append("declaração de que WSL2 não é sandbox adversarial ausente")

    if not re.search(r"(?i)PID[^\n]*auxiliar", content):
        errors.append("regra explícita de que PID é apenas auxiliar ausente")

    if not re.search(r"(?i)HARDWARE_ATTESTED[^\n]*(nunca|proibido|sem)[^\n]*WSL", content) and (
        not re.search(r"(?i)(sem|proibido)[^\n]*HARDWARE_ATTESTED[^\n]*WSL", content)
    ):
        errors.append("proibição explícita de HARDWARE_ATTESTED presumido para WSL ausente")

    if not re.search(r"(?i)mTLS[^\n]*TCP[^\n]*v0\.1", content):
        errors.append("vedação explícita de mTLS/TCP na v0.1 ausente")

    if not re.search(r"(?i)rejei[çc][ãa]o[^\n]*clientes remotos", content):
        errors.append("regra explícita de rejeição de clientes remotos em Named Pipes ausente")

    for lock in REQUIRED_STATUS_LOCKS:
        if lock not in content:
            errors.append(f"trava literal obrigatória ausente no contrato: {lock}")

    # 3 Domínios Independentes
    try:
        domain_rows = _extract_marked_table_rows(content, "HG-DOMAINS")
    except ValueError as exc:
        errors.append(str(exc))
        domain_rows = []
    domains = [(row[0].strip("`"), row[1].strip("`")) for row in domain_rows if len(row) > 1]
    if domains != list(REQUIRED_DOMAINS):
        errors.append(f"domínios esperados {list(REQUIRED_DOMAINS)}, encontrados {domains}")

    # 4 Identidades Distintas
    try:
        identity_rows = _extract_marked_table_rows(content, "HG-IDENTITIES")
    except ValueError as exc:
        errors.append(str(exc))
        identity_rows = []
    identities = [row[1].strip("`") for row in identity_rows if len(row) > 1]
    if identities != list(REQUIRED_IDENTITIES):
        errors.append(
            f"identidades esperadas {list(REQUIRED_IDENTITIES)}, encontradas {identities}"
        )

    # 7 Estados de Identidade (UNOBSERVED..REVOKED)
    try:
        state_rows = _extract_marked_table_rows(content, "HG-IDENTITY-STATES")
    except ValueError as exc:
        errors.append(str(exc))
        state_rows = []
    states = [row[1].strip("`") for row in state_rows if len(row) > 1]
    if states != list(REQUIRED_IDENTITY_STATES):
        errors.append(
            f"estados de identidade esperados {list(REQUIRED_IDENTITY_STATES)}, "
            f"encontrados {states}"
        )

    # Oráculo de Decisão DOMAIN-A (16 Campos)
    try:
        oracle_rows = _extract_marked_table_rows(content, "HG-ORACLE-FIELDS")
    except ValueError as exc:
        errors.append(str(exc))
        oracle_rows = []
    if len(oracle_rows) != 16:
        errors.append(f"oráculo deve ter exatamente 16 campos, encontrados {len(oracle_rows)}")

    # Lista canônica única de 16 campos em HG-ORACLE-16-FIELDS
    try:
        hg_oracle_rows = _extract_marked_table_rows(content, "HG-ORACLE-16-FIELDS")
    except ValueError as exc:
        errors.append(str(exc))
        hg_oracle_rows = []
    hg_oracle_fields = [row[1].strip("`") for row in hg_oracle_rows if len(row) > 1]
    if hg_oracle_fields != list(CANONICAL_ORACLE_16_FIELDS):
        errors.append(
            f"HG-ORACLE-16-FIELDS diverge da lista canônica de 16 campos: {hg_oracle_fields}"
        )

    # Ciclo Transacional de 6 Estágios
    try:
        tx_rows = _extract_marked_table_rows(content, "HG-TRANSACTION-LIFECYCLE")
    except ValueError as exc:
        errors.append(str(exc))
        tx_rows = []
    tx_stages = [row[1].strip("`") for row in tx_rows if len(row) > 1]
    if tx_stages != list(REQUIRED_TRANSACTION_STAGES):
        errors.append(
            f"estágios transacionais esperados {list(REQUIRED_TRANSACTION_STAGES)}, "
            f"encontrados {tx_stages}"
        )

    # 16 Invariantes HG-I01..HG-I16
    try:
        inv_rows = _extract_marked_table_rows(content, "HG-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
        inv_rows = []
    inv_ids = [row[0].strip("`") for row in inv_rows]
    if inv_ids != list(REQUIRED_INVARIANTS):
        errors.append(f"invariantes esperados {list(REQUIRED_INVARIANTS)}, encontrados {inv_ids}")

    # 12 Controles Operacionais E1 (E1-OP-01..E1-OP-12)
    try:
        e1_op_rows = _extract_marked_table_rows(content, "HG-E1-OPERATIONAL-INVARIANTS")
    except ValueError as exc:
        errors.append(str(exc))
        e1_op_rows = []
    e1_op_ids = [row[0].strip("`") for row in e1_op_rows]
    if e1_op_ids != list(REQUIRED_E1_OP_CONTROLS):
        errors.append(
            f"controles operacionais E1 esperados {list(REQUIRED_E1_OP_CONTROLS)}, "
            f"encontrados {e1_op_ids}"
        )

    # 36 Ameaças HG-T01..HG-T36
    try:
        threat_rows = _extract_marked_table_rows(content, "HG-THREATS")
    except ValueError as exc:
        errors.append(str(exc))
        threat_rows = []
    threat_ids = [row[0].strip("`") for row in threat_rows]
    if threat_ids != list(REQUIRED_THREATS):
        errors.append(f"ameaças esperadas {list(REQUIRED_THREATS)}, encontradas {threat_ids}")

    # 36 Critérios de Aceitação HG-AT-001..HG-AT-036 (todos NOT_RUN)
    try:
        criteria_rows = _extract_marked_table_rows(content, "HG-ACCEPTANCE-CRITERIA")
    except ValueError as exc:
        errors.append(str(exc))
        criteria_rows = []
    criteria_ids = [row[0].strip("`") for row in criteria_rows]
    if criteria_ids != list(REQUIRED_ACCEPTANCE_IDS):
        errors.append(
            f"critérios de aceitação esperados {list(REQUIRED_ACCEPTANCE_IDS)}, "
            f"encontrados {criteria_ids}"
        )
    for row in criteria_rows:
        crit_id = row[0].strip("`")
        status_cell = row[-1].strip("`")
        if status_cell != "NOT_RUN":
            errors.append(
                f"critério {crit_id} deve permanecer com status NOT_RUN "
                f"(encontrado: {status_cell!r})"
            )

    # 36 testes de aceitação de superfície HG-AT-001..HG-AT-036 (todos NOT_RUN)
    try:
        at_rows = _extract_marked_table_rows(content, "HG-ACCEPTANCE-TESTS")
    except ValueError as exc:
        errors.append(str(exc))
        at_rows = []
    at_ids = [row[0].strip("`") for row in at_rows]
    if at_ids != list(REQUIRED_ACCEPTANCE_IDS):
        errors.append(f"HG-AT esperados 36 itens ordenados, obtidos {len(at_ids)}")
    for row in at_rows:
        if row[-1].strip("`") != "NOT_RUN":
            errors.append(f"{row[0].strip('`')} deve permanecer NOT_RUN (obtido: {row[-1]!r})")

    # Tabela consolidada das 9 Travas de Status
    try:
        lock_rows = _extract_marked_table_rows(content, "HG-STATUS-LOCKS")
    except ValueError as exc:
        errors.append(str(exc))
        lock_rows = []
    table_locks = [row[2].strip("`") for row in lock_rows if len(row) > 2]
    if table_locks != list(REQUIRED_CORE_STATUS_LOCKS):
        errors.append(
            f"travas na tabela HG-STATUS-LOCKS esperadas {list(REQUIRED_CORE_STATUS_LOCKS)}, "
            f"encontradas {table_locks}"
        )

    # 10 bloqueios HG-B01..HG-B10 (todos BLOCKED)
    try:
        blk_rows = _extract_marked_table_rows(content, "HG-PROMOTION-BLOCKERS")
    except ValueError as exc:
        errors.append(str(exc))
        blk_rows = []
    blk_ids = [row[0].strip("`") for row in blk_rows]
    if blk_ids != list(REQUIRED_BLOCKER_IDS):
        errors.append(f"bloqueios esperados {list(REQUIRED_BLOCKER_IDS)}, obtidos {blk_ids}")
    for row in blk_rows:
        if row[-1].strip("`") != "BLOCKED":
            errors.append(f"{row[0].strip('`')} deve permanecer BLOCKED (obtido: {row[-1]!r})")

    if SHA256_HEX_RE.findall(content):
        errors.append("hash SHA-256 hexadecimal de 64 caracteres proibido detectado no contrato")
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação prematura proibida detectada no contrato: {forbidden}")

    # Paridade textual das tabelas de 16 campos com ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md
    blocker_path = repo_root / BLOCKER_REL_PATH
    if not blocker_path.is_file():
        errors.append(f"protocolo de bloqueios ausente: {BLOCKER_REL_PATH.as_posix()}")
    else:
        blocker_content = blocker_path.read_text(encoding="utf-8")
        try:
            w11_oracle_rows = _extract_marked_table_rows(blocker_content, "W11-ORACLE-16-FIELDS")
        except ValueError as exc:
            errors.append(str(exc))
            w11_oracle_rows = []
        w11_oracle_fields = [row[1].strip("`") for row in w11_oracle_rows if len(row) > 1]
        if w11_oracle_fields != list(CANONICAL_ORACLE_16_FIELDS):
            errors.append(
                f"W11-ORACLE-16-FIELDS diverge da lista canônica de 16 campos: {w11_oracle_fields}"
            )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_CONTRACT_ID}:\n - {joined}")


def _clone_all_artifacts_to_tmp(tmp_path: Path) -> None:
    """Copia os documentos Markdown vinculados para tmp_path para testes negativos isolados."""
    for rel_path in (CONTRACT_REL_PATH, BLOCKER_REL_PATH):
        dst = tmp_path / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel_path).read_text(encoding="utf-8"), encoding="utf-8")


def test_windows11_host_guest_contract_fail_closed() -> None:
    """Teste consumidor principal: valida o contrato Markdown e a paridade textual de 16 campos."""
    validate_windows11_host_guest_contract(REPO_ROOT)


def test_windows11_host_guest_contract_and_canonical_16_fields_fail_closed() -> None:
    """Alias canônico do teste consumidor principal para compatibilidade com PR #603."""
    validate_windows11_host_guest_contract(REPO_ROOT)


def test_fails_closed_when_document_missing(tmp_path: Path) -> None:
    """Remoção do documento normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_contract_missing(tmp_path: Path) -> None:
    """Remoção do contrato deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_document_empty(tmp_path: Path) -> None:
    """Documento vazio deve falhar imediatamente em modo fail-closed."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("   \n\t\n", encoding="utf-8")

    with pytest.raises(ValueError, match="contrato normativo vazio"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_blocker_oracle_table_diverges(tmp_path: Path) -> None:
    """Qualquer divergência na lista canônica de 16 campos no protocolo de bloqueios deve falhar."""
    _clone_all_artifacts_to_tmp(tmp_path)
    blocker_copy = tmp_path / BLOCKER_REL_PATH
    original = blocker_copy.read_text(encoding="utf-8")
    tampered = original.replace(
        "| 16 | `execution_status` |", "| 16 | `verifier_attestation_ref` |"
    )
    assert tampered != original
    blocker_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="W11-ORACLE-16-FIELDS diverge"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_implementation_authorized_injected(tmp_path: Path) -> None:
    """Injeção de IMPLEMENTATION=AUTHORIZED deve falhar imediatamente em modo fail-closed."""
    _clone_all_artifacts_to_tmp(tmp_path)
    contract_copy = tmp_path / CONTRACT_REL_PATH
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\nIMPLEMENTATION=AUTHORIZED\n", encoding="utf-8")

    with pytest.raises(ValueError, match="IMPLEMENTATION=AUTHORIZED"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_revert_to_self_removed(tmp_path: Path) -> None:
    """Remoção de RevertToSelf deve falhar imediatamente em modo fail-closed."""
    _clone_all_artifacts_to_tmp(tmp_path)
    contract_copy = tmp_path / CONTRACT_REL_PATH
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace("RevertToSelf", "REMOVED_BY_TAMPER_TEST")
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="RevertToSelf"):
        validate_windows11_host_guest_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "DOMAIN-W",
        "WINDOWS_HOST",
        "DOMAIN-G",
        "WSL_GUEST",
        "DOMAIN-A",
        "ARKHE_GOVERNANCE",
        "WindowsPrincipal",
        "WSLPrincipal",
        "GuestInstancePrincipal",
        "ArkhePrincipal",
        "UNOBSERVED",
        "VERIFIED_WITHIN_SCOPE",
        "REVOKED",
        "WindowsAuthority != WSLAuthority",
        "Identity != Capability",
        "WSL2 != security sandbox",
        "ENROLLED != VERIFIED_WITHIN_SCOPE",
        "HARDWARE_ATTESTED",
        "DACL restritiva",
        "PIPE_REJECT_REMOTE_CLIENTS",
        "ImpersonateNamedPipeClient",
        "RevertToSelf",
        "stdin/stdout",
        "chave exclusiva por instância",
        "shell genérico",
        "/mnt/c",
        "DrvFs",
        r"\\wsl.localhost\...",
        ORACLE_RULE,
        TRANSACTION_CYCLE,
        EXECUTION_STATE_SEPARATION,
        "HG-I01",
        "HG-I16",
        "HG-T01",
        "HG-T36",
        "HG-AT-001",
        "HG-AT-036",
        *REQUIRED_STATUS_LOCKS,
    ],
)
def test_fails_closed_when_critical_token_removed(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Remoção de qualquer domínio, identidade, regra, invariante, ameaça, critério ou trava deve falhar."""
    _clone_all_artifacts_to_tmp(tmp_path)
    contract_copy = tmp_path / CONTRACT_REL_PATH
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_windows11_host_guest_contract(tmp_path)


@pytest.mark.parametrize("forbidden_claim", FORBIDDEN_CLAIM_TOKENS)
def test_fails_closed_when_premature_claim_injected(
    tmp_path: Path,
    forbidden_claim: str,
) -> None:
    """Injeção de qualquer alegação prematura proibida no contrato deve falhar fechado."""
    _clone_all_artifacts_to_tmp(tmp_path)
    contract_copy = tmp_path / CONTRACT_REL_PATH
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n{forbidden_claim}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="alegação prematura proibida"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_fabricated_sha256_injected(tmp_path: Path) -> None:
    """Injeção de SHA-256 de 64 caracteres hexadecimais no contrato deve falhar fechado."""
    _clone_all_artifacts_to_tmp(tmp_path)
    contract_copy = tmp_path / CONTRACT_REL_PATH
    original = contract_copy.read_text(encoding="utf-8")
    contract_copy.write_text(f"{original}\n<!-- {'a' * 64} -->\n", encoding="utf-8")

    with pytest.raises(ValueError, match="SHA-256 hexadecimal de 64 caracteres proibido"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_acceptance_criterion_claims_pass(tmp_path: Path) -> None:
    """Trocar status de HG-AT-001 de NOT_RUN para PASS deve falhar fechado."""
    _clone_all_artifacts_to_tmp(tmp_path)
    contract_copy = tmp_path / CONTRACT_REL_PATH
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`HG-AT-001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="HG-AT-001"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_oracle_field_removed(tmp_path: Path) -> None:
    """Remover um dos 16 campos do oráculo deve falhar na checagem de contagem exata."""
    _clone_all_artifacts_to_tmp(tmp_path)
    contract_copy = tmp_path / CONTRACT_REL_PATH
    original = contract_copy.read_text(encoding="utf-8")
    tampered = "\n".join(line for line in original.splitlines() if "`evaluated_at_utc`" not in line)
    assert tampered != original
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="oráculo deve ter exatamente 16 campos"):
        validate_windows11_host_guest_contract(tmp_path)
