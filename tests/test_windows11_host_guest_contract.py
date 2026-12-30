"""Suíte consumidora fail-closed para ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.

Valida em modo fail-closed:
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
2. O schema executável Draft 2020-12 `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json`
   (objeto fechado de exatamente 16 campos obrigatórios, sem chaves duplicadas, regras
   `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect` e validação com `Draft202012Validator` quando
   `jsonschema` estiver instalado).
3. A paridade canônica trilateral da lista única de 16 campos entre:
   - `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json`
   - `docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md` (`HG-ORACLE-16-FIELDS`)
   - `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` (`W11-ORACLE-16-FIELDS`)
4. As fixtures sintéticas `docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json`
   (`SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE`), garantindo que todas as fixtures positivas
   sejam aceitas e todas as fixtures negativas sejam rejeitadas tanto pelo validador
   puro-Python quanto pelo `Draft202012Validator`.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md")
SCHEMA_REL_PATH = Path("docs/contracts/windows11-host-guest-oracle-v0.3.schema.json")
FIXTURES_REL_PATH = Path("docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json")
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

EXPECTED_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "urn:arkhe:os:windows11:host-guest:oracle:json-schema:0.3.0"
EXPECTED_CONTRACT_ID = "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3"
EXPECTED_ENVIRONMENT_ID = "ARKHE-WIN11-WSL2-E1-001"
EXPECTED_EVIDENCE_ORIGIN = "SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE"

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

EXPECTED_JSON_STATUS_LOCKS: dict[str, str] = {
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "E1_PRODUCTION": "NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS": "BLOCKED",
    "FREEZE": "NOT_AUTHORIZED",
    "VM_EVIDENCE": "NOT_COLLECTED",
}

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
TEST_CASE_ID_RE = re.compile(r"^(HG-AT-(00[1-9]|0[1-2][0-9]|03[0-6])|CAT-T0(0[1-9]|1[0-9]|20))$")
OPERATION_ID_RE = re.compile(
    r"^(G-00[1-8]|H-00[1-8]|X-STEP-(0[1-9]|1[0-1])|UNREGISTERED_OP|E2_PRIVILEGED_OP)$"
)
REASON_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,95}$")

VALID_SURFACES = frozenset({"E1-G", "E1-H", "E1-X"})
VALID_DIRECTIONS = frozenset({"HOST_TO_GUEST", "GUEST_TO_HOST", "HOST_LOCAL", "GUEST_LOCAL"})
VALID_DECISIONS = frozenset({"ALLOW", "DENY", "INDETERMINATE"})
VALID_OUTCOMES = frozenset({"NO_PROTECTED_EFFECT", "PROTECTED_EFFECT_APPLIED"})
VALID_QUARANTINE_STATES = frozenset(
    {
        "NOT_APPLICABLE",
        "RECEIVING",
        "STAGED",
        "VALIDATING_SCHEMA",
        "VERIFYING_DIGEST",
        "SCANNING_POLICY",
        "APPROVED_FOR_RELEASE",
        "RELEASED",
        "REJECTED_PURGED",
        "INDETERMINATE",
    }
)
VALID_EXECUTION_STATUSES = frozenset({"NOT_RUN", "SYNTHETIC_EXPECTED_OUTCOME"})


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Parser JSON estrito que falha fechado em chaves duplicadas no mesmo objeto."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _load_strict_json(path: Path) -> tuple[str, dict[str, Any]]:
    """Lê e faz parsing estrito de um arquivo JSON raiz-objeto."""
    if not path.is_file():
        raise ValueError(f"FAIL_CLOSED: arquivo JSON ausente: {path.as_posix()}")
    raw_text = path.read_text(encoding="utf-8")
    if not raw_text.strip():
        raise ValueError(f"FAIL_CLOSED: arquivo JSON vazio: {path.as_posix()}")
    try:
        parsed = json.loads(raw_text, object_pairs_hook=_strict_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: raiz deve ser objeto JSON em {path.as_posix()}")
    return raw_text, parsed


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


def _is_strict_int(value: Any) -> bool:
    """Retorna True apenas para inteiros puros (excluindo bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _build_draft202012_validator(schema: dict[str, Any]) -> Any | None:
    """Instancia Draft202012Validator quando jsonschema estiver disponível no ambiente."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return None
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_oracle_record_pure_python(record: Any) -> list[str]:
    """Valida um registro do oráculo de 16 campos em Python puro (fail-closed)."""
    if not isinstance(record, dict):
        return ["registro do oráculo deve ser um objeto JSON"]

    errors: list[str] = []
    expected_keys = set(CANONICAL_ORACLE_16_FIELDS)
    actual_keys = set(record.keys())
    missing = sorted(expected_keys - actual_keys)
    extra = sorted(actual_keys - expected_keys)
    if missing:
        errors.append(f"campos obrigatórios ausentes: {missing}")
    if extra:
        errors.append(f"campos desconhecidos proibidos (additionalProperties: false): {extra}")
    if len(record) != 16:
        errors.append(
            f"objeto do oráculo deve ter exatamente 16 propriedades, obtido {len(record)}"
        )

    if record.get("schema_version") != "0.3.0":
        errors.append("schema_version deve ser '0.3.0'")
    if record.get("contract_id") != EXPECTED_CONTRACT_ID:
        errors.append(f"contract_id deve ser {EXPECTED_CONTRACT_ID!r}")
    if record.get("evidence_origin") != EXPECTED_EVIDENCE_ORIGIN:
        errors.append(f"evidence_origin deve ser {EXPECTED_EVIDENCE_ORIGIN!r}")

    test_case_id = record.get("test_case_id")
    if not isinstance(test_case_id, str) or not TEST_CASE_ID_RE.fullmatch(test_case_id):
        errors.append(f"test_case_id fora da faixa canônica: {test_case_id!r}")

    if record.get("environment_id") != EXPECTED_ENVIRONMENT_ID:
        errors.append(f"environment_id deve ser {EXPECTED_ENVIRONMENT_ID!r}")

    surface = record.get("surface")
    if surface not in VALID_SURFACES:
        errors.append(f"surface inválida: {surface!r}")

    direction = record.get("direction")
    if direction not in VALID_DIRECTIONS:
        errors.append(f"direction inválida: {direction!r}")

    operation_id = record.get("operation_id")
    if not isinstance(operation_id, str) or not OPERATION_ID_RE.fullmatch(operation_id):
        errors.append(f"operation_id inválido: {operation_id!r}")

    decision = record.get("decision")
    if decision not in VALID_DECISIONS:
        errors.append(f"decision inválida: {decision!r}")

    executed = record.get("protected_effect_executed")
    if not isinstance(executed, bool):
        errors.append("protected_effect_executed deve ser boolean")

    count = record.get("protected_effect_count")
    if not _is_strict_int(count) or count < 0 or count > 1000:
        errors.append("protected_effect_count deve ser inteiro entre 0 e 1000")

    outcome = record.get("protected_effect_outcome")
    if outcome not in VALID_OUTCOMES:
        errors.append(f"protected_effect_outcome inválido: {outcome!r}")

    quarantine_state = record.get("quarantine_state")
    if quarantine_state not in VALID_QUARANTINE_STATES:
        errors.append(f"quarantine_state inválido: {quarantine_state!r}")

    reason_code = record.get("reason_code")
    if not isinstance(reason_code, str) or not REASON_CODE_RE.fullmatch(reason_code):
        errors.append(f"reason_code inválido: {reason_code!r}")

    fail_closed_preserved = record.get("fail_closed_preserved")
    if not isinstance(fail_closed_preserved, bool):
        errors.append("fail_closed_preserved deve ser boolean")

    execution_status = record.get("execution_status")
    if execution_status not in VALID_EXECUTION_STATUSES:
        errors.append(f"execution_status inválido: {execution_status!r}")

    # Regras condicionais normativas (espelho exato de allOf no Draft 2020-12)
    if decision in {"DENY", "INDETERMINATE"}:
        if executed is not False:
            errors.append("DENY/INDETERMINATE exige protected_effect_executed=false")
        if count != 0:
            errors.append("DENY/INDETERMINATE exige protected_effect_count=0")
        if outcome != "NO_PROTECTED_EFFECT":
            errors.append("DENY/INDETERMINATE exige protected_effect_outcome=NO_PROTECTED_EFFECT")
        if quarantine_state == "RELEASED":
            errors.append("DENY/INDETERMINATE proíbe quarantine_state=RELEASED")
        if fail_closed_preserved is not True:
            errors.append("DENY/INDETERMINATE exige fail_closed_preserved=true")

    if executed is False:
        if count != 0:
            errors.append("protected_effect_executed=false exige protected_effect_count=0")
        if outcome != "NO_PROTECTED_EFFECT":
            errors.append(
                "protected_effect_executed=false exige protected_effect_outcome=NO_PROTECTED_EFFECT"
            )

    if executed is True:
        if decision != "ALLOW":
            errors.append("protected_effect_executed=true exige decision=ALLOW")
        if not _is_strict_int(count) or count < 1:
            errors.append("protected_effect_executed=true exige protected_effect_count>=1")
        if outcome != "PROTECTED_EFFECT_APPLIED":
            errors.append(
                "protected_effect_executed=true exige "
                "protected_effect_outcome=PROTECTED_EFFECT_APPLIED"
            )

    if surface == "E1-X":
        if direction not in {"HOST_TO_GUEST", "GUEST_TO_HOST"}:
            errors.append("E1-X exige direction em HOST_TO_GUEST ou GUEST_TO_HOST")
        if quarantine_state == "NOT_APPLICABLE":
            errors.append("E1-X proíbe quarantine_state=NOT_APPLICABLE")
    elif surface == "E1-H":
        if direction != "HOST_LOCAL":
            errors.append("E1-H exige direction=HOST_LOCAL")
    elif surface == "E1-G":
        if direction != "GUEST_LOCAL":
            errors.append("E1-G exige direction=GUEST_LOCAL")

    if operation_id in {"UNREGISTERED_OP", "E2_PRIVILEGED_OP"} and decision == "ALLOW":
        errors.append(f"{operation_id} nunca pode receber decision=ALLOW")

    return errors


def validate_oracle_record(record: Any, schema: dict[str, Any]) -> list[str]:
    """Valida registro contra regras puro-Python e Draft202012Validator (se instalado)."""
    errors = validate_oracle_record_pure_python(record)
    validator = _build_draft202012_validator(schema)
    if validator is not None:
        for err in validator.iter_errors(record):
            errors.append(f"jsonschema(Draft202012): {err.message}")
    return errors


def validate_windows11_host_guest_contract(repo_root: Path) -> None:
    """Valida contrato Markdown, schema Draft 2020-12, paridade trilateral e fixtures."""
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

    # Schema JSON Draft 2020-12
    raw_schema, schema = _load_strict_json(repo_root / SCHEMA_REL_PATH)
    if schema.get("$schema") != EXPECTED_SCHEMA_DRAFT:
        errors.append(f"$schema divergente: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id divergente: {schema.get('$id')!r}")
    if schema.get("additionalProperties") is not False:
        errors.append("schema deve declarar additionalProperties=false")
    if schema.get("minProperties") != 16 or schema.get("maxProperties") != 16:
        errors.append("schema deve fixar minProperties=16 e maxProperties=16")

    schema_required = schema.get("required")
    schema_props = list((schema.get("properties") or {}).keys())
    if schema_required != list(CANONICAL_ORACLE_16_FIELDS):
        errors.append(f"required do schema diverge da lista canônica: {schema_required}")
    if schema_props != list(CANONICAL_ORACLE_16_FIELDS):
        errors.append(f"properties do schema diverge da lista canônica: {schema_props}")

    x_contract = schema.get("x-arkhe-contract")
    if not isinstance(x_contract, dict):
        errors.append("metadado x-arkhe-contract ausente no schema")
    else:
        if x_contract.get("canonical_single_projection") is not True:
            errors.append("x-arkhe-contract.canonical_single_projection deve ser true")
        if x_contract.get("status_locks") != EXPECTED_JSON_STATUS_LOCKS:
            errors.append("x-arkhe-contract.status_locks divergente das travas obrigatórias")

    if SHA256_HEX_RE.findall(raw_schema):
        errors.append("hash SHA-256 fabricado detectado no schema")
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in raw_schema:
            errors.append(f"alegação prematura proibida detectada no schema: {forbidden}")

    # Validação meta-schema Draft 2020-12 quando jsonschema está instalado
    validator = _build_draft202012_validator(schema)

    # Paridade trilateral com ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md (W11-ORACLE-16-FIELDS)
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

    # Fixtures sintéticas
    raw_fixtures, fixtures = _load_strict_json(repo_root / FIXTURES_REL_PATH)
    if fixtures.get("evidence_origin") != EXPECTED_EVIDENCE_ORIGIN:
        errors.append("fixtures deve declarar evidence_origin sintético")
    if fixtures.get("status_locks") != EXPECTED_JSON_STATUS_LOCKS:
        errors.append("fixtures.status_locks divergente das travas obrigatórias")
    if SHA256_HEX_RE.findall(raw_fixtures):
        errors.append("hash SHA-256 fabricado detectado nas fixtures")
    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in raw_fixtures:
            errors.append(f"alegação prematura proibida detectada nas fixtures: {forbidden}")

    positive_fixtures = fixtures.get("positive_fixtures")
    negative_fixtures = fixtures.get("negative_fixtures")
    if not isinstance(positive_fixtures, list) or len(positive_fixtures) < 8:
        errors.append("positive_fixtures deve conter ao menos 8 casos sintéticos")
    else:
        for item in positive_fixtures:
            fid = item.get("fixture_id", "<sem-id>")
            payload = item.get("payload")
            pure_errs = validate_oracle_record_pure_python(payload)
            if pure_errs:
                errors.append(f"fixture positiva {fid} falhou no validador puro: {pure_errs}")
            if validator is not None:
                js_errs = [e.message for e in validator.iter_errors(payload)]
                if js_errs:
                    errors.append(
                        f"fixture positiva {fid} falhou no Draft202012Validator: {js_errs}"
                    )

    if not isinstance(negative_fixtures, list) or len(negative_fixtures) < 12:
        errors.append("negative_fixtures deve conter ao menos 12 casos negativos sintéticos")
    else:
        for item in negative_fixtures:
            fid = item.get("fixture_id", "<sem-id>")
            payload = item.get("payload")
            pure_errs = validate_oracle_record_pure_python(payload)
            if not pure_errs:
                errors.append(
                    f"fixture negativa {fid} foi aceita indevidamente pelo validador puro"
                )
            if validator is not None:
                js_errs = list(validator.iter_errors(payload))
                if not js_errs:
                    errors.append(
                        f"fixture negativa {fid} foi aceita indevidamente pelo Draft202012Validator"
                    )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de {EXPECTED_CONTRACT_ID}:\n - {joined}")


def _clone_all_artifacts_to_tmp(tmp_path: Path) -> None:
    """Copia os 4 artefatos vinculados para tmp_path para testes negativos isolados."""
    for rel_path in (CONTRACT_REL_PATH, SCHEMA_REL_PATH, FIXTURES_REL_PATH, BLOCKER_REL_PATH):
        dst = tmp_path / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel_path).read_text(encoding="utf-8"), encoding="utf-8")


def test_windows11_host_guest_contract_fail_closed() -> None:
    """Teste consumidor principal: valida contrato, schema, paridade trilateral e fixtures."""
    validate_windows11_host_guest_contract(REPO_ROOT)


def test_windows11_host_guest_contract_and_canonical_16_fields_fail_closed() -> None:
    """Alias canônico do teste consumidor principal para compatibilidade com PR #603."""
    validate_windows11_host_guest_contract(REPO_ROOT)


def test_draft202012_validator_strict_execution_when_installed() -> None:
    """Executa Draft202012Validator real contra o schema e todas as fixtures sintéticas."""
    _, schema = _load_strict_json(REPO_ROOT / SCHEMA_REL_PATH)
    validator = _build_draft202012_validator(schema)
    if validator is None:
        pytest.skip("jsonschema não instalado neste ambiente (validado no job com jsonschema)")

    _, fixtures = _load_strict_json(REPO_ROOT / FIXTURES_REL_PATH)
    for item in fixtures["positive_fixtures"]:
        errs = list(validator.iter_errors(item["payload"]))
        assert not errs, (
            f"{item['fixture_id']} falhou no Draft202012Validator: {[e.message for e in errs]}"
        )
    for item in fixtures["negative_fixtures"]:
        errs = list(validator.iter_errors(item["payload"]))
        assert errs, f"{item['fixture_id']} deveria falhar no Draft202012Validator"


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


def test_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Remoção do schema Draft 2020-12 deve falhar imediatamente."""
    _clone_all_artifacts_to_tmp(tmp_path)
    (tmp_path / SCHEMA_REL_PATH).unlink()
    with pytest.raises(ValueError, match="arquivo JSON ausente"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_fixtures_missing(tmp_path: Path) -> None:
    """Remoção das fixtures sintéticas deve falhar imediatamente."""
    _clone_all_artifacts_to_tmp(tmp_path)
    (tmp_path / FIXTURES_REL_PATH).unlink()
    with pytest.raises(ValueError, match="arquivo JSON ausente"):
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


def test_fails_closed_when_schema_drops_canonical_field(tmp_path: Path) -> None:
    """Remover campo canônico do schema Draft 2020-12 deve falhar fechado."""
    _clone_all_artifacts_to_tmp(tmp_path)
    schema_copy = tmp_path / SCHEMA_REL_PATH
    data = json.loads(schema_copy.read_text(encoding="utf-8"))
    data["required"].pop()
    schema_copy.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="required do schema diverge"):
        validate_windows11_host_guest_contract(tmp_path)


def test_fails_closed_when_negative_fixture_becomes_valid(tmp_path: Path) -> None:
    """Substituir uma fixture negativa por payload válido deve falhar fechado."""
    _clone_all_artifacts_to_tmp(tmp_path)
    fixtures_copy = tmp_path / FIXTURES_REL_PATH
    data = json.loads(fixtures_copy.read_text(encoding="utf-8"))
    data["negative_fixtures"][0]["payload"] = copy.deepcopy(data["positive_fixtures"][0]["payload"])
    fixtures_copy.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="aceita indevidamente"):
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
