"""Suíte consumidora fail-closed para ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1
e reconciliação de transição de estágio para ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1.

Valida o contrato normativo `docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md`
(loop `dHi93Ie89Sc`) e falha imediatamente se o documento ou qualquer seção, objeto, check,
invariante, limite, teste documental, ADR pendente, bloqueio, ponto pré-schema, reconciliação
`BIC-*`/`KBI-*` ou proibição absoluta for removido ou adulterado — ou se qualquer artefato
proibido (outros JSON Schemas, CDDL, Protobuf, outras fixtures ou `.config` de produção) existir
no repositório.

Transição de estágio aprovada (`ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1`):
permite exclusivamente os 2 artefatos normativos autorizados desta fase
(`docs/contracts/arkhe-os-kernel-boot-attestation.schema.json` e
`docs/contracts/fixtures/arkhe-os-kernel-boot-attestation-fixtures-v0.1.json`), mantendo todos os
demais bloqueios ativos em modo fail-closed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md")

REQUIRED_CORE_OBJECTS: tuple[str, ...] = (
    "AttestationRequest",
    "AttestationResponse",
    "AttestationQuote",
    "MeasurementEventLog",
    "ReferenceValueSet",
    "BootIntegrityVerdict",
    "EvidenceLimitations",
)

REQUIRED_AUX_STRUCTURES: tuple[str, ...] = (
    "ObjectReference",
    "Extension",
    "CRITICAL",
    "NON_CRITICAL",
)

REQUIRED_VERDICT_CHECKS: tuple[str, ...] = (
    "BOOT-REQ-001",
    "BOOT-REQ-002",
    "BOOT-REQ-003",
    "BOOT-RESP-001",
    "BOOT-RESP-002",
    "BOOT-RESP-003",
    "BOOT-QUOTE-001",
    "BOOT-QUOTE-002",
    "BOOT-QUOTE-003",
    "BOOT-LOG-001",
    "BOOT-LOG-002",
    "BOOT-LOG-003",
    "BOOT-REF-001",
    "BOOT-REF-002",
    "BOOT-SEM-001",
    "BOOT-SEM-002",
    "BOOT-LIMIT-001",
)

REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"BAS-I{i:02d}" for i in range(1, 11))
REQUIRED_DOC_TESTS: tuple[str, ...] = tuple(f"BAS-TC-{i:03d}" for i in range(1, 26))
REQUIRED_PENDING_ADRS: tuple[str, ...] = tuple(f"BAS-ADR-{i:03d}" for i in range(1, 13))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"BAS-B{i:02d}" for i in range(1, 11))

REQUIRED_PROHIBITIONS: tuple[str, ...] = (
    "JSON_SCHEMA_NOT_GENERATED",
    "CDDL_NOT_GENERATED",
    "PROTOBUF_NOT_GENERATED",
    "FIXTURES_NOT_GENERATED",
    "NOT_SELECTED",
    "PRODUCTION_CONFIG_NOT_AUTHORIZED",
    "OPERATIONAL_BUILD_NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
)

REQUIRED_STATE_AND_SEPARATION_TOKENS: tuple[str, ...] = (
    "ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1",
    "v0.1.0 · Normative Draft",
    "dHi93Ie89Sc",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "BOOT_ATTESTATION_EVIDENCE_MODEL_SPECIFIED_DRAFT",
    "DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION",
    "ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1",
)

REQUIRED_LIMIT_PATTERNS: tuple[tuple[str, str], ...] = (
    ("limite 16 MiB", r"16 MiB"),
    ("profundidade 32", r"(?i)profundidade[^\n]*32"),
    ("65.536 eventos", r"65\.536"),
    ("65536 eventos", r"65536"),
    ("256 referências", r"(?i)referências[^\n]*256|256[^\n]*referências"),
    ("256 limitações", r"(?i)limitações[^\n]*256|256[^\n]*limitações"),
    ("32 extensões", r"(?i)extensões[^\n]*32|32[^\n]*extensões"),
    ("challenge_nonce >= 32 bytes", r"challenge_nonce[^\n]*>=\s*32[^\n]*bytes"),
)

REQUIRED_PRE_SCHEMA_PATTERNS: tuple[tuple[str, str], ...] = (
    ("ponto pré-schema qualifying_data/canonicalização", r"(?i)qualifying_data[^\n]*canonicaliza"),
    (
        "ponto pré-schema eventos desconhecidos no Event Log",
        r"(?i)eventos desconhecidos[^\n]*Event Log",
    ),
    (
        "ponto pré-schema regras formais de bloqueio por EvidenceLimitations",
        r"(?i)regras formais de bloqueio[^\n]*EvidenceLimitations",
    ),
)

REQUIRED_RECONCILIATION_TOKENS: tuple[str, ...] = (
    "ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1",
    "BIC-*",
    "KBI-*",
    "KBI-I01..KBI-I10",
    "A–F",
    "KBI-TC-001..020",
    "KBI-ADR-001..015",
    "KBI-B01..B15",
    "AOS-BOOT-001",
    "AOS-HW-001",
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-JSON-C14N-1",
)

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "FREEZE_AUTHORIZED",
    "IMPLEMENTATION_AUTHORIZED",
    "OPERATIONAL_BUILD_AUTHORIZED",
    "PRODUCTION_CONFIG_AUTHORIZED",
    "Kernel Arkhe",
    "Arkhe Kernel",
)

AUTHORIZED_JSON_SCHEMA_STAGE_ARTIFACTS: frozenset[str] = frozenset(
    {
        "docs/contracts/arkhe-os-kernel-boot-attestation.schema.json",
        "docs/contracts/fixtures/arkhe-os-kernel-boot-attestation-fixtures-v0.1.json",
    }
)

FORBIDDEN_ARTIFACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)boot[-_]?attestation.*\.schema\.json$"),
    re.compile(r"(?i)boot[-_]?attestation.*\.cddl$"),
    re.compile(r"(?i)boot[-_]?attestation.*\.proto$"),
    re.compile(r"(?i)(?:fixtures|vectors)/.*boot[-_]?attestation"),
    re.compile(r"(?i)(?:^|/)boot[-_]?attestation.*\.config$"),
    re.compile(r"(?i)^docs/contracts/\.config$"),
    re.compile(r"^\.config$"),
)


def _find_forbidden_artifacts(repo_root: Path) -> list[str]:
    """Localiza artefatos proibidos pela fase normativa atual (fail-closed)."""
    found: list[str] = []
    scan_roots = (
        repo_root / "docs" / "contracts",
        repo_root / "protocol",
    )
    root_dot_config = repo_root / ".config"
    if root_dot_config.exists():
        found.append(".config")

    for scan_root in scan_roots:
        if not scan_root.exists():
            continue
        for path in scan_root.rglob("*"):
            if not path.is_file():
                continue
            rel_posix = path.relative_to(repo_root).as_posix()
            if rel_posix in AUTHORIZED_JSON_SCHEMA_STAGE_ARTIFACTS:
                continue
            if any(pattern.search(rel_posix) for pattern in FORBIDDEN_ARTIFACT_PATTERNS):
                found.append(rel_posix)
    return sorted(set(found))


def validate_boot_attestation_evidence_schema_contract(repo_root: Path) -> None:
    """Valida o contrato ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1 em modo fail-closed.

    Lança ValueError detalhado se o arquivo não existir, se qualquer cláusula obrigatória
    for omitida/adulterada ou se qualquer artefato proibido existir no repositório.
    """
    contract_path = repo_root / CONTRACT_REL_PATH
    if not contract_path.is_file():
        raise ValueError(f"FAIL_CLOSED: contrato normativo ausente: {CONTRACT_REL_PATH.as_posix()}")

    content = contract_path.read_text(encoding="utf-8")
    errors: list[str] = []

    for token in REQUIRED_STATE_AND_SEPARATION_TOKENS:
        if token not in content:
            errors.append(f"marcador normativo obrigatório ausente: {token}")

    for token in REQUIRED_PROHIBITIONS:
        if token not in content:
            errors.append(f"proibição absoluta obrigatória ausente: {token}")

    for obj_name in REQUIRED_CORE_OBJECTS:
        if obj_name not in content:
            errors.append(f"objeto principal obrigatório ausente: {obj_name}")

    for aux_name in REQUIRED_AUX_STRUCTURES:
        if aux_name not in content:
            errors.append(f"estrutura auxiliar obrigatória ausente: {aux_name}")

    if not re.search(
        r"(?i)CRITICAL[^\n]*desconhecid[^\n]*(?:rejei|fail-closed)",
        content,
    ):
        errors.append("regra fail-closed para extensões CRITICAL desconhecidas ausente")

    if len(REQUIRED_VERDICT_CHECKS) != 17:
        errors.append(
            f"catálogo interno inválido: esperados 17 checks, encontrados {len(REQUIRED_VERDICT_CHECKS)}"
        )
    for check_id in REQUIRED_VERDICT_CHECKS:
        if check_id not in content:
            errors.append(f"check obrigatório de BootIntegrityVerdict ausente: {check_id}")

    for inv_id in REQUIRED_INVARIANTS:
        if f"| `{inv_id}` |" not in content:
            errors.append(f"invariante obrigatório ausente na tabela: {inv_id}")

    for label, pattern in REQUIRED_LIMIT_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"limite inicial obrigatório ausente: {label}")

    for tc_id in REQUIRED_DOC_TESTS:
        if not re.search(rf"\|\s*`{re.escape(tc_id)}`\s*\|[^\n]*\|\s*`NOT_RUN`\s*\|", content):
            errors.append(f"teste documental {tc_id} ausente ou sem status explícito NOT_RUN")

    for adr_id in REQUIRED_PENDING_ADRS:
        if not re.search(rf"\|\s*`{re.escape(adr_id)}`\s*\|[^\n]*\|\s*`PENDING`\s*\|", content):
            errors.append(f"ADR pendente {adr_id} ausente ou sem status explícito PENDING")

    for blocker_id in REQUIRED_BLOCKERS:
        if not re.search(
            rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|",
            content,
        ):
            errors.append(f"bloqueio obrigatório {blocker_id} ausente ou sem status BLOCKED")

    for label, pattern in REQUIRED_PRE_SCHEMA_PATTERNS:
        if not re.search(pattern, content):
            errors.append(f"ponto de revisão pré-schema obrigatório ausente: {label}")

    for token in REQUIRED_RECONCILIATION_TOKENS:
        if token not in content:
            errors.append(f"referência de reconciliação obrigatória ausente: {token}")

    for forbidden in FORBIDDEN_CLAIM_TOKENS:
        if forbidden in content:
            errors.append(f"alegação ou termo proibido detectado no contrato: {forbidden}")

    forbidden_artifacts = _find_forbidden_artifacts(repo_root)
    if forbidden_artifacts:
        errors.append(f"artefatos proibidos detectados no repositório: {forbidden_artifacts}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1:\n - {joined}"
        )


def _clone_contract_to_tmp(tmp_path: Path) -> Path:
    """Cria cópia isolada do contrato em tmp_path para testes negativos de adulteração."""
    target = tmp_path / CONTRACT_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    return target


def test_boot_attestation_evidence_schema_contract_fail_closed() -> None:
    """Teste consumidor principal: falha imediatamente se o contrato real for removido ou adulterado."""
    validate_boot_attestation_evidence_schema_contract(REPO_ROOT)


def test_boot_attestation_fails_closed_when_document_removed(tmp_path: Path) -> None:
    """Remoção do contrato normativo deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="contrato normativo ausente"):
        validate_boot_attestation_evidence_schema_contract(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "BOOT_ATTESTATION_EVIDENCE_MODEL_SPECIFIED_DRAFT",
        "DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION",
        "JSON_SCHEMA_NOT_GENERATED",
        "CDDL_NOT_GENERATED",
        "PROTOBUF_NOT_GENERATED",
        "FIXTURES_NOT_GENERATED",
        "NOT_SELECTED",
        "PRODUCTION_CONFIG_NOT_AUTHORIZED",
        "OPERATIONAL_BUILD_NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
        "AttestationRequest",
        "BootIntegrityVerdict",
        "EvidenceLimitations",
        "ObjectReference",
        "BOOT-REQ-001",
        "BOOT-LIMIT-001",
        "BAS-I01",
        "BAS-I10",
        "BAS-TC-001",
        "BAS-TC-025",
        "BAS-ADR-001",
        "BAS-ADR-012",
        "BAS-B01",
        "BAS-B10",
        "16 MiB",
        "65.536",
        "KBI-I01..KBI-I10",
        "KBI-B01..B15",
    ],
)
def test_boot_attestation_fails_closed_when_critical_clause_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Adulteração ou remoção de qualquer seção/proibição crítica deve falhar imediatamente."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = original.replace(critical_token, "REMOVED_BY_TAMPER_TEST")
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_boot_attestation_evidence_schema_contract(tmp_path)


def test_boot_attestation_fails_closed_when_doc_test_claims_pass(tmp_path: Path) -> None:
    """Fingir execução operacional (trocar NOT_RUN por PASS em BAS-TC-*) deve falhar fechado."""
    contract_copy = _clone_contract_to_tmp(tmp_path)
    original = contract_copy.read_text(encoding="utf-8")
    tampered = re.sub(
        r"(\|\s*`BAS-TC-001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)",
        r"\1`PASS`\2",
        original,
        count=1,
    )
    contract_copy.write_text(tampered, encoding="utf-8")

    with pytest.raises(ValueError, match="BAS-TC-001"):
        validate_boot_attestation_evidence_schema_contract(tmp_path)


@pytest.mark.parametrize(
    "forbidden_rel_path",
    [
        "docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1.schema.json",
        "docs/contracts/boot-attestation-v0.1.cddl",
        "protocol/boot_attestation.proto",
        "docs/contracts/fixtures/boot-attestation-sample.json",
        ".config",
    ],
)
def test_boot_attestation_fails_closed_when_forbidden_artifact_exists(
    tmp_path: Path,
    forbidden_rel_path: str,
) -> None:
    """Existência de JSON Schema, CDDL, Protobuf, fixture ou .config proibido deve falhar fechado."""
    _clone_contract_to_tmp(tmp_path)
    forbidden_file = tmp_path / forbidden_rel_path
    forbidden_file.parent.mkdir(parents=True, exist_ok=True)
    forbidden_file.write_text("prohibited artifact\n", encoding="utf-8")

    with pytest.raises(ValueError, match="artefatos proibidos detectados"):
        validate_boot_attestation_evidence_schema_contract(tmp_path)


BJS_SCHEMA_REL_PATH = Path("docs/contracts/arkhe-os-kernel-boot-attestation.schema.json")
BJS_FIXTURES_REL_PATH = Path(
    "docs/contracts/fixtures/arkhe-os-kernel-boot-attestation-fixtures-v0.1.json"
)
BJS_EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
BJS_EXPECTED_SCHEMA_ID = "urn:arkhe:os:kernel:boot-attestation:json-schema:0.1.0"
BJS_FORBIDDEN_CLAIMS: tuple[str, ...] = ("RUNTIME_INTEGRITY", "SYSTEM_SECURE")
BJS_REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"BJS-I{i:02d}" for i in range(1, 11))
BJS_REQUIRED_SEMANTIC_CHECKS: tuple[str, ...] = tuple(f"BJS-SEM-{i:03d}" for i in range(1, 16))


def _check_bjs_closed_objects_and_forbidden_claims(
    node: Any,
    path: str,
    errors: list[str],
) -> None:
    """Verifica recursivamente additionalProperties: false e ausência de claims proibidos."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        const_val = node.get("const")
        if isinstance(const_val, str) and const_val in BJS_FORBIDDEN_CLAIMS:
            errors.append(f"{path}: claim proibido em const permitido: {const_val}")
        enum_vals = node.get("enum")
        if isinstance(enum_vals, list):
            for item in enum_vals:
                if isinstance(item, str) and item in BJS_FORBIDDEN_CLAIMS:
                    errors.append(f"{path}: claim proibido em enum permitido: {item}")
        for key, value in node.items():
            if key in ("if", "then", "else"):
                continue
            _check_bjs_closed_objects_and_forbidden_claims(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_bjs_closed_objects_and_forbidden_claims(item, f"{path}[{idx}]", errors)


def validate_boot_attestation_json_schema_stage_artifacts(repo_root: Path) -> None:
    """Valida em modo fail-closed os 2 artefatos autorizados de ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1."""
    schema_path = repo_root / BJS_SCHEMA_REL_PATH
    fixtures_path = repo_root / BJS_FIXTURES_REL_PATH
    errors: list[str] = []

    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: JSON Schema ausente: {BJS_SCHEMA_REL_PATH.as_posix()}")
    if not fixtures_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: pacote de fixtures ausente: {BJS_FIXTURES_REL_PATH.as_posix()}"
        )

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))

    if schema.get("$schema") != BJS_EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != BJS_EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    defs = schema.get("$defs")
    one_of = schema.get("oneOf")
    if not isinstance(defs, dict) or len(defs) != 7:
        errors.append("exatamente 7 definições principais em $defs são obrigatórias")
    if not isinstance(one_of, list) or len(one_of) != 7:
        errors.append("oneOf na raiz deve referenciar exatamente 7 definições principais")
    elif isinstance(defs, dict):
        expected_refs = {f"#/$defs/{name}" for name in defs}
        actual_refs = {entry.get("$ref") for entry in one_of if isinstance(entry, dict)}
        if actual_refs != expected_refs:
            errors.append("oneOf na raiz deve acoplar 1-para-1 com todas as 7 definições em $defs")

    if isinstance(defs, dict):
        _check_bjs_closed_objects_and_forbidden_claims(defs, "$defs", errors)

    contract = schema.get("x-arkhe-contract", {})
    prohibitions = contract.get("prohibitions", {})
    if prohibitions.get("CDDL_PROTOBUF") != "NOT_GENERATED":
        errors.append("proibição CDDL_PROTOBUF=NOT_GENERATED ausente no schema")
    for flag in (
        "CRYPTOGRAPHIC_VALIDATION_NOT_INCLUDED",
        "SEMANTIC_VALIDATION_NOT_IMPLEMENTED",
        "HARDWARE_NOT_SELECTED",
        "PCR_SELECTION_NOT_AUTHORIZED",
        "PRODUCTION_CONFIG_NOT_AUTHORIZED",
        "OPERATIONAL_BUILD_NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
    ):
        if prohibitions.get(flag) is not True:
            errors.append(f"proibição fail-closed ausente ou falsa no schema: {flag}")

    invariants = contract.get("invariants", {})
    for inv_id in BJS_REQUIRED_INVARIANTS:
        if inv_id not in invariants:
            errors.append(f"invariante obrigatório ausente no schema: {inv_id}")

    pos_fixtures = fixtures.get("positive_fixtures", [])
    neg_fixtures = fixtures.get("negative_fixtures", [])
    if not isinstance(pos_fixtures, list) or len(pos_fixtures) != 7:
        errors.append("exatamente 7 fixtures positivas (POS-001..POS-007) são obrigatórias")
    if not isinstance(neg_fixtures, list) or len(neg_fixtures) != 10:
        errors.append("exatamente 10 fixtures negativas (NEG-001..NEG-010) são obrigatórias")

    sem_checks = {
        entry.get("id")
        for entry in fixtures.get("external_semantic_checks", [])
        if isinstance(entry, dict)
    }
    for sem_id in BJS_REQUIRED_SEMANTIC_CHECKS:
        if sem_id not in sem_checks:
            errors.append(f"verificação semântica externa ausente no mapeamento: {sem_id}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1:\n - {joined}"
        )


def test_boot_attestation_json_schema_stage_artifacts_fail_closed() -> None:
    """Teste consumidor fail-closed dos 2 artefatos autorizados do estágio JSON Schema v0.1."""
    validate_boot_attestation_json_schema_stage_artifacts(REPO_ROOT)


def test_boot_attestation_allows_only_exact_two_authorized_stage_artifacts(
    tmp_path: Path,
) -> None:
    """Reconciliação de estágio permite exatamente os 2 artefatos autorizados e bloqueia extras."""
    _clone_contract_to_tmp(tmp_path)
    for rel_str in AUTHORIZED_JSON_SCHEMA_STAGE_ARTIFACTS:
        src = REPO_ROOT / rel_str
        dst = tmp_path / rel_str
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

    validate_boot_attestation_evidence_schema_contract(tmp_path)
    validate_boot_attestation_json_schema_stage_artifacts(tmp_path)

    unauthorized = tmp_path / "docs/contracts/boot-attestation-extra.schema.json"
    unauthorized.write_text("{}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="artefatos proibidos detectados"):
        validate_boot_attestation_evidence_schema_contract(tmp_path)


def test_boot_attestation_json_schema_fails_closed_when_artifact_missing(
    tmp_path: Path,
) -> None:
    """Remoção de qualquer um dos 2 artefatos do JSON Schema v0.1 deve falhar imediatamente."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: JSON Schema ausente"):
        validate_boot_attestation_json_schema_stage_artifacts(tmp_path)
