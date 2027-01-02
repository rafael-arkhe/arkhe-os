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

import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts._strict_json_f01 import (  # noqa: E402
    CODE_JSON_DUPLICATE_KEY,
    CODE_JSON_NFC_KEY_COLLISION,
    CODE_JSON_NON_FINITE,
    CODE_JSON_UTF8_SURROGATE,
    StrictJsonF01Error,
    loads_strict_json_f01,
)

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


def _check_bjs_pattern_newline_guards(
    node: Any,
    path: str,
    errors: list[str],
) -> int:
    """Verifica que todos os subschemas com pattern em $defs proíbem [\\r\\n] via not.pattern."""
    guarded_count = 0
    if isinstance(node, dict):
        if "pattern" in node:
            guarded_count += 1
            if node.get("not") != {"pattern": "[\\r\\n]"}:
                errors.append(
                    f"{path}: campo com pattern sem guarda obrigatória not.pattern=[\\r\\n]"
                )
        for key, value in node.items():
            if key in ("not", "if", "then", "else"):
                continue
            guarded_count += _check_bjs_pattern_newline_guards(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            guarded_count += _check_bjs_pattern_newline_guards(item, f"{path}[{idx}]", errors)
    return guarded_count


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

    schema = loads_strict_json_f01(schema_path.read_text(encoding="utf-8"))
    fixtures = loads_strict_json_f01(fixtures_path.read_text(encoding="utf-8"))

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
        guarded_patterns = _check_bjs_pattern_newline_guards(defs, "$defs", errors)
        if guarded_patterns != 32:
            errors.append(
                f"esperados exatamente 32 campos com pattern protegidos contra [\\r\\n], "
                f"encontrados {guarded_patterns}"
            )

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


AUDIT_REPORT_REL_PATH = Path(
    "docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1.md"
)
AUDIT_REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"BOOT-AUD-I{i:02d}" for i in range(1, 8))
AUDIT_REQUIRED_DEF_MATRIX: tuple[str, ...] = tuple(f"DEF-A{i:02d}" for i in range(1, 11))
AUDIT_REQUIRED_STR_MATRIX: tuple[str, ...] = tuple(f"STR-A{i:02d}" for i in range(1, 16))
AUDIT_REQUIRED_FIX_MATRIX: tuple[str, ...] = tuple(f"FIX-A{i:02d}" for i in range(1, 11))
AUDIT_REQUIRED_FINDINGS: tuple[str, ...] = tuple(f"AUD-F{i:02d}" for i in range(1, 10))
AUDIT_ORACLE_5_CLASSES: tuple[str, ...] = (
    "POSITIVE_STRUCTURAL",
    "NEGATIVE_SYNTAX",
    "NEGATIVE_SCHEMA",
    "NEGATIVE_SEMANTIC",
    "OUT_OF_SCOPE_CRYPTOGRAPHIC",
)
AUDIT_REQUIRED_REPORT_TOKENS: tuple[str, ...] = (
    "ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1",
    "dHi93Ie89Sc",
    "JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED",
    "FREEZE = NOT_AUTHORIZED",
    "RUNTIME_INTEGRITY",
    "SYSTEM_SECURE",
    "kernel-bjs-fixtures-verified-pct",
    "17/17",
    "format: date-time",
    "FormatChecker",
    "RFC 3339",
    "STRICT_RFC3339_FORMAT_CHECKER_REQUIRED",
    "0.1.10",
    "01.0.0",
)


def validate_boot_attestation_json_schema_audit_v0_1(repo_root: Path) -> None:
    """Valida em modo fail-closed a auditoria ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1."""
    report_path = repo_root / AUDIT_REPORT_REL_PATH
    schema_path = repo_root / BJS_SCHEMA_REL_PATH
    fixtures_path = repo_root / BJS_FIXTURES_REL_PATH
    errors: list[str] = []

    if not report_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: relatório de auditoria ausente: {AUDIT_REPORT_REL_PATH.as_posix()}"
        )
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: JSON Schema ausente: {BJS_SCHEMA_REL_PATH.as_posix()}")
    if not fixtures_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: pacote de fixtures ausente: {BJS_FIXTURES_REL_PATH.as_posix()}"
        )

    report = report_path.read_text(encoding="utf-8")
    schema = loads_strict_json_f01(schema_path.read_text(encoding="utf-8"))
    fixtures = loads_strict_json_f01(fixtures_path.read_text(encoding="utf-8"))

    for token in (
        *AUDIT_REQUIRED_REPORT_TOKENS,
        *AUDIT_REQUIRED_INVARIANTS,
        *AUDIT_REQUIRED_DEF_MATRIX,
        *AUDIT_REQUIRED_STR_MATRIX,
        *AUDIT_REQUIRED_FIX_MATRIX,
        *AUDIT_REQUIRED_FINDINGS,
        *AUDIT_ORACLE_5_CLASSES,
    ):
        if token not in report:
            errors.append(f"marcador obrigatório ausente no relatório de auditoria: {token}")

    contract = schema.get("x-arkhe-contract", {})
    format_policy = contract.get("format_policy", {})
    if format_policy.get("date_time_policy") != "STRICT_RFC3339_FORMAT_CHECKER_REQUIRED":
        errors.append("x-arkhe-contract.format_policy.date_time_policy inválido ou ausente")
    if format_policy.get("draft_2020_12_annotation_trap_mitigated") is not True:
        errors.append("draft_2020_12_annotation_trap_mitigated deve ser true no schema")

    if (
        contract.get("validation_boundary", {}).get(
            "json_schema_accepted_ne_cryptographically_verified"
        )
        != "JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED"
    ):
        errors.append(
            "marcador literal JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED ausente no schema"
        )
    if contract.get("prohibitions", {}).get("FREEZE") != "NOT_AUTHORIZED":
        errors.append("proibição literal FREEZE = NOT_AUTHORIZED ausente no schema")

    policy_version_schema = (
        schema.get("$defs", {})
        .get("AttestationPolicyReference", {})
        .get("properties", {})
        .get("policy_version", {})
    )
    semver_pattern = policy_version_schema.get("pattern")
    if not isinstance(semver_pattern, str):
        errors.append("policy_version.pattern ausente no schema")
    else:
        compiled = re.compile(semver_pattern)
        for valid_ver in ("0.1.0", "0.1.0-draft", "0.1.10", "1.2.3-rc.1+build.7"):
            if not compiled.fullmatch(valid_ver):
                errors.append(f"policy_version.pattern rejeitou SemVer válida: {valid_ver}")
        for invalid_ver in ("01.0.0", "0.01.0", "0.1.01", "v0.1.0", "0.1", "not-semver"):
            if compiled.fullmatch(invalid_ver):
                errors.append(f"policy_version.pattern aceitou versão inválida: {invalid_ver}")

    digest_pattern = (
        schema.get("$defs", {})
        .get("BootMeasurementClaim", {})
        .get("properties", {})
        .get("digest_hex_placeholder", {})
        .get("pattern")
    )
    if not isinstance(digest_pattern, str):
        errors.append("digest_hex_placeholder.pattern ausente no schema")
    else:
        hex_re = re.compile(digest_pattern)
        if not hex_re.fullmatch("0123456789abcdef0123456789abcdef"):
            errors.append("digest_hex_placeholder.pattern rejeitou hex par válido")
        if hex_re.fullmatch("0123456789abcdef0"):
            errors.append("digest_hex_placeholder.pattern aceitou hex de comprimento ímpar")

    for def_name, prop_name in (
        ("AttestationPolicyReference", "required_stages"),
        ("AttestationPolicyReference", "allowed_verdict_states"),
        ("AttestationVerificationRequest", "requested_checks"),
        ("AttestationVerificationDecision", "reason_codes"),
    ):
        prop_schema = (
            schema.get("$defs", {}).get(def_name, {}).get("properties", {}).get(prop_name, {})
        )
        if prop_schema.get("uniqueItems") is not True:
            errors.append(f"{def_name}.{prop_name} deve declarar uniqueItems: true")

    oracle_5 = {
        entry.get("class")
        for entry in fixtures.get("classification_oracle", {}).get("audit_oracle_5_classes", [])
        if isinstance(entry, dict)
    }
    if oracle_5 != set(AUDIT_ORACLE_5_CLASSES):
        errors.append(f"audit_oracle_5_classes incompleto nas fixtures: {sorted(oracle_5)}")

    reg_fixtures = fixtures.get("audit_regression_fixtures", [])
    if not isinstance(reg_fixtures, list) or len(reg_fixtures) < 8:
        errors.append("audit_regression_fixtures deve conter ao menos 8 casos de regressão")
    else:
        reg_ids = {entry.get("fixture_id") for entry in reg_fixtures if isinstance(entry, dict)}
        for required_reg in (
            "REG-SEMVER-001",
            "REG-SEMVER-002",
            "REG-SEMVER-003",
            "REG-UNIQUE-001",
            "REG-HEX-001",
            "REG-ORACLE-SYNTAX-001",
            "REG-ORACLE-SEMANTIC-001",
            "REG-ORACLE-CRYPTO-001",
            "REG-NEWLINE-001",
        ):
            if required_reg not in reg_ids:
                errors.append(f"fixture de regressão obrigatória ausente: {required_reg}")

    # Quando jsonschema Draft 2020-12 estiver disponível no ambiente, executa a engine real.
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError:
        Draft202012Validator = None
        FormatChecker = None

    if Draft202012Validator is not None and FormatChecker is not None:
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        for fx in fixtures.get("positive_fixtures", []):
            errs = list(validator.iter_errors(fx["payload"]))
            if errs:
                errors.append(f"Draft 2020-12 rejeitou fixture positiva {fx['fixture_id']}")
        for fx in fixtures.get("negative_fixtures", []):
            errs = list(validator.iter_errors(fx["payload"]))
            if not errs:
                errors.append(f"Draft 2020-12 aceitou fixture negativa {fx['fixture_id']}")
        for fx in reg_fixtures:
            if fx.get("audit_oracle_class") == "NEGATIVE_SYNTAX":
                try:
                    loads_strict_json_f01(fx["raw_json"])
                    errors.append(f"{fx['fixture_id']}: raw_json deveria falhar no parser JSON")
                except StrictJsonF01Error:
                    pass
                continue
            errs = list(validator.iter_errors(fx["payload"]))
            if fx.get("expected_valid") and errs:
                errors.append(f"Draft 2020-12 rejeitou regressão válida {fx['fixture_id']}")
            if not fx.get("expected_valid") and not errs:
                errors.append(f"Draft 2020-12 aceitou regressão inválida {fx['fixture_id']}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1:\n - {joined}"
        )


def test_boot_attestation_json_schema_audit_v0_1_fail_closed() -> None:
    """Teste consumidor principal da auditoria JSON Schema v0.1 (falha fechado se adulterado)."""
    validate_boot_attestation_json_schema_audit_v0_1(REPO_ROOT)


def test_boot_attestation_json_schema_audit_fails_closed_when_report_removed(
    tmp_path: Path,
) -> None:
    """Remoção do relatório de auditoria deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="relatório de auditoria ausente"):
        validate_boot_attestation_json_schema_audit_v0_1(tmp_path)


def _clone_audit_bundle_to_tmp(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Cria cópia isolada do relatório de auditoria, schema e fixtures em tmp_path."""
    paths: list[Path] = []
    for rel in (AUDIT_REPORT_REL_PATH, BJS_SCHEMA_REL_PATH, BJS_FIXTURES_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
        paths.append(dst)
    return paths[0], paths[1], paths[2]


@pytest.mark.parametrize(
    "critical_token",
    [
        "BOOT-AUD-I01",
        "BOOT-AUD-I07",
        "DEF-A01",
        "DEF-A10",
        "STR-A01",
        "STR-A15",
        "FIX-A01",
        "FIX-A10",
        "AUD-F01",
        "JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED",
        "FREEZE = NOT_AUTHORIZED",
        "POSITIVE_STRUCTURAL",
        "OUT_OF_SCOPE_CRYPTOGRAPHIC",
    ],
)
def test_boot_attestation_json_schema_audit_fails_closed_when_clause_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Adulteração de qualquer invariante, matriz ou proibição no relatório falha fechado."""
    report_copy, _, _ = _clone_audit_bundle_to_tmp(tmp_path)
    original = report_copy.read_text(encoding="utf-8")
    report_copy.write_text(
        original.replace(critical_token, "REMOVED_BY_AUDIT_TAMPER_TEST"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_boot_attestation_json_schema_audit_v0_1(tmp_path)


def test_boot_attestation_json_schema_audit_semver_regression_fail_closed(
    tmp_path: Path,
) -> None:
    """Enfraquecer policy_version.pattern (aceitando 01.0.0) deve falhar fechado imediatamente."""
    _, schema_copy, _ = _clone_audit_bundle_to_tmp(tmp_path)
    schema = loads_strict_json_f01(schema_copy.read_text(encoding="utf-8"))
    schema["$defs"]["AttestationPolicyReference"]["properties"]["policy_version"]["pattern"] = (
        r"^[A-Za-z0-9._-]+$"
    )
    schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="aceitou versão inválida: 01.0.0"):
        validate_boot_attestation_json_schema_audit_v0_1(tmp_path)


BJS_POS_PATTERN_FIELD_PATHS: tuple[tuple[str, tuple[str | int, ...]], ...] = (
    ("POS-001", ("attestation_id",)),
    ("POS-001", ("boot_session_id",)),
    ("POS-001", ("evidence_profile_ref",)),
    ("POS-001", ("opaque_payload_blob",)),
    ("POS-001", ("opaque_signature_blob",)),
    ("POS-002", ("measurement_id",)),
    ("POS-002", ("boot_session_id",)),
    ("POS-002", ("slot_reference_label",)),
    ("POS-002", ("digest_algorithm_ref",)),
    ("POS-002", ("digest_hex_placeholder",)),
    ("POS-003", ("quote_id",)),
    ("POS-003", ("boot_session_id",)),
    ("POS-003", ("quote_format_ref",)),
    ("POS-003", ("nonce_binding_ref",)),
    ("POS-003", ("opaque_quote_bytes_b64",)),
    ("POS-003", ("opaque_signature_bytes_b64",)),
    ("POS-004", ("chain_id",)),
    ("POS-004", ("boot_session_id",)),
    ("POS-004", ("entries", 0, "measurement_id")),
    ("POS-004", ("entries", 1, "previous_entry_ref")),
    ("POS-004", ("entries", 0, "stage_label")),
    ("POS-005", ("policy_ref_id",)),
    ("POS-005", ("policy_version",)),
    ("POS-006", ("request_id",)),
    ("POS-006", ("boot_session_id",)),
    ("POS-006", ("envelope_ref",)),
    ("POS-006", ("policy_ref",)),
    ("POS-006", ("nonce_ref",)),
    ("POS-007", ("decision_id",)),
    ("POS-007", ("request_id",)),
    ("POS-007", ("boot_session_id",)),
    ("POS-007", ("reason_codes", 0)),
)


def _append_suffix_at_path(
    payload: dict[str, Any],
    field_path: tuple[str | int, ...],
    suffix: str,
) -> None:
    """Anexa sufixo ao campo string indicado por field_path dentro de payload."""
    cursor: Any = payload
    for key in field_path[:-1]:
        cursor = cursor[key]
    leaf = field_path[-1]
    current_value = cursor[leaf]
    if not isinstance(current_value, str):
        raise AssertionError(f"esperada string em {field_path!r}, obtido {type(current_value)!r}")
    cursor[leaf] = f"{current_value}{suffix}"


@pytest.mark.parametrize("suffix", ["\n", "\r", "\r\n"])
@pytest.mark.parametrize(("fixture_id", "field_path"), BJS_POS_PATTERN_FIELD_PATHS)
def test_bjs_draft202012_rejects_newline_bypass_across_all_pos_pattern_fields(
    fixture_id: str,
    field_path: tuple[str | int, ...],
    suffix: str,
) -> None:
    """Draft202012Validator deve rejeitar \\n/\\r/\\r\\n nos 32 campos com pattern de POS-001..POS-007."""
    from jsonschema import Draft202012Validator, FormatChecker

    schema = loads_strict_json_f01((REPO_ROOT / BJS_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    fixtures = loads_strict_json_f01(
        (REPO_ROOT / BJS_FIXTURES_REL_PATH).read_text(encoding="utf-8")
    )
    validator = Draft202012Validator(schema, format_checker=FormatChecker())

    pos_by_id = {fx["fixture_id"]: fx["payload"] for fx in fixtures["positive_fixtures"]}
    if fixture_id not in pos_by_id:
        raise AssertionError(f"fixture positiva ausente: {fixture_id}")

    mutated = copy.deepcopy(pos_by_id[fixture_id])
    _append_suffix_at_path(mutated, field_path, suffix)
    errors = list(validator.iter_errors(mutated))
    if not errors:
        raise AssertionError(
            f"Draft202012Validator aceitou bypass {suffix!r} em {fixture_id}.{field_path!r}"
        )


def test_bjs_schema_stage_validator_rejects_missing_newline_guard(tmp_path: Path) -> None:
    """Remover a guarda not.pattern=[\\r\\n] de qualquer pattern deve falhar fechado imediatamente."""
    _, schema_copy, _ = _clone_audit_bundle_to_tmp(tmp_path)
    schema = loads_strict_json_f01(schema_copy.read_text(encoding="utf-8"))
    schema["$defs"]["BootAttestationEnvelope"]["properties"]["attestation_id"].pop("not")
    schema_copy.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="sem guarda obrigatória not\\.pattern"):
        validate_boot_attestation_json_schema_stage_artifacts(tmp_path)


@pytest.mark.parametrize(
    ("case_id", "raw_payload", "expected_code"),
    [
        ("duplicate_key", '{"record_type": "A", "record_type": "B"}', CODE_JSON_DUPLICATE_KEY),
        ("nfc_key_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}', CODE_JSON_NFC_KEY_COLLISION),
        ("ieee754_overflow_pos", '{"created_at_monotonic_ms": 1e309}', CODE_JSON_NON_FINITE),
        ("ieee754_overflow_neg", '{"created_at_monotonic_ms": -1e309}', CODE_JSON_NON_FINITE),
        ("non_finite_nan", '{"created_at_monotonic_ms": NaN}', CODE_JSON_NON_FINITE),
        ("utf8_surrogate", '{"attestation_id": "\\ud800"}', CODE_JSON_UTF8_SURROGATE),
    ],
)
def test_bjs_strict_json_f01_rejects_poisoned_payloads_under_dash_o(
    tmp_path: Path,
    case_id: str,
    raw_payload: str,
    expected_code: str,
) -> None:
    """Decodificação AACA/F0.1 rejeita chave duplicada, colisão NFC, 1e309 e \\ud800 sob python3 -O."""
    with pytest.raises(StrictJsonF01Error) as direct_exc:
        loads_strict_json_f01(raw_payload)
    if direct_exc.value.code != expected_code:
        raise AssertionError(
            f"{case_id}: esperado {expected_code!r}, obtido {direct_exc.value.code!r}"
        )

    _, schema_copy, fixtures_copy = _clone_audit_bundle_to_tmp(tmp_path)
    schema_copy.write_text(raw_payload, encoding="utf-8")
    with pytest.raises(StrictJsonF01Error) as stage_exc:
        validate_boot_attestation_json_schema_stage_artifacts(tmp_path)
    if stage_exc.value.code != expected_code:
        raise AssertionError(
            f"{case_id} (stage): esperado {expected_code!r}, obtido {stage_exc.value.code!r}"
        )

    schema_copy.write_text(
        (REPO_ROOT / BJS_SCHEMA_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8"
    )
    fixtures_copy.write_text(raw_payload, encoding="utf-8")
    with pytest.raises(StrictJsonF01Error) as audit_exc:
        validate_boot_attestation_json_schema_audit_v0_1(tmp_path)
    if audit_exc.value.code != expected_code:
        raise AssertionError(
            f"{case_id} (audit): esperado {expected_code!r}, obtido {audit_exc.value.code!r}"
        )


KDOC06_REL_PATH = Path("docs/contracts/ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1.md")
KDOC02_REL_PATH = Path("docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md")

KBI_REQUIRED_HEADER_TOKENS: tuple[str, ...] = (
    "v0.1.0",
    "BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT",
    '"ARKHE:BOOT-ATTEST:v1" || 0x00 || challenge_nonce || context_digest',
    "NOT_SELECTED",
    "IMPLEMENTATION: NOT_AUTHORIZED",
    "PRODUCTION_CONFIG: NOT_GENERATED",
)

KBI_DOMAIN_BINDING_LITERAL = '"ARKHE:BOOT-ATTEST:v1"'
KBI_REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"KBI-I{i:02d}" for i in range(1, 11))

KBI_REQUIRED_ENTITIES: tuple[str, ...] = (
    "Attester",
    "Verifier",
    "RelyingParty",
    "ReferenceValueProvider",
    "TrustAnchorCustodian",
    "BootMeasurementCollector",
    "AttestationQuoteGenerator",
    "EvidenceLedgerAnchor",
    "PolicyDecisionConsumer",
)

KBI_REQUIRED_PHASES: tuple[str, ...] = (
    "Fase A",
    "Fase B",
    "Fase C",
    "Fase D",
    "Fase E",
    "Fase F",
)

KBI_REQUIRED_CATEGORIES: tuple[str, ...] = (
    "DECLARED",
    "OBSERVED",
    "PROTECTED",
    "VERIFIED",
)

KBI_REQUIRED_VERDICTS: tuple[str, ...] = (
    "BOOT_INTEGRITY_VERIFIED",
    "BOOT_INTEGRITY_DEGRADED",
    "BOOT_INTEGRITY_UNTRUSTED",
    "BOOT_INTEGRITY_INCOMPLETE",
    "BOOT_INTEGRITY_INDETERMINATE",
    "NOT_EVALUATED",
)

KBI_RECONCILED_POLICY_VERDICTS: tuple[str, ...] = (
    "BOOT_INTEGRITY_VERIFIED",
    "BOOT_INTEGRITY_DEGRADED",
    "BOOT_INTEGRITY_RECOVERY_LIMITED",
    "BOOT_INTEGRITY_INDETERMINATE",
    "BOOT_INTEGRITY_HOLD",
    "BOOT_INTEGRITY_REJECTED",
)

KBI_REQUIRED_THREATS: tuple[str, ...] = tuple(f"KBI-T{i:02d}" for i in range(1, 13))
KBI_REQUIRED_DOC_TESTS: tuple[str, ...] = tuple(f"KBI-TC-{i:03d}" for i in range(1, 21))
KBI_REQUIRED_ADRS: tuple[str, ...] = tuple(f"KBI-ADR-{i:03d}" for i in range(1, 16))
KBI_REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"KBI-B{i:02d}" for i in range(1, 16))

KDOC06_CROSS_CONTRACT_TOKENS: tuple[str, ...] = (
    "KDOC-06",
    "KDOC-07",
    "KDOC-02",
    "ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1",
    "ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md",
    "ARKHE-MOD-09",
    "arkhe/boot_measure/",
    "ARKHE-MOD-12",
    "arkhe/attestation_bridge/",
    "A–F",
    "NOT_SELECTED",
    "DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION",
    "test_kbi_protocol_layer_cross_contract_parity",
)

KDOC07_KBI_PARITY_TOKENS: tuple[str, ...] = (
    "ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1",
    "KBI-I01..KBI-I10",
    "A–F",
    "KBI-TC-001..020",
    "KBI-ADR-001..015",
    "KBI-B01..B15",
    "NOT_SELECTED",
)

KDOC02_KBI_PARITY_TOKENS: tuple[str, ...] = (
    "KDOC-06",
    "KDOC-07",
    "ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1",
    "ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1",
    "KBI-I01..KBI-I10",
    "BAS-I01..BAS-I10",
    "KBI-ADR-001..015",
    "KBI-B01..B15",
    "A–F",
    "ARKHE-MOD-09",
    "arkhe/boot_measure/",
    "ARKHE-MOD-12",
    "arkhe/attestation_bridge/",
)


def validate_kbi_protocol_layer_cross_contract_parity(repo_root: Path) -> None:
    """Valida a paridade fail-closed KDOC-06 ↔ KDOC-07 ↔ KDOC-02 da camada de protocolo KBI-*."""
    kdoc06_path = repo_root / KDOC06_REL_PATH
    kdoc07_path = repo_root / CONTRACT_REL_PATH
    kdoc02_path = repo_root / KDOC02_REL_PATH

    for label, path in (
        ("KDOC-06", kdoc06_path),
        ("KDOC-07", kdoc07_path),
        ("KDOC-02", kdoc02_path),
    ):
        if not path.is_file():
            raise ValueError(
                f"FAIL_CLOSED: contrato obrigatório {label} ausente: {path.relative_to(repo_root).as_posix()}"
            )

    kdoc06 = kdoc06_path.read_text(encoding="utf-8")
    kdoc07 = kdoc07_path.read_text(encoding="utf-8")
    kdoc02 = kdoc02_path.read_text(encoding="utf-8")
    errors: list[str] = []

    if KBI_DOMAIN_BINDING_LITERAL not in kdoc06:
        errors.append(
            f"KDOC-06: vínculo criptográfico literal obrigatório ausente: {KBI_DOMAIN_BINDING_LITERAL}"
        )

    for token in KBI_REQUIRED_HEADER_TOKENS:
        if token not in kdoc06:
            errors.append(f"KDOC-06 sem marcador obrigatório da camada KBI-*: {token}")

    for inv_id in KBI_REQUIRED_INVARIANTS:
        if f"| `{inv_id}` |" not in kdoc06:
            errors.append(f"KDOC-06 sem invariante obrigatório {inv_id}")

    if len(KBI_REQUIRED_ENTITIES) != 9:
        errors.append("catálogo interno inválido: esperadas 9 entidades lógicas KBI-*")
    for entity in KBI_REQUIRED_ENTITIES:
        if f"| `{entity}` |" not in kdoc06:
            errors.append(f"KDOC-06 sem entidade lógica obrigatória: {entity}")

    for phase in KBI_REQUIRED_PHASES:
        if f"| `{phase}` |" not in kdoc06:
            errors.append(f"KDOC-06 sem fase obrigatória de boot: {phase}")

    for category in KBI_REQUIRED_CATEGORIES:
        if f"| `{category}` |" not in kdoc06:
            errors.append(f"KDOC-06 sem categoria epistêmica obrigatória: {category}")

    for verdict in KBI_REQUIRED_VERDICTS:
        if f"| `{verdict}` |" not in kdoc06:
            errors.append(f"KDOC-06 sem veredito obrigatório: {verdict}")

    for idx, verdict in enumerate(KBI_RECONCILED_POLICY_VERDICTS, start=1):
        if f"| {idx:02d} | `{verdict}` |" not in kdoc06:
            errors.append(
                f"KDOC-06: veredito de política reconciliado #{idx:02d} ausente: {verdict}"
            )

    for threat_id in KBI_REQUIRED_THREATS:
        if f"| `{threat_id}` |" not in kdoc06:
            errors.append(f"KDOC-06 sem ameaça de protocolo obrigatória: {threat_id}")

    for tc_id in KBI_REQUIRED_DOC_TESTS:
        if not re.search(rf"\|\s*`{re.escape(tc_id)}`\s*\|[^\n]*\|\s*`NOT_RUN`\s*\|", kdoc06):
            errors.append(f"KDOC-06 sem teste {tc_id} ou fora do status NOT_RUN")

    for adr_id in KBI_REQUIRED_ADRS:
        if not re.search(rf"\|\s*`{re.escape(adr_id)}`\s*\|[^\n]*\|\s*`PENDING`\s*\|", kdoc06):
            errors.append(f"KDOC-06 sem ADR {adr_id} ou fora do status PENDING")

    for blocker_id in KBI_REQUIRED_BLOCKERS:
        if not re.search(rf"\|\s*`{re.escape(blocker_id)}`\s*\|[^\n]*\|\s*`BLOCKED`\s*\|", kdoc06):
            errors.append(f"KDOC-06 sem bloqueio {blocker_id} ou fora do status BLOCKED")

    # Rastreabilidade cruzada KDOC-06 <-> KDOC-07 (BAS-I01..BAS-I10 e faixas KBI-*).
    for bas_inv in REQUIRED_INVARIANTS:
        if f"| `{bas_inv}` |" not in kdoc07:
            errors.append(f"KDOC-07 sem invariante obrigatório {bas_inv}")
        if bas_inv not in kdoc06:
            errors.append(f"KDOC-06 sem referência cruzada ao invariante {bas_inv} de KDOC-07")

    for token in KDOC06_CROSS_CONTRACT_TOKENS:
        if token not in kdoc06:
            errors.append(f"KDOC-06: marcador de paridade cruzada ausente: {token}")

    for token in KDOC07_KBI_PARITY_TOKENS:
        if token not in kdoc07:
            errors.append(f"KDOC-07: marcador de paridade KBI-* ausente: {token}")

    for token in KDOC02_KBI_PARITY_TOKENS:
        if token not in kdoc02:
            errors.append(f"KDOC-02: marcador de paridade KDOC-06/KDOC-07 ausente: {token}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de paridade KBI-* (KDOC-06 ↔ KDOC-07 ↔ KDOC-02):\n - {joined}"
        )


def _clone_kbi_parity_bundle_to_tmp(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Cria cópia isolada de KDOC-06, KDOC-07 e KDOC-02 em tmp_path para testes negativos."""
    copies: list[Path] = []
    for rel in (KDOC06_REL_PATH, CONTRACT_REL_PATH, KDOC02_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
        copies.append(dst)
    return copies[0], copies[1], copies[2]


def test_kbi_protocol_layer_cross_contract_parity() -> None:
    """Teste consumidor principal: valida paridade fail-closed KDOC-06 ↔ KDOC-07 ↔ KDOC-02."""
    validate_kbi_protocol_layer_cross_contract_parity(REPO_ROOT)


def test_kbi_protocol_layer_fails_closed_when_contract_missing(tmp_path: Path) -> None:
    """Remoção de qualquer um dos contratos KDOC-06/KDOC-07/KDOC-02 deve falhar fechado."""
    with pytest.raises(ValueError, match="contrato obrigatório KDOC-06 ausente"):
        validate_kbi_protocol_layer_cross_contract_parity(tmp_path)


@pytest.mark.parametrize(
    "critical_token",
    [
        "BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT",
        '"ARKHE:BOOT-ATTEST:v1" || 0x00 || challenge_nonce || context_digest',
        '"ARKHE:BOOT-ATTEST:v1"',
        "KBI-I01",
        "KBI-I10",
        "Attester",
        "PolicyDecisionConsumer",
        "Fase A",
        "Fase F",
        "DECLARED",
        "VERIFIED",
        "BOOT_INTEGRITY_VERIFIED",
        "BOOT_INTEGRITY_DEGRADED",
        "BOOT_INTEGRITY_UNTRUSTED",
        "BOOT_INTEGRITY_INCOMPLETE",
        "BOOT_INTEGRITY_RECOVERY_LIMITED",
        "BOOT_INTEGRITY_INDETERMINATE",
        "BOOT_INTEGRITY_HOLD",
        "BOOT_INTEGRITY_REJECTED",
        "NOT_EVALUATED",
        "KBI-T01",
        "KBI-T12",
        "KBI-TC-001",
        "KBI-TC-020",
        "KBI-ADR-001",
        "KBI-ADR-015",
        "KBI-B01",
        "KBI-B15",
        "ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md",
    ],
)
def test_kbi_protocol_layer_fails_closed_when_clause_tampered(
    tmp_path: Path,
    critical_token: str,
) -> None:
    """Adulteração de qualquer cláusula KBI-* em KDOC-06 deve falhar imediatamente."""
    kdoc06_copy, _, _ = _clone_kbi_parity_bundle_to_tmp(tmp_path)
    original = kdoc06_copy.read_text(encoding="utf-8")
    kdoc06_copy.write_text(
        original.replace(critical_token, "REMOVED_BY_KBI_TAMPER_TEST"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_kbi_protocol_layer_cross_contract_parity(tmp_path)


@pytest.mark.parametrize(
    ("pattern", "replacement", "expected_match"),
    [
        (r"(\|\s*`KBI-TC-001`\s*\|[^\n]*\|\s*)`NOT_RUN`(\s*\|)", r"\1`PASS`\2", "KBI-TC-001"),
        (
            r"(\|\s*`KBI-ADR-001`\s*\|[^\n]*\|\s*)`PENDING`(\s*\|)",
            r"\1`APPROVED`\2",
            "KBI-ADR-001",
        ),
        (
            r"(\|\s*`KBI-B01`\s*\|[^\n]*\|\s*)`BLOCKED`(\s*\|)",
            r"\1`UNBLOCKED`\2",
            "KBI-B01",
        ),
    ],
)
def test_kbi_protocol_layer_fails_closed_when_status_promoted(
    tmp_path: Path,
    pattern: str,
    replacement: str,
    expected_match: str,
) -> None:
    """Promoção prematura de status em KBI-TC-*, KBI-ADR-* ou KBI-B* deve falhar fechado."""
    kdoc06_copy, _, _ = _clone_kbi_parity_bundle_to_tmp(tmp_path)
    original = kdoc06_copy.read_text(encoding="utf-8")
    kdoc06_copy.write_text(re.sub(pattern, replacement, original, count=1), encoding="utf-8")

    with pytest.raises(ValueError, match=expected_match):
        validate_kbi_protocol_layer_cross_contract_parity(tmp_path)


def test_kbi_protocol_layer_fails_closed_when_cross_reference_broken(tmp_path: Path) -> None:
    """Quebrar referência cruzada em KDOC-07 ou KDOC-02 deve falhar fechado."""
    _, kdoc07_copy, kdoc02_copy = _clone_kbi_parity_bundle_to_tmp(tmp_path)
    kdoc07_copy.write_text(
        kdoc07_copy.read_text(encoding="utf-8").replace("KBI-B01..B15", "BROKEN_REF"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="KDOC-07: marcador de paridade KBI-\\* ausente"):
        validate_kbi_protocol_layer_cross_contract_parity(tmp_path)

    _, kdoc07_copy, kdoc02_copy = _clone_kbi_parity_bundle_to_tmp(tmp_path)
    kdoc02_copy.write_text(
        kdoc02_copy.read_text(encoding="utf-8").replace("KBI-I01..KBI-I10", "BROKEN_REF"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="KDOC-02: marcador de paridade KDOC-06/KDOC-07 ausente"):
        validate_kbi_protocol_layer_cross_contract_parity(tmp_path)
