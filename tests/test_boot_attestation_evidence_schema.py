"""Suíte consumidora fail-closed para ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.

Valida o contrato normativo `docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md`
(loop `dHi93Ie89Sc`) e falha imediatamente se o documento ou qualquer seção, objeto, check,
invariante, limite, teste documental, ADR pendente, bloqueio, ponto pré-schema, reconciliação
`BIC-*`/`KBI-*` ou proibição absoluta for removido ou adulterado — ou se qualquer artefato
proibido (JSON Schema, CDDL, Protobuf, fixtures ou `.config` de produção) existir no repositório.
"""

from __future__ import annotations

import re
from pathlib import Path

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
