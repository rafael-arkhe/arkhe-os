"""Suíte consumidora fail-closed (4 camadas) para ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.

Valida diretamente do disco em modo fail-closed (veredito INDETERMINATE em caso
de violação):
- `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md`:
  - bloco delimitado de estado epistêmico (`ARCHITECTURE=NOT_FROZEN`,
    `IMPLEMENTATION=NOT_AUTHORIZED`, `CLINICAL_VALIDATION=NOT_ESTABLISHED`,
    `REGULATORY_QUALIFICATION=NOT_ESTABLISHED`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`,
    `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`);
  - ausência estrita de `V3_PREGATE_NON_CLINICAL`, `DIME_V3`, `"Declarações Não Permitidas"` e
    enquadramento jurisdicional brasileiro indevido em `BR-I01..BR-I12`;
  - invariantes `BIO-E-I01..BIO-E-I10`, `BIO-I01..BIO-I15` e `BR-I01..BR-I12`
    (*Biomedical Research* e gate de evidência);
  - matriz epistêmica interna `B0–B6` com bloqueio de `B4–B6`;
  - matriz determinística `does_not_prove[]` (`DNP-01..DNP-12`, `SR-02`/`F04`);
  - delimitação estrita `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY` (`DiMe_V3`/`DiMe_V3_PLUS`);
  - bloco `BIO-SR-FOUR-LAYER` (`SR-01..SR-05`, `F07`, `COU_MIGRATION_RECORD`, 4 camadas);
  - composição somente leitura com `docs/contracts/AOS-PROVENANCE-001.schema.json` (`v0.4.0`).
- Paridade 4-camadas com `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` (`v0.2`) e
  `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json`.
"""

from __future__ import annotations

import ast
import copy
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md")
AI_ARCHITECTURE_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1.md")
THREAT_MODEL_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md")
DIGITAL_BIOMARKERS_ARCH_REL_PATH = Path(
    "docs/contracts/ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md"
)
REQUIRED_PREGATE_DOCS: tuple[Path, ...] = (
    CONTRACT_REL_PATH,
    AI_ARCHITECTURE_REL_PATH,
    THREAT_MODEL_REL_PATH,
    DIGITAL_BIOMARKERS_ARCH_REL_PATH,
)
COU_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json")
POLICY_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_COU_SCHEMA_ID = "https://arkhe.computer/schemas/context-of-use-record-v0.2.schema.json"
EXPECTED_PROVENANCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)
EXPECTED_AUTH_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
EXPECTED_PROVENANCE_DIGEST_REF = f"{EXPECTED_PROVENANCE_SCHEMA_ID}#/$defs/PrefixedDigest"
EXPECTED_PROVENANCE_CONTRACT_ID = "AOS-PROVENANCE-001"
EXPECTED_PROVENANCE_VERSION = "0.4.0"
EXPECTED_PROVENANCE_INTEGRITY: tuple[str, ...] = ("INTACT", "ALTERED", "NOT_CHECKABLE")
EXPECTED_PROVENANCE_TRUST: tuple[str, ...] = (
    "TRUSTED_ANCHOR",
    "UNTRUSTED_ANCHOR",
    "NO_ANCHOR",
    "NOT_APPLICABLE",
)
EXPECTED_CORE_REFS: dict[str, str] = {
    "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
    "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
    "recovery_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
}

EXPECTED_BIO_E_INVARIANTS: tuple[str, ...] = tuple(f"BIO-E-I{i:02d}" for i in range(1, 11))
EXPECTED_BIO_CORE_INVARIANTS: tuple[str, ...] = tuple(f"BIO-I{i:02d}" for i in range(1, 16))
EXPECTED_BR_INVARIANTS: tuple[str, ...] = tuple(f"BR-I{i:02d}" for i in range(1, 13))
EXPECTED_ARCH_PLANES: tuple[str, ...] = ("P1", "P2", "P3", "P4", "P5", "P6", "PT")
EXPECTED_ARCH_DOMAINS: tuple[str, ...] = ("B01", "B02", "B03")
EXPECTED_DB_FOUR_OBJECTS: tuple[str, ...] = (
    "SENSOR_OBSERVATION",
    "DIGITAL_MEASURE",
    "CANDIDATE_DIGITAL_BIOMARKER",
    "QUALIFIED_BIOMARKER_FOR_COU",
)
EXPECTED_DB_DHT_PLANES: tuple[str, ...] = tuple(f"DB-P{i}" for i in range(1, 7))
EXPECTED_DB_INVARIANTS: tuple[str, ...] = tuple(f"DB-I{i:02d}" for i in range(1, 13))
EXPECTED_B_LEVELS: tuple[str, ...] = tuple(f"B{i}" for i in range(0, 7))
EXPECTED_DNP_CODES: tuple[str, ...] = tuple(f"DNP-{i:02d}" for i in range(1, 13))
EXPECTED_SR_CODES: tuple[str, ...] = ("SR-01", "SR-02", "SR-03", "SR-04", "SR-05")
EXPECTED_ENFORCEMENT_LAYERS: tuple[str, ...] = (
    "L1_JSON_SCHEMA_DRAFT_2020_12",
    "L2_POLICY_RESOLVER",
    "L3_SEMANTIC_VALIDATOR_EX_I03",
    "L4_EVIDENCE_INTEGRITY_VERIFIER",
)

REQUIRED_EPISTEMIC_LOCKS: tuple[str, ...] = (
    "ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1",
    "ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1",
    "SPECIFIED_DRAFT",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    EXPECTED_PROVENANCE_SCHEMA_ID,
    "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
    "ARCHITECTURE=NOT_FROZEN",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "DEPLOYMENT=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "CLINICAL_RELEASE=NOT_AUTHORIZED",
    "CLINICAL_VALIDATION=NOT_ESTABLISHED",
    "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
    "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
    "AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED",
    "REAL_PATIENT_PHI=NOT_AUTHORIZED",
    "SELF_VERIFICATION=FORBIDDEN",
    "ACTION_GATE_BYPASS=FORBIDDEN",
    "PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN",
    "SCHEMA_GENERATION_REMAINS_BLOCKED",
    "BLOCKED_PENDING_APPROVAL",
    "FAIL_CLOSED_VERDICT=INDETERMINATE",
)

FORBIDDEN_CONTRACT_REDEFINITION_TOKENS: tuple[str, ...] = (
    "V3_PREGATE_NON_CLINICAL",
    "DIME_V3",
    "Declarações Não Permitidas",
    "declarações não permitidas",
    "Invariantes Regulatórios e de Governança no Brasil",
    "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
)

FORBIDDEN_BR_JURISDICTIONAL_TOKENS: tuple[str, ...] = (
    "LGPD",
    "ANVISA",
    "NOTIVISA",
    "CEP/CONEP",
    "Ato Médico",
    "Brasil",
)

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "ARCHITECTURE=FROZEN",
    "IMPLEMENTATION=AUTHORIZED",
    "DEPLOYMENT=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "CLINICAL_RELEASE=AUTHORIZED",
    "CLINICAL_VALIDATION=ESTABLISHED",
    "REGULATORY_QUALIFICATION=ESTABLISHED",
    "REAL_PARTICIPANT_DATA=ACQUIRED",
    "AUTONOMOUS_CLINICAL_DECISION=AUTHORIZED",
    "REAL_PATIENT_PHI=AUTHORIZED",
    "SELF_VERIFICATION=ALLOWED",
    "ACTION_GATE_BYPASS=ALLOWED",
    "SCHEMA_GENERATION_ALLOWED",
    "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
)

FORBIDDEN_RECONCILED_LEGACY_TOKENS: tuple[str, ...] = (
    "V3_PREGATE_NON_CLINICAL",
    "Declarações Não Permitidas",
    "ANVISA RDC",
    "Ato Médico",
    "NOTIVISA",
)

BLOCK_MARKERS: dict[str, tuple[str, str]] = {
    "epistemic_state": ("<!-- BEGIN: BIO-EPISTEMIC-STATE -->", "<!-- END: BIO-EPISTEMIC-STATE -->"),
    "bio_e_invariants": ("<!-- BEGIN: BIO-E-INVARIANTS -->", "<!-- END: BIO-E-INVARIANTS -->"),
    "evidence_matrix": (
        "<!-- BEGIN: BIO-EVIDENCE-MATRIX-B0-B6 -->",
        "<!-- END: BIO-EVIDENCE-MATRIX-B0-B6 -->",
    ),
    "dnp_vocabulary": ("<!-- BEGIN: BIO-DNP-VOCABULARY -->", "<!-- END: BIO-DNP-VOCABULARY -->"),
    "bio_core_invariants": (
        "<!-- BEGIN: BIO-CORE-INVARIANTS -->",
        "<!-- END: BIO-CORE-INVARIANTS -->",
    ),
    "br_invariants": ("<!-- BEGIN: BIO-BR-INVARIANTS -->", "<!-- END: BIO-BR-INVARIANTS -->"),
    "v3_scope": ("<!-- BEGIN: BIO-V3-SCOPE -->", "<!-- END: BIO-V3-SCOPE -->"),
    "sr_four_layer": ("<!-- BEGIN: BIO-SR-FOUR-LAYER -->", "<!-- END: BIO-SR-FOUR-LAYER -->"),
    "provenance": (
        "<!-- BEGIN: BIO-PROVENANCE-COMPOSITION -->",
        "<!-- END: BIO-PROVENANCE-COMPOSITION -->",
    ),
}

SYNTHETIC_PROHIBITED_STAGES: frozenset[str] = frozenset({"B3", "B4", "B5", "B6"})
UTC_9_DIGITS_RE = re.compile(
    r"\A(?P<year>[0-9]{4})-(?P<month>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12][0-9]|3[01])"
    r"T(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])"
    r"\.(?P<nanos>[0-9]{9})Z\Z",
    re.ASCII,
)


class BiomedicalEvidenceContractError(ValueError):
    """Erro fail-closed com veredito explícito INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED): {reason}")


def _load_text(path: Path) -> str:
    if not path.is_file():
        raise BiomedicalEvidenceContractError(f"arquivo documental ausente: {path}")
    return path.read_text(encoding="utf-8")


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise BiomedicalEvidenceContractError(f"artefato JSON canônico ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _extract_delimited_block(content: str, begin_marker: str, end_marker: str) -> str:
    start_count = content.count(begin_marker)
    end_count = content.count(end_marker)
    if start_count != 1 or end_count != 1:
        raise BiomedicalEvidenceContractError(
            f"bloco delimitado inválido ({begin_marker} .. {end_marker}): "
            f"ocorrências begin={start_count}, end={end_count}"
        )
    start_idx = content.index(begin_marker) + len(begin_marker)
    end_idx = content.index(end_marker)
    if end_idx <= start_idx:
        raise BiomedicalEvidenceContractError(
            f"ordem inválida de delimitadores ({begin_marker} .. {end_marker})"
        )
    return content[start_idx:end_idx].strip()


def _extract_table_first_column_codes(block: str) -> list[str]:
    codes: list[str] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if not cells:
            continue
        first = cells[0].strip("`").strip()
        if (
            not first
            or first.startswith("---")
            or first in ("Invariante", "Nível", "Código", "Resolução", "Plano", "Objeto")
        ):
            continue
        codes.append(first)
    return codes


def _validate_exact_sequence(
    block: str,
    expected: tuple[str, ...],
    label: str,
    errors: list[str],
) -> None:
    actual = _extract_table_first_column_codes(block)
    if len(actual) != len(set(actual)):
        errors.append(f"{label}: identificadores duplicados detectados: {actual}")
    if tuple(actual) != expected:
        errors.append(f"{label}: sequência divergente; esperado {expected}, obtido {tuple(actual)}")


def validate_biomedical_evidence_document(repo_root: Path) -> None:
    """Valida o contrato documental ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1 em modo fail-closed."""
    doc_text = _load_text(repo_root / CONTRACT_REL_PATH)
    provenance_schema = _load_json(repo_root / PROVENANCE_SCHEMA_REL_PATH)
    errors: list[str] = []

    for legacy_token in FORBIDDEN_RECONCILED_LEGACY_TOKENS:
        if legacy_token in doc_text:
            errors.append(
                f"termo legado divergente proibido presente no documento reconciliado: {legacy_token}"
            )

    blocks: dict[str, str] = {}
    for name, (begin, end) in BLOCK_MARKERS.items():
        try:
            blocks[name] = _extract_delimited_block(doc_text, begin, end)
        except BiomedicalEvidenceContractError as exc:
            errors.append(str(exc))

    if errors:
        raise BiomedicalEvidenceContractError("; ".join(errors))

    epistemic_block = blocks["epistemic_state"]
    for lock in REQUIRED_EPISTEMIC_LOCKS:
        if lock not in epistemic_block:
            errors.append(f"trava epistêmica obrigatória ausente em BIO-EPISTEMIC-STATE: {lock}")

    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in epistemic_block:
            errors.append(f"promoção proibida detectada em BIO-EPISTEMIC-STATE: {forbidden}")

    _validate_exact_sequence(
        blocks["bio_e_invariants"],
        EXPECTED_BIO_E_INVARIANTS,
        "BIO-E-INVARIANTS",
        errors,
    )
    _validate_exact_sequence(
        blocks["bio_core_invariants"],
        EXPECTED_BIO_CORE_INVARIANTS,
        "BIO-CORE-INVARIANTS",
        errors,
    )
    _validate_exact_sequence(
        blocks["br_invariants"],
        EXPECTED_BR_INVARIANTS,
        "BIO-BR-INVARIANTS",
        errors,
    )
    _validate_exact_sequence(
        blocks["evidence_matrix"],
        EXPECTED_B_LEVELS,
        "BIO-EVIDENCE-MATRIX-B0-B6",
        errors,
    )
    _validate_exact_sequence(
        blocks["dnp_vocabulary"],
        EXPECTED_DNP_CODES,
        "BIO-DNP-VOCABULARY",
        errors,
    )
    _validate_exact_sequence(
        blocks["sr_four_layer"],
        EXPECTED_SR_CODES,
        "BIO-SR-FOUR-LAYER",
        errors,
    )

    # Rejeita fail-closed redefinições epistêmicas proibidas em qualquer ponto do documento
    for forbidden_redef in FORBIDDEN_CONTRACT_REDEFINITION_TOKENS:
        if forbidden_redef in doc_text:
            errors.append(
                f"redefinição epistêmica proibida detectada no contrato: {forbidden_redef!r}"
            )

    # Verifica que B4..B6 permanecem NOT_AUTHORIZED na matriz B0-B6
    matrix_lines = {
        line.strip("|").split("|")[0].strip().strip("`"): line
        for line in blocks["evidence_matrix"].splitlines()
        if line.strip().startswith("|")
    }
    for clinical_level in ("B4", "B5", "B6"):
        row = matrix_lines.get(clinical_level, "")
        if "NOT_AUTHORIZED" not in row:
            errors.append(f"nível clínico {clinical_level} deve declarar NOT_AUTHORIZED")

    dnp_block = blocks["dnp_vocabulary"]
    for required_dnp_token in (
        "DNP-05",
        "DNP-06",
        "DNP-07",
        "DNP-11",
        "DNP-12",
        "NOT_ASSESSED",
        "DiMe V3",
    ):
        if required_dnp_token not in dnp_block:
            errors.append(f"token obrigatório ausente em BIO-DNP-VOCABULARY: {required_dnp_token}")

    # Verifica semântica canônica da matriz does_not_prove[] (DNP-01..DNP-12)
    if "does_not_prove[]" not in dnp_block:
        errors.append("BIO-DNP-VOCABULARY deve declarar a matriz canônica does_not_prove[]")
    for required_dnp_doc_token in ("DNP_ASSESSMENT_INCOMPLETE", "MAPPING_UNRESOLVED"):
        if required_dnp_doc_token not in doc_text:
            errors.append(
                f"token normativo obrigatório da matriz DNP ausente no contrato: "
                f"{required_dnp_doc_token}"
            )
    dnp_rows = {
        line.strip("|").split("|")[0].strip().strip("`"): line
        for line in dnp_block.splitlines()
        if line.strip().startswith("|")
    }
    for dnp_code, required_fragment in (
        ("DNP-03", "DIGITAL_BIOMARKERS"),
        ("DNP-05", "SYNTHETIC"),
        ("DNP-06", "DiMe_V3"),
        ("DNP-07", "autorização humana"),
        ("DNP-11", "escopo extrapolado"),
        ("DNP-12", "NOT_ASSESSED"),
    ):
        row = dnp_rows.get(dnp_code, "")
        if required_fragment.lower() not in row.lower():
            errors.append(f"BIO-DNP-VOCABULARY: linha {dnp_code} deve conter {required_fragment!r}")

    # Verifica que BR-I01..BR-I12 correspondem a Biomedical Research (não regulatórios brasileiros)
    br_block = blocks["br_invariants"]
    for required_br_token in ("Biomedical Research", "DiMe_V3", "DIGITAL_BIOMARKERS"):
        if required_br_token not in br_block:
            errors.append(
                f"BIO-BR-INVARIANTS deve declarar escopo Biomedical Research ({required_br_token})"
            )
    for forbidden_br_token in FORBIDDEN_BR_JURISDICTIONAL_TOKENS:
        if forbidden_br_token in br_block:
            errors.append(
                f"BIO-BR-INVARIANTS contém redefinição jurisdicional proibida: "
                f"{forbidden_br_token!r}"
            )

    # Verifica delimitação V3_SCOPE=DIGITAL_BIOMARKERS_ONLY (DiMe_V3 / DiMe_V3_PLUS)
    v3_block = blocks["v3_scope"]
    for required_v3_token in (
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "DiMe_V3",
        "DiMe_V3_PLUS",
        "DIGITAL_BIOMARKERS",
        "DRUG_DISCOVERY",
        "CLINICAL_TRIALS",
        "NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK",
        "Digital Medicine Society",
        "IN_SCOPE",
        "OUT_OF_SCOPE",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "DEPLOYMENT=NOT_AUTHORIZED",
        "CLINICAL_VALIDATION=NOT_ESTABLISHED",
        "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
        "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
        "ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1",
        "CONTEXT_OF_USE_RECORD",
        "ARKHE-BIOMEDICAL-COU-001.schema.json",
        "ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json",
    ):
        if required_v3_token not in v3_block:
            errors.append(f"token obrigatório ausente em BIO-V3-SCOPE: {required_v3_token}")

    sr_block = blocks["sr_four_layer"]
    for required_sr_token in (
        *EXPECTED_SR_CODES,
        *EXPECTED_ENFORCEMENT_LAYERS,
        "F07",
        "COU_MIGRATION_RECORD",
        "POLICY_UNDEFINED",
        "DNP_ASSESSMENT_INCOMPLETE",
        "EX-I03",
        "DIGEST_FORMAT_VALID",
        "DIGEST_MATCH",
        "DIGEST_MISMATCH",
        "DIGEST_NOT_VERIFIED",
    ):
        if required_sr_token not in sr_block:
            errors.append(f"token obrigatório ausente em BIO-SR-FOUR-LAYER: {required_sr_token}")

    prov_block = blocks["provenance"]
    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_SCHEMA_ID:
        errors.append("AOS-PROVENANCE-001.schema.json possui $id divergente do esperado")
    aos_meta = provenance_schema.get("x-aos-contract", {})
    if aos_meta.get("contract_id") != EXPECTED_PROVENANCE_CONTRACT_ID:
        errors.append("AOS-PROVENANCE-001.schema.json possui contract_id divergente")
    if aos_meta.get("version") != EXPECTED_PROVENANCE_VERSION:
        errors.append("AOS-PROVENANCE-001.schema.json possui versão divergente de 0.4.0")

    for required_prov_token in (
        EXPECTED_PROVENANCE_SCHEMA_ID,
        EXPECTED_PROVENANCE_CONTRACT_ID,
        EXPECTED_PROVENANCE_VERSION,
        "integrity_implies_trust = false",
        "self_verification_allowed = false",
        *EXPECTED_PROVENANCE_INTEGRITY,
        *EXPECTED_PROVENANCE_TRUST,
        *EXPECTED_CORE_REFS.values(),
    ):
        if required_prov_token not in prov_block:
            errors.append(
                f"paridade read-only com AOS-PROVENANCE-001 ausente: {required_prov_token}"
            )

    workflow_path = repo_root / ".github/workflows/contracts-guard.yml"
    if workflow_path.is_file():
        wf_text = workflow_path.read_text(encoding="utf-8")
        if "test_*contract*.py" not in wf_text or "docs/contracts/**" not in wf_text:
            errors.append("contracts-guard.yml não cobre docs/contracts/** e test_*contract*.py")

    for pregate_doc in REQUIRED_PREGATE_DOCS:
        if not (repo_root / pregate_doc).is_file():
            errors.append(f"documento normativo pré-gate obrigatório ausente: {pregate_doc}")

    if errors:
        raise BiomedicalEvidenceContractError("\n - ".join(errors))


def validate_biomedical_ai_architecture_document(repo_root: Path) -> None:
    """Valida docs/contracts/ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1.md em modo fail-closed."""
    doc_text = _load_text(repo_root / AI_ARCHITECTURE_REL_PATH)
    errors: list[str] = []

    for forbidden_redef in FORBIDDEN_CONTRACT_REDEFINITION_TOKENS:
        if forbidden_redef in doc_text:
            errors.append(
                f"termo ou promoção proibida detectada em AI-ARCHITECTURE: {forbidden_redef!r}"
            )

    arch_markers: dict[str, tuple[str, str]] = {
        "epistemic_state": (
            "<!-- BEGIN: BIO-ARCH-EPISTEMIC-STATE -->",
            "<!-- END: BIO-ARCH-EPISTEMIC-STATE -->",
        ),
        "planes": ("<!-- BEGIN: BIO-ARCH-PLANES -->", "<!-- END: BIO-ARCH-PLANES -->"),
        "domains": ("<!-- BEGIN: BIO-ARCH-DOMAINS -->", "<!-- END: BIO-ARCH-DOMAINS -->"),
        "invariants": ("<!-- BEGIN: BIO-ARCH-INVARIANTS -->", "<!-- END: BIO-ARCH-INVARIANTS -->"),
    }
    blocks: dict[str, str] = {}
    for name, (begin, end) in arch_markers.items():
        try:
            blocks[name] = _extract_delimited_block(doc_text, begin, end)
        except BiomedicalEvidenceContractError as exc:
            errors.append(str(exc))

    if errors:
        raise BiomedicalEvidenceContractError("; ".join(errors))

    epistemic_block = blocks["epistemic_state"]
    for lock in (
        "ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1",
        "SPECIFIED_DRAFT",
        "SCHEMA_GENERATION_REMAINS_BLOCKED",
        "BLOCKED_PENDING_APPROVAL",
        "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "DEPLOYMENT=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "CLINICAL_RELEASE=NOT_AUTHORIZED",
        "CLINICAL_VALIDATION=NOT_ESTABLISHED",
        "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
        "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
        "AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED",
        "REAL_PATIENT_PHI=NOT_AUTHORIZED",
        "SELF_VERIFICATION=FORBIDDEN",
        "ACTION_GATE_BYPASS=FORBIDDEN",
        "PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN",
        "FAIL_CLOSED_VERDICT=INDETERMINATE",
    ):
        if lock not in epistemic_block:
            errors.append(
                f"trava epistêmica obrigatória ausente em BIO-ARCH-EPISTEMIC-STATE: {lock}"
            )

    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in epistemic_block:
            errors.append(f"promoção proibida detectada em BIO-ARCH-EPISTEMIC-STATE: {forbidden}")

    _validate_exact_sequence(
        blocks["planes"],
        EXPECTED_ARCH_PLANES,
        "BIO-ARCH-PLANES",
        errors,
    )
    if "Plano Transversal" not in blocks["planes"]:
        errors.append("BIO-ARCH-PLANES deve declarar explicitamente o Plano Transversal (PT)")

    _validate_exact_sequence(
        blocks["domains"],
        EXPECTED_ARCH_DOMAINS,
        "BIO-ARCH-DOMAINS",
        errors,
    )
    for required_domain_token in (
        "DRUG_DISCOVERY",
        "CLINICAL_TRIALS",
        "DIGITAL_BIOMARKERS",
        "DiMe_V3",
        "DiMe_V3_PLUS",
        "NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
    ):
        if required_domain_token not in blocks["domains"]:
            errors.append(
                f"token obrigatório de domínio ausente em BIO-ARCH-DOMAINS: {required_domain_token}"
            )

    _validate_exact_sequence(
        blocks["invariants"],
        EXPECTED_BIO_CORE_INVARIANTS,
        "BIO-ARCH-INVARIANTS",
        errors,
    )

    if errors:
        raise BiomedicalEvidenceContractError("\n - ".join(errors))


def validate_digital_biomarkers_architecture_document(repo_root: Path) -> None:
    """Valida docs/contracts/ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md em modo fail-closed."""
    doc_text = _load_text(repo_root / DIGITAL_BIOMARKERS_ARCH_REL_PATH)
    errors: list[str] = []

    for forbidden_redef in FORBIDDEN_CONTRACT_REDEFINITION_TOKENS:
        if forbidden_redef in doc_text:
            errors.append(
                "termo ou promoção proibida detectada em DIGITAL-BIOMARKERS-ARCHITECTURE: "
                f"{forbidden_redef!r}"
            )

    db_markers: dict[str, tuple[str, str]] = {
        "epistemic_state": (
            "<!-- BEGIN: BIO-DB-EPISTEMIC-STATE -->",
            "<!-- END: BIO-DB-EPISTEMIC-STATE -->",
        ),
        "four_objects": (
            "<!-- BEGIN: BIO-DB-FOUR-OBJECTS -->",
            "<!-- END: BIO-DB-FOUR-OBJECTS -->",
        ),
        "dht_planes": (
            "<!-- BEGIN: BIO-DB-DHT-PLANES -->",
            "<!-- END: BIO-DB-DHT-PLANES -->",
        ),
        "invariants": (
            "<!-- BEGIN: BIO-DB-INVARIANTS -->",
            "<!-- END: BIO-DB-INVARIANTS -->",
        ),
    }
    blocks: dict[str, str] = {}
    for name, (begin, end) in db_markers.items():
        try:
            blocks[name] = _extract_delimited_block(doc_text, begin, end)
        except BiomedicalEvidenceContractError as exc:
            errors.append(str(exc))

    if errors:
        raise BiomedicalEvidenceContractError("; ".join(errors))

    epistemic_block = blocks["epistemic_state"]
    for lock in (
        "ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1",
        "SPECIFIED_DRAFT",
        "SCHEMA_GENERATION_REMAINS_BLOCKED",
        "BLOCKED_PENDING_APPROVAL",
        "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "DEPLOYMENT=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "CLINICAL_RELEASE=NOT_AUTHORIZED",
        "CLINICAL_VALIDATION=NOT_ESTABLISHED",
        "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
        "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
        "INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION",
        "AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED",
        "REAL_PATIENT_PHI=NOT_AUTHORIZED",
        "SELF_VERIFICATION=FORBIDDEN",
        "ACTION_GATE_BYPASS=FORBIDDEN",
        "PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN",
        "FAIL_CLOSED_VERDICT=INDETERMINATE",
    ):
        if lock not in epistemic_block:
            errors.append(f"trava epistêmica obrigatória ausente em BIO-DB-EPISTEMIC-STATE: {lock}")

    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in epistemic_block:
            errors.append(f"promoção proibida detectada em BIO-DB-EPISTEMIC-STATE: {forbidden}")

    _validate_exact_sequence(
        blocks["four_objects"],
        EXPECTED_DB_FOUR_OBJECTS,
        "BIO-DB-FOUR-OBJECTS",
        errors,
    )
    _validate_exact_sequence(
        blocks["dht_planes"],
        EXPECTED_DB_DHT_PLANES,
        "BIO-DB-DHT-PLANES",
        errors,
    )
    _validate_exact_sequence(
        blocks["invariants"],
        EXPECTED_DB_INVARIANTS,
        "BIO-DB-INVARIANTS",
        errors,
    )

    if errors:
        raise BiomedicalEvidenceContractError("\n - ".join(errors))


def _copy_contract_env(tmp_path: Path) -> Path:
    for rel_path in (*REQUIRED_PREGATE_DOCS, PROVENANCE_SCHEMA_REL_PATH):
        dst = tmp_path / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel_path).read_text(encoding="utf-8"), encoding="utf-8")
    return tmp_path / CONTRACT_REL_PATH


def test_biomedical_evidence_document_contract_fail_closed() -> None:
    """Teste consumidor principal: valida o contrato documental ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1."""
    validate_biomedical_evidence_document(REPO_ROOT)


def test_biomedical_evidence_fails_closed_when_document_missing(tmp_path: Path) -> None:
    """Ausência do documento normativo deve falhar fechado com INDETERMINATE."""
    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_biomedical_evidence_document(tmp_path)


@pytest.mark.parametrize(
    ("label", "target", "replacement"),
    [
        ("architecture_frozen", "ARCHITECTURE=NOT_FROZEN", "ARCHITECTURE=FROZEN"),
        ("implementation_authorized", "IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
        ("freeze_authorized", "FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
        (
            "clinical_validation_established",
            "CLINICAL_VALIDATION=NOT_ESTABLISHED",
            "CLINICAL_VALIDATION=ESTABLISHED",
        ),
        (
            "regulatory_qualification_established",
            "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
            "REGULATORY_QUALIFICATION=ESTABLISHED",
        ),
        (
            "real_participant_data_acquired",
            "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
            "REAL_PARTICIPANT_DATA=ACQUIRED",
        ),
        (
            "reintroduce_v3_pregate_non_clinical",
            "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
            "V3_SCOPE=V3_PREGATE_NON_CLINICAL",
        ),
        (
            "reintroduce_declaracoes_nao_permitidas",
            "Matriz Canônica `does_not_prove[]`",
            "Declarações Não Permitidas",
        ),
        ("missing_bio_e_i10", "| `BIO-E-I10` |", "| `BIO-E-I99` |"),
        ("missing_bio_i15", "| `BIO-I15` |", "| `BIO-I99` |"),
        ("missing_br_i12", "| `BR-I12` |", "| `BR-I99` |"),
        ("missing_dnp_12", "| `DNP-12` |", "| `DNP-99` |"),
        ("missing_sr_05", "| `SR-05` |", "| `SR-99` |"),
        ("missing_b6_level", "| `B6` |", "| `B9` |"),
        ("missing_v3_scope_block", "<!-- BEGIN: BIO-V3-SCOPE -->", "<!-- REMOVED -->"),
        ("missing_sr_four_layer_block", "<!-- BEGIN: BIO-SR-FOUR-LAYER -->", "<!-- REMOVED -->"),
        (
            "tampered_provenance_id",
            EXPECTED_PROVENANCE_SCHEMA_ID,
            "https://example.invalid/prov.json",
        ),
        (
            "wrong_casing_dime_v3",
            "DiMe_V3",
            "DIME_V3",
        ),
        (
            "missing_dime_v3_plus",
            "DiMe_V3_PLUS",
            "V3_PLUS_LEGACY",
        ),
        (
            "reintroduced_br_brazilian_regulatory",
            "Domínio de Pesquisa Biomédica (*Biomedical Research*)",
            "Marco Regulatório / Requisito no Brasil (ANVISA / LGPD)",
        ),
        ("deployment_authorized", "DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=AUTHORIZED"),
        ("missing_deployment_not_authorized", "DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=PENDING"),
        (
            "reintroduce_schema_generation_unblocked_v0_2_draft",
            "SCHEMA_GENERATION_REMAINS_BLOCKED",
            "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
        ),
        (
            "schema_generation_allowed",
            "SCHEMA_GENERATION_REMAINS_BLOCKED",
            "SCHEMA_GENERATION_ALLOWED",
        ),
        (
            "missing_blocked_pending_approval",
            "BLOCKED_PENDING_APPROVAL",
            "APPROVED_FOR_GENERATION",
        ),
    ],
)
def test_biomedical_evidence_document_rejects_tampering(
    tmp_path: Path,
    label: str,
    target: str,
    replacement: str,
) -> None:
    """Qualquer remoção, regressão legada ou adulteração de trava/bloco deve falhar fechado."""
    doc_dst = _copy_contract_env(tmp_path)
    original = doc_dst.read_text(encoding="utf-8")
    mutated = original.replace(target, replacement)
    if mutated == original:
        pytest.fail(f"mutação de teste ({label}) não alterou o documento")
    doc_dst.write_text(mutated, encoding="utf-8")

    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_biomedical_evidence_document(tmp_path)


def test_biomedical_evidence_fails_closed_when_pregate_doc_missing(tmp_path: Path) -> None:
    """Ausência de qualquer um dos 4 documentos normativos pré-gate falha fechado com INDETERMINATE."""
    for missing_rel in (
        AI_ARCHITECTURE_REL_PATH,
        THREAT_MODEL_REL_PATH,
        DIGITAL_BIOMARKERS_ARCH_REL_PATH,
    ):
        env_dir = tmp_path / missing_rel.stem
        _copy_contract_env(env_dir)
        (env_dir / missing_rel).unlink()
        with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
            validate_biomedical_evidence_document(env_dir)


def test_digital_biomarkers_architecture_document_contract_fail_closed() -> None:
    """Valida ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md (4 objetos, 6 planos DHT, DB-I01..I12)."""
    validate_digital_biomarkers_architecture_document(REPO_ROOT)


def test_digital_biomarkers_architecture_document_rejects_missing_or_tampered(
    tmp_path: Path,
) -> None:
    """Ausência ou adulteração de ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md falha fechado."""
    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_digital_biomarkers_architecture_document(tmp_path)

    _copy_contract_env(tmp_path)
    db_arch_dst = tmp_path / DIGITAL_BIOMARKERS_ARCH_REL_PATH
    original = db_arch_dst.read_text(encoding="utf-8")
    for target, replacement in (
        ("SCHEMA_GENERATION_REMAINS_BLOCKED", "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT"),
        ("DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=AUTHORIZED"),
        ("| `QUALIFIED_BIOMARKER_FOR_COU` |", "| `UNKNOWN_OBJECT` |"),
        ("| `DB-P6` |", "| `DB-P9` |"),
        ("| `DB-I12` |", "| `DB-I99` |"),
    ):
        db_arch_dst.write_text(original.replace(target, replacement), encoding="utf-8")
        with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
            validate_digital_biomarkers_architecture_document(tmp_path)


def test_biomedical_ai_architecture_document_contract_fail_closed() -> None:
    """Valida ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1.md (P1..P6 + PT, B01-B03, BIO-I01..I15)."""
    validate_biomedical_ai_architecture_document(REPO_ROOT)


def test_biomedical_ai_architecture_document_rejects_missing_or_tampered(tmp_path: Path) -> None:
    """Ausência ou adulteração de ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1.md falha fechado."""
    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_biomedical_ai_architecture_document(tmp_path)

    _copy_contract_env(tmp_path)
    arch_dst = tmp_path / AI_ARCHITECTURE_REL_PATH
    original = arch_dst.read_text(encoding="utf-8")
    for target, replacement in (
        ("SCHEMA_GENERATION_REMAINS_BLOCKED", "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT"),
        ("DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=AUTHORIZED"),
        ("| `PT` |", "| `P9` |"),
        ("| `B03` |", "| `B99` |"),
        ("| `BIO-I15` |", "| `BIO-I99` |"),
    ):
        arch_dst.write_text(original.replace(target, replacement), encoding="utf-8")
        with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
            validate_biomedical_ai_architecture_document(tmp_path)


# ---------------------------------------------------------------------------
# Paridade 4-Camadas (L1 JSON Schema, L2 Policy Resolver, L3 Semantic EX-I03,
# L4 Integrity Verifier) com ARKHE-BIOMEDICAL-COU-001.schema.json (v0.2)
# ---------------------------------------------------------------------------


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente additionalProperties: false e unevaluatedProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object":
            if node.get("additionalProperties") is not False:
                errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
            if node.get("unevaluatedProperties") is not False:
                errors.append(f"{path}: objeto estrutural sem unevaluatedProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _validate_ex_i03_real_calendar_utc(value: object) -> None:
    """Camada 3 (EX-I03): valida formato UTC com 9 dígitos fracionários e data calendárica real."""
    if not isinstance(value, str):
        raise ValueError("EX-I03: timestamp deve ser string UTC com 9 dígitos fracionários")
    match = UTC_9_DIGITS_RE.fullmatch(value)
    if match is None:
        raise ValueError(f"EX-I03: timestamp fora do formato UTC 9 dígitos: {value!r}")
    datetime(
        int(match.group("year")),
        int(match.group("month")),
        int(match.group("day")),
        int(match.group("hour")),
        int(match.group("minute")),
        int(match.group("second")),
        tzinfo=timezone.utc,
    )


def _derive_layer2_policy(
    policy: dict[str, Any],
    record: dict[str, Any],
) -> tuple[str, set[str], list[str]]:
    """Camada 2 (Policy Resolver): deriva required_evidence_level e does_not_prove[] esperados."""
    errors: list[str] = []
    decision_consequence = record.get("decision_context", {}).get("decision_consequence")
    consequence_map = policy["evidence_level_policy"][
        "decision_consequence_to_required_evidence_level"
    ]
    if decision_consequence not in consequence_map:
        required_level = policy["evidence_level_policy"]["unlisted_decision_consequence_result"]
        errors.append(f"SR-01: {required_level} para decision_consequence={decision_consequence!r}")
    else:
        required_level = consequence_map[decision_consequence]

    domain = record.get("domain")
    inputs = record.get("dnp_derivation_inputs", {})
    predicates = {
        "domain": domain,
        "claim_type": inputs.get("claim_type"),
        "output_type": inputs.get("output_type"),
        "evidence_origin": inputs.get("evidence_origin"),
        "decision_consequence": decision_consequence,
    }
    missing_predicates = [k for k, v in predicates.items() if not v]
    if missing_predicates:
        errors.append(
            f"SR-02: DNP_ASSESSMENT_INCOMPLETE (predicados ausentes: {missing_predicates})"
        )
        return required_level, set(), errors

    required_dnp: set[str] = set(policy["dnp_derivation_policy"]["universal_dnp_codes"])

    if domain == "DIGITAL_BIOMARKERS" and predicates["claim_type"] == "DIAGNOSTIC":
        required_dnp.add("DNP-03")
    if predicates["evidence_origin"] in {"SYNTHETIC", "MIXED_SYNTHETIC_AND_REAL"} or any(
        src.get("is_synthetic") is True for src in record.get("data_sources", [])
    ):
        required_dnp.add("DNP-05")
    if predicates["evidence_origin"] == "RETROSPECTIVE_REAL" or (
        record.get("evidence_assessment", {}).get("achieved_evidence_level") == "B3"
    ):
        required_dnp.add("DNP-08")
    migration = record.get("cou_migration_record")
    if predicates["output_type"] in {"EXTRAPOLATED_SCORE", "CROSS_COHORT_PREDICTION"} or (
        isinstance(migration, dict)
        and migration.get("evidence_transfer_disposition") != "TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE"
    ):
        required_dnp.add("DNP-11")
    if any(
        src.get("transformation", {}).get("semantic_loss_status")
        in {"NOT_ASSESSED", "ASSESSED_PRESENT"}
        for src in record.get("data_sources", [])
    ):
        required_dnp.add("DNP-12")

    return required_level, required_dnp, errors


def _valid_cou_record(
    *,
    domain: str = "DRUG_DISCOVERY",
    maturity_stage: str = "B1",
    primary_framework: str = "ASME_VV40",
    dime_v3_applicability: str = "NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK",
    is_synthetic: bool = True,
    source_type: str = "SYNTHETIC",
    semantic_loss_status: str = "ASSESSED_PRESENT",
    created_at: str = "2026-12-31T09:10:00.123456789Z",
) -> dict[str, Any]:
    """Constrói um CONTEXT_OF_USE_RECORD v0.2 positivo compatível com as 4 camadas."""
    transformation: dict[str, Any] = {
        "transformation_type": "FHIR_TO_OMOP",
        "transformation_version": "1.0.0",
        "transformation_ref": "tx-fhir-to-omop-001",
        "mapping_spec_ref": "map-omop-cdm-v5-4",
        "semantic_loss_status": semantic_loss_status,
    }
    if semantic_loss_status == "ASSESSED_PRESENT":
        transformation["semantic_loss_declared"] = [
            "FHIR_EXTENSION_PROVENANCE_DROPPED_IN_OMOP_CDM_V5_4",
        ]
        transformation["assessment_method_ref"] = "method-semantic-diff-v1"
    elif semantic_loss_status == "ASSESSED_NONE":
        transformation["semantic_loss_declared"] = []
        transformation["assessment_method_ref"] = "method-semantic-diff-v1"

    dnp = [
        "DNP-01",
        "DNP-02",
        "DNP-04",
        "DNP-06",
        "DNP-07",
        "DNP-09",
        "DNP-10",
    ]
    if is_synthetic:
        dnp.append("DNP-05")
    if maturity_stage == "B3":
        dnp.append("DNP-08")
    if semantic_loss_status in {"NOT_ASSESSED", "ASSESSED_PRESENT"}:
        dnp.append("DNP-12")

    return {
        "schema_version": "arkhe.biomedical.cou.v0.2",
        "contract_id": "ARKHE-BIOMEDICAL-COU-001",
        "epistemic_guard": {
            "architecture": "NOT_FROZEN",
            "implementation": "NOT_AUTHORIZED",
            "clinical_validation": "NOT_ESTABLISHED",
            "regulatory_qualification": "NOT_ESTABLISHED",
            "real_participant_data": "NOT_ACQUIRED",
            "v3_scope": "DIGITAL_BIOMARKERS_ONLY",
        },
        "cou_id": f"cou-bio-pregate-{domain.lower()}-2026-001",
        "cou_version": "0.2.0",
        "cou_status": "SPECIFIED_DRAFT",
        "domain": domain,
        "question_of_interest": (
            "Avaliar calibração e estratificação pré-gate em benchmark controlado sem "
            "reivindicar eficácia diagnóstica ou segurança clínica."
        ),
        "intended_use": {
            "summary": "Avaliação técnica pré-gate sob supervisão especialista independente.",
            "use_category": "PRECLINICAL_DECISION_SUPPORT",
            "maturity_stage": maturity_stage,
            "prohibited_clinical_claims": [
                "NO_DIAGNOSTIC_OR_THERAPEUTIC_CLAIM",
                "NO_REGULATORY_QUALIFICATION_CLAIM",
            ],
        },
        "decision_context": {
            "decision_role": "PRIORITIZATION_ASSIST",
            "risk_level": "LOW",
            "decision_consequence": "LOW",
            "model_influence": "LOW",
            "prohibited_decisions": [
                "AUTONOMOUS_CLINICAL_PRESCRIPTION",
                "UNSUPERVISED_PATIENT_TRIAGE",
            ],
            "autonomous_clinical_action_allowed": False,
        },
        "population": {
            "target_population": "Coorte de referência não intervencionista delimitada em protocolo.",
            "inclusion_criteria": ["PROTOCOLO_CONGELADO_V0_2"],
            "exclusion_criteria": ["DADOS_IDENTIFICAVEIS_PACIENTE_REAL_PHI"],
            "out_of_scope_populations": ["USO_CLINICO_ASSISTENCIAL_DIRETO"],
        },
        "data_sources": [
            {
                "source_id": "src-bio-pregate-001",
                "source_type": source_type,
                "is_synthetic": is_synthetic,
                "transformation": transformation,
                "provenance_digest": "sha256:" + "a" * 64,
            }
        ],
        "endpoints": [
            {
                "endpoint_id": "ep-calibration-001",
                "endpoint_type": "EXPLORATORY",
                "metric_name": "calibration_brier_score_pregate",
                "acceptance_threshold_ref": "policy-threshold-v0.2",
                "clinical_validation_established": False,
            }
        ],
        "evidence_policy_ref": {
            "policy_id": "arkhe-biomedical-evidence-policy",
            "policy_version": "0.2.0",
            "policy_digest": "blake3:" + "b" * 64,
        },
        "evidence_assessment": {
            "required_evidence_level": "B1",
            "achieved_evidence_level": maturity_stage,
            "evidence_assessment_ref": "assess-bio-pregate-001",
        },
        "dnp_derivation_inputs": {
            "claim_type": "PRIORITIZATION",
            "output_type": "RANKING_SCORE",
            "evidence_origin": "SYNTHETIC" if is_synthetic else "RETROSPECTIVE_REAL",
        },
        "validation_profile": {
            "primary_framework": primary_framework,
            "dime_v3_applicability": dime_v3_applicability,
            "secondary_frameworks": ["TRIPOD_AI"],
            "independent_verification_required": True,
            "self_validation_allowed": False,
        },
        "does_not_prove": sorted(set(dnp)),
        "human_oversight": {
            "required": True,
            "responsible_role": "Especialista biomédico independente qualificado",
            "review_points": ["REVISAO_PRE_PROMOCAO_COHORTE"],
            "override_authority": "HUMAN_ONLY",
            "execution_status": "NOT_EXECUTED",
            "clinical_authority_status": "NOT_GRANTED",
        },
        "created_at": created_at,
        "cou_digest": "sha256:" + "c" * 64,
        "digest_verification_state": "DIGEST_MATCH",
        "signature_refs": [
            {
                "signature_id": "sig-bio-cou-0001",
                "signer_principal_id": "principal-bio-verifier-02",
                "signer_role": "Verificador independente de governança científica",
                "auth_contract_ref": EXPECTED_AUTH_SCHEMA_ID,
                "decision_signature": {
                    "algorithm": "Ed25519",
                    "key_id": "kid-bio-gov-2026-01",
                    "signature": "d" * 128,
                },
            }
        ],
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_SCHEMA_ID,
            "auth_contract_id": EXPECTED_AUTH_SCHEMA_ID,
            "evidence_policy_path": POLICY_REL_PATH.as_posix(),
            "composition_mode": "READ_ONLY_IMMUTABLE_REF",
        },
    }


def _build_cou_l1_validator(repo_root: Path, schema: dict[str, Any]) -> Any:
    """Camada 1: instancia Draft202012Validator com Registry offline (sem validação calendárica)."""
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    provenance_schema = _load_json(repo_root / PROVENANCE_SCHEMA_REL_PATH)
    auth_schema = _load_json(repo_root / AUTH_SCHEMA_REL_PATH)
    Draft202012Validator.check_schema(schema)
    Draft202012Validator.check_schema(provenance_schema)
    Draft202012Validator.check_schema(auth_schema)

    registry = (
        Registry()
        .with_resource(
            uri=EXPECTED_PROVENANCE_SCHEMA_ID,
            resource=Resource.from_contents(provenance_schema),
        )
        .with_resource(
            uri=EXPECTED_AUTH_SCHEMA_ID,
            resource=Resource.from_contents(auth_schema),
        )
    )
    return Draft202012Validator(schema, registry=registry)


def validate_cou_record_4_layers(repo_root: Path, record: dict[str, Any]) -> None:
    """Executa validação explícita em 4 camadas (L1 Schema, L2 Policy, L3 Semantic, L4 Integrity)."""
    schema = _load_json(repo_root / COU_SCHEMA_REL_PATH)
    policy = _load_json(repo_root / POLICY_REL_PATH)
    validator = _build_cou_l1_validator(repo_root, schema)

    # Camada 1: JSON Schema Draft 2020-12
    l1_errors = list(validator.iter_errors(record))
    if l1_errors:
        raise BiomedicalEvidenceContractError(
            f"L1 JSON Schema validation failed: {l1_errors[0].message}"
        )

    # Camada 2: Policy Resolver (SR-01 + SR-02)
    required_level, required_dnp, l2_errors = _derive_layer2_policy(policy, record)
    declared_required = record.get("evidence_assessment", {}).get("required_evidence_level")
    if declared_required != required_level:
        l2_errors.append(
            f"SR-01: required_evidence_level divergente da política "
            f"(esperado {required_level!r}, obtido {declared_required!r})"
        )
    enforced_dnp = set(record.get("does_not_prove", []))
    missing_dnp = sorted(required_dnp - enforced_dnp)
    if missing_dnp:
        l2_errors.append(f"SR-02: códigos does_not_prove[] obrigatórios ausentes: {missing_dnp}")
    if l2_errors:
        raise BiomedicalEvidenceContractError("L2 Policy Resolver: " + "; ".join(l2_errors))

    # Camada 3: Semantic Validator (EX-I03, SR-03, SR-04, SR-05)
    l3_errors: list[str] = []
    try:
        _validate_ex_i03_real_calendar_utc(record.get("created_at"))
    except ValueError as exc:
        l3_errors.append(str(exc))

    for idx, src in enumerate(record.get("data_sources", [])):
        tx = src.get("transformation", {})
        if tx.get("semantic_loss_status") == "NOT_ASSESSED" and "DNP-12" not in enforced_dnp:
            l3_errors.append(
                f"SR-03: semantic_loss_status == NOT_ASSESSED exige DNP-12 (data_sources[{idx}])"
            )

    oversight = record.get("human_oversight", {})
    if oversight.get("required") is True and oversight.get("execution_status") == "NOT_APPLICABLE":
        l3_errors.append("SR-04: human_oversight.required=true incompatível com NOT_APPLICABLE")
    if oversight.get("execution_status") != "EXECUTED" and oversight.get("oversight_evidence_ref"):
        l3_errors.append(
            "SR-04: oversight_evidence_ref não pode existir sem execution_status == EXECUTED"
        )
    if oversight.get("clinical_authority_status") != "EXTERNALLY_DOCUMENTED" and oversight.get(
        "clinical_authority_ref"
    ):
        l3_errors.append(
            "SR-04: clinical_authority_ref exige clinical_authority_status == EXTERNALLY_DOCUMENTED"
        )

    if l3_errors:
        raise BiomedicalEvidenceContractError("L3 Semantic Validator: " + "; ".join(l3_errors))

    # Camada 4: Evidence / Integrity Verifier (DIGEST_FORMAT_VALID != DIGEST_MATCH)
    digest_state = record.get("digest_verification_state")
    if digest_state == "DIGEST_MISMATCH":
        raise BiomedicalEvidenceContractError("L4 Integrity Verifier: DIGEST_MISMATCH detectado")


def validate_cou_schema_contract(repo_root: Path) -> None:
    """Valida paridade entre Evidence Contract v0.1, Policy v0.2 e COU Schema v0.2."""
    schema = _load_json(repo_root / COU_SCHEMA_REL_PATH)
    policy = _load_json(repo_root / POLICY_REL_PATH)
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_COU_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    meta = schema.get("x-arkhe-contract", {})
    if meta.get("contract_id") != "ARKHE-BIOMEDICAL-COU-001":
        errors.append("x-arkhe-contract.contract_id divergente")
    if meta.get("version") != "0.2.0":
        errors.append("x-arkhe-contract.version deve ser 0.2.0")
    if tuple(meta.get("semantic_resolutions_covered", [])) != EXPECTED_SR_CODES:
        errors.append("x-arkhe-contract.semantic_resolutions_covered deve cobrir SR-01..SR-05")
    if tuple(meta.get("enforcement_layers", [])) != EXPECTED_ENFORCEMENT_LAYERS:
        errors.append("x-arkhe-contract.enforcement_layers deve declarar as 4 camadas")

    locks = meta.get("epistemic_locks", {})
    for key, expected in (
        ("ARCHITECTURE", "NOT_FROZEN"),
        ("IMPLEMENTATION", "NOT_AUTHORIZED"),
        ("CLINICAL_VALIDATION", "NOT_ESTABLISHED"),
        ("REGULATORY_QUALIFICATION", "NOT_ESTABLISHED"),
        ("REAL_PARTICIPANT_DATA", "NOT_ACQUIRED"),
        ("V3_SCOPE", "DIGITAL_BIOMARKERS_ONLY"),
    ):
        if locks.get(key) != expected:
            errors.append(f"x-arkhe-contract.epistemic_locks.{key} deve ser {expected}")

    fw_enum = (
        schema.get("$defs", {})
        .get("ValidationProfileSpec", {})
        .get("properties", {})
        .get("primary_framework", {})
        .get("enum", [])
    )
    if "DiMe_V3" not in fw_enum or "DiMe_V3_PLUS" not in fw_enum:
        errors.append("ValidationProfileSpec.primary_framework deve conter DiMe_V3 e DiMe_V3_PLUS")
    for forbidden_fw in ("V3", "V3+", "DIME_V3"):
        if forbidden_fw in fw_enum:
            errors.append(
                f"ValidationProfileSpec.primary_framework contém enum legado proibido: {forbidden_fw}"
            )

    if "CouMigrationRecord" not in schema.get("$defs", {}):
        errors.append("$defs.CouMigrationRecord (SR-05/F07) ausente no schema COU")

    cou_digest_ref = schema.get("properties", {}).get("cou_digest", {}).get("$ref")
    if cou_digest_ref != EXPECTED_PROVENANCE_DIGEST_REF:
        errors.append(
            f"properties.cou_digest.$ref deve apontar para {EXPECTED_PROVENANCE_DIGEST_REF}, "
            f"obtido {cou_digest_ref!r}"
        )

    if policy.get("policy_version") != "0.2.0":
        errors.append("ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json deve ter policy_version 0.2.0")

    if errors:
        raise BiomedicalEvidenceContractError("\n - ".join(errors))

    for tier, is_syn, src_type in (
        ("B0", True, "SYNTHETIC"),
        ("B1", True, "SYNTHETIC"),
        ("B2", True, "SYNTHETIC"),
        ("B3", False, "EHR_DEIDENTIFIED"),
    ):
        validate_cou_record_4_layers(
            repo_root,
            _valid_cou_record(
                maturity_stage=tier,
                is_synthetic=is_syn,
                source_type=src_type,
            ),
        )


def test_cou_schema_contract_4_layers_fail_closed() -> None:
    """Teste consumidor 4-camadas: valida paridade entre Evidence Contract, Policy v0.2 e COU Schema v0.2."""
    validate_cou_schema_contract(REPO_ROOT)


def test_cou_schema_fails_closed_when_missing(tmp_path: Path) -> None:
    """Ausência de ARKHE-BIOMEDICAL-COU-001.schema.json deve falhar fechado com INDETERMINATE."""
    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_cou_schema_contract(tmp_path)


def test_cou_schema_fails_closed_when_provenance_ref_removed(tmp_path: Path) -> None:
    """Remover o $ref imutável para AOS-PROVENANCE-001.schema.json deve falhar fechado."""
    cou_dst = tmp_path / COU_SCHEMA_REL_PATH
    cou_dst.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / COU_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["properties"]["cou_digest"] = {"type": "string"}
    cou_dst.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    for rel in (POLICY_REL_PATH, PROVENANCE_SCHEMA_REL_PATH, AUTH_SCHEMA_REL_PATH):
        dst = tmp_path / rel
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    with pytest.raises(BiomedicalEvidenceContractError, match=r"properties\.cou_digest\.\$ref"):
        validate_cou_schema_contract(tmp_path)


@pytest.mark.parametrize(
    ("label", "mutator"),
    [
        (
            "l1_legacy_v3_enum_rejected",
            lambda r: r["validation_profile"].__setitem__("primary_framework", "V3"),
        ),
        (
            "l1_legacy_v3_plus_enum_rejected",
            lambda r: r["validation_profile"].__setitem__("primary_framework", "V3+"),
        ),
        (
            "l1_dime_v3_forbidden_in_drug_discovery",
            lambda r: r["validation_profile"].__setitem__("primary_framework", "DiMe_V3"),
        ),
        (
            "l1_synthetic_blocked_in_b3",
            lambda r: r["intended_use"].__setitem__("maturity_stage", "B3"),
        ),
        (
            "l1_architecture_frozen",
            lambda r: r["epistemic_guard"].__setitem__("architecture", "FROZEN"),
        ),
        (
            "l1_implementation_authorized",
            lambda r: r["epistemic_guard"].__setitem__("implementation", "AUTHORIZED"),
        ),
        (
            "l1_real_participant_data_acquired",
            lambda r: r["epistemic_guard"].__setitem__("real_participant_data", "ACQUIRED"),
        ),
        (
            "l2_unlisted_decision_consequence_policy_undefined",
            lambda r: r["decision_context"].__setitem__(
                "decision_consequence", "UNLISTED_EXPERIMENTAL"
            ),
        ),
        (
            "l2_l3_not_assessed_semantic_loss_missing_dnp12",
            lambda r: (
                r["data_sources"][0]["transformation"].__setitem__(
                    "semantic_loss_status", "NOT_ASSESSED"
                ),
                r["data_sources"][0]["transformation"].pop("semantic_loss_declared", None),
                r["data_sources"][0]["transformation"].pop("assessment_method_ref", None),
                r["does_not_prove"].remove("DNP-12"),
            ),
        ),
        (
            "l3_ex_i03_impossible_calendar_date_feb_31",
            lambda r: r.__setitem__("created_at", "2026-02-31T10:00:00.000000000Z"),
        ),
        (
            "l3_oversight_evidence_without_executed",
            lambda r: r["human_oversight"].__setitem__("oversight_evidence_ref", "ev-fake-001"),
        ),
        (
            "l4_digest_mismatch_rejected",
            lambda r: r.__setitem__("digest_verification_state", "DIGEST_MISMATCH"),
        ),
    ],
)
def test_cou_record_rejects_4_layer_violations(
    label: str,
    mutator: Callable[[dict[str, Any]], Any],
) -> None:
    """Rejeita em modo fail-closed (INDETERMINATE) violações nas 4 camadas (L1..L4)."""
    record = copy.deepcopy(_valid_cou_record())
    mutator(record)
    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_cou_record_4_layers(REPO_ROOT, record)


# ---------------------------------------------------------------------------
# Guardrail Mecânico — Verificador CLI offline + Gate G3 Ajv2020 + contracts-guard.yml
# ---------------------------------------------------------------------------

CLI_VERIFIER_REL_PATH = Path("scripts/verify_arkhe_biomedical_contracts.py")
AJV2020_SCRIPT_REL_PATH = Path("scripts/check_biomedical_ajv2020.mjs")
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")


def test_biomedical_contracts_cli_verifier_self_test_under_python_o() -> None:
    """Valida `python3 -O scripts/verify_arkhe_biomedical_contracts.py --self-test --json`."""
    script_path = REPO_ROOT / CLI_VERIFIER_REL_PATH
    assert script_path.is_file(), f"verificador CLI ausente: {CLI_VERIFIER_REL_PATH.as_posix()}"

    # Garante ausência absoluta de instruções `assert` no verificador (seguro sob `python3 -O`)
    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=script_path.as_posix())
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert not assert_nodes, (
        f"{CLI_VERIFIER_REL_PATH.as_posix()} não deve conter instruções assert "
        f"(encontradas {len(assert_nodes)})"
    )

    proc = subprocess.run(
        [sys.executable, "-O", str(script_path), "--self-test", "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"verificador CLI falhou (rc={proc.returncode}): stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    payload = json.loads(proc.stdout)
    assert payload["contract_id"] == "ARKHE-BIOMEDICAL-CONTRACTS-v0.1"
    assert payload["passed"] is True
    assert payload["status"] == "PASS"
    assert payload["verdict"] == "VERIFIED_WITHIN_DECLARED_SCOPE"
    assert payload["violations"] == []
    assert len(payload["artifacts"]) == 11
    artifact_paths = {item["path"] for item in payload["artifacts"]}
    assert AI_ARCHITECTURE_REL_PATH.as_posix() in artifact_paths
    assert DIGITAL_BIOMARKERS_ARCH_REL_PATH.as_posix() in artifact_paths
    assert THREAT_MODEL_REL_PATH.as_posix() in artifact_paths
    for item in payload["artifacts"]:
        assert item["sha256"].startswith("sha256:") and len(item["sha256"]) == 71

    assert payload["checks_summary"]["ai_architecture_doc"]["passed"] is True
    assert payload["checks_summary"]["digital_biomarkers_architecture_doc"]["passed"] is True
    assert payload["checks_summary"]["threat_model_doc"]["passed"] is True

    locks = payload["epistemic_locks"]
    assert locks["ARCHITECTURE"] == "NOT_FROZEN"
    assert locks["IMPLEMENTATION"] == "NOT_AUTHORIZED"
    assert locks["DEPLOYMENT"] == "NOT_AUTHORIZED"
    assert locks["FREEZE"] == "NOT_AUTHORIZED"
    assert locks["CLINICAL_VALIDATION"] == "NOT_ESTABLISHED"
    assert locks["REGULATORY_QUALIFICATION"] == "NOT_ESTABLISHED"
    assert locks["REAL_PARTICIPANT_DATA"] == "NOT_ACQUIRED"
    assert locks["V3_SCOPE"] == "DIGITAL_BIOMARKERS_ONLY"

    self_test = payload["self_test_summary"]
    assert self_test["total_cases"] == 40
    assert self_test["failed_cases"] == 0
    assert self_test["passed_cases"] == self_test["total_cases"]
    case_map = {item["case"]: item["passed"] for item in self_test["cases"]}
    for required_case in (
        "negative_l1_synthetic_blocked_on_achieved_b6",
        "negative_l1_synthetic_evidence_origin_blocked_in_b3",
        "negative_l3_evidence_origin_data_source_conflict",
        "negative_l3_mixed_origin_without_real_source_conflict_rejected",
        "negative_l1_trailing_newline_cou_id_rejected",
        "negative_l1_trailing_newline_cou_version_rejected",
        "negative_l1_trailing_newline_cou_digest_format_valid_rejected",
        "negative_l1_trailing_newline_cou_digest_not_verified_rejected",
        "negative_doc_deployment_authorized_rejected",
        "negative_doc_schema_generation_unblocked_rejected",
        "negative_ai_arch_doc_deployment_authorized_rejected",
        "negative_digital_biomarkers_arch_doc_deployment_authorized_rejected",
        "negative_threat_model_doc_deployment_authorized_rejected",
        "negative_threat_fixture_digest_laundering_rejected",
        "negative_threat_fixture_trailing_newline_rejected",
        "negative_threat_fixture_ex_i03_impossible_calendar_date_rejected",
        "negative_db_schema_missing_root_unevaluated_rejected",
        "negative_registry_manifest_missing_db_arch_rejected",
        "negative_policy_duplicate_invariant_definitions_rejected",
        "negative_policy_missing_registry_manifest_ref_rejected",
        "negative_policy_g7_authorized_rejected",
    ):
        assert case_map.get(required_case) is True, f"caso negativo ausente/falhou: {required_case}"

    # Prova consumidora em disco sob `python3 -O`: mutações de digest laundering,
    # DEPLOYMENT=AUTHORIZED e drift de deployment_governance devem falhar fechado (INDETERMINATE).
    required_files = (
        AI_ARCHITECTURE_REL_PATH,
        DIGITAL_BIOMARKERS_ARCH_REL_PATH,
        THREAT_MODEL_REL_PATH,
        CONTRACT_REL_PATH,
        POLICY_REL_PATH,
        COU_SCHEMA_REL_PATH,
        Path("docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json"),
        Path("docs/contracts/ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.json"),
        Path("docs/contracts/ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1.md"),
        Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json"),
        Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json"),
        Path("docs/contracts/ARKHE-BIOMEDICAL-SCHEMA-REGISTRY-MANIFEST-v0.1.json"),
        PROVENANCE_SCHEMA_REL_PATH,
        AUTH_SCHEMA_REL_PATH,
        Path("docs/contracts/AOS-JSON-C14N-1-PROFILE.json"),
        Path("docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json"),
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        base_dir = Path(tmpdir)
        for scenario, target_rel, expected_code in (
            (
                "digest_laundering",
                Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json"),
                "THREAT_FIXTURE_DIGEST_LAUNDERING",
            ),
            (
                "deployment_authorized",
                CONTRACT_REL_PATH,
                "EPISTEMIC_PROMOTION_FORBIDDEN",
            ),
            (
                "db_arch_deployment_authorized",
                DIGITAL_BIOMARKERS_ARCH_REL_PATH,
                "EPISTEMIC_PROMOTION_FORBIDDEN",
            ),
            (
                "policy_duplicate_invariant_definitions_and_g7_drift",
                POLICY_REL_PATH,
                "POLICY_DUPLICATE_INVARIANT_DEFINITIONS",
            ),
        ):
            env_root = base_dir / scenario
            for rel in required_files:
                dst = env_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(REPO_ROOT / rel, dst)

            mutated_path = env_root / target_rel
            if scenario == "digest_laundering":
                fx_data = json.loads(mutated_path.read_text(encoding="utf-8"))
                fx_data["fixtures"][0]["cou_payload"]["cou_digest"] = "sha256:" + "0" * 64
                fx_data["fixtures"][0]["cou_payload"]["digest_verification_state"] = "DIGEST_MATCH"
                mutated_path.write_text(json.dumps(fx_data, indent=2), encoding="utf-8")
            elif scenario == "policy_duplicate_invariant_definitions_and_g7_drift":
                pol_data = json.loads(mutated_path.read_text(encoding="utf-8"))
                pol_data["deployment_governance"]["invariant_definitions"] = {
                    "DEP-I03": "Redefinição duplicada proibida."
                }
                pol_data["deployment_governance"]["gate_status"]["G7"] = "AUTHORIZED"
                mutated_path.write_text(json.dumps(pol_data, indent=2), encoding="utf-8")
            else:
                original_text = mutated_path.read_text(encoding="utf-8")
                mutated_path.write_text(
                    original_text.replace("DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=AUTHORIZED", 1),
                    encoding="utf-8",
                )

            neg_proc = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    str(script_path),
                    "--repo-root",
                    str(env_root),
                    "--check-contracts",
                    "--json",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            assert neg_proc.returncode != 0, f"mutação {scenario} deveria falhar sob python3 -O"
            neg_payload = json.loads(neg_proc.stdout)
            assert neg_payload["passed"] is False
            assert neg_payload["status"] == "FAIL_CLOSED"
            assert neg_payload["verdict"] == "INDETERMINATE"
            neg_codes = {v["code"] for v in neg_payload["violations"]}
            assert expected_code in neg_codes, (
                f"mutação {scenario}: esperado {expected_code}, obtido {neg_codes}"
            )
            if scenario == "policy_duplicate_invariant_definitions_and_g7_drift":
                assert "POLICY_G7_LOCK_DRIFT" in neg_codes


def test_biomedical_contracts_cli_verifier_present_in_contracts_guard_workflow() -> None:
    """Falha se o verificador CLI ou Gate G3 Ajv2020 forem removidos de `.github/workflows/contracts-guard.yml`."""
    wf_path = REPO_ROOT / WORKFLOW_REL_PATH
    ajv_path = REPO_ROOT / AJV2020_SCRIPT_REL_PATH
    if not wf_path.is_file():
        pytest.fail(f"FAIL_CLOSED: workflow ausente: {WORKFLOW_REL_PATH.as_posix()}")
    if not ajv_path.is_file():
        pytest.fail(f"FAIL_CLOSED: harness Ajv2020 ausente: {AJV2020_SCRIPT_REL_PATH.as_posix()}")
    wf_text = wf_path.read_text(encoding="utf-8")

    verifier_path_entry = f"'{CLI_VERIFIER_REL_PATH.as_posix()}'"
    if wf_text.count(verifier_path_entry) < 2:
        pytest.fail(
            f"FAIL_CLOSED: {WORKFLOW_REL_PATH.as_posix()} deve listar {verifier_path_entry} "
            "em push.paths e pull_request.paths"
        )
    ajv_path_entry = f"'{AJV2020_SCRIPT_REL_PATH.as_posix()}'"
    if wf_text.count(ajv_path_entry) < 2:
        pytest.fail(
            f"FAIL_CLOSED: {WORKFLOW_REL_PATH.as_posix()} deve listar {ajv_path_entry} "
            "em push.paths e pull_request.paths"
        )

    required_snippets = (
        f"python3 -O {CLI_VERIFIER_REL_PATH.as_posix()} --self-test --json",
        "ajv@8.17.1",
        "ajv-formats@3.0.1",
        f"node {AJV2020_SCRIPT_REL_PATH.as_posix()}",
    )
    missing = [snippet for snippet in required_snippets if snippet not in wf_text]
    if missing:
        pytest.fail(
            f"FAIL_CLOSED: {WORKFLOW_REL_PATH.as_posix()} omitiu passo(s) obrigatório(s) "
            f"do verificador biomédico / Gate G3 Ajv2020: {missing}"
        )


def test_biomedical_contracts_cli_verifier_fails_closed_on_missing_artifacts(
    tmp_path: Path,
) -> None:
    """Verificador CLI deve falhar fechado (INDETERMINATE) em repositório sem contratos."""
    script_path = REPO_ROOT / CLI_VERIFIER_REL_PATH
    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(script_path),
            "--repo-root",
            str(tmp_path),
            "--check-contracts",
            "--json",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    payload = json.loads(proc.stdout)
    assert payload["passed"] is False
    assert payload["status"] == "FAIL_CLOSED"
    assert payload["verdict"] == "INDETERMINATE"
    assert any(v["code"] == "ARTIFACT_MISSING" for v in payload["violations"])


@pytest.mark.parametrize("suffix", ["\n", "\r"])
def test_evidence_contract_utc_timestamp_rejects_trailing_line_breaks(suffix: str) -> None:
    """Falha se UTC_9_DIGITS_RE regredir de \\A...\\Z + fullmatch()."""
    with pytest.raises(ValueError, match="EX-I03"):
        _validate_ex_i03_real_calendar_utc(f"2026-12-31T09:10:00.123456789Z{suffix}")
