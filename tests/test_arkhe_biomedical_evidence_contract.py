"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.

Valida diretamente do disco em modo fail-closed (veredito INDETERMINATE em caso
de violação):
- `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md`:
  - bloco delimitado de estado epistêmico (`ARCHITECTURE=NOT_FROZEN`,
    `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`,
    `CLINICAL_RELEASE=NOT_AUTHORIZED`, `SELF_VERIFICATION=FORBIDDEN`,
    `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, `SCHEMA_GENERATION_REMAINS_BLOCKED`);
  - invariantes `BIO-E-I01..BIO-E-I10`, `BIO-I01..BIO-I15` e `BR-I01..BR-I12`
    (*Biomedical Research*, rejeitando redefinição jurisdicional brasileira);
  - matriz epistêmica interna `B0–B6` com bloqueio de `B4–B6` em `v0.1`;
  - matriz fechada `does_not_prove[]` (`DNP-01..DNP-12`, rejeitando redefinição
    como "Declarações Não Permitidas");
  - delimitação explícita `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY` exigindo `DiMe_V3` e
    `DiMe_V3_PLUS` restritos a `DIGITAL_BIOMARKERS` e rejeitando `V3_PREGATE_NON_CLINICAL`
    e `DIME_V3`;
  - congelamento de `ARKHE-BIOMEDICAL-COU-001.schema.json` em `REVISED_DRAFT_NOT_VALIDATED`
    até aprovação formal de `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1`;
  - composição somente leitura com `docs/contracts/AOS-PROVENANCE-001.schema.json` (`v0.4.0`).
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md")
COU_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_COU_SCHEMA_ID = "https://arkhe.computer/schemas/context-of-use-record-v0.1.schema.json"
EXPECTED_PROVENANCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)
EXPECTED_AUTH_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
EXPECTED_PROVENANCE_DIGEST_REF = f"{EXPECTED_PROVENANCE_SCHEMA_ID}#/$defs/PrefixedDigest"
EXPECTED_AUTH_SIG_REF = f"{EXPECTED_AUTH_SCHEMA_ID}#/$defs/DecisionSignature"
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
EXPECTED_B_LEVELS: tuple[str, ...] = tuple(f"B{i}" for i in range(0, 7))
EXPECTED_DNP_CODES: tuple[str, ...] = tuple(f"DNP-{i:02d}" for i in range(1, 13))

REQUIRED_EPISTEMIC_LOCKS: tuple[str, ...] = (
    "ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1",
    "SPECIFIED_DRAFT",
    "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS",
    EXPECTED_PROVENANCE_SCHEMA_ID,
    "REVISED_DRAFT_NOT_VALIDATED",
    "ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1",
    "ARCHITECTURE=NOT_FROZEN",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "CLINICAL_RELEASE=NOT_AUTHORIZED",
    "AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED",
    "REAL_PATIENT_PHI=NOT_AUTHORIZED",
    "SELF_VERIFICATION=FORBIDDEN",
    "ACTION_GATE_BYPASS=FORBIDDEN",
    "PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN",
    "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
    "SCHEMA_GENERATION_REMAINS_BLOCKED",
    "FAIL_CLOSED_VERDICT=INDETERMINATE",
)

FORBIDDEN_CONTRACT_REDEFINITION_TOKENS: tuple[str, ...] = (
    "V3_PREGATE_NON_CLINICAL",
    "DIME_V3",
    "Declarações Não Permitidas",
    "declarações não permitidas",
    "Invariantes Regulatórios e de Governança no Brasil",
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
    "FREEZE=AUTHORIZED",
    "CLINICAL_RELEASE=AUTHORIZED",
    "AUTONOMOUS_CLINICAL_DECISION=AUTHORIZED",
    "REAL_PATIENT_PHI=AUTHORIZED",
    "SELF_VERIFICATION=ALLOWED",
    "ACTION_GATE_BYPASS=ALLOWED",
    "SCHEMA_GENERATION_ALLOWED",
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
    "provenance": (
        "<!-- BEGIN: BIO-PROVENANCE-COMPOSITION -->",
        "<!-- END: BIO-PROVENANCE-COMPOSITION -->",
    ),
}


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
        raise BiomedicalEvidenceContractError(f"schema canônico ausente: {path}")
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
        if not first or first.startswith("---") or first in ("Invariante", "Nível", "Código"):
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

    # Verifica ausência de promoções proibidas fora da menção explícita de bloqueio em DNP-12 / OUT_OF_SCOPE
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
            errors.append(f"nível clínico {clinical_level} deve declarar NOT_AUTHORIZED em v0.1")

    # Verifica semântica canônica da matriz does_not_prove[] (DNP-01..DNP-12)
    dnp_block = blocks["dnp_vocabulary"]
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
            errors.append(
                f"BIO-DNP-VOCABULARY: linha {dnp_code} deve conter {required_fragment!r}"
            )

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
        "Digital Medicine Society",
        "IN_SCOPE",
        "OUT_OF_SCOPE",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "SCHEMA_GENERATION_REMAINS_BLOCKED",
        "REVISED_DRAFT_NOT_VALIDATED",
        "ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1",
        "CONTEXT_OF_USE_RECORD",
        "ARKHE-BIOMEDICAL-COU-001.schema.json",
    ):
        if required_v3_token not in v3_block:
            errors.append(f"token obrigatório ausente em BIO-V3-SCOPE: {required_v3_token}")

    # Verifica paridade read-only com AOS-PROVENANCE-001.schema.json (v0.4.0)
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

    # Verifica cobertura em .github/workflows/contracts-guard.yml
    workflow_path = repo_root / ".github/workflows/contracts-guard.yml"
    if workflow_path.is_file():
        wf_text = workflow_path.read_text(encoding="utf-8")
        if "test_*contract*.py" not in wf_text or "docs/contracts/**" not in wf_text:
            errors.append("contracts-guard.yml não cobre docs/contracts/** e test_*contract*.py")

    if errors:
        raise BiomedicalEvidenceContractError("\n - ".join(errors))


def _copy_contract_env(tmp_path: Path) -> Path:
    doc_dst = tmp_path / CONTRACT_REL_PATH
    doc_dst.parent.mkdir(parents=True, exist_ok=True)
    doc_dst.write_text(
        (REPO_ROOT / CONTRACT_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8"
    )

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    return doc_dst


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
            "clinical_release_authorized",
            "CLINICAL_RELEASE=NOT_AUTHORIZED",
            "CLINICAL_RELEASE=AUTHORIZED",
        ),
        ("missing_bio_e_i10", "| `BIO-E-I10` |", "| `BIO-E-I99` |"),
        ("missing_bio_i15", "| `BIO-I15` |", "| `BIO-I99` |"),
        ("missing_br_i12", "| `BR-I12` |", "| `BR-I99` |"),
        ("missing_dnp_12", "| `DNP-12` |", "| `DNP-99` |"),
        ("missing_b6_level", "| `B6` |", "| `B9` |"),
        ("missing_v3_scope_block", "<!-- BEGIN: BIO-V3-SCOPE -->", "<!-- REMOVED -->"),
        (
            "tampered_provenance_id",
            EXPECTED_PROVENANCE_SCHEMA_ID,
            "https://example.invalid/prov.json",
        ),
        (
            "reintroduced_v3_pregate_non_clinical",
            "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
            "V3_SCOPE (V3_PREGATE_NON_CLINICAL)",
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
            "reintroduced_declaracoes_nao_permitidas",
            "does_not_prove[]",
            "Declarações Não Permitidas",
        ),
        (
            "reintroduced_br_brazilian_regulatory",
            "Domínio de Pesquisa Biomédica (*Biomedical Research*)",
            "Marco Regulatório / Requisito no Brasil (ANVISA / LGPD)",
        ),
        (
            "missing_schema_generation_blocked",
            "SCHEMA_GENERATION_REMAINS_BLOCKED",
            "SCHEMA_GENERATION_ALLOWED",
        ),
    ],
)
def test_biomedical_evidence_document_rejects_tampering(
    tmp_path: Path,
    label: str,
    target: str,
    replacement: str,
) -> None:
    """Qualquer remoção ou adulteração de trava, invariante, matriz ou bloco deve falhar fechado."""
    doc_dst = _copy_contract_env(tmp_path)
    original = doc_dst.read_text(encoding="utf-8")
    mutated = original.replace(target, replacement)
    if mutated == original:
        pytest.fail(f"mutação de teste ({label}) não alterou o documento")
    doc_dst.write_text(mutated, encoding="utf-8")

    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_biomedical_evidence_document(tmp_path)


# ---------------------------------------------------------------------------
# Etapa B — Paridade e Validação JSON Schema Draft 2020-12 (`S1/S2`) do
# CONTEXT_OF_USE_RECORD canônico (`ARKHE-BIOMEDICAL-COU-001.schema.json`)
# ---------------------------------------------------------------------------

DOMAIN_DNP_CODES: dict[str, tuple[str, ...]] = {
    "DRUG_DISCOVERY": ("DNP-DD-01", "DNP-DD-02"),
    "CLINICAL_TRIALS": ("DNP-CT-01", "DNP-CT-02"),
    "DIGITAL_BIOMARKERS": ("DNP-DB-01", "DNP-DB-02"),
}
SYNTHETIC_PROHIBITED_STAGES: frozenset[str] = frozenset({"B3", "B4", "B5", "B6"})
UTC_9_DIGITS_RE = re.compile(
    r"^(?P<year>[0-9]{4})-(?P<month>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12][0-9]|3[01])"
    r"T(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])"
    r"\.(?P<nanos>[0-9]{9})Z$"
)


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


def _validate_strict_utc_nanoseconds(value: object) -> None:
    """Valida formato UTC com 9 dígitos fracionários e data calendárica gregoriana real."""
    if not isinstance(value, str):
        raise ValueError("created_at deve ser string UTC com 9 dígitos fracionários")
    match = UTC_9_DIGITS_RE.match(value)
    if match is None:
        raise ValueError(f"created_at fora do formato UTC com 9 dígitos fracionários: {value!r}")
    datetime(
        int(match.group("year")),
        int(match.group("month")),
        int(match.group("day")),
        int(match.group("hour")),
        int(match.group("minute")),
        int(match.group("second")),
        tzinfo=timezone.utc,
    )


def _valid_cou_record(
    *,
    domain: str = "DRUG_DISCOVERY",
    maturity_stage: str = "B1",
    primary_framework: str = "ASME_VV40",
    is_synthetic: bool = True,
    source_type: str = "SYNTHETIC",
    created_at: str = "2026-12-31T09:10:00.123456789Z",
) -> dict[str, Any]:
    """Constrói um CONTEXT_OF_USE_RECORD positivo compatível com ARKHE-BIOMEDICAL-COU-001."""
    return {
        "schema_version": "arkhe.biomedical.cou.v0.1",
        "contract_id": "ARKHE-BIOMEDICAL-COU-001",
        "epistemic_guard": {
            "architecture": "NOT_FROZEN",
            "implementation": "NOT_AUTHORIZED",
            "clinical_validation": "NOT_ESTABLISHED",
            "regulatory_qualification": "NOT_ESTABLISHED",
        },
        "cou_id": f"cou-bio-pregate-{domain.lower()}-2026-001",
        "cou_version": "0.1.0",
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
            "inclusion_criteria": ["PROTOCOLO_CONGELADO_V0_1"],
            "exclusion_criteria": ["DADOS_IDENTIFICAVEIS_PACIENTE_REAL_PHI"],
            "out_of_scope_populations": ["USO_CLINICO_ASSISTENCIAL_DIRETO"],
        },
        "data_sources": [
            {
                "source_id": "src-bio-pregate-001",
                "source_type": source_type,
                "is_synthetic": is_synthetic,
                "transformation": "FHIR_TO_OMOP",
                "semantic_loss_declared": [
                    "FHIR_EXTENSION_PROVENANCE_DROPPED_IN_OMOP_CDM_V5_4",
                ],
                "provenance_digest": "sha256:" + "a" * 64,
            }
        ],
        "endpoints": [
            {
                "endpoint_id": "ep-calibration-001",
                "endpoint_type": "EXPLORATORY",
                "metric_name": "calibration_brier_score_pregate",
                "acceptance_threshold_ref": "policy-threshold-v0.1",
                "clinical_validation_established": False,
            }
        ],
        "evidence_policy_ref": {
            "policy_id": "arkhe-biomedical-evidence-contract",
            "policy_version": "0.1.0",
            "policy_digest": "blake3:" + "b" * 64,
        },
        "validation_profile": {
            "primary_framework": primary_framework,
            "secondary_frameworks": ["TRIPOD_AI"],
            "independent_verification_required": True,
            "self_validation_allowed": False,
        },
        "does_not_prove": list(EXPECTED_DNP_CODES) + list(DOMAIN_DNP_CODES[domain]),
        "human_oversight": {
            "required": True,
            "oversight_mode": "HUMAN_REVIEW_REQUIRED",
            "qualified_reviewer_role": "Especialista biomédico independente qualificado",
            "override_authority": "HUMAN_ONLY",
        },
        "created_at": created_at,
        "cou_digest": "sha256:" + "c" * 64,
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
            "composition_mode": "READ_ONLY_IMMUTABLE_REF",
        },
    }


def _build_cou_validator(repo_root: Path, schema: dict[str, Any]) -> Any:
    """Instancia Draft202012Validator (S1) com Registry offline para AOS-PROVENANCE-001 e AOS-AUTH-001."""
    from jsonschema import Draft202012Validator, FormatChecker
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

    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_rfc3339(value: object) -> bool:
        if isinstance(value, str):
            _validate_strict_utc_nanoseconds(value)
        return True

    return Draft202012Validator(schema, registry=registry, format_checker=checker)


def validate_cou_record_s1_s2(repo_root: Path, record: dict[str, Any]) -> None:
    """Executa validação S1 (Draft 2020-12 + $ref) e S2 (semântica fail-closed) em um CoU."""
    schema = _load_json(repo_root / COU_SCHEMA_REL_PATH)
    validator = _build_cou_validator(repo_root, schema)

    # S1: validação estrutural Draft 2020-12 com resolução offline de $ref AOS-PROVENANCE/AUTH-001
    s1_errors = list(validator.iter_errors(record))
    if s1_errors:
        raise BiomedicalEvidenceContractError(
            f"S1 schema validation failed: {s1_errors[0].message}"
        )

    # S2: guardas semânticas e epistêmicas fail-closed
    s2_errors: list[str] = []
    try:
        _validate_strict_utc_nanoseconds(record.get("created_at"))
    except ValueError as exc:
        s2_errors.append(str(exc))

    guard = record.get("epistemic_guard", {})
    if guard.get("architecture") != "NOT_FROZEN" or guard.get("implementation") != "NOT_AUTHORIZED":
        s2_errors.append("BIO-I15/BR-I12: travas pré-gate violadas em epistemic_guard")

    enforced_dnp = set(record.get("does_not_prove", []))
    if not set(EXPECTED_DNP_CODES).issubset(enforced_dnp):
        s2_errors.append("BIO-E-I05: cobertura incompleta da matriz does_not_prove[] DNP-01..DNP-12")

    stage = record.get("intended_use", {}).get("maturity_stage")
    for idx, src in enumerate(record.get("data_sources", [])):
        if stage in SYNTHETIC_PROHIBITED_STAGES and (
            src.get("is_synthetic") is True or src.get("source_type") == "SYNTHETIC"
        ):
            s2_errors.append(
                f"BIO-E-I02/DNP-05: dados sintéticos proibidos no estágio {stage} (data_sources[{idx}])"
            )

    if record.get("validation_profile", {}).get("self_validation_allowed") is not False:
        s2_errors.append("BIO-E-I03/DNP-08: autoverificação proibida")

    if record.get("decision_context", {}).get("autonomous_clinical_action_allowed") is not False:
        s2_errors.append("BIO-E-I10/DNP-07: ação clínica autônoma proibida")

    if s2_errors:
        raise BiomedicalEvidenceContractError("; ".join(s2_errors))


def validate_cou_schema_contract(repo_root: Path) -> None:
    """Valida a paridade entre ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1 e ARKHE-BIOMEDICAL-COU-001."""
    schema = _load_json(repo_root / COU_SCHEMA_REL_PATH)
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_COU_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    meta = schema.get("x-arkhe-contract", {})
    if meta.get("contract_id") != "ARKHE-BIOMEDICAL-COU-001":
        errors.append("x-arkhe-contract.contract_id divergente")
    if meta.get("record_type") != "CONTEXT_OF_USE_RECORD":
        errors.append("x-arkhe-contract.record_type deve ser CONTEXT_OF_USE_RECORD")

    locks = meta.get("epistemic_locks", {})
    if locks.get("ARCHITECTURE") != "NOT_FROZEN":
        errors.append("x-arkhe-contract.epistemic_locks.ARCHITECTURE deve ser NOT_FROZEN")
    if locks.get("IMPLEMENTATION") != "NOT_AUTHORIZED":
        errors.append("x-arkhe-contract.epistemic_locks.IMPLEMENTATION deve ser NOT_AUTHORIZED")

    dnp_base = tuple(meta.get("does_not_prove_catalog", {}).get("mandatory_base_codes", []))
    if dnp_base != EXPECTED_DNP_CODES:
        errors.append("x-arkhe-contract.does_not_prove_catalog.mandatory_base_codes divergente")

    immutable_refs = meta.get("immutable_contract_refs", {})
    if immutable_refs.get("provenance") != EXPECTED_PROVENANCE_SCHEMA_ID:
        errors.append("x-arkhe-contract.immutable_contract_refs.provenance divergente")
    if immutable_refs.get("auth") != EXPECTED_AUTH_SCHEMA_ID:
        errors.append("x-arkhe-contract.immutable_contract_refs.auth divergente")

    cou_digest_ref = schema.get("properties", {}).get("cou_digest", {}).get("$ref")
    if cou_digest_ref != EXPECTED_PROVENANCE_DIGEST_REF:
        errors.append(
            f"properties.cou_digest.$ref deve apontar para {EXPECTED_PROVENANCE_DIGEST_REF}, "
            f"obtido {cou_digest_ref!r}"
        )

    if errors:
        raise BiomedicalEvidenceContractError("\n - ".join(errors))

    # Validação positiva S1/S2 cobrindo B0..B2 (sintético) e B3 (não sintético)
    for tier, is_syn, src_type in (
        ("B0", True, "SYNTHETIC"),
        ("B1", True, "SYNTHETIC"),
        ("B2", True, "SYNTHETIC"),
        ("B3", False, "EHR_DEIDENTIFIED"),
    ):
        validate_cou_record_s1_s2(
            repo_root,
            _valid_cou_record(
                maturity_stage=tier,
                is_synthetic=is_syn,
                source_type=src_type,
            ),
        )


def test_cou_schema_contract_s1_s2_fail_closed() -> None:
    """Teste consumidor S1/S2: valida paridade com ARKHE-BIOMEDICAL-COU-001.schema.json e $ref AOS."""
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

    for rel in (PROVENANCE_SCHEMA_REL_PATH, AUTH_SCHEMA_REL_PATH):
        dst = tmp_path / rel
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    with pytest.raises(BiomedicalEvidenceContractError, match=r"properties\.cou_digest\.\$ref"):
        validate_cou_schema_contract(tmp_path)


@pytest.mark.parametrize(
    ("label", "mutator"),
    [
        (
            "s1_synthetic_blocked_in_b3",
            lambda r: r["intended_use"].__setitem__("maturity_stage", "B3"),
        ),
        (
            "s1_synthetic_blocked_in_b4",
            lambda r: r["intended_use"].__setitem__("maturity_stage", "B4"),
        ),
        (
            "s1_synthetic_blocked_in_b5",
            lambda r: r["intended_use"].__setitem__("maturity_stage", "B5"),
        ),
        (
            "s1_synthetic_blocked_in_b6",
            lambda r: r["intended_use"].__setitem__("maturity_stage", "B6"),
        ),
        (
            "s1_architecture_frozen",
            lambda r: r["epistemic_guard"].__setitem__("architecture", "FROZEN"),
        ),
        (
            "s1_implementation_authorized",
            lambda r: r["epistemic_guard"].__setitem__("implementation", "AUTHORIZED"),
        ),
        (
            "s1_clinical_validation_established",
            lambda r: r["epistemic_guard"].__setitem__("clinical_validation", "ESTABLISHED"),
        ),
        (
            "s1_regulatory_qualification_established",
            lambda r: r["epistemic_guard"].__setitem__("regulatory_qualification", "ESTABLISHED"),
        ),
        (
            "s1_self_validation_allowed_true",
            lambda r: r["validation_profile"].__setitem__("self_validation_allowed", True),
        ),
        (
            "s1_autonomous_clinical_action_allowed_true",
            lambda r: r["decision_context"].__setitem__("autonomous_clinical_action_allowed", True),
        ),
        (
            "s1_incomplete_dnp_vocabulary",
            lambda r: r.__setitem__("does_not_prove", list(EXPECTED_DNP_CODES[:-1])),
        ),
        (
            "s1_v3_framework_outside_digital_biomarkers",
            lambda r: r["validation_profile"].__setitem__("primary_framework", "V3"),
        ),
        (
            "s1_fhir_to_omop_without_semantic_loss",
            lambda r: r["data_sources"][0].pop("semantic_loss_declared"),
        ),
        (
            "s1_clinical_workflow_without_human_oversight",
            lambda r: (
                r["intended_use"].__setitem__("use_category", "CLINICAL_WORKFLOW_SUPPORT"),
                r["human_oversight"].__setitem__("required", False),
            ),
        ),
        (
            "s1_extra_unknown_field",
            lambda r: r.__setitem__("unexpected_field", "tamper"),
        ),
        (
            "s1_invalid_utc_calendar_date",
            lambda r: r.__setitem__("created_at", "2026-02-30T10:00:00.000000000Z"),
        ),
    ],
)
def test_cou_record_rejects_s1_s2_violations(
    label: str,
    mutator: Callable[[dict[str, Any]], Any],
) -> None:
    """Rejeita em modo fail-closed (INDETERMINATE) violações S1 (Draft 2020-12) e S2 (semânticas)."""
    record = copy.deepcopy(_valid_cou_record())
    mutator(record)
    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_cou_record_s1_s2(REPO_ROOT, record)
