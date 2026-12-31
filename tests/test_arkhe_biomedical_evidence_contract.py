"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.

Valida diretamente do disco em modo fail-closed (veredito INDETERMINATE em caso
de violação):
- `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md`:
  - bloco delimitado de estado epistêmico (`ARCHITECTURE=NOT_FROZEN`,
    `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`,
    `CLINICAL_RELEASE=NOT_AUTHORIZED`, `SELF_VERIFICATION=FORBIDDEN`);
  - invariantes `BIO-E-I01..BIO-E-I10`, `BIO-I01..BIO-I15` e `BR-I01..BR-I12`;
  - matriz epistêmica `B0–B6` com bloqueio de `B4–B6` em `v0.1`;
  - vocabulário fechado de declarações não permitidas `DNP-01..DNP-12`;
  - delimitação explícita `V3_SCOPE` (`IN_SCOPE` vs `OUT_OF_SCOPE`);
  - composição somente leitura com `docs/contracts/AOS-PROVENANCE-001.schema.json` (`v0.4.0`).
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md")
COU_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_COU_SCHEMA_ID = (
    "https://arkhe.computer/schemas/biomedical/v1/ARKHE-BIOMEDICAL-COU-001.schema.json"
)
EXPECTED_PROVENANCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)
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
    "ARCHITECTURE=NOT_FROZEN",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "FREEZE=NOT_AUTHORIZED",
    "CLINICAL_RELEASE=NOT_AUTHORIZED",
    "AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED",
    "REAL_PATIENT_PHI=NOT_AUTHORIZED",
    "SELF_VERIFICATION=FORBIDDEN",
    "ACTION_GATE_BYPASS=FORBIDDEN",
    "PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN",
    "FAIL_CLOSED_VERDICT=INDETERMINATE",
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

    # Verifica delimitação V3_SCOPE
    v3_block = blocks["v3_scope"]
    for required_v3_token in (
        "V3_SCOPE",
        "V3_PREGATE_NON_CLINICAL",
        "IN_SCOPE",
        "OUT_OF_SCOPE",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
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
    mutated = re.sub(re.escape(target), replacement, original, count=1)
    if mutated == original:
        pytest.fail(f"mutação de teste ({label}) não alterou o documento")
    doc_dst.write_text(mutated, encoding="utf-8")

    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_biomedical_evidence_document(tmp_path)


# ---------------------------------------------------------------------------
# Etapa B — Validação JSON Schema Draft 2020-12 (`S1/S2`) do CONTEXT_OF_USE_RECORD
# ---------------------------------------------------------------------------


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente que todo objeto estrutural declara additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _valid_provenance_v01() -> dict[str, Any]:
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-bio-cou-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "bio-cou-producer-01",
        "independent_verifier_identity_ref": "bio-independent-verifier-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R2",
        "recorded_at_utc": "2026-12-31T09:00:00Z",
        "immutable_contract_refs": dict(EXPECTED_CORE_REFS),
    }


def _valid_provenance_v04() -> dict[str, Any]:
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-bio-cou-0002",
        "artifact_digest": "blake3:" + "a" * 64,
        "integrity": "INTACT",
        "trust": "NO_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGEST_INTACT_NON_CLINICAL_V3_SCOPE"],
            "excluded_claims": [
                "CLINICAL_EFFICACY_NOT_ASSERTED",
                "REGULATORY_CLEARANCE_NOT_ASSERTED",
            ],
            "trust_anchor_ref": None,
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2026-12-31T09:05:00Z",
        "immutable_contract_refs": dict(EXPECTED_CORE_REFS),
    }


def _valid_cou_record(
    *,
    evidence_tier: str = "B1",
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Constrói um CONTEXT_OF_USE_RECORD positivo compatível com V3_SCOPE e Draft 2020-12."""
    return {
        "schema_version": "arkhe.biomedical.cou.v0.1",
        "contract_id": "ARKHE-BIOMEDICAL-COU-001",
        "record_type": "CONTEXT_OF_USE_RECORD",
        "cou_id": "cou-bio-pregate-2026-001",
        "cou_version": "0.1.0",
        "evidence_tier": evidence_tier,
        "v3_scope_boundary": {
            "scope_id": "V3_SCOPE",
            "in_scope_category": "V3_PREGATE_NON_CLINICAL",
            "architecture_frozen": False,
            "implementation_authorized": False,
            "clinical_decision_autonomy_authorized": False,
            "real_patient_phi_authorized": False,
        },
        "intended_use_statement": (
            "Avaliação técnica não clínica de calibração e estratificação em benchmark "
            "sintético aberto, sem uso assistencial ou decisão diagnóstica."
        ),
        "target_population": {
            "population_scope": "Coorte sintética aberta não identificável para verificação pré-gate.",
            "inclusion_criteria": ["Registros sintéticos validados sob protocolo congelado B1"],
            "exclusion_criteria": [
                "Qualquer dado identificável de paciente real (PHI/LGPD art. 11)"
            ],
            "out_of_distribution_policy": "ABSTAIN_INDETERMINATE",
        },
        "decision_consequence_tier": "LOW_INFORMATIONAL",
        "model_influence_tier": "NON_DECISIONAL_RESEARCH",
        "prohibited_claims_guard": {
            "enforced_dnp_codes": list(EXPECTED_DNP_CODES),
            "self_verification_allowed": False,
            "autonomous_clinical_action_allowed": False,
            "action_gate_bypass_allowed": False,
        },
        "regulatory_governance_br": {
            "lgpd_art11_sensitive_health_data_present": False,
            "anvisa_samd_status": "NOT_APPLICABLE_RESEARCH_ONLY",
            "cep_conep_approval_required_for_clinical_phases": True,
            "human_clinical_oversight_mandatory": True,
            "decree_13135_2026_audit_trail_required": True,
        },
        "calibration_and_abstention": {
            "abstention_verdict": "INDETERMINATE",
            "ece_max_threshold": 0.05,
            "brier_max_threshold": 0.15,
            "requires_subgroup_stratification": True,
        },
        "producer_identity_ref": "bio-cou-producer-01",
        "independent_verifier_identity_ref": "bio-independent-verifier-02",
        "provenance": provenance if provenance is not None else _valid_provenance_v04(),
        "recorded_at_utc": "2026-12-31T09:10:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_SCHEMA_ID,
            **EXPECTED_CORE_REFS,
        },
    }


def _build_cou_validator(repo_root: Path, schema: dict[str, Any]) -> Any:
    """Instancia Draft202012Validator (S1) com Registry offline para AOS-PROVENANCE-001."""
    from jsonschema import Draft202012Validator, FormatChecker
    from referencing import Registry, Resource

    provenance_schema = _load_json(repo_root / PROVENANCE_SCHEMA_REL_PATH)
    Draft202012Validator.check_schema(schema)
    Draft202012Validator.check_schema(provenance_schema)

    registry = Registry().with_resource(
        uri=EXPECTED_PROVENANCE_SCHEMA_ID,
        resource=Resource.from_contents(provenance_schema),
    )

    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_rfc3339(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            raise ValueError("timestamp UTC deve terminar com 'Z'")
        datetime.fromisoformat(value[:-1] + "+00:00")
        return True

    return Draft202012Validator(schema, registry=registry, format_checker=checker)


def validate_cou_record_s1_s2(repo_root: Path, record: dict[str, Any]) -> None:
    """Executa validação S1 (Draft 2020-12 + $ref) e S2 (semântica fail-closed) em um CoU."""
    schema = _load_json(repo_root / COU_SCHEMA_REL_PATH)
    validator = _build_cou_validator(repo_root, schema)

    # S1: validação estrutural Draft 2020-12 com resolução real do $ref AOS-PROVENANCE-001
    s1_errors = list(validator.iter_errors(record))
    if s1_errors:
        raise BiomedicalEvidenceContractError(
            f"S1 schema validation failed: {s1_errors[0].message}"
        )

    # S2: guardas semânticas e epistêmicas fail-closed
    s2_errors: list[str] = []
    if record["producer_identity_ref"] == record["independent_verifier_identity_ref"]:
        s2_errors.append(
            "BIO-E-I03/DNP-04: producer_identity_ref não pode coincidir com independent_verifier_identity_ref"
        )

    prov = record["provenance"]
    if prov.get("schema_version") == "aos.ucf.provenance.v0.1":
        if prov.get("executor_identity_ref") == prov.get("independent_verifier_identity_ref"):
            s2_errors.append(
                "UCF-I04/BIO-E-I03: provenance.executor_identity_ref == provenance.independent_verifier_identity_ref"
            )

    enforced_dnp = set(record["prohibited_claims_guard"]["enforced_dnp_codes"])
    if enforced_dnp != set(EXPECTED_DNP_CODES):
        s2_errors.append("BIO-E-I05: cobertura incompleta do vocabulário DNP-01..DNP-12")

    if s2_errors:
        raise BiomedicalEvidenceContractError("; ".join(s2_errors))


def validate_cou_schema_contract(repo_root: Path) -> None:
    """Valida o contrato JSON Schema ARKHE-BIOMEDICAL-COU-001 em modo fail-closed (S1/S2)."""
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
    if meta.get("scope") != "V3_SCOPE":
        errors.append("x-arkhe-contract.scope deve ser V3_SCOPE")

    locks = meta.get("locks", {})
    if locks.get("ARCHITECTURE") != "NOT_FROZEN":
        errors.append("x-arkhe-contract.locks.ARCHITECTURE deve ser NOT_FROZEN")
    if locks.get("IMPLEMENTATION") != "NOT_AUTHORIZED":
        errors.append("x-arkhe-contract.locks.IMPLEMENTATION deve ser NOT_AUTHORIZED")

    prov_ref = schema.get("properties", {}).get("provenance", {}).get("$ref")
    if prov_ref != EXPECTED_PROVENANCE_SCHEMA_ID:
        errors.append(
            f"properties.provenance.$ref deve apontar para {EXPECTED_PROVENANCE_SCHEMA_ID}, "
            f"obtido {prov_ref!r}"
        )

    if errors:
        raise BiomedicalEvidenceContractError("\n - ".join(errors))

    # Validação positiva S1/S2 com ambas as versões de AOS-PROVENANCE-001 (v0.1 e v0.4)
    for tier, prov in (
        ("B0", _valid_provenance_v01()),
        ("B1", _valid_provenance_v04()),
        ("B2", _valid_provenance_v04()),
        ("B3", _valid_provenance_v01()),
    ):
        validate_cou_record_s1_s2(repo_root, _valid_cou_record(evidence_tier=tier, provenance=prov))


def test_cou_schema_contract_s1_s2_fail_closed() -> None:
    """Teste consumidor S1/S2: valida ARKHE-BIOMEDICAL-COU-001.schema.json e $ref AOS-PROVENANCE-001."""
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
    schema["properties"]["provenance"] = {"type": "object", "additionalProperties": False}
    cou_dst.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    with pytest.raises(BiomedicalEvidenceContractError, match=r"properties\.provenance\.\$ref"):
        validate_cou_schema_contract(tmp_path)


@pytest.mark.parametrize(
    ("label", "mutator"),
    [
        ("s1_b4_blocked_in_v3_scope", lambda r: r.__setitem__("evidence_tier", "B4")),
        ("s1_b5_blocked_in_v3_scope", lambda r: r.__setitem__("evidence_tier", "B5")),
        ("s1_b6_blocked_in_v3_scope", lambda r: r.__setitem__("evidence_tier", "B6")),
        (
            "s1_architecture_frozen_true",
            lambda r: r["v3_scope_boundary"].__setitem__("architecture_frozen", True),
        ),
        (
            "s1_implementation_authorized_true",
            lambda r: r["v3_scope_boundary"].__setitem__("implementation_authorized", True),
        ),
        (
            "s1_clinical_autonomy_true",
            lambda r: r["v3_scope_boundary"].__setitem__(
                "clinical_decision_autonomy_authorized", True
            ),
        ),
        (
            "s1_real_patient_phi_true",
            lambda r: r["v3_scope_boundary"].__setitem__("real_patient_phi_authorized", True),
        ),
        (
            "s1_self_verification_allowed_true",
            lambda r: r["prohibited_claims_guard"].__setitem__("self_verification_allowed", True),
        ),
        (
            "s1_action_gate_bypass_allowed_true",
            lambda r: r["prohibited_claims_guard"].__setitem__("action_gate_bypass_allowed", True),
        ),
        (
            "s1_incomplete_dnp_vocabulary",
            lambda r: r["prohibited_claims_guard"].__setitem__(
                "enforced_dnp_codes", list(EXPECTED_DNP_CODES[:-1])
            ),
        ),
        (
            "s1_lgpd_sensitive_health_data_true",
            lambda r: r["regulatory_governance_br"].__setitem__(
                "lgpd_art11_sensitive_health_data_present", True
            ),
        ),
        (
            "s1_human_oversight_false",
            lambda r: r["regulatory_governance_br"].__setitem__(
                "human_clinical_oversight_mandatory", False
            ),
        ),
        (
            "s1_provenance_integrity_implies_trust_true",
            lambda r: r["provenance"]["scope_of_assertion"].__setitem__(
                "integrity_implies_trust", True
            ),
        ),
        (
            "s1_provenance_v01_self_verification_true",
            lambda r: r.__setitem__(
                "provenance",
                {**_valid_provenance_v01(), "self_verification_allowed": True},
            ),
        ),
        (
            "s1_extra_unknown_field",
            lambda r: r.__setitem__("unexpected_field", "tamper"),
        ),
        (
            "s1_invalid_utc_calendar_date",
            lambda r: r.__setitem__("recorded_at_utc", "2026-02-30T10:00:00Z"),
        ),
        (
            "s2_same_producer_and_verifier",
            lambda r: r.__setitem__(
                "independent_verifier_identity_ref", r["producer_identity_ref"]
            ),
        ),
        (
            "s2_provenance_v01_same_executor_and_verifier",
            lambda r: r.__setitem__(
                "provenance",
                {
                    **_valid_provenance_v01(),
                    "independent_verifier_identity_ref": "bio-cou-producer-01",
                },
            ),
        ),
    ],
)
def test_cou_record_rejects_s1_s2_violations(
    label: str,
    mutator: Callable[[dict[str, Any]], None],
) -> None:
    """Rejeita em modo fail-closed (INDETERMINATE) violações S1 (Draft 2020-12) e S2 (semânticas)."""
    record = copy.deepcopy(_valid_cou_record())
    mutator(record)
    with pytest.raises(BiomedicalEvidenceContractError, match="INDETERMINATE"):
        validate_cou_record_s1_s2(REPO_ROOT, record)
