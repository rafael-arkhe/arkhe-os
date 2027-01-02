"""Suíte consumidora fail-closed em 4 camadas para ARKHE-BIOMEDICAL-COU-001 (v0.2).

Valida o contrato fechado `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json`
(`CONTEXT_OF_USE_RECORD` v0.2, JSON Schema Draft 2020-12) e a política versionada
`docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json` separando explicitamente:
- Camada 1 (JSON Schema Draft 2020-12): estrutura, tipos, formatos sintáticos, enums
  `DiMe_V3`/`DiMe_V3_PLUS` (rejeitando `"V3"`, `"V3+"` e `"DIME_V3"`), fechamento
  recursivo (`additionalProperties: false` e `unevaluatedProperties: false`), `SR-01..SR-05`,
  `F07` (`COU_MIGRATION_RECORD`) e `$ref` somente leitura para `AOS-PROVENANCE-001` e
  `AOS-AUTH-001`;
- Camada 2 (Policy Resolver): derivação determinística de `required_evidence_level`
  (`POLICY_UNDEFINED` para `decision_consequence` não listado) e da matriz `does_not_prove[]`
  (`DNP-01..DNP-12`, `DNP_ASSESSMENT_INCOMPLETE` para predicado ausente, `DNP-06` em todos os
  domínios sem implicar `DiMe V3` universal, promoção de `B-level` nunca remove
  `DNP-05/07/11/12`);
- Camada 3 (Semantic Validator): `EX-I03` (data calendárica gregoriana real rejeitando
  `2026-02-31`), `semantic_loss_status == NOT_ASSESSED -> DNP-12`, separação de
  `human_oversight` (declaração vs execução vs autoridade clínica), `CLINICAL_WORKFLOW_SUPPORT`
  exigindo `risk_level != UNASSESSED` e `required = true`, e `COU_MIGRATION_RECORD` sem
  herança automática de evidência;
- Camada 4 (Evidence / Integrity Verifier): separação `DIGEST_FORMAT_VALID != DIGEST_MATCH`,
  rejeição de `DIGEST_MISMATCH` e verificação de referências externas.
"""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json")
POLICY_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json")
REGISTRY_MANIFEST_REL_PATH = Path(
    "docs/contracts/ARKHE-BIOMEDICAL-SCHEMA-REGISTRY-MANIFEST-v0.1.json"
)
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "https://arkhe.computer/schemas/context-of-use-record-v0.2.schema.json"
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_AUTH_REF = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"

EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "ARCHITECTURE": "NOT_FROZEN",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "CLINICAL_VALIDATION": "NOT_ESTABLISHED",
    "REGULATORY_QUALIFICATION": "NOT_ESTABLISHED",
    "REAL_PARTICIPANT_DATA": "NOT_ACQUIRED",
    "V3_SCOPE": "DIGITAL_BIOMARKERS_ONLY",
}
EXPECTED_REQUIREMENTS: tuple[str, ...] = tuple(f"COU-R{i:02d}" for i in range(1, 11))
EXPECTED_SR_CODES: tuple[str, ...] = ("SR-01", "SR-02", "SR-03", "SR-04", "SR-05")
EXPECTED_ENFORCEMENT_LAYERS: tuple[str, ...] = (
    "L1_JSON_SCHEMA_DRAFT_2020_12",
    "L2_POLICY_RESOLVER",
    "L3_SEMANTIC_VALIDATOR_EX_I03",
    "L4_EVIDENCE_INTEGRITY_VERIFIER",
)
CANONICAL_DNP_CODES: tuple[str, ...] = tuple(f"DNP-{i:02d}" for i in range(1, 13))
NON_REMOVABLE_DNP_ON_PROMOTION: tuple[str, ...] = ("DNP-05", "DNP-07", "DNP-11", "DNP-12")
EXPECTED_DEP_INVARIANTS: tuple[str, ...] = tuple(f"DEP-I{i:02d}" for i in range(1, 9))
EXPECTED_DEPLOYMENT_GUIDE_REF = "ARKHE-BIOMEDICAL-SCHEMA-DEPLOYMENT-GUIDE-v0.1"
EXPECTED_REGISTRY_MANIFEST_REF = REGISTRY_MANIFEST_REL_PATH.as_posix()
EXPECTED_DEPLOYMENT_G7_STATE = "NOT_AUTHORIZED"
SYNTHETIC_PROHIBITED_STAGES: frozenset[str] = frozenset({"B3", "B4", "B5", "B6"})
UTC_9_DIGITS_RE = re.compile(
    r"\A(?P<year>[0-9]{4})-(?P<month>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12][0-9]|3[01])"
    r"T(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])"
    r"\.(?P<nanos>[0-9]{9})Z\Z",
    re.ASCII,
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


# ---------------------------------------------------------------------------
# Camada 1 — JSON Schema Draft 2020-12
# ---------------------------------------------------------------------------


def _build_l1_validator(repo_root: Path, schema: dict[str, Any]) -> Any:
    """Camada 1: instancia Draft202012Validator com Registry offline read-only (sem EX-I03)."""
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource

    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    auth_path = repo_root / AUTH_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}"
        )
    if not auth_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {AUTH_SCHEMA_REL_PATH.as_posix()}"
        )

    provenance_schema = json.loads(provenance_path.read_text(encoding="utf-8"))
    auth_schema = json.loads(auth_path.read_text(encoding="utf-8"))

    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_REF:
        raise ValueError("FAIL_CLOSED: $id divergente em AOS-PROVENANCE-001.schema.json")
    if auth_schema.get("$id") != EXPECTED_AUTH_REF:
        raise ValueError("FAIL_CLOSED: $id divergente em AOS-AUTH-001.schema.json")

    Draft202012Validator.check_schema(schema)
    Draft202012Validator.check_schema(provenance_schema)
    Draft202012Validator.check_schema(auth_schema)

    registry = (
        Registry()
        .with_resource(
            uri=EXPECTED_PROVENANCE_REF,
            resource=Resource.from_contents(provenance_schema),
        )
        .with_resource(
            uri=EXPECTED_AUTH_REF,
            resource=Resource.from_contents(auth_schema),
        )
    )
    return Draft202012Validator(schema, registry=registry)


# ---------------------------------------------------------------------------
# Camada 2 — Policy Resolver (SR-01 + SR-02 / F04)
# ---------------------------------------------------------------------------


def resolve_l2_policy(
    policy: dict[str, Any],
    payload: dict[str, Any],
) -> tuple[str, set[str], list[str]]:
    """Camada 2: deriva required_evidence_level e does_not_prove[] a partir da política versionada."""
    errors: list[str] = []

    decision_consequence = payload.get("decision_context", {}).get("decision_consequence")
    consequence_map = policy["evidence_level_policy"][
        "decision_consequence_to_required_evidence_level"
    ]
    if decision_consequence not in consequence_map:
        required_level = policy["evidence_level_policy"]["unlisted_decision_consequence_result"]
        errors.append(
            f"POLICY_UNDEFINED: decision_consequence={decision_consequence!r} não listado na política"
        )
    else:
        required_level = consequence_map[decision_consequence]

    domain = payload.get("domain")
    inputs = payload.get("dnp_derivation_inputs", {})
    predicates = {
        "domain": domain,
        "claim_type": inputs.get("claim_type"),
        "output_type": inputs.get("output_type"),
        "evidence_origin": inputs.get("evidence_origin"),
        "decision_consequence": decision_consequence,
    }
    missing_predicates = [k for k, v in predicates.items() if not v]
    if missing_predicates:
        errors.append(f"DNP_ASSESSMENT_INCOMPLETE: predicados ausentes {missing_predicates}")
        return required_level, set(), errors

    dnp_policy = policy["dnp_derivation_policy"]
    required_dnp: set[str] = set(dnp_policy["universal_dnp_codes"])

    # DNP-03: alegação diagnóstica em DIGITAL_BIOMARKERS
    if domain == "DIGITAL_BIOMARKERS" and predicates["claim_type"] == "DIAGNOSTIC":
        required_dnp.add("DNP-03")

    # DNP-05: origem sintética (nunca removido apenas por promoção de B-level)
    if predicates["evidence_origin"] in {"SYNTHETIC", "MIXED_SYNTHETIC_AND_REAL"} or any(
        src.get("is_synthetic") is True for src in payload.get("data_sources", [])
    ):
        required_dnp.add("DNP-05")

    # DNP-08: evidência retrospectiva observacional
    if predicates["evidence_origin"] == "RETROSPECTIVE_REAL" or (
        payload.get("evidence_assessment", {}).get("achieved_evidence_level") == "B3"
    ):
        required_dnp.add("DNP-08")

    # DNP-11: escopo extrapolado ou migração sem transferência aceita (nunca removido só por B-level)
    migration = payload.get("cou_migration_record")
    if predicates["output_type"] in {"EXTRAPOLATED_SCORE", "CROSS_COHORT_PREDICTION"} or (
        isinstance(migration, dict)
        and migration.get("evidence_transfer_disposition") != "TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE"
    ):
        required_dnp.add("DNP-11")

    # DNP-12: perda semântica não avaliada ou presente (nunca removido só por B-level)
    if any(
        src.get("transformation", {}).get("semantic_loss_status")
        in {"NOT_ASSESSED", "ASSESSED_PRESENT"}
        for src in payload.get("data_sources", [])
    ):
        required_dnp.add("DNP-12")

    # Verifica aderência do payload ao resultado da política
    declared_required = payload.get("evidence_assessment", {}).get("required_evidence_level")
    if required_level != "POLICY_UNDEFINED" and declared_required != required_level:
        errors.append(
            f"SR-01: required_evidence_level={declared_required!r} diverge do derivado {required_level!r}"
        )

    declared_dnp = set(payload.get("does_not_prove", []))
    missing_dnp = sorted(required_dnp - declared_dnp)
    if missing_dnp:
        errors.append(f"SR-02: códigos does_not_prove[] derivados ausentes: {missing_dnp}")

    return required_level, required_dnp, errors


# ---------------------------------------------------------------------------
# Camada 3 — Semantic Validator (EX-I03, SR-03, SR-04, SR-05)
# ---------------------------------------------------------------------------


def validate_ex_i03_real_utc_nanoseconds(value: object) -> None:
    """Camada 3 (EX-I03): exige formato UTC com 9 dígitos e data calendárica gregoriana real."""
    if not isinstance(value, str):
        raise ValueError("EX-I03: timestamp deve ser string UTC com 9 dígitos fracionários")
    match = UTC_9_DIGITS_RE.fullmatch(value)
    if match is None:
        raise ValueError(f"EX-I03: timestamp fora do formato UTC com 9 dígitos: {value!r}")
    try:
        datetime(
            int(match.group("year")),
            int(match.group("month")),
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
            tzinfo=timezone.utc,
        )
    except ValueError as exc:
        raise ValueError(f"EX-I03: data calendárica gregoriana inexistente: {value!r}") from exc


def validate_l3_semantic_record(payload: dict[str, Any]) -> list[str]:
    """Camada 3: valida EX-I03, V3_SCOPE, SR-03 (NOT_ASSESSED->DNP-12), SR-04 e SR-05."""
    errors: list[str] = []

    try:
        validate_ex_i03_real_utc_nanoseconds(payload.get("created_at"))
    except ValueError as exc:
        errors.append(str(exc))

    domain = payload.get("domain")
    vp = payload.get("validation_profile", {})
    primary_fw = vp.get("primary_framework")
    if primary_fw in {"V3", "V3+", "DIME_V3"}:
        errors.append(f"V3_SCOPE: enum legado proibido {primary_fw!r}; use DiMe_V3 ou DiMe_V3_PLUS")
    if primary_fw in {"DiMe_V3", "DiMe_V3_PLUS"} and domain != "DIGITAL_BIOMARKERS":
        errors.append(
            f"V3_SCOPE: {primary_fw} proibido em {domain} (NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK)"
        )
    if domain in {"DRUG_DISCOVERY", "CLINICAL_TRIALS"} and (
        vp.get("dime_v3_applicability") != "NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK"
    ):
        errors.append(
            f"V3_SCOPE: domínio {domain} deve declarar NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK"
        )

    dnp_values = set(payload.get("does_not_prove", []))
    stage = payload.get("intended_use", {}).get("maturity_stage")
    for idx, src in enumerate(payload.get("data_sources", [])):
        if stage in SYNTHETIC_PROHIBITED_STAGES and (
            src.get("is_synthetic") is True or src.get("source_type") == "SYNTHETIC"
        ):
            errors.append(
                f"B0-B6: dados sintéticos proibidos no estágio {stage} (data_sources[{idx}])"
            )
        tx = src.get("transformation", {})
        status = tx.get("semantic_loss_status")
        if status == "NOT_ASSESSED" and "DNP-12" not in dnp_values:
            errors.append(
                f"SR-03: semantic_loss_status == NOT_ASSESSED exige DNP-12 (data_sources[{idx}])"
            )
        if status == "ASSESSED_PRESENT" and "DNP-12" not in dnp_values:
            errors.append(
                f"SR-03: semantic_loss_status == ASSESSED_PRESENT exige DNP-12 (data_sources[{idx}])"
            )

    # SR-04: human_oversight declaração vs execução vs autoridade clínica
    oversight = payload.get("human_oversight", {})
    use_category = payload.get("intended_use", {}).get("use_category")
    decision_role = payload.get("decision_context", {}).get("decision_role")
    risk_level = payload.get("decision_context", {}).get("risk_level")
    if use_category == "CLINICAL_WORKFLOW_SUPPORT" or decision_role == "CLINICAL_WORKFLOW_SUPPORT":
        if oversight.get("required") is not True:
            errors.append("SR-04: CLINICAL_WORKFLOW_SUPPORT exige human_oversight.required=true")
        if risk_level == "UNASSESSED":
            errors.append("SR-04: CLINICAL_WORKFLOW_SUPPORT exige risk_level != UNASSESSED")

    if oversight.get("required") is True and oversight.get("execution_status") == "NOT_APPLICABLE":
        errors.append(
            "SR-04: declaração required=true conflita com execution_status=NOT_APPLICABLE"
        )
    if oversight.get("execution_status") == "EXECUTED" and not oversight.get(
        "oversight_evidence_ref"
    ):
        errors.append("SR-04: execution_status=EXECUTED exige oversight_evidence_ref")
    if oversight.get("execution_status") != "EXECUTED" and oversight.get("oversight_evidence_ref"):
        errors.append("SR-04: oversight_evidence_ref proibido quando execution_status != EXECUTED")
    if oversight.get("clinical_authority_status") == "EXTERNALLY_DOCUMENTED" and not oversight.get(
        "clinical_authority_ref"
    ):
        errors.append(
            "SR-04: clinical_authority_status=EXTERNALLY_DOCUMENTED exige clinical_authority_ref"
        )
    if oversight.get("clinical_authority_status") != "EXTERNALLY_DOCUMENTED" and oversight.get(
        "clinical_authority_ref"
    ):
        errors.append(
            "SR-04: clinical_authority_ref proibido sem clinical_authority_status=EXTERNALLY_DOCUMENTED"
        )

    # SR-05 / F07: COU_MIGRATION_RECORD sem herança automática
    migration = payload.get("cou_migration_record")
    if isinstance(migration, dict):
        try:
            validate_ex_i03_real_utc_nanoseconds(migration.get("migrated_at"))
        except ValueError as exc:
            errors.append(f"SR-05: {exc}")
        if migration.get("automatic_evidence_inheritance_allowed") is not False:
            errors.append("SR-05: herança automática de evidência proibida em COU_MIGRATION_RECORD")
        if migration.get("source_cou_digest") == migration.get("destination_cou_digest"):
            errors.append(
                "SR-05: source_cou_digest e destination_cou_digest devem diferir em migração de COU"
            )
        if migration.get(
            "evidence_transfer_disposition"
        ) == "TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE" and not migration.get(
            "bridging_test_record_ref"
        ):
            errors.append(
                "SR-05: TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE exige bridging_test_record_ref"
            )

    return errors


# ---------------------------------------------------------------------------
# Camada 4 — Evidence / Integrity Verifier
# ---------------------------------------------------------------------------


def validate_l4_integrity_record(
    payload: dict[str, Any],
    *,
    require_cryptographic_match: bool = False,
) -> list[str]:
    """Camada 4: separa DIGEST_FORMAT_VALID de DIGEST_MATCH e verifica referências externas."""
    errors: list[str] = []
    state = payload.get("digest_verification_state")
    if state == "DIGEST_MISMATCH":
        errors.append("L4: DIGEST_MISMATCH rejeitado fail-closed")
    if require_cryptographic_match and state != "DIGEST_MATCH":
        errors.append(
            f"L4: correspondência criptográfica exige DIGEST_MATCH (obtido {state!r}; "
            "DIGEST_FORMAT_VALID != DIGEST_MATCH)"
        )
    if not payload.get("evidence_assessment", {}).get("evidence_assessment_ref"):
        errors.append("L4: evidence_assessment_ref obrigatório para verificação externa")
    return errors


# ---------------------------------------------------------------------------
# Construtor de payloads v0.2
# ---------------------------------------------------------------------------


def _valid_cou_payload(
    *,
    domain: str = "DRUG_DISCOVERY",
    maturity_stage: str = "B1",
    primary_framework: str = "ASME_VV40",
    dime_v3_applicability: str = "NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK",
    use_category: str = "PRECLINICAL_DECISION_SUPPORT",
    decision_role: str = "PRIORITIZATION_ASSIST",
    risk_level: str = "MEDIUM",
    decision_consequence: str = "MEDIUM",
    required_evidence_level: str = "B2",
    claim_type: str = "PRIORITIZATION",
    output_type: str = "RANKING_SCORE",
    evidence_origin: str = "SYNTHETIC",
    human_oversight_required: bool = True,
    execution_status: str = "NOT_EXECUTED",
    oversight_evidence_ref: str | None = None,
    clinical_authority_status: str = "NOT_GRANTED",
    clinical_authority_ref: str | None = None,
    is_synthetic: bool = True,
    source_type: str = "SYNTHETIC",
    transformation_type: str = "FHIR_TO_OMOP",
    semantic_loss_status: str = "ASSESSED_PRESENT",
    semantic_loss_declared: list[str] | None = None,
    cou_migration_record: dict[str, Any] | None = None,
    digest_verification_state: str = "DIGEST_MATCH",
    created_at: str = "2026-12-30T14:25:36.123456789Z",
) -> dict[str, Any]:
    """Constrói um payload CONTEXT_OF_USE_RECORD v0.2 válido para o domínio especificado."""
    transformation: dict[str, Any] = {
        "transformation_type": transformation_type,
        "transformation_version": "1.0.0",
        "transformation_ref": "tx-biomed-001",
        "mapping_spec_ref": "map-biomed-spec-v1",
        "semantic_loss_status": semantic_loss_status,
    }
    if semantic_loss_status == "ASSESSED_PRESENT":
        transformation["semantic_loss_declared"] = (
            semantic_loss_declared
            if semantic_loss_declared is not None
            else [
                "FHIR_EXTENSION_PROVENANCE_DROPPED_IN_OMOP_CDM_V5_4",
                "GRANULAR_FHIR_OBSERVATION_STATUS_COLLAPSED",
            ]
        )
        transformation["assessment_method_ref"] = "method-semantic-audit-v1"
    elif semantic_loss_status == "ASSESSED_NONE":
        transformation["semantic_loss_declared"] = []
        transformation["assessment_method_ref"] = "method-semantic-audit-v1"

    dnp: set[str] = {"DNP-01", "DNP-02", "DNP-04", "DNP-06", "DNP-07", "DNP-09", "DNP-10"}
    if domain == "DIGITAL_BIOMARKERS" and claim_type == "DIAGNOSTIC":
        dnp.add("DNP-03")
    if evidence_origin in {"SYNTHETIC", "MIXED_SYNTHETIC_AND_REAL"} or is_synthetic:
        dnp.add("DNP-05")
    if evidence_origin == "RETROSPECTIVE_REAL" or maturity_stage == "B3":
        dnp.add("DNP-08")
    if output_type in {"EXTRAPOLATED_SCORE", "CROSS_COHORT_PREDICTION"} or (
        cou_migration_record is not None
        and cou_migration_record.get("evidence_transfer_disposition")
        != "TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE"
    ):
        dnp.add("DNP-11")
    if semantic_loss_status in {"NOT_ASSESSED", "ASSESSED_PRESENT"}:
        dnp.add("DNP-12")

    oversight: dict[str, Any] = {
        "required": human_oversight_required,
        "responsible_role": "Especialista biomédico independente qualificado",
        "review_points": ["REVISAO_PRE_PROMOCAO"] if human_oversight_required else [],
        "override_authority": "HUMAN_ONLY",
        "execution_status": execution_status,
        "clinical_authority_status": clinical_authority_status,
    }
    if oversight_evidence_ref is not None:
        oversight["oversight_evidence_ref"] = oversight_evidence_ref
    if clinical_authority_ref is not None:
        oversight["clinical_authority_ref"] = clinical_authority_ref

    payload: dict[str, Any] = {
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
        "cou_id": f"cou-{domain.lower()}-2026-0001",
        "cou_version": "0.2.0",
        "cou_status": "SPECIFIED_DRAFT",
        "domain": domain,
        "question_of_interest": (
            "Avaliar se o escore pré-clínico prioriza candidatos moleculares sem "
            "reivindicar eficácia ou segurança clínica em humanos."
        ),
        "intended_use": {
            "summary": "Apoio exploratório pré-implementação sob revisão especialista.",
            "use_category": use_category,
            "maturity_stage": maturity_stage,
            "prohibited_clinical_claims": [
                "NO_DIAGNOSTIC_OR_THERAPEUTIC_CLAIM",
                "NO_REGULATORY_QUALIFICATION_CLAIM",
            ],
        },
        "decision_context": {
            "decision_role": decision_role,
            "risk_level": risk_level,
            "decision_consequence": decision_consequence,
            "model_influence": "LOW",
            "prohibited_decisions": [
                "AUTONOMOUS_CLINICAL_PRESCRIPTION",
                "UNSUPERVISED_PATIENT_TRIAGE",
            ],
            "autonomous_clinical_action_allowed": False,
        },
        "population": {
            "target_population": "Coorte de referência não intervencionista delimitada em protocolo.",
            "inclusion_criteria": ["IDADE_ADULTA_DOCUMENTADA", "REGISTRO_CONSENTIMENTO_VALIDO"],
            "exclusion_criteria": ["EMERGENCIA_CLINICA_AGUDA"],
            "out_of_scope_populations": ["PEDIATRIA_NAO_AVALIADA", "GESTANTES_FORA_DE_ESCOPO"],
        },
        "data_sources": [
            {
                "source_id": "src-biomed-001",
                "source_type": source_type,
                "is_synthetic": is_synthetic,
                "transformation": transformation,
                "provenance_digest": "sha256:" + "a" * 64,
            }
        ],
        "endpoints": [
            {
                "endpoint_id": "ep-primary-001",
                "endpoint_type": "EXPLORATORY",
                "metric_name": "calibration_brier_score_preclinical",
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
            "required_evidence_level": required_evidence_level,
            "achieved_evidence_level": maturity_stage,
            "evidence_assessment_ref": "assess-biomed-2026-0001",
        },
        "dnp_derivation_inputs": {
            "claim_type": claim_type,
            "output_type": output_type,
            "evidence_origin": evidence_origin,
        },
        "validation_profile": {
            "primary_framework": primary_framework,
            "dime_v3_applicability": dime_v3_applicability,
            "secondary_frameworks": ["TRIPOD_AI"],
            "independent_verification_required": True,
            "self_validation_allowed": False,
        },
        "does_not_prove": sorted(dnp),
        "human_oversight": oversight,
        "created_at": created_at,
        "cou_digest": "sha256:" + "c" * 64,
        "digest_verification_state": digest_verification_state,
        "signature_refs": [
            {
                "signature_id": "sig-cou-0001",
                "signer_principal_id": "principal-biomed-governance-01",
                "signer_role": "Revisor de governança científica",
                "auth_contract_ref": EXPECTED_AUTH_REF,
                "decision_signature": {
                    "algorithm": "Ed25519",
                    "key_id": "kid-biomed-gov-2026-01",
                    "signature": "d" * 128,
                },
            }
        ],
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": EXPECTED_AUTH_REF,
            "evidence_policy_path": POLICY_REL_PATH.as_posix(),
            "composition_mode": "READ_ONLY_IMMUTABLE_REF",
        },
    }
    if cou_migration_record is not None:
        payload["cou_migration_record"] = cou_migration_record
    return payload


def _valid_migration_record(
    *,
    disposition: str = "REASSESSMENT_REQUIRED",
    bridging_ref: str | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "record_type": "COU_MIGRATION_RECORD",
        "migration_id": "mig-cou-2026-0001",
        "source_cou_id": "cou-drug_discovery-2026-0001",
        "source_cou_version": "0.1.0",
        "source_cou_digest": "sha256:" + "1" * 64,
        "destination_cou_id": "cou-drug_discovery-2026-0001",
        "destination_cou_version": "0.2.0",
        "destination_cou_digest": "sha256:" + "2" * 64,
        "change_summary": "Migração estrutural para v0.2 sem herança automática de evidência.",
        "evidence_transfer_disposition": disposition,
        "automatic_evidence_inheritance_allowed": False,
        "migrated_at": "2026-12-30T15:00:00.000000000Z",
    }
    if bridging_ref is not None:
        record["bridging_test_record_ref"] = bridging_ref
    return record


def validate_biomedical_cou_contract(repo_root: Path) -> None:
    """Valida o contrato ARKHE-BIOMEDICAL-COU-001 (v0.2, 4 camadas) em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    policy_path = repo_root / POLICY_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")
    if not policy_path.is_file():
        raise ValueError(f"FAIL_CLOSED: política da Camada 2 ausente: {POLICY_REL_PATH.as_posix()}")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    contract = schema.get("x-arkhe-contract", {})
    if contract.get("contract_id") != "ARKHE-BIOMEDICAL-COU-001":
        errors.append("x-arkhe-contract.contract_id divergente")
    if contract.get("record_type") != "CONTEXT_OF_USE_RECORD":
        errors.append("x-arkhe-contract.record_type deve ser CONTEXT_OF_USE_RECORD")
    if contract.get("version") != "0.2.0":
        errors.append("x-arkhe-contract.version deve ser 0.2.0")

    if tuple(contract.get("semantic_resolutions_covered", [])) != EXPECTED_SR_CODES:
        errors.append("x-arkhe-contract.semantic_resolutions_covered deve conter SR-01..SR-05")
    if "F07" not in contract.get("auxiliary_findings_covered", []):
        errors.append("x-arkhe-contract.auxiliary_findings_covered deve conter F07")
    if tuple(contract.get("enforcement_layers", [])) != EXPECTED_ENFORCEMENT_LAYERS:
        errors.append("x-arkhe-contract.enforcement_layers deve declarar as 4 camadas")

    locks = contract.get("epistemic_locks", {})
    for lock_key, expected_val in EXPECTED_EPISTEMIC_LOCKS.items():
        if locks.get(lock_key) != expected_val:
            errors.append(
                f"trava epistêmica {lock_key}={expected_val} ausente ou adulterada em x-arkhe-contract"
            )

    covered = set(contract.get("requirements_covered", []))
    missing_reqs = [req for req in EXPECTED_REQUIREMENTS if req not in covered]
    if missing_reqs:
        errors.append(f"requisitos COU ausentes em x-arkhe-contract: {missing_reqs}")

    fw_enum = (
        schema.get("$defs", {})
        .get("ValidationProfileSpec", {})
        .get("properties", {})
        .get("primary_framework", {})
        .get("enum", [])
    )
    if "DiMe_V3" not in fw_enum or "DiMe_V3_PLUS" not in fw_enum:
        errors.append("primary_framework deve incluir DiMe_V3 e DiMe_V3_PLUS")
    for legacy_fw in ("V3", "V3+", "DIME_V3"):
        if legacy_fw in fw_enum:
            errors.append(f"primary_framework contém enum legado proibido: {legacy_fw}")

    if "CouMigrationRecord" not in schema.get("$defs", {}):
        errors.append("$defs.CouMigrationRecord ausente (SR-05/F07)")

    refs = contract.get("immutable_contract_refs", {})
    if refs.get("provenance") != EXPECTED_PROVENANCE_REF:
        errors.append("referência imutável para AOS-PROVENANCE-001 ausente ou divergente")
    if refs.get("auth") != EXPECTED_AUTH_REF:
        errors.append("referência imutável para AOS-AUTH-001 ausente ou divergente")
    if refs.get("evidence_policy") != POLICY_REL_PATH.as_posix():
        errors.append("referência imutável para política da Camada 2 ausente ou divergente")

    dep_gov = policy.get("deployment_governance")
    if not isinstance(dep_gov, dict):
        errors.append(
            "política da Camada 2 sem bloco deployment_governance (DEP-I01..DEP-I08 / G7)"
        )
    else:
        if dep_gov.get("deployment_guide_ref") != EXPECTED_DEPLOYMENT_GUIDE_REF:
            errors.append(
                "deployment_governance.deployment_guide_ref divergente de "
                f"{EXPECTED_DEPLOYMENT_GUIDE_REF}"
            )
        manifest_ref = dep_gov.get("registry_manifest_ref")
        if manifest_ref != EXPECTED_REGISTRY_MANIFEST_REF:
            errors.append(
                "deployment_governance.registry_manifest_ref deve apontar para o SSOT "
                f"{EXPECTED_REGISTRY_MANIFEST_REF} (obtido={manifest_ref!r})"
            )
        if "invariant_definitions" in dep_gov:
            errors.append(
                "deployment_governance.invariant_definitions proibido na política "
                "(SSOT único em ARKHE-BIOMEDICAL-SCHEMA-REGISTRY-MANIFEST-v0.1.json)"
            )
        if tuple(dep_gov.get("invariants", [])) != EXPECTED_DEP_INVARIANTS:
            errors.append(
                "deployment_governance.invariants deve declarar exatamente DEP-I01..DEP-I08"
            )
        if isinstance(manifest_ref, str) and manifest_ref == EXPECTED_REGISTRY_MANIFEST_REF:
            manifest_path = repo_root / manifest_ref
            if not manifest_path.is_file():
                errors.append(
                    f"manifesto SSOT referenciado por registry_manifest_ref ausente: {manifest_ref}"
                )
            else:
                manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest_invs = manifest_doc.get("invariants", [])
                manifest_inv_ids = tuple(
                    item.get("id") for item in manifest_invs if isinstance(item, dict)
                )
                if manifest_inv_ids != EXPECTED_DEP_INVARIANTS:
                    errors.append(
                        "manifesto SSOT deve definir exatamente DEP-I01..DEP-I08 em invariants"
                    )
                for item in manifest_invs:
                    if isinstance(item, dict):
                        desc = item.get("description")
                        if not isinstance(desc, str) or not desc.strip():
                            errors.append(
                                f"manifesto SSOT sem description válida para {item.get('id')!r}"
                            )
        if dep_gov.get("gate_status", {}).get("G7") != EXPECTED_DEPLOYMENT_G7_STATE:
            errors.append("deployment_governance.gate_status.G7 deve ser NOT_AUTHORIZED")
        auth_locks = dep_gov.get("authorization_locks", {})
        if auth_locks.get("G7") != EXPECTED_DEPLOYMENT_G7_STATE:
            errors.append("deployment_governance.authorization_locks.G7 deve ser NOT_AUTHORIZED")
        if auth_locks.get("DEPLOYMENT") != "NOT_AUTHORIZED":
            errors.append(
                "deployment_governance.authorization_locks.DEPLOYMENT deve ser NOT_AUTHORIZED"
            )

    validator = _build_l1_validator(repo_root, schema)
    sample = _valid_cou_payload()
    l1_errs = list(validator.iter_errors(sample))
    if l1_errs:
        errors.append(f"payload positivo válido rejeitado na Camada 1: {l1_errs[0].message}")
    _, _, l2_errs = resolve_l2_policy(policy, sample)
    if l2_errs:
        errors.append(f"payload positivo válido rejeitado na Camada 2: {l2_errs[0]}")
    l3_errs = validate_l3_semantic_record(sample)
    if l3_errs:
        errors.append(f"payload positivo válido rejeitado na Camada 3: {l3_errs[0]}")
    l4_errs = validate_l4_integrity_record(sample, require_cryptographic_match=True)
    if l4_errs:
        errors.append(f"payload positivo válido rejeitado na Camada 4: {l4_errs[0]}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de ARKHE-BIOMEDICAL-COU-001:\n - {joined}")


def _validate_all_4_layers(
    payload: dict[str, Any],
    *,
    require_cryptographic_match: bool = False,
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Executa Camadas 1, 2, 3 e 4 separadamente sobre um payload concreto."""
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    policy = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    validator = _build_l1_validator(REPO_ROOT, schema)
    l1_errors = [err.message for err in validator.iter_errors(payload)]
    _, _, l2_errors = resolve_l2_policy(policy, payload)
    l3_errors = validate_l3_semantic_record(payload)
    l4_errors = validate_l4_integrity_record(
        payload, require_cryptographic_match=require_cryptographic_match
    )
    return l1_errors, l2_errors, l3_errors, l4_errors


# ---------------------------------------------------------------------------
# Testes Consumidores e Estruturais
# ---------------------------------------------------------------------------


def test_biomedical_cou_contract_fail_closed() -> None:
    """Teste consumidor principal: valida contrato v0.2 e política da Camada 2 em docs/contracts/."""
    validate_biomedical_cou_contract(REPO_ROOT)


def test_biomedical_cou_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Remoção do arquivo de schema deve falhar fechado imediatamente."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_biomedical_cou_contract(tmp_path)


def test_biomedical_cou_fails_closed_when_policy_missing(tmp_path: Path) -> None:
    """Remoção da política versionada da Camada 2 deve falhar fechado imediatamente."""
    dst = tmp_path / SCHEMA_REL_PATH
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED: política da Camada 2 ausente"):
        validate_biomedical_cou_contract(tmp_path)


@pytest.mark.parametrize(
    ("lock_key", "tampered_value"),
    [
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("ARCHITECTURE", "FROZEN"),
        ("CLINICAL_VALIDATION", "ESTABLISHED"),
        ("REGULATORY_QUALIFICATION", "ESTABLISHED"),
        ("REAL_PARTICIPANT_DATA", "ACQUIRED"),
        ("V3_SCOPE", "V3_PREGATE_NON_CLINICAL"),
    ],
)
def test_biomedical_cou_fails_closed_when_schema_epistemic_lock_tampered(
    tmp_path: Path,
    lock_key: str,
    tampered_value: str,
) -> None:
    """Promoção indevida de trava epistêmica ou regressão de V3_SCOPE no schema deve falhar fechado."""
    for rel in (
        SCHEMA_REL_PATH,
        POLICY_REL_PATH,
        REGISTRY_MANIFEST_REL_PATH,
        PROVENANCE_SCHEMA_REL_PATH,
        AUTH_SCHEMA_REL_PATH,
    ):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    target = tmp_path / SCHEMA_REL_PATH
    schema = json.loads(target.read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["epistemic_locks"][lock_key] = tampered_value
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match=f"trava epistêmica {lock_key}="):
        validate_biomedical_cou_contract(tmp_path)


def test_biomedical_cou_fails_closed_when_sr_coverage_removed(tmp_path: Path) -> None:
    """Ausência de SR-01..SR-05 no schema COU deve falhar fechado."""
    for rel in (
        SCHEMA_REL_PATH,
        POLICY_REL_PATH,
        REGISTRY_MANIFEST_REL_PATH,
        PROVENANCE_SCHEMA_REL_PATH,
        AUTH_SCHEMA_REL_PATH,
    ):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    target = tmp_path / SCHEMA_REL_PATH
    schema = json.loads(target.read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["semantic_resolutions_covered"] = ["SR-01", "SR-02"]
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="SR-01..SR-05"):
        validate_biomedical_cou_contract(tmp_path)


@pytest.mark.parametrize("keyword", ["additionalProperties", "unevaluatedProperties"])
def test_biomedical_cou_fails_closed_when_closed_object_guard_removed(
    tmp_path: Path,
    keyword: str,
) -> None:
    """Remover additionalProperties: false ou unevaluatedProperties: false deve falhar fechado."""
    for rel in (
        SCHEMA_REL_PATH,
        POLICY_REL_PATH,
        REGISTRY_MANIFEST_REL_PATH,
        PROVENANCE_SCHEMA_REL_PATH,
        AUTH_SCHEMA_REL_PATH,
    ):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    target = tmp_path / SCHEMA_REL_PATH
    schema = json.loads(target.read_text(encoding="utf-8"))
    schema["$defs"]["TransformationSpec"].pop(keyword)
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match=f"sem {keyword}: false"):
        validate_biomedical_cou_contract(tmp_path)


@pytest.mark.parametrize(
    ("label", "mutator", "expected_match"),
    [
        (
            "missing_deployment_governance_block",
            lambda p: p.pop("deployment_governance", None),
            "deployment_governance",
        ),
        (
            "missing_registry_manifest_ref",
            lambda p: p["deployment_governance"].pop("registry_manifest_ref", None),
            "registry_manifest_ref",
        ),
        (
            "tampered_registry_manifest_ref",
            lambda p: p["deployment_governance"].__setitem__(
                "registry_manifest_ref", "docs/contracts/OTHER-MANIFEST.json"
            ),
            "registry_manifest_ref",
        ),
        (
            "reintroduced_duplicate_invariant_definitions",
            lambda p: p["deployment_governance"].__setitem__(
                "invariant_definitions",
                {"DEP-I03": "Definição permutada divergente na política."},
            ),
            "invariant_definitions proibido na política",
        ),
        (
            "missing_dep_i08_invariant",
            lambda p: p["deployment_governance"]["invariants"].remove("DEP-I08"),
            "DEP-I01..DEP-I08",
        ),
        (
            "tampered_gate_status_g7_authorized",
            lambda p: p["deployment_governance"]["gate_status"].__setitem__("G7", "AUTHORIZED"),
            r"gate_status\.G7 deve ser NOT_AUTHORIZED",
        ),
        (
            "tampered_authorization_locks_g7_authorized",
            lambda p: p["deployment_governance"]["authorization_locks"].__setitem__(
                "G7", "AUTHORIZED"
            ),
            r"authorization_locks\.G7 deve ser NOT_AUTHORIZED",
        ),
        (
            "tampered_authorization_locks_deployment_authorized",
            lambda p: p["deployment_governance"]["authorization_locks"].__setitem__(
                "DEPLOYMENT", "AUTHORIZED"
            ),
            r"authorization_locks\.DEPLOYMENT deve ser NOT_AUTHORIZED",
        ),
    ],
)
def test_biomedical_cou_fails_closed_when_policy_deployment_governance_tampered(
    tmp_path: Path,
    label: str,
    mutator: Any,
    expected_match: str,
) -> None:
    """Remoção de registry_manifest_ref, redefinição duplicada, omissão de DEP-I* ou promoção de G7 falha fechado."""
    for rel in (
        SCHEMA_REL_PATH,
        POLICY_REL_PATH,
        REGISTRY_MANIFEST_REL_PATH,
        PROVENANCE_SCHEMA_REL_PATH,
        AUTH_SCHEMA_REL_PATH,
    ):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    policy_target = tmp_path / POLICY_REL_PATH
    policy = json.loads(policy_target.read_text(encoding="utf-8"))
    mutator(policy)
    policy_target.write_text(json.dumps(policy, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match=expected_match):
        validate_biomedical_cou_contract(tmp_path)


# ---------------------------------------------------------------------------
# Testes Positivos nas 4 Camadas
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        (
            "drug_discovery_b0_synthetic_not_applicable_v3",
            _valid_cou_payload(
                domain="DRUG_DISCOVERY",
                maturity_stage="B0",
                primary_framework="FDA_MIDD_CREDIBILITY",
                dime_v3_applicability="NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK",
                decision_consequence="LOW",
                required_evidence_level="B1",
                is_synthetic=True,
                source_type="SYNTHETIC",
                semantic_loss_status="NOT_ASSESSED",
            ),
        ),
        (
            "clinical_trials_b3_real_clinical_workflow_oversight_executed",
            _valid_cou_payload(
                domain="CLINICAL_TRIALS",
                maturity_stage="B3",
                primary_framework="ICH_E9_R1_ESTIMAND",
                dime_v3_applicability="NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK",
                use_category="CLINICAL_WORKFLOW_SUPPORT",
                decision_role="CLINICAL_WORKFLOW_SUPPORT",
                risk_level="HIGH",
                decision_consequence="HIGH",
                required_evidence_level="B3",
                evidence_origin="RETROSPECTIVE_REAL",
                human_oversight_required=True,
                execution_status="EXECUTED",
                oversight_evidence_ref="ev-oversight-2026-001",
                clinical_authority_status="EXTERNALLY_DOCUMENTED",
                clinical_authority_ref="auth-clin-2026-001",
                is_synthetic=False,
                source_type="CLINICAL_TRIAL_COHORT",
                transformation_type="CDISC_SDTM_TO_ADAM",
                semantic_loss_status="ASSESSED_NONE",
            ),
        ),
        (
            "digital_biomarkers_dime_v3_diagnostic_leap_day",
            _valid_cou_payload(
                domain="DIGITAL_BIOMARKERS",
                maturity_stage="B2",
                primary_framework="DiMe_V3",
                dime_v3_applicability="ALLOWED_PRIMARY_FRAMEWORK",
                use_category="BIOMARKER_DEVELOPMENT",
                decision_role="NON_DIAGNOSTIC_MONITORING",
                risk_level="LOW",
                decision_consequence="LOW",
                required_evidence_level="B1",
                claim_type="DIAGNOSTIC",
                output_type="DIGITAL_MEASURE",
                evidence_origin="SYNTHETIC",
                human_oversight_required=False,
                execution_status="NOT_APPLICABLE",
                is_synthetic=True,
                source_type="SYNTHETIC",
                transformation_type="SIGNAL_PREPROCESSING",
                semantic_loss_status="ASSESSED_NONE",
                created_at="2024-02-29T23:59:59.987654321Z",
            ),
        ),
        (
            "digital_biomarkers_dime_v3_plus_with_cou_migration_record",
            _valid_cou_payload(
                domain="DIGITAL_BIOMARKERS",
                maturity_stage="B3",
                primary_framework="DiMe_V3_PLUS",
                dime_v3_applicability="ALLOWED_PRIMARY_FRAMEWORK",
                use_category="BIOMARKER_DEVELOPMENT",
                decision_role="NON_DIAGNOSTIC_MONITORING",
                risk_level="MEDIUM",
                decision_consequence="MEDIUM",
                required_evidence_level="B2",
                evidence_origin="RETROSPECTIVE_REAL",
                is_synthetic=False,
                source_type="WEARABLE_SENSOR",
                transformation_type="SIGNAL_PREPROCESSING",
                semantic_loss_status="ASSESSED_NONE",
                cou_migration_record=_valid_migration_record(disposition="REASSESSMENT_REQUIRED"),
            ),
        ),
    ],
)
def test_biomedical_cou_accepts_valid_domain_payloads(
    label: str,
    payload: dict[str, Any],
) -> None:
    """Aceita payloads conformes nas 4 camadas em todos os domínios."""
    l1, l2, l3, l4 = _validate_all_4_layers(payload, require_cryptographic_match=True)
    assert l1 == [], f"L1 rejeitou payload válido ({label}): {l1}"
    assert l2 == [], f"L2 rejeitou payload válido ({label}): {l2}"
    assert l3 == [], f"L3 rejeitou payload válido ({label}): {l3}"
    assert l4 == [], f"L4 rejeitou payload válido ({label}): {l4}"


# ---------------------------------------------------------------------------
# Testes Negativos Separados por Camada (L1, L2, L3, L4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "base_payload", "mutator"),
    [
        (
            "l1_legacy_v3_enum_rejected_even_in_digital_biomarkers",
            _valid_cou_payload(
                domain="DIGITAL_BIOMARKERS",
                primary_framework="DiMe_V3",
                dime_v3_applicability="ALLOWED_PRIMARY_FRAMEWORK",
            ),
            lambda p: p["validation_profile"].__setitem__("primary_framework", "V3"),
        ),
        (
            "l1_legacy_v3_plus_enum_rejected_even_in_digital_biomarkers",
            _valid_cou_payload(
                domain="DIGITAL_BIOMARKERS",
                primary_framework="DiMe_V3_PLUS",
                dime_v3_applicability="ALLOWED_PRIMARY_FRAMEWORK",
            ),
            lambda p: p["validation_profile"].__setitem__("primary_framework", "V3+"),
        ),
        (
            "l1_legacy_uppercase_dime_v3_rejected",
            _valid_cou_payload(
                domain="DIGITAL_BIOMARKERS",
                primary_framework="DiMe_V3",
                dime_v3_applicability="ALLOWED_PRIMARY_FRAMEWORK",
            ),
            lambda p: p["validation_profile"].__setitem__("primary_framework", "DIME_V3"),
        ),
        (
            "l1_dime_v3_forbidden_in_drug_discovery",
            _valid_cou_payload(domain="DRUG_DISCOVERY"),
            lambda p: p["validation_profile"].__setitem__("primary_framework", "DiMe_V3"),
        ),
        (
            "l1_dime_v3_plus_forbidden_in_clinical_trials",
            _valid_cou_payload(
                domain="CLINICAL_TRIALS",
                maturity_stage="B3",
                primary_framework="ICH_E9_R1_ESTIMAND",
                evidence_origin="RETROSPECTIVE_REAL",
                is_synthetic=False,
                source_type="CLINICAL_TRIAL_COHORT",
            ),
            lambda p: p["validation_profile"].__setitem__("primary_framework", "DiMe_V3_PLUS"),
        ),
        (
            "l1_synthetic_forbidden_at_b3",
            _valid_cou_payload(maturity_stage="B2", is_synthetic=True, source_type="SYNTHETIC"),
            lambda p: p["intended_use"].__setitem__("maturity_stage", "B3"),
        ),
        (
            "l1_clinical_workflow_requires_risk_level_assessed",
            _valid_cou_payload(
                use_category="CLINICAL_WORKFLOW_SUPPORT",
                risk_level="HIGH",
                human_oversight_required=True,
            ),
            lambda p: p["decision_context"].__setitem__("risk_level", "UNASSESSED"),
        ),
        (
            "l1_clinical_workflow_requires_oversight_true",
            _valid_cou_payload(
                decision_role="CLINICAL_WORKFLOW_SUPPORT",
                risk_level="HIGH",
                human_oversight_required=True,
            ),
            lambda p: p["human_oversight"].__setitem__("required", False),
        ),
        (
            "l1_cou_migration_transfer_accepted_requires_bridging_ref",
            _valid_cou_payload(
                cou_migration_record=_valid_migration_record(
                    disposition="TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE",
                    bridging_ref="bridge-001",
                )
            ),
            lambda p: p["cou_migration_record"].pop("bridging_test_record_ref"),
        ),
        (
            "l1_extra_root_property_rejected",
            _valid_cou_payload(),
            lambda p: p.__setitem__("unexpected_root_field", "tamper"),
        ),
    ],
)
def test_layer1_json_schema_rejects_structural_violations(
    label: str,
    base_payload: dict[str, Any],
    mutator: Any,
) -> None:
    """Camada 1 (JSON Schema Draft 2020-12) deve rejeitar violações estruturais e de enum."""
    payload = copy.deepcopy(base_payload)
    mutator(payload)
    l1_errors, _, _, _ = _validate_all_4_layers(payload)
    assert l1_errors, f"L1 deveria rejeitar ({label})"


def test_layer2_policy_resolver_returns_policy_undefined_for_unlisted_consequence() -> None:
    """Camada 2 (SR-01): decision_consequence não listado retorna POLICY_UNDEFINED."""
    policy = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    payload = _valid_cou_payload()
    payload["decision_context"]["decision_consequence"] = "UNLISTED_EXPERIMENTAL"
    required_level, _, l2_errors = resolve_l2_policy(policy, payload)
    assert required_level == "POLICY_UNDEFINED"
    assert any("POLICY_UNDEFINED" in err for err in l2_errors)


def test_layer2_policy_resolver_returns_dnp_assessment_incomplete_on_missing_predicate() -> None:
    """Camada 2 (SR-02): predicado ausente na tupla mínima retorna DNP_ASSESSMENT_INCOMPLETE."""
    policy = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    payload = _valid_cou_payload()
    payload["dnp_derivation_inputs"].pop("output_type")
    _, _, l2_errors = resolve_l2_policy(policy, payload)
    assert any("DNP_ASSESSMENT_INCOMPLETE" in err for err in l2_errors)


def test_layer2_b_level_promotion_never_removes_dnp_05_07_11_12() -> None:
    """Camada 2: promoção de B-level nunca remove DNP-05, DNP-07, DNP-11 ou DNP-12."""
    policy = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    payload = _valid_cou_payload(
        maturity_stage="B2",
        output_type="EXTRAPOLATED_SCORE",
        evidence_origin="SYNTHETIC",
        semantic_loss_status="NOT_ASSESSED",
    )
    # Simula promoção de achieved_evidence_level mantendo os mesmos predicados
    payload["evidence_assessment"]["achieved_evidence_level"] = "B5"
    _, required_dnp, _ = resolve_l2_policy(policy, payload)
    for code in NON_REMOVABLE_DNP_ON_PROMOTION:
        assert code in required_dnp, f"promoção de B-level não pode remover {code}"
    # DNP-06 aplica-se a DRUG_DISCOVERY sem impor DiMe_V3
    assert "DNP-06" in required_dnp
    assert payload["validation_profile"]["primary_framework"] != "DiMe_V3"


def test_layer3_semantic_validator_ex_i03_catches_impossible_calendar_date_after_l1_regex() -> None:
    """Camada 3 (EX-I03): regex da Camada 1 ≠ validação calendárica real (2026-02-31)."""
    payload = _valid_cou_payload(created_at="2026-02-31T14:25:36.123456789Z")
    l1_errors, _, l3_errors, _ = _validate_all_4_layers(payload)
    assert l1_errors == [], "Camada 1 valida apenas regex sintática; calendário real é Camada 3"
    assert any("EX-I03" in err for err in l3_errors), "Camada 3 (EX-I03) deve rejeitar 2026-02-31"


def test_layer3_semantic_validator_mandates_dnp12_when_semantic_loss_not_assessed() -> None:
    """Camada 3 (SR-03): semantic_loss_status == NOT_ASSESSED sem DNP-12 falha fechado."""
    payload = _valid_cou_payload(semantic_loss_status="NOT_ASSESSED")
    payload["does_not_prove"].remove("DNP-12")
    _, l2_errors, l3_errors, _ = _validate_all_4_layers(payload)
    assert any("DNP-12" in err for err in l2_errors)
    assert any("DNP-12" in err for err in l3_errors)


def test_layer3_semantic_validator_separates_human_oversight_axes() -> None:
    """Camada 3 (SR-04): separa declaração, execução e autoridade clínica em human_oversight."""
    payload = _valid_cou_payload(
        human_oversight_required=True,
        execution_status="NOT_EXECUTED",
        oversight_evidence_ref="ev-premature-001",
    )
    _, _, l3_errors, _ = _validate_all_4_layers(payload)
    assert any("oversight_evidence_ref" in err for err in l3_errors)

    payload2 = _valid_cou_payload(
        clinical_authority_status="NOT_GRANTED",
        clinical_authority_ref="auth-premature-001",
    )
    _, _, l3_errors2, _ = _validate_all_4_layers(payload2)
    assert any("clinical_authority_ref" in err for err in l3_errors2)


def test_layer4_integrity_verifier_separates_digest_format_valid_from_digest_match() -> None:
    """Camada 4: DIGEST_FORMAT_VALID nunca equivale a DIGEST_MATCH; DIGEST_MISMATCH falha fechado."""
    payload_format_only = _valid_cou_payload(digest_verification_state="DIGEST_FORMAT_VALID")
    l1, l2, l3, l4_strict = _validate_all_4_layers(
        payload_format_only, require_cryptographic_match=True
    )
    assert l1 == [] and l2 == [] and l3 == []
    assert any("DIGEST_FORMAT_VALID != DIGEST_MATCH" in err for err in l4_strict)

    payload_mismatch = _valid_cou_payload(digest_verification_state="DIGEST_MISMATCH")
    _, _, _, l4_mismatch = _validate_all_4_layers(payload_mismatch)
    assert any("DIGEST_MISMATCH" in err for err in l4_mismatch)


@pytest.mark.parametrize("suffix", ["\n", "\r"])
def test_ex_i03_utc_timestamp_rejects_trailing_line_breaks(suffix: str) -> None:
    """Falha se UTC_9_DIGITS_RE regredir de \\A...\\Z + fullmatch()."""
    trailing_ts = f"2026-12-31T14:25:36.123456789Z{suffix}"
    with pytest.raises(ValueError, match="EX-I03"):
        validate_ex_i03_real_utc_nanoseconds(trailing_ts)

    payload = _valid_cou_payload(created_at=trailing_ts)
    l3_errors = validate_l3_semantic_record(payload)
    assert any("EX-I03" in err for err in l3_errors)


def _load_cli_verifier_module() -> Any:
    import importlib.util
    import sys

    module_name = "verify_arkhe_biomedical_contracts"
    if module_name in sys.modules:
        return sys.modules[module_name]
    verifier_path = REPO_ROOT / "scripts/verify_arkhe_biomedical_contracts.py"
    spec = importlib.util.spec_from_file_location(module_name, verifier_path)
    assert spec is not None and spec.loader is not None
    verifier = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = verifier
    spec.loader.exec_module(verifier)
    return verifier


@pytest.mark.parametrize("suffix", ["\n", "\r"])
@pytest.mark.parametrize(
    ("field_name", "digest_state"),
    [
        ("cou_id", "DIGEST_MATCH"),
        ("cou_version", "DIGEST_MATCH"),
        ("cou_digest", "DIGEST_MATCH"),
        ("cou_digest", "DIGEST_FORMAT_VALID"),
        ("cou_digest", "DIGEST_NOT_VERIFIED"),
    ],
)
def test_cli_verifier_validate_cou_record_4_layers_rejects_trailing_line_breaks(
    field_name: str,
    digest_state: str,
    suffix: str,
) -> None:
    """Falha se _find_disallowed_line_break_paths for removida de validate_cou_record_4_layers."""
    verifier = _load_cli_verifier_module()
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    policy = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    cou_validator = _build_l1_validator(REPO_ROOT, schema)

    record = verifier._build_valid_cou_record()
    record["digest_verification_state"] = digest_state
    record[field_name] = f"{record[field_name]}{suffix}"

    violations = verifier.validate_cou_record_4_layers(record, cou_validator, policy)
    codes = [v.code for v in violations]
    assert codes == ["L1_DISALLOWED_LINE_BREAK"], (
        f"esperado L1_DISALLOWED_LINE_BREAK para {field_name}+{suffix!r} ({digest_state}), obtido {codes}"
    )


@pytest.mark.parametrize("digest_state", ["DIGEST_FORMAT_VALID", "DIGEST_NOT_VERIFIED"])
def test_cli_verifier_layer4_enforces_sha256_prefixed_format_for_all_states(
    digest_state: str,
) -> None:
    """Falha se Camada 4 deixar de checar SHA256_PREFIXED_RE.fullmatch() em todos os estados."""
    verifier = _load_cli_verifier_module()
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    policy = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    cou_validator = _build_l1_validator(REPO_ROOT, schema)

    record = verifier._build_valid_cou_record()
    record["digest_verification_state"] = digest_state
    # blake3:<64-hex> passa em PrefixedDigest (L1), mas deve falhar em Camada 4 (SHA-256 obrigatório)
    record["cou_digest"] = "blake3:" + "a" * 64

    violations = verifier.validate_cou_record_4_layers(record, cou_validator, policy)
    codes = [v.code for v in violations]
    assert "L4_INVALID_DIGEST_FORMAT" in codes, (
        f"esperado L4_INVALID_DIGEST_FORMAT para {digest_state}, obtido {codes}"
    )


def test_cou_rejects_synthetic_achieved_b3_plus_and_origin_conflict() -> None:
    """Teste consumidor (Guardrail 1): bloqueia bypass sintético em B3..B6 (L1 + L3) e conflito de origem."""
    verifier = _load_cli_verifier_module()
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    policy = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    cou_validator = _build_l1_validator(REPO_ROOT, schema)

    class _PassthroughL1Validator:
        def iter_errors(self, _instance: dict[str, Any]) -> list[Any]:
            return []

    passthrough_l1 = _PassthroughL1Validator()

    # 1. achieved_evidence_level em B3..B6 com maturity_stage=B1 + is_synthetic=True
    for achieved_level in ("B3", "B4", "B5", "B6"):
        rec_achieved = verifier._build_valid_cou_record(
            maturity_stage="B1",
            is_synthetic=True,
            source_type="SYNTHETIC",
        )
        rec_achieved["evidence_assessment"]["achieved_evidence_level"] = achieved_level
        rec_achieved["cou_digest"] = verifier.compute_cou_digest(rec_achieved)

        l1_errs = list(cou_validator.iter_errors(rec_achieved))
        assert l1_errs, (
            f"L1 deveria rejeitar achieved_evidence_level={achieved_level} com is_synthetic=True"
        )

        full_codes = [
            v.code
            for v in verifier.validate_cou_record_4_layers(rec_achieved, cou_validator, policy)
        ]
        assert "L1_STRUCTURAL_REJECTED" in full_codes, (
            f"L1-L4 deveria rejeitar achieved_evidence_level={achieved_level} em L1, obtido {full_codes}"
        )

        l3_codes = [
            v.code
            for v in verifier.validate_cou_record_4_layers(rec_achieved, passthrough_l1, policy)
        ]
        assert "L3_SYNTHETIC_FORBIDDEN_IN_B3_PLUS" in l3_codes, (
            f"Camada 3 deveria rejeitar achieved_evidence_level={achieved_level} com "
            f"L3_SYNTHETIC_FORBIDDEN_IN_B3_PLUS, obtido {l3_codes}"
        )

    # 2. maturity_stage=B3 com fonte não sintética, mas evidence_origin=SYNTHETIC / MIXED_SYNTHETIC_AND_REAL
    for bad_origin in ("SYNTHETIC", "MIXED_SYNTHETIC_AND_REAL"):
        rec_b3_origin = verifier._build_valid_cou_record(
            domain="DIGITAL_BIOMARKERS",
            maturity_stage="B3",
            primary_framework="DiMe_V3",
            dime_v3_applicability="ALLOWED_PRIMARY_FRAMEWORK",
            is_synthetic=False,
            source_type="EHR_DEIDENTIFIED",
            decision_consequence="HIGH",
            required_level="B3",
        )
        rec_b3_origin["dnp_derivation_inputs"]["evidence_origin"] = bad_origin
        rec_b3_origin["does_not_prove"] = sorted(set(rec_b3_origin["does_not_prove"]) | {"DNP-05"})
        rec_b3_origin["cou_digest"] = verifier.compute_cou_digest(rec_b3_origin)

        l1_errs = list(cou_validator.iter_errors(rec_b3_origin))
        assert l1_errs, f"L1 deveria rejeitar maturity_stage=B3 com evidence_origin={bad_origin}"

        full_codes = [
            v.code
            for v in verifier.validate_cou_record_4_layers(rec_b3_origin, cou_validator, policy)
        ]
        assert "L1_STRUCTURAL_REJECTED" in full_codes, (
            f"L1-L4 deveria rejeitar maturity_stage=B3 + {bad_origin}, obtido {full_codes}"
        )

        l3_codes = [
            v.code
            for v in verifier.validate_cou_record_4_layers(rec_b3_origin, passthrough_l1, policy)
        ]
        assert "L3_SYNTHETIC_FORBIDDEN_IN_B3_PLUS" in l3_codes, (
            f"Camada 3 deveria rejeitar maturity_stage=B3 + {bad_origin} com "
            f"L3_SYNTHETIC_FORBIDDEN_IN_B3_PLUS, obtido {l3_codes}"
        )

    # 3. Contradição: data_sources[].is_synthetic=True com evidence_origin=PROSPECTIVE_REAL (em B1)
    rec_conflict = verifier._build_valid_cou_record(
        maturity_stage="B1",
        is_synthetic=True,
        source_type="SYNTHETIC",
    )
    rec_conflict["dnp_derivation_inputs"]["evidence_origin"] = "PROSPECTIVE_REAL"
    rec_conflict["cou_digest"] = verifier.compute_cou_digest(rec_conflict)

    conflict_codes = [
        v.code for v in verifier.validate_cou_record_4_layers(rec_conflict, cou_validator, policy)
    ]
    assert "L3_EVIDENCE_ORIGIN_DATA_SOURCE_CONFLICT" in conflict_codes, (
        "Camada 3 deveria rejeitar is_synthetic=True com evidence_origin=PROSPECTIVE_REAL "
        f"(obtido {conflict_codes})"
    )


@pytest.mark.parametrize(
    ("label", "is_synthetic", "source_type", "evidence_origin", "extra_real_source"),
    [
        ("synthetic_source_with_prospective_real", True, "SYNTHETIC", "PROSPECTIVE_REAL", False),
        (
            "synthetic_source_with_retrospective_real",
            True,
            "SYNTHETIC",
            "RETROSPECTIVE_REAL",
            False,
        ),
        ("synthetic_source_with_preclinical", True, "SYNTHETIC", "PRECLINICAL", False),
        ("real_source_with_synthetic_origin", False, "PRECLINICAL_ASSAY", "SYNTHETIC", False),
        (
            "real_only_with_mixed_origin",
            False,
            "PRECLINICAL_ASSAY",
            "MIXED_SYNTHETIC_AND_REAL",
            False,
        ),
        ("synthetic_only_with_mixed_origin", True, "SYNTHETIC", "MIXED_SYNTHETIC_AND_REAL", False),
        ("mixed_sources_with_pure_synthetic_origin", True, "SYNTHETIC", "SYNTHETIC", True),
    ],
)
def test_cli_verifier_layer3_rejects_evidence_origin_data_source_conflict(
    label: str,
    is_synthetic: bool,
    source_type: str,
    evidence_origin: str,
    extra_real_source: bool,
) -> None:
    """Falha se L3_EVIDENCE_ORIGIN_DATA_SOURCE_CONFLICT for removida de validate_cou_record_4_layers."""
    verifier = _load_cli_verifier_module()
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    policy = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    cou_validator = _build_l1_validator(REPO_ROOT, schema)

    record = verifier._build_valid_cou_record(
        maturity_stage="B1",
        is_synthetic=is_synthetic,
        source_type=source_type,
    )
    if extra_real_source:
        real_src = copy.deepcopy(record["data_sources"][0])
        real_src["source_id"] = "src-bio-selftest-real-002"
        real_src["is_synthetic"] = False
        real_src["source_type"] = "PRECLINICAL_ASSAY"
        record["data_sources"].append(real_src)

    record["dnp_derivation_inputs"]["evidence_origin"] = evidence_origin
    if evidence_origin in {"SYNTHETIC", "MIXED_SYNTHETIC_AND_REAL"} or is_synthetic:
        record["does_not_prove"] = sorted(set(record["does_not_prove"]) | {"DNP-05"})
    if evidence_origin == "RETROSPECTIVE_REAL":
        record["does_not_prove"] = sorted(set(record["does_not_prove"]) | {"DNP-08"})
    record["cou_digest"] = verifier.compute_cou_digest(record)

    assert list(cou_validator.iter_errors(record)) == []
    violations = verifier.validate_cou_record_4_layers(record, cou_validator, policy)
    codes = [v.code for v in violations]
    assert codes == ["L3_EVIDENCE_ORIGIN_DATA_SOURCE_CONFLICT"], (
        f"esperado apenas L3_EVIDENCE_ORIGIN_DATA_SOURCE_CONFLICT ({label}), obtido {codes}"
    )


def test_cli_verifier_layer3_accepts_consistent_mixed_sources_in_b2() -> None:
    """Aceita MIXED_SYNTHETIC_AND_REAL em B2 quando há fontes sintética e real declaradas."""
    verifier = _load_cli_verifier_module()
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    policy = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    cou_validator = _build_l1_validator(REPO_ROOT, schema)

    record = verifier._build_valid_cou_record(
        maturity_stage="B2",
        is_synthetic=True,
        source_type="SYNTHETIC",
        decision_consequence="MEDIUM",
        required_level="B2",
    )
    real_src = copy.deepcopy(record["data_sources"][0])
    real_src["source_id"] = "src-bio-selftest-real-002"
    real_src["is_synthetic"] = False
    real_src["source_type"] = "PRECLINICAL_ASSAY"
    record["data_sources"].append(real_src)
    record["dnp_derivation_inputs"]["evidence_origin"] = "MIXED_SYNTHETIC_AND_REAL"
    record["cou_digest"] = verifier.compute_cou_digest(record)

    violations = verifier.validate_cou_record_4_layers(record, cou_validator, policy)
    assert violations == [], f"payload misto válido em B2 não deveria falhar: {violations}"


def test_cou_l1_draft202012_validator_natively_rejects_trailing_newline_in_utc_timestamp() -> None:
    """Paridade nativa Gate G3: falha se minLength/maxLength=30 for removido de UtcTimestampNanoseconds."""
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    cou_validator = _build_l1_validator(REPO_ROOT, schema)

    payload = _valid_cou_payload(created_at="2026-12-30T14:25:36.123456789Z\n")
    l1_errors = list(cou_validator.iter_errors(payload))
    assert l1_errors, (
        "Draft202012Validator deve rejeitar nativamente trailing \\n em UtcTimestampNanoseconds"
    )
