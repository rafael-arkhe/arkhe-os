"""Suíte consumidora fail-closed (camadas S1 e S2) para ARKHE-BIOMEDICAL-COU-001.

Valida o contrato fechado `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json`
(`CONTEXT_OF_USE_RECORD` v0.1, JSON Schema Draft 2020-12) garantindo:
- travas epistêmicas imutáveis: ARCHITECTURE=NOT_FROZEN, IMPLEMENTATION=NOT_AUTHORIZED,
  CLINICAL_VALIDATION=NOT_ESTABLISHED e REGULATORY_QUALIFICATION=NOT_ESTABLISHED;
- fechamento recursivo de objetos (additionalProperties: false e unevaluatedProperties: false);
- composição somente leitura por $ref e immutable_contract_refs com
  AOS-PROVENANCE-001.schema.json e AOS-AUTH-001.schema.json sem mutar os schemas base;
- requisitos COU-R01..COU-R10, trava B0–B6 para dados sintéticos (rejeição em B3+),
  V3/V3+ exclusivo em DIGITAL_BIOMARKERS, does_not_prove[] completo sem omissão,
  perda semântica obrigatória em FHIR_TO_OMOP, human_oversight.required=true em
  CLINICAL_WORKFLOW_SUPPORT e validação calendárica real em S2 para created_at (UTC 9 dígitos).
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
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = "https://arkhe.computer/schemas/context-of-use-record-v0.1.schema.json"
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_AUTH_REF = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"

EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "ARCHITECTURE": "NOT_FROZEN",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "CLINICAL_VALIDATION": "NOT_ESTABLISHED",
    "REGULATORY_QUALIFICATION": "NOT_ESTABLISHED",
}
EXPECTED_REQUIREMENTS: tuple[str, ...] = tuple(f"COU-R{i:02d}" for i in range(1, 11))
BASE_DNP_CODES: tuple[str, ...] = tuple(f"DNP-{i:02d}" for i in range(1, 13))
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


def validate_real_utc_nanoseconds(value: object) -> None:
    """Camada S2: exige formato UTC com exatamente 9 dígitos e data calendárica gregoriana real."""
    if not isinstance(value, str):
        raise ValueError("created_at deve ser string UTC com 9 dígitos fracionários")
    match = UTC_9_DIGITS_RE.match(value)
    if match is None:
        raise ValueError(
            f"created_at fora do formato UTC com 9 dígitos fracionários (nanossegundos): {value!r}"
        )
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
        raise ValueError(
            f"created_at contém data calendárica gregoriana inexistente: {value!r}"
        ) from exc


def _build_s1_validator(repo_root: Path, schema: dict[str, Any]) -> Any:
    """Camada S1: instancia Draft202012Validator com Registry offline read-only."""
    from jsonschema import Draft202012Validator, FormatChecker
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

    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_date_time(val: object) -> bool:
        if isinstance(val, str):
            validate_real_utc_nanoseconds(val)
        return True

    return Draft202012Validator(schema, registry=registry, format_checker=checker)


def validate_s2_epistemic_record(payload: dict[str, Any]) -> list[str]:
    """Camada S2: executa validações semânticas, calendáricas e de guarda epistêmica fail-closed."""
    errors: list[str] = []

    guard = payload.get("epistemic_guard", {})
    expected_guard = {
        "architecture": "NOT_FROZEN",
        "implementation": "NOT_AUTHORIZED",
        "clinical_validation": "NOT_ESTABLISHED",
        "regulatory_qualification": "NOT_ESTABLISHED",
    }
    for key, expected_val in expected_guard.items():
        if guard.get(key) != expected_val:
            errors.append(
                f"trava epistêmica violada em epistemic_guard.{key}: "
                f"esperado {expected_val!r}, obtido {guard.get(key)!r}"
            )

    try:
        validate_real_utc_nanoseconds(payload.get("created_at"))
    except ValueError as exc:
        errors.append(str(exc))

    domain = payload.get("domain")
    dnp_values = set(payload.get("does_not_prove", []))
    missing_base = [code for code in BASE_DNP_CODES if code not in dnp_values]
    if missing_base:
        errors.append(f"códigos base ausentes em does_not_prove[]: {missing_base}")
    if domain in DOMAIN_DNP_CODES:
        missing_domain = [code for code in DOMAIN_DNP_CODES[domain] if code not in dnp_values]
        if missing_domain:
            errors.append(
                f"códigos obrigatórios do domínio {domain} ausentes em does_not_prove[]: "
                f"{missing_domain}"
            )

    primary_fw = payload.get("validation_profile", {}).get("primary_framework")
    if primary_fw in {"V3", "V3+"} and domain != "DIGITAL_BIOMARKERS":
        errors.append(f"framework primário {primary_fw} proibido no domínio {domain}")

    stage = payload.get("intended_use", {}).get("maturity_stage")
    for idx, src in enumerate(payload.get("data_sources", [])):
        if stage in SYNTHETIC_PROHIBITED_STAGES and (
            src.get("is_synthetic") is True or src.get("source_type") == "SYNTHETIC"
        ):
            errors.append(f"dados sintéticos proibidos no estágio {stage} (data_sources[{idx}])")
        if src.get("transformation") == "FHIR_TO_OMOP":
            loss = src.get("semantic_loss_declared")
            if not isinstance(loss, list) or len(loss) == 0:
                errors.append(
                    f"FHIR_TO_OMOP exige semantic_loss_declared não vazio (data_sources[{idx}])"
                )

    use_category = payload.get("intended_use", {}).get("use_category")
    decision_role = payload.get("decision_context", {}).get("decision_role")
    if (
        use_category == "CLINICAL_WORKFLOW_SUPPORT" or decision_role == "CLINICAL_WORKFLOW_SUPPORT"
    ) and payload.get("human_oversight", {}).get("required") is not True:
        errors.append("CLINICAL_WORKFLOW_SUPPORT exige human_oversight.required=true")

    return errors


def _valid_cou_payload(
    *,
    domain: str = "DRUG_DISCOVERY",
    maturity_stage: str = "B1",
    primary_framework: str = "ASME_VV40",
    use_category: str = "PRECLINICAL_DECISION_SUPPORT",
    decision_role: str = "PRIORITIZATION_ASSIST",
    human_oversight_required: bool = True,
    is_synthetic: bool = True,
    source_type: str = "SYNTHETIC",
    transformation: str = "FHIR_TO_OMOP",
    semantic_loss_declared: list[str] | None = None,
    created_at: str = "2026-12-30T14:25:36.123456789Z",
) -> dict[str, Any]:
    """Constrói um payload CONTEXT_OF_USE_RECORD válido para o domínio especificado."""
    data_source: dict[str, Any] = {
        "source_id": "src-biomed-001",
        "source_type": source_type,
        "is_synthetic": is_synthetic,
        "transformation": transformation,
        "provenance_digest": "sha256:" + "a" * 64,
    }
    if semantic_loss_declared is not None:
        data_source["semantic_loss_declared"] = semantic_loss_declared
    elif transformation == "FHIR_TO_OMOP":
        data_source["semantic_loss_declared"] = [
            "FHIR_EXTENSION_PROVENANCE_DROPPED_IN_OMOP_CDM_V5_4",
            "GRANULAR_FHIR_OBSERVATION_STATUS_COLLAPSED",
        ]

    dnp_list = list(BASE_DNP_CODES) + list(DOMAIN_DNP_CODES[domain])

    return {
        "schema_version": "arkhe.biomedical.cou.v0.1",
        "contract_id": "ARKHE-BIOMEDICAL-COU-001",
        "epistemic_guard": {
            "architecture": "NOT_FROZEN",
            "implementation": "NOT_AUTHORIZED",
            "clinical_validation": "NOT_ESTABLISHED",
            "regulatory_qualification": "NOT_ESTABLISHED",
        },
        "cou_id": f"cou-{domain.lower()}-2026-0001",
        "cou_version": "0.1.0",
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
            "decision_consequence": "MEDIUM",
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
        "data_sources": [data_source],
        "endpoints": [
            {
                "endpoint_id": "ep-primary-001",
                "endpoint_type": "EXPLORATORY",
                "metric_name": "calibration_brier_score_preclinical",
                "acceptance_threshold_ref": "policy-threshold-v0.1",
                "clinical_validation_established": False,
            }
        ],
        "evidence_policy_ref": {
            "policy_id": "arkhe-biomedical-evidence-policy",
            "policy_version": "0.1.0",
            "policy_digest": "blake3:" + "b" * 64,
        },
        "validation_profile": {
            "primary_framework": primary_framework,
            "secondary_frameworks": ["TRIPOD_AI"],
            "independent_verification_required": True,
            "self_validation_allowed": False,
        },
        "does_not_prove": dnp_list,
        "human_oversight": {
            "required": human_oversight_required,
            "oversight_mode": "HUMAN_REVIEW_REQUIRED",
            "qualified_reviewer_role": "Especialista biomédico independente qualificado",
            "override_authority": "HUMAN_ONLY",
        },
        "created_at": created_at,
        "cou_digest": "sha256:" + "c" * 64,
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
            "composition_mode": "READ_ONLY_IMMUTABLE_REF",
        },
    }


def validate_biomedical_cou_contract(repo_root: Path) -> None:
    """Valida o contrato ARKHE-BIOMEDICAL-COU-001 (S1 + S2) em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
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

    refs = contract.get("immutable_contract_refs", {})
    if refs.get("provenance") != EXPECTED_PROVENANCE_REF:
        errors.append("referência imutável para AOS-PROVENANCE-001 ausente ou divergente")
    if refs.get("auth") != EXPECTED_AUTH_REF:
        errors.append("referência imutável para AOS-AUTH-001 ausente ou divergente")

    guard_props = schema.get("$defs", {}).get("EpistemicGuardLocks", {}).get("properties", {})
    for field_name, expected_val in (
        ("architecture", "NOT_FROZEN"),
        ("implementation", "NOT_AUTHORIZED"),
        ("clinical_validation", "NOT_ESTABLISHED"),
        ("regulatory_qualification", "NOT_ESTABLISHED"),
    ):
        if guard_props.get(field_name, {}).get("const") != expected_val:
            errors.append(
                f"$defs.EpistemicGuardLocks.properties.{field_name}.const deve fixar {expected_val}"
            )

    validator = _build_s1_validator(repo_root, schema)
    sample = _valid_cou_payload()
    s1_errs = list(validator.iter_errors(sample))
    if s1_errs:
        errors.append(f"payload positivo válido rejeitado em S1: {s1_errs[0].message}")
    s2_errs = validate_s2_epistemic_record(sample)
    if s2_errs:
        errors.append(f"payload positivo válido rejeitado em S2: {s2_errs[0]}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(f"FAIL_CLOSED: violação de ARKHE-BIOMEDICAL-COU-001:\n - {joined}")


def _validate_s1_and_s2(payload: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Executa S1 e S2 sobre um payload concreto contra o schema real do repositório."""
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    validator = _build_s1_validator(REPO_ROOT, schema)
    s1_errors = [err.message for err in validator.iter_errors(payload)]
    s2_errors = validate_s2_epistemic_record(payload)
    return s1_errors, s2_errors


def test_biomedical_cou_contract_fail_closed() -> None:
    """Teste consumidor principal: valida contrato real em docs/contracts/."""
    validate_biomedical_cou_contract(REPO_ROOT)


def test_biomedical_cou_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Remoção do arquivo de schema deve falhar fechado imediatamente."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_biomedical_cou_contract(tmp_path)


def test_biomedical_cou_fails_closed_when_base_ref_schema_missing(tmp_path: Path) -> None:
    """Remoção de AOS-PROVENANCE-001 ou AOS-AUTH-001 deve impedir resolução read-only."""
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8")

    with pytest.raises(ValueError, match="FAIL_CLOSED: schema referenciado ausente"):
        validate_biomedical_cou_contract(tmp_path)


@pytest.mark.parametrize(
    ("lock_key", "tampered_value"),
    [
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("ARCHITECTURE", "FROZEN"),
        ("CLINICAL_VALIDATION", "ESTABLISHED"),
        ("REGULATORY_QUALIFICATION", "ESTABLISHED"),
    ],
)
def test_biomedical_cou_fails_closed_when_schema_epistemic_lock_tampered(
    tmp_path: Path,
    lock_key: str,
    tampered_value: str,
) -> None:
    """Promoção indevida de trava epistêmica no schema deve falhar fechado."""
    for rel in (SCHEMA_REL_PATH, PROVENANCE_SCHEMA_REL_PATH, AUTH_SCHEMA_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    target = tmp_path / SCHEMA_REL_PATH
    schema = json.loads(target.read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["epistemic_locks"][lock_key] = tampered_value
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match=f"trava epistêmica {lock_key}="):
        validate_biomedical_cou_contract(tmp_path)


@pytest.mark.parametrize("keyword", ["additionalProperties", "unevaluatedProperties"])
def test_biomedical_cou_fails_closed_when_closed_object_guard_removed(
    tmp_path: Path,
    keyword: str,
) -> None:
    """Remover additionalProperties: false ou unevaluatedProperties: false deve falhar fechado."""
    for rel in (SCHEMA_REL_PATH, PROVENANCE_SCHEMA_REL_PATH, AUTH_SCHEMA_REL_PATH):
        dst = tmp_path / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

    target = tmp_path / SCHEMA_REL_PATH
    schema = json.loads(target.read_text(encoding="utf-8"))
    schema["$defs"]["PopulationSpec"].pop(keyword)
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match=f"sem {keyword}: false"):
        validate_biomedical_cou_contract(tmp_path)


@pytest.mark.parametrize(
    ("label", "payload"),
    [
        (
            "drug_discovery_b0_synthetic_fhir_to_omop",
            _valid_cou_payload(
                domain="DRUG_DISCOVERY",
                maturity_stage="B0",
                primary_framework="FDA_MIDD_CREDIBILITY",
                is_synthetic=True,
                source_type="SYNTHETIC",
                transformation="FHIR_TO_OMOP",
            ),
        ),
        (
            "drug_discovery_b2_synthetic_allowed",
            _valid_cou_payload(
                domain="DRUG_DISCOVERY",
                maturity_stage="B2",
                primary_framework="PRECLINICAL_BENCHMARK_ONLY",
                is_synthetic=True,
                source_type="SYNTHETIC",
                transformation="NONE",
            ),
        ),
        (
            "clinical_trials_b3_non_synthetic_clinical_workflow_oversight_true",
            _valid_cou_payload(
                domain="CLINICAL_TRIALS",
                maturity_stage="B3",
                primary_framework="ICH_E9_R1_ESTIMAND",
                use_category="CLINICAL_WORKFLOW_SUPPORT",
                decision_role="CLINICAL_WORKFLOW_SUPPORT",
                human_oversight_required=True,
                is_synthetic=False,
                source_type="CLINICAL_TRIAL_COHORT",
                transformation="CDISC_SDTM_TO_ADAM",
            ),
        ),
        (
            "digital_biomarkers_v3_allowed_and_leap_day",
            _valid_cou_payload(
                domain="DIGITAL_BIOMARKERS",
                maturity_stage="B4",
                primary_framework="V3",
                use_category="BIOMARKER_DEVELOPMENT",
                decision_role="NON_DIAGNOSTIC_MONITORING",
                human_oversight_required=False,
                is_synthetic=False,
                source_type="WEARABLE_SENSOR",
                transformation="SIGNAL_PREPROCESSING",
                created_at="2024-02-29T23:59:59.987654321Z",
            ),
        ),
        (
            "digital_biomarkers_v3_plus_allowed",
            _valid_cou_payload(
                domain="DIGITAL_BIOMARKERS",
                maturity_stage="B5",
                primary_framework="V3+",
                use_category="BIOMARKER_DEVELOPMENT",
                decision_role="NON_DIAGNOSTIC_MONITORING",
                human_oversight_required=True,
                is_synthetic=False,
                source_type="WEARABLE_SENSOR",
                transformation="SIGNAL_PREPROCESSING",
            ),
        ),
    ],
)
def test_biomedical_cou_accepts_valid_domain_payloads(
    label: str,
    payload: dict[str, Any],
) -> None:
    """Aceita payloads conformes em todos os domínios e regras condicionais S1/S2."""
    s1_errors, s2_errors = _validate_s1_and_s2(payload)
    assert s1_errors == [], f"S1 rejeitou payload válido ({label}): {s1_errors}"
    assert s2_errors == [], f"S2 rejeitou payload válido ({label}): {s2_errors}"


@pytest.mark.parametrize(
    ("label", "base_payload", "mutator", "expect_s2"),
    [
        (
            "omit_does_not_prove_field",
            _valid_cou_payload(),
            lambda p: p.pop("does_not_prove"),
            True,
        ),
        (
            "omit_single_base_dnp_code",
            _valid_cou_payload(),
            lambda p: p["does_not_prove"].remove("DNP-07"),
            True,
        ),
        (
            "omit_domain_dnp_code_drug_discovery",
            _valid_cou_payload(domain="DRUG_DISCOVERY"),
            lambda p: p["does_not_prove"].remove("DNP-DD-02"),
            True,
        ),
        (
            "omit_domain_dnp_code_clinical_trials",
            _valid_cou_payload(
                domain="CLINICAL_TRIALS",
                maturity_stage="B3",
                primary_framework="ICH_E9_R1_ESTIMAND",
                is_synthetic=False,
                source_type="CLINICAL_TRIAL_COHORT",
                transformation="NONE",
            ),
            lambda p: p["does_not_prove"].remove("DNP-CT-01"),
            True,
        ),
        (
            "omit_domain_dnp_code_digital_biomarkers",
            _valid_cou_payload(
                domain="DIGITAL_BIOMARKERS",
                maturity_stage="B2",
                primary_framework="V3",
            ),
            lambda p: p["does_not_prove"].remove("DNP-DB-01"),
            True,
        ),
        (
            "v3_forbidden_in_drug_discovery",
            _valid_cou_payload(domain="DRUG_DISCOVERY"),
            lambda p: p["validation_profile"].__setitem__("primary_framework", "V3"),
            True,
        ),
        (
            "v3_plus_forbidden_in_drug_discovery",
            _valid_cou_payload(domain="DRUG_DISCOVERY"),
            lambda p: p["validation_profile"].__setitem__("primary_framework", "V3+"),
            True,
        ),
        (
            "v3_forbidden_in_clinical_trials",
            _valid_cou_payload(
                domain="CLINICAL_TRIALS",
                maturity_stage="B3",
                primary_framework="ICH_E9_R1_ESTIMAND",
                is_synthetic=False,
                source_type="CLINICAL_TRIAL_COHORT",
                transformation="NONE",
            ),
            lambda p: p["validation_profile"].__setitem__("primary_framework", "V3"),
            True,
        ),
        (
            "v3_plus_forbidden_in_clinical_trials",
            _valid_cou_payload(
                domain="CLINICAL_TRIALS",
                maturity_stage="B3",
                primary_framework="ICH_E9_R1_ESTIMAND",
                is_synthetic=False,
                source_type="CLINICAL_TRIAL_COHORT",
                transformation="NONE",
            ),
            lambda p: p["validation_profile"].__setitem__("primary_framework", "V3+"),
            True,
        ),
        (
            "synthetic_data_forbidden_at_b3",
            _valid_cou_payload(maturity_stage="B2", is_synthetic=True, source_type="SYNTHETIC"),
            lambda p: p["intended_use"].__setitem__("maturity_stage", "B3"),
            True,
        ),
        (
            "synthetic_data_forbidden_at_b6",
            _valid_cou_payload(maturity_stage="B1", is_synthetic=True, source_type="SYNTHETIC"),
            lambda p: p["intended_use"].__setitem__("maturity_stage", "B6"),
            True,
        ),
        (
            "fhir_to_omop_missing_semantic_loss_declared",
            _valid_cou_payload(transformation="FHIR_TO_OMOP"),
            lambda p: p["data_sources"][0].pop("semantic_loss_declared"),
            True,
        ),
        (
            "fhir_to_omop_empty_semantic_loss_declared",
            _valid_cou_payload(transformation="FHIR_TO_OMOP"),
            lambda p: p["data_sources"][0].__setitem__("semantic_loss_declared", []),
            True,
        ),
        (
            "clinical_workflow_support_use_category_oversight_false",
            _valid_cou_payload(
                use_category="CLINICAL_WORKFLOW_SUPPORT",
                human_oversight_required=True,
            ),
            lambda p: p["human_oversight"].__setitem__("required", False),
            True,
        ),
        (
            "clinical_workflow_support_decision_role_oversight_false",
            _valid_cou_payload(
                decision_role="CLINICAL_WORKFLOW_SUPPORT",
                human_oversight_required=True,
            ),
            lambda p: p["human_oversight"].__setitem__("required", False),
            True,
        ),
        (
            "extra_root_property_rejected",
            _valid_cou_payload(),
            lambda p: p.__setitem__("unexpected_root_field", "tamper"),
            False,
        ),
        (
            "extra_nested_property_rejected",
            _valid_cou_payload(),
            lambda p: p["decision_context"].__setitem__("bypass_flag", True),
            False,
        ),
        (
            "promote_implementation_authorized_rejected",
            _valid_cou_payload(),
            lambda p: p["epistemic_guard"].__setitem__("implementation", "AUTHORIZED"),
            True,
        ),
        (
            "promote_architecture_frozen_rejected",
            _valid_cou_payload(),
            lambda p: p["epistemic_guard"].__setitem__("architecture", "FROZEN"),
            True,
        ),
        (
            "promote_clinical_validation_established_rejected",
            _valid_cou_payload(),
            lambda p: p["epistemic_guard"].__setitem__("clinical_validation", "ESTABLISHED"),
            True,
        ),
        (
            "promote_regulatory_qualification_established_rejected",
            _valid_cou_payload(),
            lambda p: p["epistemic_guard"].__setitem__("regulatory_qualification", "ESTABLISHED"),
            True,
        ),
        (
            "created_at_without_9_fractional_digits",
            _valid_cou_payload(),
            lambda p: p.__setitem__("created_at", "2026-12-30T14:25:36Z"),
            True,
        ),
        (
            "created_at_impossible_calendar_date_feb_30",
            _valid_cou_payload(),
            lambda p: p.__setitem__("created_at", "2026-02-30T14:25:36.123456789Z"),
            True,
        ),
        (
            "created_at_non_leap_year_feb_29",
            _valid_cou_payload(),
            lambda p: p.__setitem__("created_at", "2025-02-29T14:25:36.123456789Z"),
            True,
        ),
    ],
)
def test_biomedical_cou_rejects_invalid_payloads_fail_closed(
    label: str,
    base_payload: dict[str, Any],
    mutator: Any,
    expect_s2: bool,
) -> None:
    """Rejeita em modo fail-closed (S1 e, quando aplicável, S2) todas as violações."""
    payload = copy.deepcopy(base_payload)
    mutator(payload)
    s1_errors, s2_errors = _validate_s1_and_s2(payload)
    assert s1_errors, f"S1 deveria rejeitar o payload negativo ({label})"
    if expect_s2:
        assert s2_errors, f"S2 deveria rejeitar o payload negativo ({label})"
