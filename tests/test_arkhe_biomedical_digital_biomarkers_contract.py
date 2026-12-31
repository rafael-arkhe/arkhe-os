"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.

Valida o contrato JSON Schema Draft 2020-12 consolidado
`docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json` garantindo:
- fechamento recursivo de objetos estruturais (`additionalProperties: false`);
- cobertura explícita dos 12 invariantes `DB-I01..DB-I12` e dos dois tipos de registro
  (`BRIDGING_TEST_RECORD` e `BIAS_AUDIT_RECORD`);
- resolução offline do `$ref` para `docs/contracts/AOS-PROVENANCE-001.schema.json`
  via `referencing.Registry` com `Draft202012Validator` e `FormatChecker` RFC 3339 estrito;
- travas fail-closed contra autonomia clínica, alegação diagnóstica, ingestão de PHI/PII
  (LGPD Art. 11), autovalidação, promoção sem bridging e aprovação com violação de viés;
- cobertura automática garantida pelo workflow `.github/workflows/contracts-guard.yml`.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/biomedical/v1/"
    "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json"
)
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_RECORD_TYPES: tuple[str, ...] = (
    "BRIDGING_TEST_RECORD",
    "BIAS_AUDIT_RECORD",
)
EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"DB-I{i:02d}" for i in range(1, 13))
REQUIRED_PROHIBITIONS: dict[str, str] = {
    "CLINICAL_DECISION_AUTONOMY": "NOT_AUTHORIZED",
    "DIAGNOSTIC_OR_THERAPEUTIC_CLAIM": "NOT_AUTHORIZED",
    "HUMAN_PHI_INGESTION": "NOT_AUTHORIZED",
    "SELF_VALIDATION": "PROHIBITED",
    "UNBRIDGED_SENSOR_SUBSTITUTION": "PROHIBITED",
    "UNSTRATIFIED_BIAS_WAIVER": "PROHIBITED",
    "FREEZE": "NOT_AUTHORIZED",
}


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente se todo objeto estrutural declara additionalProperties: false."""
    if isinstance(node, dict):
        is_discriminated_payload = path == "$.properties.payload"
        if (
            node.get("type") == "object"
            and not is_discriminated_payload
            and node.get("additionalProperties") is not False
        ):
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1 (encadeamento e verificação independente)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-biomed-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "biomed-pipeline-executor-01",
        "independent_verifier_identity_ref": "biomed-independent-auditor-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R2",
        "recorded_at_utc": "2026-12-31T08:00:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_provenance_v04() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.4 (integridade vs confiança)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-biomed-0002",
        "artifact_digest": "blake3:" + "b" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGEST_INTACT", "SIGNATURE_VERIFIED_BY_TRUSTED_ANCHOR"],
            "excluded_claims": ["CLINICAL_EFFICACY_NOT_ASSERTED"],
            "trust_anchor_ref": "arkhe-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2026-12-31T08:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _base_record(
    *,
    record_type: str,
    epistemic_status: str,
    payload: dict[str, Any],
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Monta envelope canônico para ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001."""
    return {
        "schema_version": "arkhe.biomedical.digital_biomarkers.v0.1",
        "contract_id": "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001",
        "record_id": f"biomed-{record_type.lower()}-2026-0001",
        "record_type": record_type,
        "biomarker_id": "dbm-ppg-hrv-rmssd-v1",
        "epistemic_status": epistemic_status,
        "authority_eligible": False,
        "clinical_decision_autonomy_authorized": False,
        "diagnostic_claim_authorized": False,
        "data_scope": "SYNTHETIC_IN_SILICO",
        "human_phi_ingestion_status": "NOT_AUTHORIZED",
        "contains_pii_or_phi": False,
        "self_validation_allowed": False,
        "evaluator_identity_ref": "independent-biomed-qa-board-01",
        "device_lineage": {
            "sensor_hardware_id": "wearable-ppg-rev-b",
            "sensor_modality": "PPG_OPTICAL",
            "firmware_version": "fw-2.4.1",
            "sampling_rate_hz": 128.0,
            "feature_extractor_digest": "sha256:" + "a" * 64,
            "model_artifact_digest": "sha256:" + "c" * 64,
        },
        "calibration_and_abstention": {
            "abstention_enabled": True,
            "ood_drift_fallback_action": "HOLD",
            "max_allowed_ece": 0.05,
            "observed_abstention_rate": 0.12,
        },
        "reproducibility": {
            "dataset_digest": "sha256:" + "d" * 64,
            "code_commit_digest": "sha256:" + "e" * 64,
            "random_seed": 202601,
            "deterministic_replay_verified": True,
        },
        "invariants_attestation": {
            "db_i01_non_clinical_epistemic_separation": True,
            "db_i02_independent_provenance_bound": True,
            "db_i03_phi_pii_blocked_lgpd_art11": True,
            "db_i04_device_firmware_lineage_pinned": True,
            "db_i05_bridging_protocol_preregistered": True,
            "db_i06_bridging_equivalence_quantified": True,
            "db_i07_unbridged_substitution_blocked": True,
            "db_i08_bias_audit_stratified": True,
            "db_i09_disparity_thresholds_enforced": True,
            "db_i10_calibrated_abstention_hold": True,
            "db_i11_deterministic_reproducibility": True,
            "db_i12_closed_schema_and_rfc3339": True,
        },
        "provenance": provenance if provenance is not None else _valid_provenance_v01(),
        "payload": payload,
        "recorded_at_utc": "2026-12-31T08:15:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_bridging_test_record() -> dict[str, Any]:
    """Retorna BRIDGING_TEST_RECORD válido (equivalência dentro da margem pré-registrada)."""
    return _base_record(
        record_type="BRIDGING_TEST_RECORD",
        epistemic_status="BRIDGING_EVALUATED_NON_CLINICAL",
        provenance=_valid_provenance_v01(),
        payload={
            "protocol_id": "proto-bridging-ppg-rev-a-to-b-v1",
            "protocol_digest": "sha256:" + "3" * 64,
            "change_category": "HARDWARE_SENSOR_REVISION",
            "reference_configuration": {
                "configuration_id": "cfg-ref-ppg-rev-a",
                "sensor_hardware_id": "wearable-ppg-rev-a",
                "firmware_version": "fw-2.3.0",
                "sampling_rate_hz": 128.0,
                "pipeline_digest": "sha256:" + "4" * 64,
            },
            "candidate_configuration": {
                "configuration_id": "cfg-cand-ppg-rev-b",
                "sensor_hardware_id": "wearable-ppg-rev-b",
                "firmware_version": "fw-2.4.1",
                "sampling_rate_hz": 128.0,
                "pipeline_digest": "sha256:" + "5" * 64,
            },
            "preregistered_equivalence_margin": 0.05,
            "agreement_metrics": {
                "paired_sample_size": 120,
                "confidence_level": 0.95,
                "icc": 0.94,
                "bland_altman_bias": 0.008,
                "bland_altman_loa_lower": -0.032,
                "bland_altman_loa_upper": 0.044,
                "mae": 0.015,
                "pearson_or_spearman_r": 0.95,
            },
            "equivalence_criterion_met": True,
            "bridging_verdict": "EQUIVALENT_WITHIN_MARGIN",
            "unbridged_substitution_blocked": True,
            "requires_revalidation_on_drift": True,
            "findings_summary": (
                "Concordância analítica em traços sintéticos permaneceu dentro da margem "
                "pré-registrada de equivalência, sem alegação clínica."
            ),
        },
    )


def _valid_bias_audit_record() -> dict[str, Any]:
    """Retorna BIAS_AUDIT_RECORD válido (estratificado e dentro dos limiares declarados)."""
    return _base_record(
        record_type="BIAS_AUDIT_RECORD",
        epistemic_status="BIAS_AUDITED_WITHIN_STRATA",
        provenance=_valid_provenance_v04(),
        payload={
            "audit_protocol_id": "proto-bias-audit-ppg-strata-v1",
            "audit_protocol_digest": "blake3:" + "6" * 64,
            "evaluated_axes": [
                "SKIN_TONE_FITZPATRICK_OR_MST",
                "AGE_BAND",
            ],
            "subgroup_evaluations": [
                {
                    "subgroup_id": "stratum-mst-1-3",
                    "stratification_axis": "SKIN_TONE_FITZPATRICK_OR_MST",
                    "stratum_label": "Monk Skin Tone 1-3 (benchmark sintético)",
                    "sample_size": 80,
                    "sensitivity": 0.91,
                    "specificity": 0.89,
                    "auc_roc": 0.93,
                    "ece": 0.025,
                    "brier_score": 0.09,
                    "missingness_rate": 0.01,
                },
                {
                    "subgroup_id": "stratum-mst-8-10",
                    "stratification_axis": "SKIN_TONE_FITZPATRICK_OR_MST",
                    "stratum_label": "Monk Skin Tone 8-10 (benchmark sintético)",
                    "sample_size": 80,
                    "sensitivity": 0.89,
                    "specificity": 0.88,
                    "auc_roc": 0.91,
                    "ece": 0.031,
                    "brier_score": 0.10,
                    "missingness_rate": 0.02,
                },
            ],
            "disparity_summary": {
                "max_auc_gap": 0.02,
                "max_sensitivity_gap": 0.02,
                "max_specificity_gap": 0.01,
                "max_ece_gap": 0.006,
                "predefined_max_gap_threshold": 0.05,
                "all_subgroups_within_threshold": True,
                "worst_performing_subgroup_id": "stratum-mst-8-10",
            },
            "unstratified_waiver_prohibited": True,
            "audit_verdict": "PASS_WITHIN_DECLARED_STRATA",
            "mitigation_actions_required": [
                "MANTER_MONITORAMENTO_CONTINUO_DE_DERIVA_OPTICA_POR_ESTRATO"
            ],
            "findings_summary": (
                "Disparidades entre estratos permaneceram abaixo do limiar pré-definido de 0.05 "
                "no benchmark sintético, sem alegação de desempenho clínico."
            ),
        },
    )


def _build_validator(repo_root: Path, schema: dict[str, Any]) -> Any | None:
    """Instancia Draft202012Validator com Registry offline para AOS-PROVENANCE-001."""
    try:
        from jsonschema import Draft202012Validator, FormatChecker
        from referencing import Registry, Resource
    except ImportError:
        return None

    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}"
        )
    provenance_schema = json.loads(provenance_path.read_text(encoding="utf-8"))

    Draft202012Validator.check_schema(schema)
    Draft202012Validator.check_schema(provenance_schema)

    registry = Registry().with_resource(
        uri=EXPECTED_PROVENANCE_REF,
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


def validate_biomedical_digital_biomarkers_contract(repo_root: Path) -> None:
    """Valida o contrato ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001 em modo fail-closed."""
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
    if contract.get("contract_id") != "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001":
        errors.append("x-arkhe-contract.contract_id divergente")
    if contract.get("package_id") != "ARKHE-BIOMEDICAL-SCHEMAS-AND-FIXTURES-v0.1":
        errors.append("x-arkhe-contract.package_id divergente")

    record_types = tuple(contract.get("record_types", []))
    if record_types != EXPECTED_RECORD_TYPES:
        errors.append(
            f"x-arkhe-contract.record_types divergente: esperado {EXPECTED_RECORD_TYPES}, "
            f"obtido {record_types}"
        )

    invariants = tuple(contract.get("invariants", []))
    if invariants != EXPECTED_INVARIANTS:
        errors.append(
            f"x-arkhe-contract.invariants deve declarar DB-I01..DB-I12 completos; obtido {invariants}"
        )

    prohibitions = contract.get("prohibitions", {})
    for key, expected_val in REQUIRED_PROHIBITIONS.items():
        if prohibitions.get(key) != expected_val:
            errors.append(
                f"proibição obrigatória ausente ou adulterada: {key}={expected_val} "
                f"(obtido {prohibitions.get(key)!r})"
            )

    props = schema.get("properties", {})
    actual_record_enum = tuple(props.get("record_type", {}).get("enum", []))
    if actual_record_enum != EXPECTED_RECORD_TYPES:
        errors.append(
            f"properties.record_type.enum divergente: esperado {EXPECTED_RECORD_TYPES}, "
            f"obtido {actual_record_enum}"
        )
    if props.get("authority_eligible", {}).get("const") is not False:
        errors.append("properties.authority_eligible.const deve ser false")
    if props.get("clinical_decision_autonomy_authorized", {}).get("const") is not False:
        errors.append("properties.clinical_decision_autonomy_authorized.const deve ser false")
    if props.get("diagnostic_claim_authorized", {}).get("const") is not False:
        errors.append("properties.diagnostic_claim_authorized.const deve ser false")
    if props.get("human_phi_ingestion_status", {}).get("const") != "NOT_AUTHORIZED":
        errors.append("properties.human_phi_ingestion_status.const deve ser NOT_AUTHORIZED")
    if props.get("contains_pii_or_phi", {}).get("const") is not False:
        errors.append("properties.contains_pii_or_phi.const deve ser false")
    if props.get("self_validation_allowed", {}).get("const") is not False:
        errors.append("properties.self_validation_allowed.const deve ser false")
    if props.get("provenance", {}).get("$ref") != EXPECTED_PROVENANCE_REF:
        errors.append(f"properties.provenance.$ref deve apontar para {EXPECTED_PROVENANCE_REF}")

    validator = _build_validator(repo_root, schema)
    if validator is not None:
        for sample in (_valid_bridging_test_record(), _valid_bias_audit_record()):
            errs = list(validator.iter_errors(sample))
            if errs:
                errors.append(
                    f"registro positivo {sample['record_type']} rejeitado: {errs[0].message}"
                )

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001:\n - {joined}"
        )


def test_biomedical_digital_biomarkers_contract_fail_closed() -> None:
    """Teste consumidor principal: valida o contrato real em docs/contracts/."""
    validate_biomedical_digital_biomarkers_contract(REPO_ROOT)


def test_contracts_guard_workflow_covers_biomedical_contract() -> None:
    """Confirma que contracts-guard.yml inclui docs/contracts/** e test_*contract*.py."""
    workflow_path = REPO_ROOT / WORKFLOW_REL_PATH
    assert workflow_path.is_file(), "FAIL_CLOSED: contracts-guard.yml ausente"
    content = workflow_path.read_text(encoding="utf-8")
    assert "'docs/contracts/**'" in content
    assert "'tests/test_*contract*.py'" in content
    assert '"test_*contract*.py"' in content


def test_biomedical_contract_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Remoção do schema deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_biomedical_digital_biomarkers_contract(tmp_path)


def test_biomedical_contract_fails_closed_when_invariant_dropped(tmp_path: Path) -> None:
    """Remover qualquer invariante DB-I01..DB-I12 do contrato deve falhar fechado."""
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    prov_target = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_target.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["invariants"].remove("DB-I09")
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="DB-I01..DB-I12"):
        validate_biomedical_digital_biomarkers_contract(tmp_path)


def test_biomedical_contract_fails_closed_when_prohibition_weakened(tmp_path: Path) -> None:
    """Enfraquecer HUMAN_PHI_INGESTION=NOT_AUTHORIZED no schema deve falhar fechado."""
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    prov_target = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_target.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["x-arkhe-contract"]["prohibitions"]["HUMAN_PHI_INGESTION"] = "AUTHORIZED"
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="HUMAN_PHI_INGESTION=NOT_AUTHORIZED"):
        validate_biomedical_digital_biomarkers_contract(tmp_path)


def test_biomedical_contract_fails_closed_when_object_opened(tmp_path: Path) -> None:
    """Remover additionalProperties: false de um subobjeto deve falhar fechado."""
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    prov_target = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_target.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["$defs"]["BiasDisparitySummary"]["additionalProperties"] = True
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    with pytest.raises(ValueError, match="additionalProperties: false"):
        validate_biomedical_digital_biomarkers_contract(tmp_path)


def test_biomedical_contract_accepts_blocked_bridging_and_bias_records() -> None:
    """Aceita registros legitimamente bloqueados/HOLD quando veredito e status epistêmico coincidem."""
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    validator = _build_validator(REPO_ROOT, schema)
    if validator is None:
        pytest.skip("jsonschema não instalado neste ambiente")

    blocked_bridging = _valid_bridging_test_record()
    blocked_bridging["epistemic_status"] = "BLOCKED_NON_EQUIVALENT"
    blocked_bridging["payload"]["equivalence_criterion_met"] = False
    blocked_bridging["payload"]["bridging_verdict"] = "NON_EQUIVALENT_BLOCKED"
    assert list(validator.iter_errors(blocked_bridging)) == []

    blocked_bias = _valid_bias_audit_record()
    blocked_bias["epistemic_status"] = "BLOCKED_BIAS_BREACH"
    blocked_bias["payload"]["disparity_summary"]["all_subgroups_within_threshold"] = False
    blocked_bias["payload"]["audit_verdict"] = "BIAS_THRESHOLD_BREACHED_HOLD"
    assert list(validator.iter_errors(blocked_bias)) == []


@pytest.mark.parametrize(
    ("label", "base_factory", "mutator"),
    [
        (
            "authority_eligible_true",
            _valid_bridging_test_record,
            lambda r: r.__setitem__("authority_eligible", True),
        ),
        (
            "clinical_decision_autonomy_true",
            _valid_bridging_test_record,
            lambda r: r.__setitem__("clinical_decision_autonomy_authorized", True),
        ),
        (
            "diagnostic_claim_authorized_true",
            _valid_bias_audit_record,
            lambda r: r.__setitem__("diagnostic_claim_authorized", True),
        ),
        (
            "human_phi_ingestion_authorized",
            _valid_bias_audit_record,
            lambda r: r.__setitem__("human_phi_ingestion_status", "AUTHORIZED"),
        ),
        (
            "contains_pii_or_phi_true",
            _valid_bridging_test_record,
            lambda r: r.__setitem__("contains_pii_or_phi", True),
        ),
        (
            "self_validation_allowed_true",
            _valid_bridging_test_record,
            lambda r: r.__setitem__("self_validation_allowed", True),
        ),
        (
            "bridging_equivalent_when_criterion_false",
            _valid_bridging_test_record,
            lambda r: r["payload"].__setitem__("equivalence_criterion_met", False),
        ),
        (
            "bridging_optimistic_status_on_blocked_verdict",
            _valid_bridging_test_record,
            lambda r: (
                r["payload"].__setitem__("equivalence_criterion_met", False),
                r["payload"].__setitem__("bridging_verdict", "NON_EQUIVALENT_BLOCKED"),
            ),
        ),
        (
            "bridging_unbridged_substitution_not_blocked",
            _valid_bridging_test_record,
            lambda r: r["payload"].__setitem__("unbridged_substitution_blocked", False),
        ),
        (
            "bridging_sample_size_below_minimum",
            _valid_bridging_test_record,
            lambda r: r["payload"]["agreement_metrics"].__setitem__("paired_sample_size", 12),
        ),
        (
            "bias_pass_when_threshold_breached",
            _valid_bias_audit_record,
            lambda r: r["payload"]["disparity_summary"].__setitem__(
                "all_subgroups_within_threshold", False
            ),
        ),
        (
            "bias_optimistic_status_on_breached_verdict",
            _valid_bias_audit_record,
            lambda r: (
                r["payload"]["disparity_summary"].__setitem__(
                    "all_subgroups_within_threshold", False
                ),
                r["payload"].__setitem__("audit_verdict", "BIAS_THRESHOLD_BREACHED_HOLD"),
            ),
        ),
        (
            "bias_fewer_than_two_subgroups",
            _valid_bias_audit_record,
            lambda r: r["payload"].__setitem__(
                "subgroup_evaluations", [r["payload"]["subgroup_evaluations"][0]]
            ),
        ),
        (
            "bias_duplicate_subgroups",
            _valid_bias_audit_record,
            lambda r: r["payload"].__setitem__(
                "subgroup_evaluations",
                [
                    r["payload"]["subgroup_evaluations"][0],
                    copy.deepcopy(r["payload"]["subgroup_evaluations"][0]),
                ],
            ),
        ),
        (
            "cross_record_payload_swap_bridging_with_bias_payload",
            _valid_bridging_test_record,
            lambda r: r.__setitem__("payload", _valid_bias_audit_record()["payload"]),
        ),
        (
            "provenance_self_verification_true",
            _valid_bridging_test_record,
            lambda r: r["provenance"].__setitem__("self_verification_allowed", True),
        ),
        (
            "unknown_extra_root_field",
            _valid_bridging_test_record,
            lambda r: r.__setitem__("unexpected_field", "tamper"),
        ),
        (
            "invalid_rfc3339_timestamp",
            _valid_bias_audit_record,
            lambda r: r.__setitem__("recorded_at_utc", "2026-02-31T25:99:99Z"),
        ),
    ],
)
def test_biomedical_contract_rejects_invalid_payloads(
    label: str,
    base_factory: Any,
    mutator: Any,
) -> None:
    """Rejeita em modo fail-closed qualquer violação dos invariantes DB-I01..DB-I12."""
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    validator = _build_validator(REPO_ROOT, schema)
    if validator is None:
        pytest.skip("jsonschema não instalado neste ambiente")

    record = copy.deepcopy(base_factory())
    mutator(record)
    errors = list(validator.iter_errors(record))
    assert errors, f"payload negativo deveria ser rejeitado pelo schema ({label})"
