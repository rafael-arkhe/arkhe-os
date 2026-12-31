"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.

Valida o contrato normativo em JSON Schema Draft 2020-12
`docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json` garantindo:
- fechamento recursivo de objetos (`additionalProperties: false`);
- proibição absoluta de ponto flutuante (`type: "number"` ausente, compatível com `AOS-JSON-C14N-1`);
- separação estrita dos 4 objetos (Sensor observation -> Digital measure -> Candidate digital
  biomarker -> Qualified biomarker for a COU);
- 12 grupos obrigatórios de metadados em `DHT_ACQUISITION_RECORD`,
  `wear_time_ratio != received_data_ratio` sem floats e exclusão de `quality_flag: FAIL`
  da análise primária;
- `BRIDGING_TEST_RECORD` com 9 classes de mudança, 5 fases e bloqueio de herança ao COU de
  destino (teto de destino <= `B2`, `destination_cou_inheritance_blocked=true`) sem apagar ou
  rebaixar o COU de origem (`source_cou_downgraded=false`) quando `conclusion` for
  `NOT_EQUIVALENT`, `INDETERMINATE` ou `INSUFFICIENT_EVIDENCE`, ou deriva acima do limite;
- `BIAS_AUDIT_RECORD` obrigatório em `B3+` (`B3..B6`), 5 estados fechados de disparidade (`F06`),
  subgrupos abaixo de `minimum_subgroup_size` com `INSUFFICIENT_DATA` (nunca omitidos) e
  `disparity_flag: true` exigindo `mitigation_actions[]` não vazio;
- `UtcTimestamp` travado em exatamente 9 dígitos fracionários (`F03`) com validação calendárica
  gregoriana real;
- preservação das travas `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`,
  `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` e `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`.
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
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json")
REVIEW_PACKAGES_REL_PATH = Path(
    "docs/contracts/ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1.md"
)
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/biomedical/v1/"
    "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json"
)
EXPECTED_INVARIANTS = tuple(f"DB-I{i:02d}" for i in range(1, 13))
EXPECTED_MATURITY_LEVELS = ("B0", "B1", "B2", "B3", "B4", "B5", "B6")
EXPECTED_B3_PLUS_LEVELS = frozenset({"B3", "B4", "B5", "B6"})
EXPECTED_BIAS_DISPARITY_STATES = (
    "NO_DISPARITY_DETECTED_WITHIN_POWER",
    "DISPARITY_FOUND",
    "UNMITIGATED_DISPARITY",
    "INSUFFICIENT_EVIDENCE",
    "NOT_ASSESSED",
)
EXPECTED_UTC_9_DIGITS_PATTERN = (
    r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.[0-9]{9}Z$"
)
UTC_9_DIGITS_RE = re.compile(
    r"^(?P<year>[0-9]{4})-(?P<month>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12][0-9]|3[01])"
    r"T(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])"
    r"\.(?P<nanos>[0-9]{9})Z$"
)
EXPECTED_PACKAGE_A_QUESTIONS = tuple(f"PKG-A-Q{i:02d}" for i in range(1, 11))
EXPECTED_PACKAGE_B_QUESTIONS = tuple(f"PKG-B-Q{i:02d}" for i in range(1, 13))
EXPECTED_FOUR_OBJECTS = (
    "SENSOR_OBSERVATION",
    "DIGITAL_MEASURE",
    "CANDIDATE_DIGITAL_BIOMARKER",
    "QUALIFIED_BIOMARKER_FOR_COU",
)
EXPECTED_DHT_METADATA_GROUPS = (
    "sensor_hardware",
    "firmware_and_software",
    "sampling_and_timing",
    "wear_and_placement",
    "signal_quality_and_completeness",
    "preprocessing_and_filtering",
    "environment_and_context",
    "participant_cohort_scope",
    "protocol_and_cou",
    "calibration_and_reference",
    "data_integrity_and_provenance",
    "governance_and_consent_boundary",
)
EXPECTED_BRIDGING_CHANGE_CLASSES = (
    "SENSOR_HARDWARE_REVISION",
    "FIRMWARE_UPDATE",
    "OPERATING_SYSTEM_OR_SDK_UPDATE",
    "SAMPLING_RATE_OR_RESOLUTION_CHANGE",
    "PREPROCESSING_OR_FILTER_CHANGE",
    "FEATURE_EXTRACTION_ALGORITHM_CHANGE",
    "WEAR_LOCATION_OR_ATTACHMENT_CHANGE",
    "CALIBRATION_OR_REFERENCE_SHIFT",
    "POPULATION_OR_COU_TRANSFER",
)
EXPECTED_BRIDGING_PHASES = (
    "phase_1_change_impact_assessment",
    "phase_2_bench_and_signal_verification",
    "phase_3_analytical_comparability",
    "phase_4_clinical_and_subgroup_sensitivity",
    "phase_5_disposition_and_maturity_decision",
)


def _check_closed_objects_and_no_floats(node: Any, path: str, errors: list[str]) -> None:
    """Verifica fechamento recursivo de objetos e ausência total de type=number/float no schema."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            # Permite apenas o campo polimórfico `record` no envelope raiz, validado pelos $defs fechados.
            if path != "$.properties.record":
                errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        node_type = node.get("type")
        if node_type == "number" or (isinstance(node_type, list) and "number" in node_type):
            errors.append(f"{path}: tipo float/number proibido sob AOS-JSON-C14N-1")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects_and_no_floats(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects_and_no_floats(item, f"{path}[{idx}]", errors)


def _assert_no_python_floats(node: Any, path: str = "$") -> None:
    """Rejeita fail-closed qualquer valor float em payloads (compatibilidade AOS-JSON-C14N-1)."""
    if isinstance(node, float):
        raise ValueError(f"FAIL_CLOSED: valor float proibido em {path}: {node!r}")
    if isinstance(node, dict):
        for key, value in node.items():
            _assert_no_python_floats(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_python_floats(item, f"{path}[{idx}]")


def _build_validator(schema: dict[str, Any]) -> Any:
    """Instancia Draft202012Validator com FormatChecker RFC 3339 estrito."""
    from jsonschema import Draft202012Validator, FormatChecker

    Draft202012Validator.check_schema(schema)
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_rfc3339(value: object) -> bool:
        if not isinstance(value, str):
            return True
        match = UTC_9_DIGITS_RE.match(value)
        if match is None:
            raise ValueError(
                "timestamp UTC deve seguir RFC 3339 com exatamente 9 dígitos fracionários (F03)"
            )
        datetime(
            int(match.group("year")),
            int(match.group("month")),
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
            tzinfo=timezone.utc,
        )
        return True

    return Draft202012Validator(schema, format_checker=checker)


def _immutable_core_refs() -> dict[str, str]:
    return {
        "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
        "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
        "recovery_contract_id": (
            "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
        ),
        "provenance_contract_id": (
            "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
        ),
    }


def _epistemic_locks() -> dict[str, str]:
    return {
        "V3_SCOPE": "DIGITAL_BIOMARKERS_ONLY",
        "REAL_PARTICIPANT_DATA": "NOT_ACQUIRED",
        "INDEPENDENT_SCIENTIFIC_REVIEW": "PENDING_SUBMISSION",
    }


def _valid_dht_acquisition_envelope(
    *,
    quality_flag: str = "PASS",
    primary_analysis_eligible: bool = True,
    excluded_from_primary_analysis: bool = False,
) -> dict[str, Any]:
    digest_a = "sha256:" + "a" * 64
    digest_b = "sha256:" + "b" * 64
    digest_c = "blake3:" + "c" * 64
    digest_d = "sha256:" + "d" * 64
    return {
        "schema_version": "arkhe.biomedical.digital_biomarkers.v0.1",
        "contract_id": "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001",
        "architecture_ref": "ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1",
        "record_id": "db-env-dht-2026-0001",
        "record_kind": "DHT_ACQUISITION_RECORD",
        "biomarker_object_stage": "SENSOR_OBSERVATION",
        "maturity_level": "B1",
        "epistemic_locks": _epistemic_locks(),
        "record": {
            "record_type": "DHT_ACQUISITION_RECORD",
            "acquisition_id": "dht-acq-2026-0001",
            "c14n_profile": "AOS-JSON-C14N-1",
            "metadata_groups": {
                "sensor_hardware": {
                    "device_model": "arkhe-dht-ppg-bench-v1",
                    "hardware_revision": "rev-1.0",
                    "sensor_modality": "PPG",
                    "manufacturer_id": "arkhe-reference-bench",
                    "calibration_certificate_digest": digest_a,
                },
                "firmware_and_software": {
                    "firmware_version": "fw-1.2.0",
                    "sdk_version": "sdk-2.0.1",
                    "os_version": "aos-linux-6.12",
                    "acquisition_app_version": "acq-0.1.0",
                    "software_build_digest": digest_b,
                },
                "sampling_and_timing": {
                    "nominal_sampling_rate_millihertz": 100000,
                    "observed_sampling_rate_millihertz": 99980,
                    "clock_sync_protocol": "NTP_V4",
                    "max_clock_drift_milliseconds": 4,
                    "utc_anchored": True,
                },
                "wear_and_placement": {
                    "anatomical_site": "NON_DOMINANT_WRIST",
                    "attachment_method": "calibrated-silicone-strap-v1",
                    "orientation_frame": "ISO-8855-WRIST-NED",
                    "wear_compliance_mode": "SUPERVISED_BENCH",
                },
                "signal_quality_and_completeness": {
                    "wear_time_ratio": {
                        "metric_semantics": "WEAR_TIME_OVER_SCHEDULED_WINDOW",
                        "numerator_seconds": 82800,
                        "denominator_seconds": 86400,
                        "ratio_ppm": 958333,
                    },
                    "received_data_ratio": {
                        "metric_semantics": "VALID_RECEIVED_SAMPLES_OVER_EXPECTED_SAMPLES",
                        "received_samples": 7900000,
                        "expected_samples": 8640000,
                        "ratio_ppm": 914351,
                    },
                    "wear_time_and_received_data_distinct": True,
                    "artifact_rate_ppm": 12500,
                    "quality_flag": quality_flag,
                    "primary_analysis_eligible": primary_analysis_eligible,
                    "excluded_from_primary_analysis": excluded_from_primary_analysis,
                },
                "preprocessing_and_filtering": {
                    "pipeline_id": "arkhe-ppg-preproc-v1",
                    "pipeline_version": "0.1.0",
                    "filter_spec_digest": digest_c,
                    "resampling_policy": "NONE_NATIVE_GRID",
                    "missing_data_imputation_policy": "NONE_FAIL_CLOSED",
                },
                "environment_and_context": {
                    "acquisition_setting": "IN_SILICO_SYNTHETIC_BENCH",
                    "activity_context": "RESTING_BENCH_SIMULATION",
                    "ambient_interference_flags": [],
                    "battery_state_class": "NOMINAL",
                },
                "participant_cohort_scope": {
                    "cohort_id": "synthetic-bench-cohort-001",
                    "synthetic_or_reference_only": True,
                    "real_participant_data_status": "NOT_ACQUIRED",
                    "deidentification_profile": "SYNTHETIC_NO_PII_PHI",
                },
                "protocol_and_cou": {
                    "protocol_id": "arkhe-db-proto-001",
                    "protocol_version": "0.1.0",
                    "context_of_use_id": "COU-RESEARCH-SYNTHETIC-HRV-001",
                    "declared_object_stage": "SENSOR_OBSERVATION",
                },
                "calibration_and_reference": {
                    "reference_standard_id": "IEC-60601-BENCH-REF-SIM",
                    "calibration_status": "VERIFIED_WITHIN_TOLERANCE",
                    "last_calibration_utc": "2026-12-29T12:00:00.000000000Z",
                    "reference_comparator_type": "SYNTHETIC_WAVEFORM_GENERATOR",
                },
                "data_integrity_and_provenance": {
                    "raw_payload_digest": digest_d,
                    "provenance_ref": "aos-prov-2026-0001",
                    "capture_started_at_utc": "2026-12-30T00:00:00.000000000Z",
                    "capture_ended_at_utc": "2026-12-31T00:00:00.000000000Z",
                },
                "governance_and_consent_boundary": {
                    "v3_scope": "DIGITAL_BIOMARKERS_ONLY",
                    "independent_scientific_review_status": "PENDING_SUBMISSION",
                    "consent_scope_verified": True,
                    "regulatory_boundary_acknowledged": True,
                },
            },
        },
        "recorded_at_utc": "2026-12-31T01:00:00.000000000Z",
        "immutable_contract_refs": _immutable_core_refs(),
    }


def _valid_bridging_test_envelope(
    *,
    conclusion: str = "EQUIVALENT",
    observed_drift_ppm: int = 4500,
    max_allowed_drift_ppm: int = 10000,
    drift_exceeds_threshold: bool = False,
    maturity_ceiling: str = "B3",
    destination_cou_inheritance_blocked: bool = False,
    source_cou_downgraded: bool = False,
    envelope_maturity_level: str = "B2",
) -> dict[str, Any]:
    phase_digest = "sha256:" + "1" * 64
    phase_entry = {
        "phase_status": "PASS",
        "evidence_digest": phase_digest,
        "completed_at_utc": "2026-12-30T18:00:00.000000000Z",
    }
    envelope: dict[str, Any] = {
        "schema_version": "arkhe.biomedical.digital_biomarkers.v0.1",
        "contract_id": "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001",
        "architecture_ref": "ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1",
        "record_id": "db-env-bridging-2026-0001",
        "record_kind": "BRIDGING_TEST_RECORD",
        "biomarker_object_stage": "DIGITAL_MEASURE",
        "maturity_level": envelope_maturity_level,
        "epistemic_locks": _epistemic_locks(),
        "record": {
            "record_type": "BRIDGING_TEST_RECORD",
            "bridging_test_id": "bridging-2026-0001",
            "baseline_acquisition_ref": "dht-acq-2026-0001",
            "candidate_acquisition_ref": "dht-acq-2026-0002",
            "change_class": "FIRMWARE_UPDATE",
            "change_summary": "Atualização de firmware do filtro passa-banda PPG v1.2 -> v1.3",
            "phases": {
                "phase_1_change_impact_assessment": dict(phase_entry),
                "phase_2_bench_and_signal_verification": dict(phase_entry),
                "phase_3_analytical_comparability": dict(phase_entry),
                "phase_4_clinical_and_subgroup_sensitivity": dict(phase_entry),
                "phase_5_disposition_and_maturity_decision": dict(phase_entry),
            },
            "observed_drift_ppm": observed_drift_ppm,
            "max_allowed_drift_ppm": max_allowed_drift_ppm,
            "drift_exceeds_threshold": drift_exceeds_threshold,
            "conclusion": conclusion,
            "maturity_ceiling": maturity_ceiling,
            "destination_cou_inheritance_blocked": destination_cou_inheritance_blocked,
            "source_cou_downgraded": source_cou_downgraded,
            "c14n_profile": "AOS-JSON-C14N-1",
        },
        "recorded_at_utc": "2026-12-31T01:00:00.000000000Z",
        "immutable_contract_refs": _immutable_core_refs(),
    }
    if envelope_maturity_level in EXPECTED_B3_PLUS_LEVELS:
        envelope["bias_audit_record_ref"] = "bias-audit-2026-0001"
    return envelope


def _valid_bias_audit_envelope(
    *,
    target_maturity_level: str = "B3",
    disparity_state: str = "DISPARITY_FOUND",
    disparity_flag: bool = True,
    mitigation_actions: list[dict[str, Any]] | None = None,
    promotion_blocked_until_mitigated: bool = True,
) -> dict[str, Any]:
    if mitigation_actions is None:
        mitigation_actions = [
            {
                "action_id": "mit-2026-0001",
                "description": (
                    "Recalibrar ganho óptico verde/infravermelho para estratos de fototipo "
                    "mais escuro e reexecutar Bridging Fase 3-4."
                ),
                "target_subgroups": ["skin-tone-mst-08-10"],
                "owner_role": "biomedical-signal-engineering",
                "verification_criterion": "disparity_delta_ppm <= 15000 em replicação independente",
                "status": "PLANNED",
            }
        ]
    return {
        "schema_version": "arkhe.biomedical.digital_biomarkers.v0.1",
        "contract_id": "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001",
        "architecture_ref": "ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1",
        "record_id": "db-env-bias-2026-0001",
        "record_kind": "BIAS_AUDIT_RECORD",
        "biomarker_object_stage": "CANDIDATE_DIGITAL_BIOMARKER",
        "maturity_level": target_maturity_level,
        "bias_audit_record_ref": "bias-audit-2026-0001",
        "epistemic_locks": _epistemic_locks(),
        "record": {
            "record_type": "BIAS_AUDIT_RECORD",
            "bias_audit_id": "bias-audit-2026-0001",
            "target_maturity_level": target_maturity_level,
            "mandatory_for_b3_plus": target_maturity_level in EXPECTED_B3_PLUS_LEVELS,
            "minimum_subgroup_size": 30,
            "omitted_subgroups_count": 0,
            "subgroup_results": [
                {
                    "subgroup_id": "skin-tone-mst-01-04",
                    "stratification_axis": "SKIN_TONE_SCALE",
                    "sample_size": 64,
                    "below_minimum_subgroup_size": False,
                    "evaluation_status": "EVALUATED_WITHIN_THRESHOLD",
                    "error_rate_ppm": 12000,
                    "disparity_delta_ppm": 0,
                },
                {
                    "subgroup_id": "skin-tone-mst-08-10",
                    "stratification_axis": "SKIN_TONE_SCALE",
                    "sample_size": 48,
                    "below_minimum_subgroup_size": False,
                    "evaluation_status": "DISPARITY_DETECTED",
                    "error_rate_ppm": 41000,
                    "disparity_delta_ppm": 29000,
                },
                {
                    "subgroup_id": "age-band-85-plus",
                    "stratification_axis": "AGE_BAND",
                    "sample_size": 12,
                    "below_minimum_subgroup_size": True,
                    "evaluation_status": "INSUFFICIENT_DATA",
                    "error_rate_ppm": 0,
                    "disparity_delta_ppm": 0,
                },
            ],
            "disparity_state": disparity_state,
            "disparity_flag": disparity_flag,
            "promotion_blocked_until_mitigated": promotion_blocked_until_mitigated,
            "mitigation_actions": mitigation_actions,
            "c14n_profile": "AOS-JSON-C14N-1",
        },
        "recorded_at_utc": "2026-12-31T01:00:00.000000000Z",
        "immutable_contract_refs": _immutable_core_refs(),
    }


def validate_record_semantics(envelope: dict[str, Any], validator: Any) -> None:
    """Valida envelope via JSON Schema Draft 2020-12 e aplica invariantes semânticos fail-closed."""
    _assert_no_python_floats(envelope)
    schema_errors = sorted(validator.iter_errors(envelope), key=lambda err: list(err.path))
    if schema_errors:
        joined = "; ".join(f"{list(err.path)}: {err.message}" for err in schema_errors)
        raise ValueError(f"FAIL_CLOSED: violação de schema: {joined}")

    kind = envelope["record_kind"]
    rec = envelope["record"]
    if kind == "DHT_ACQUISITION_RECORD":
        sig = rec["metadata_groups"]["signal_quality_and_completeness"]
        wear = sig["wear_time_ratio"]
        recv = sig["received_data_ratio"]
        if wear["numerator_seconds"] > wear["denominator_seconds"]:
            raise ValueError("FAIL_CLOSED: wear_time_ratio numerator_seconds > denominator_seconds")
        if recv["received_samples"] > recv["expected_samples"]:
            raise ValueError("FAIL_CLOSED: received_data_ratio received_samples > expected_samples")
        if wear["metric_semantics"] == recv["metric_semantics"]:
            raise ValueError("FAIL_CLOSED: wear_time_ratio e received_data_ratio colapsados")
    elif kind == "BRIDGING_TEST_RECORD":
        if rec["source_cou_downgraded"] is not False:
            raise ValueError(
                "FAIL_CLOSED: DB-I07 proíbe rebaixar ou apagar o COU de origem em bridging"
            )
        drift_over = rec["observed_drift_ppm"] > rec["max_allowed_drift_ppm"]
        if drift_over and not rec["drift_exceeds_threshold"]:
            raise ValueError(
                "FAIL_CLOSED: observed_drift_ppm > max_allowed_drift_ppm exige "
                "drift_exceeds_threshold=true"
            )
        if rec["conclusion"] in ("NOT_EQUIVALENT", "INDETERMINATE", "INSUFFICIENT_EVIDENCE") or (
            drift_over
        ):
            if rec["maturity_ceiling"] not in ("B0", "B1", "B2"):
                raise ValueError(
                    "FAIL_CLOSED: falha de bridging ou deriva acima do limite deve limitar "
                    "maturity_ceiling do COU de destino para no máximo B2"
                )
            if not rec["destination_cou_inheritance_blocked"]:
                raise ValueError(
                    "FAIL_CLOSED: falha de bridging ou deriva acima do limite deve bloquear "
                    "herança ao COU de destino (destination_cou_inheritance_blocked=true)"
                )
    elif kind == "BIAS_AUDIT_RECORD":
        min_size = rec["minimum_subgroup_size"]
        for entry in rec["subgroup_results"]:
            if entry["sample_size"] < min_size:
                if not entry["below_minimum_subgroup_size"]:
                    raise ValueError(
                        "FAIL_CLOSED: subgrupo abaixo de minimum_subgroup_size deve marcar "
                        "below_minimum_subgroup_size=true"
                    )
                if entry["evaluation_status"] != "INSUFFICIENT_DATA":
                    raise ValueError(
                        "FAIL_CLOSED: subgrupo abaixo de minimum_subgroup_size deve receber "
                        "INSUFFICIENT_DATA"
                    )


def validate_digital_biomarkers_schema_contract(repo_root: Path) -> dict[str, Any]:
    """Valida integridade estrutural fail-closed do schema ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects_and_no_floats(schema, "$", errors)

    contract = schema.get("x-arkhe-contract", {})
    if contract.get("contract_id") != "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001":
        errors.append("x-arkhe-contract.contract_id divergente")
    if contract.get("architecture_ref") != "ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1":
        errors.append("x-arkhe-contract.architecture_ref divergente")
    if tuple(contract.get("invariants", [])) != EXPECTED_INVARIANTS:
        errors.append("x-arkhe-contract.invariants deve declarar exatamente DB-I01..DB-I12")
    if tuple(contract.get("four_object_separation", [])) != EXPECTED_FOUR_OBJECTS:
        errors.append("separação dos 4 objetos ausente ou alterada")
    if tuple(contract.get("maturity_levels", [])) != EXPECTED_MATURITY_LEVELS:
        errors.append("x-arkhe-contract.maturity_levels deve declarar exatamente B0..B6")

    locks = contract.get("epistemic_locks", {})
    if locks.get("V3_SCOPE") != "DIGITAL_BIOMARKERS_ONLY":
        errors.append("trava V3_SCOPE=DIGITAL_BIOMARKERS_ONLY ausente")
    if locks.get("REAL_PARTICIPANT_DATA") != "NOT_ACQUIRED":
        errors.append("trava REAL_PARTICIPANT_DATA=NOT_ACQUIRED ausente")
    if locks.get("INDEPENDENT_SCIENTIFIC_REVIEW") != "PENDING_SUBMISSION":
        errors.append("trava INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION ausente")

    defs = schema.get("$defs", {})
    for req_def in ("DHT_ACQUISITION_RECORD", "BRIDGING_TEST_RECORD", "BIAS_AUDIT_RECORD"):
        if req_def not in defs:
            errors.append(f"$defs.{req_def} ausente")

    if tuple(defs.get("MaturityLevel", {}).get("enum", [])) != EXPECTED_MATURITY_LEVELS:
        errors.append("$defs.MaturityLevel deve enumerar exatamente B0..B6")

    if defs.get("UtcTimestamp", {}).get("pattern") != EXPECTED_UTC_9_DIGITS_PATTERN:
        errors.append("$defs.UtcTimestamp deve travar exatamente 9 dígitos fracionários (F03)")

    if tuple(defs.get("BiasDisparityState", {}).get("enum", [])) != EXPECTED_BIAS_DISPARITY_STATES:
        errors.append(
            "$defs.BiasDisparityState deve enumerar exatamente os 5 estados de disparidade (F06)"
        )

    dht_groups = tuple(defs.get("DhtMetadataGroups12", {}).get("required", []))
    if dht_groups != EXPECTED_DHT_METADATA_GROUPS:
        errors.append("DhtMetadataGroups12 deve exigir exatamente os 12 grupos de metadados")

    change_classes = tuple(defs.get("BridgingChangeClass", {}).get("enum", []))
    if change_classes != EXPECTED_BRIDGING_CHANGE_CLASSES:
        errors.append("BridgingChangeClass deve enumerar exatamente 9 classes de mudança")

    phases = tuple(defs.get("BridgingPhases5", {}).get("required", []))
    if phases != EXPECTED_BRIDGING_PHASES:
        errors.append("BridgingPhases5 deve exigir exatamente 5 fases")

    if errors:
        raise ValueError("FAIL_CLOSED: " + "; ".join(errors))

    return schema


def test_schema_structure_closed_objects_and_no_floats() -> None:
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    validator = _build_validator(schema)
    validate_record_semantics(_valid_dht_acquisition_envelope(), validator)
    validate_record_semantics(_valid_bridging_test_envelope(), validator)
    validate_record_semantics(_valid_bias_audit_envelope(), validator)

    # B5 e B6 são aceitos em MaturityLevel (B0..B6) com bias_audit_record_ref
    validate_record_semantics(_valid_bias_audit_envelope(target_maturity_level="B5"), validator)
    validate_record_semantics(_valid_bias_audit_envelope(target_maturity_level="B6"), validator)

    # UtcTimestamp exige exatamente 9 dígitos fracionários (F03) e data calendárica real
    for bad_ts in (
        "2026-12-31T01:00:00Z",
        "2026-12-31T01:00:00.123Z",
        "2026-12-31T01:00:00.123456Z",
        "2026-02-31T01:00:00.000000000Z",
    ):
        bad_ts_env = _valid_dht_acquisition_envelope()
        bad_ts_env["recorded_at_utc"] = bad_ts
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_record_semantics(bad_ts_env, validator)


def test_dht_quality_fail_excluded_from_primary_analysis() -> None:
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    validator = _build_validator(schema)

    valid_fail = _valid_dht_acquisition_envelope(
        quality_flag="FAIL",
        primary_analysis_eligible=False,
        excluded_from_primary_analysis=True,
    )
    validate_record_semantics(valid_fail, validator)

    invalid_fail_eligible = _valid_dht_acquisition_envelope(
        quality_flag="FAIL",
        primary_analysis_eligible=True,
        excluded_from_primary_analysis=True,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(invalid_fail_eligible, validator)

    invalid_fail_not_excluded = _valid_dht_acquisition_envelope(
        quality_flag="FAIL",
        primary_analysis_eligible=False,
        excluded_from_primary_analysis=False,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(invalid_fail_not_excluded, validator)


def test_dht_rejects_floats_missing_group_and_extra_properties() -> None:
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    validator = _build_validator(schema)

    # Rejeita float em wear_time_ratio
    float_payload = _valid_dht_acquisition_envelope()
    float_payload["record"]["metadata_groups"]["signal_quality_and_completeness"][
        "wear_time_ratio"
    ]["ratio_ppm"] = 958333.5
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(float_payload, validator)

    # Rejeita omissão de qualquer um dos 12 grupos de metadados
    missing_group = _valid_dht_acquisition_envelope()
    del missing_group["record"]["metadata_groups"]["calibration_and_reference"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(missing_group, validator)

    # Rejeita propriedade desconhecida (additionalProperties: false)
    extra_prop = _valid_dht_acquisition_envelope()
    extra_prop["record"]["metadata_groups"]["sensor_hardware"]["unexpected_field"] = "x"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(extra_prop, validator)

    # Rejeita colapso de wear_time_ratio com received_data_ratio
    collapsed = _valid_dht_acquisition_envelope()
    collapsed["record"]["metadata_groups"]["signal_quality_and_completeness"][
        "wear_time_and_received_data_distinct"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(collapsed, validator)


def test_bridging_not_equivalent_or_drift_downgrades_ceiling_to_b2() -> None:
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    validator = _build_validator(schema)

    # NOT_EQUIVALENT bloqueia herança ao COU de destino (teto B2) sem rebaixar o COU de origem
    downgraded = _valid_bridging_test_envelope(
        conclusion="NOT_EQUIVALENT",
        observed_drift_ppm=18000,
        max_allowed_drift_ppm=10000,
        drift_exceeds_threshold=True,
        maturity_ceiling="B2",
        destination_cou_inheritance_blocked=True,
        source_cou_downgraded=False,
    )
    validate_record_semantics(downgraded, validator)

    # INSUFFICIENT_EVIDENCE bloqueia herança ao COU de destino sem rebaixar o COU de origem
    insufficient_bridging = _valid_bridging_test_envelope(
        conclusion="INSUFFICIENT_EVIDENCE",
        observed_drift_ppm=3000,
        max_allowed_drift_ppm=10000,
        drift_exceeds_threshold=False,
        maturity_ceiling="B2",
        destination_cou_inheritance_blocked=True,
        source_cou_downgraded=False,
    )
    validate_record_semantics(insufficient_bridging, validator)

    # NOT_EQUIVALENT tentando permitir herança ao COU de destino deve falhar closed
    unblocked_dest = copy.deepcopy(downgraded)
    unblocked_dest["record"]["destination_cou_inheritance_blocked"] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(unblocked_dest, validator)

    # Tentativa de rebaixar o COU de origem deve falhar closed (DB-I07/F06)
    downgraded_source = copy.deepcopy(downgraded)
    downgraded_source["record"]["source_cou_downgraded"] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(downgraded_source, validator)

    # NOT_EQUIVALENT tentando manter teto B3 no COU de destino deve falhar closed
    bad_ceiling_not_eq = copy.deepcopy(downgraded)
    bad_ceiling_not_eq["record"]["maturity_ceiling"] = "B3"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_ceiling_not_eq, validator)

    # Deriva acima do limite mesmo com conclusion=EQUIVALENT tentando teto B4 deve falhar closed
    bad_drift_ceiling = _valid_bridging_test_envelope(
        conclusion="EQUIVALENT",
        observed_drift_ppm=15000,
        max_allowed_drift_ppm=10000,
        drift_exceeds_threshold=True,
        maturity_ceiling="B4",
        destination_cou_inheritance_blocked=True,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_drift_ceiling, validator)

    # Mentir drift_exceeds_threshold=False quando observed > max_allowed deve falhar closed
    lying_drift = _valid_bridging_test_envelope(
        conclusion="EQUIVALENT",
        observed_drift_ppm=15000,
        max_allowed_drift_ppm=10000,
        drift_exceeds_threshold=False,
        maturity_ceiling="B3",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(lying_drift, validator)

    # Classe de mudança inválida ou fase ausente deve falhar closed
    invalid_change_class = _valid_bridging_test_envelope()
    invalid_change_class["record"]["change_class"] = "UNKNOWN_CHANGE_CLASS"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(invalid_change_class, validator)

    missing_phase = _valid_bridging_test_envelope()
    del missing_phase["record"]["phases"]["phase_4_clinical_and_subgroup_sensitivity"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(missing_phase, validator)


def test_bias_audit_mandatory_b3_plus_insufficient_data_and_mitigation() -> None:
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    validator = _build_validator(schema)

    # Envelopes B3, B5 e B6 sem bias_audit_record_ref devem falhar closed (DB-I08)
    for level in ("B3", "B5", "B6"):
        no_ref = _valid_bridging_test_envelope(envelope_maturity_level=level)
        del no_ref["bias_audit_record_ref"]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_record_semantics(no_ref, validator)

    # B5/B6 em BIAS_AUDIT_RECORD com mandatory_for_b3_plus=False deve falhar closed
    for level in ("B5", "B6"):
        b_plus_not_mandatory = _valid_bias_audit_envelope(target_maturity_level=level)
        b_plus_not_mandatory["record"]["mandatory_for_b3_plus"] = False
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_record_semantics(b_plus_not_mandatory, validator)

    # Os 5 estados fechados de disparidade (F06) válidos em combinações consistentes
    validate_record_semantics(
        _valid_bias_audit_envelope(
            disparity_state="NO_DISPARITY_DETECTED_WITHIN_POWER",
            disparity_flag=False,
            mitigation_actions=[],
            promotion_blocked_until_mitigated=False,
        ),
        validator,
    )
    validate_record_semantics(
        _valid_bias_audit_envelope(
            disparity_state="DISPARITY_FOUND",
            disparity_flag=True,
            promotion_blocked_until_mitigated=True,
        ),
        validator,
    )
    validate_record_semantics(
        _valid_bias_audit_envelope(
            disparity_state="UNMITIGATED_DISPARITY",
            disparity_flag=True,
            promotion_blocked_until_mitigated=True,
        ),
        validator,
    )
    validate_record_semantics(
        _valid_bias_audit_envelope(
            disparity_state="INSUFFICIENT_EVIDENCE",
            disparity_flag=False,
            mitigation_actions=[],
            promotion_blocked_until_mitigated=True,
        ),
        validator,
    )
    validate_record_semantics(
        _valid_bias_audit_envelope(
            disparity_state="NOT_ASSESSED",
            disparity_flag=False,
            mitigation_actions=[],
            promotion_blocked_until_mitigated=True,
        ),
        validator,
    )

    # NOT_ASSESSED e INSUFFICIENT_EVIDENCE não equivalem a ausência de disparidade (bloqueio obrigatório)
    for blocked_state in ("NOT_ASSESSED", "INSUFFICIENT_EVIDENCE"):
        unblocked = _valid_bias_audit_envelope(
            disparity_state=blocked_state,
            disparity_flag=False,
            mitigation_actions=[],
            promotion_blocked_until_mitigated=False,
        )
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_record_semantics(unblocked, validator)

    # Inconsistência entre disparity_state e disparity_flag deve falhar closed
    flag_state_mismatch = _valid_bias_audit_envelope(
        disparity_state="NO_DISPARITY_DETECTED_WITHIN_POWER",
        disparity_flag=True,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(flag_state_mismatch, validator)

    unmitigated_false_flag = _valid_bias_audit_envelope(
        disparity_state="UNMITIGATED_DISPARITY",
        disparity_flag=False,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(unmitigated_false_flag, validator)

    # Estado de disparidade fora do enum fechado deve falhar closed
    unknown_state = _valid_bias_audit_envelope(disparity_state="UNKNOWN_DISPARITY_STATE")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(unknown_state, validator)

    # disparity_flag=True com mitigation_actions vazio deve falhar closed
    empty_mitigation = _valid_bias_audit_envelope(disparity_flag=True, mitigation_actions=[])
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(empty_mitigation, validator)

    # Subgrupo omitido (omitted_subgroups_count > 0) deve falhar closed
    omitted_subgroup = _valid_bias_audit_envelope()
    omitted_subgroup["record"]["omitted_subgroups_count"] = 1
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(omitted_subgroup, validator)

    # Subgrupo abaixo de minimum_subgroup_size sem INSUFFICIENT_DATA deve falhar closed
    small_not_marked = _valid_bias_audit_envelope()
    small_not_marked["record"]["subgroup_results"][2]["evaluation_status"] = (
        "EVALUATED_WITHIN_THRESHOLD"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(small_not_marked, validator)

    # Subgrupo abaixo de minimum_subgroup_size tentando mentir below_minimum_subgroup_size=False
    small_lying_flag = _valid_bias_audit_envelope()
    small_lying_flag["record"]["subgroup_results"][2]["below_minimum_subgroup_size"] = False
    small_lying_flag["record"]["subgroup_results"][2]["evaluation_status"] = (
        "EVALUATED_WITHIN_THRESHOLD"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(small_lying_flag, validator)


def test_epistemic_locks_and_four_object_separation_fail_closed() -> None:
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    validator = _build_validator(schema)

    # Violação de V3_SCOPE
    bad_scope = _valid_dht_acquisition_envelope()
    bad_scope["epistemic_locks"]["V3_SCOPE"] = "FULL_CLINICAL_DIAGNOSTICS"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_scope, validator)

    # Violação de REAL_PARTICIPANT_DATA
    bad_real_data = _valid_dht_acquisition_envelope()
    bad_real_data["epistemic_locks"]["REAL_PARTICIPANT_DATA"] = "ACQUIRED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_real_data, validator)

    # Violação de INDEPENDENT_SCIENTIFIC_REVIEW
    bad_review = _valid_dht_acquisition_envelope()
    bad_review["epistemic_locks"]["INDEPENDENT_SCIENTIFIC_REVIEW"] = "APPROVED"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_review, validator)

    # Tentativa de declarar QUALIFIED_BIOMARKER_FOR_COU enquanto REAL_PARTICIPANT_DATA=NOT_ACQUIRED
    premature_qualified = _valid_dht_acquisition_envelope()
    premature_qualified["biomarker_object_stage"] = "QUALIFIED_BIOMARKER_FOR_COU"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(premature_qualified, validator)


def test_missing_schema_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_digital_biomarkers_schema_contract(tmp_path)


def validate_independent_review_packages_doc(repo_root: Path) -> str:
    """Valida em modo fail-closed o documento dos Pacotes A/B de revisão científica independente."""
    doc_path = repo_root / REVIEW_PACKAGES_REL_PATH
    if not doc_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: documento de pacotes de revisão ausente: "
            f"{REVIEW_PACKAGES_REL_PATH.as_posix()}"
        )

    text = doc_path.read_text(encoding="utf-8")
    errors: list[str] = []

    required_tokens = (
        "DOCUMENT_ID=ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1",
        "ARCHITECTURE_REF=ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1",
        "SCHEMA_REF=ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001",
        "C14N_PROFILE=AOS-JSON-C14N-1",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
        "INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION",
        "AI_REVIEWER_PROHIBITED=TRUE",
        "AUTHOR_SELF_REVIEW_PROHIBITED=TRUE",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "AI_REVIEWER_PROHIBITED",
        "AUTHOR_SELF_REVIEW_PROHIBITED",
        "SENSOR_OBSERVATION",
        "DIGITAL_MEASURE",
        "CANDIDATE_DIGITAL_BIOMARKER",
        "QUALIFIED_BIOMARKER_FOR_COU",
        "wear_time_ratio != received_data_ratio",
        "quality_flag: FAIL",
        "NOT_EQUIVALENT",
        "INSUFFICIENT_DATA",
        "mitigation_actions[]",
    )
    for token in required_tokens:
        if token not in text:
            errors.append(f"token normativo obrigatório ausente: {token}")

    for inv in EXPECTED_INVARIANTS:
        if f"`{inv}`" not in text:
            errors.append(f"invariante obrigatório ausente no documento: {inv}")

    pkg_a_found = tuple(dict.fromkeys(re.findall(r"`(PKG-A-Q\d{2})`", text)))
    if pkg_a_found != EXPECTED_PACKAGE_A_QUESTIONS:
        errors.append(
            f"Pacote A deve conter exatamente 10 questões PKG-A-Q01..PKG-A-Q10; "
            f"encontrado={pkg_a_found!r}"
        )

    pkg_b_found = tuple(dict.fromkeys(re.findall(r"`(PKG-B-Q\d{2})`", text)))
    if pkg_b_found != EXPECTED_PACKAGE_B_QUESTIONS:
        errors.append(
            f"Pacote B deve conter exatamente 12 questões PKG-B-Q01..PKG-B-Q12; "
            f"encontrado={pkg_b_found!r}"
        )

    if errors:
        raise ValueError("FAIL_CLOSED: " + "; ".join(errors))

    return text


def test_independent_review_packages_doc_conformance() -> None:
    text = validate_independent_review_packages_doc(REPO_ROOT)
    assert "Pacote A" in text
    assert "Pacote B" in text


def test_independent_review_packages_doc_rejects_missing_or_tampered(tmp_path: Path) -> None:
    # Documento ausente falha closed
    with pytest.raises(ValueError, match="FAIL_CLOSED: documento de pacotes de revisão ausente"):
        validate_independent_review_packages_doc(tmp_path)

    original = (REPO_ROOT / REVIEW_PACKAGES_REL_PATH).read_text(encoding="utf-8")
    target = tmp_path / REVIEW_PACKAGES_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)

    # Remover proibição de revisor de IA deve falhar closed
    target.write_text(
        original.replace("AI_REVIEWER_PROHIBITED", "AI_REVIEWER_ALLOWED"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_independent_review_packages_doc(tmp_path)

    # Remover proibição de auto-revisão por autores deve falhar closed
    target.write_text(
        original.replace("AUTHOR_SELF_REVIEW_PROHIBITED", "AUTHOR_SELF_REVIEW_ALLOWED"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_independent_review_packages_doc(tmp_path)

    # Remover uma questão do Pacote A (deixando 9) deve falhar closed
    target.write_text(original.replace("`PKG-A-Q10`", "`REMOVED-Q10`"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_independent_review_packages_doc(tmp_path)

    # Remover uma questão do Pacote B (deixando 11) deve falhar closed
    target.write_text(original.replace("`PKG-B-Q12`", "`REMOVED-Q12`"), encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_independent_review_packages_doc(tmp_path)

    # Alterar trava epistêmica REAL_PARTICIPANT_DATA deve falhar closed
    target.write_text(
        original.replace("REAL_PARTICIPANT_DATA=NOT_ACQUIRED", "REAL_PARTICIPANT_DATA=ACQUIRED"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_independent_review_packages_doc(tmp_path)
