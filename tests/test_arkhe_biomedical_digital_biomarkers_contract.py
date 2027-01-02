"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.

Valida o contrato normativo em JSON Schema Draft 2020-12
`docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json` alinhado a
`F06` e `F03` de `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1`, garantindo:
- fechamento recursivo de objetos (`additionalProperties: false`);
- proibição absoluta de ponto flutuante (`type: "number"` ausente, compatível com `AOS-JSON-C14N-1`);
- escala de maturidade `B0–B6` e timestamps UTC com 9 dígitos fracionários (`F03`) +
  validação calendárica gregoriana real (`EX-I03`);
- separação estrita dos 4 objetos (Sensor observation -> Digital measure -> Candidate digital
  biomarker -> Qualified biomarker for a COU);
- 12 grupos obrigatórios de metadados em `DHT_ACQUISITION_RECORD`,
  `wear_time_ratio != received_data_ratio` sem floats e exclusão de `quality_flag: FAIL`
  da análise primária;
- `BRIDGING_TEST_RECORD` estruturado em 13 grupos conceituais (`F06`), 9 classes de mudança,
  5 fases e bloqueio fail-closed de herança ao COU de destino sem apagar ou rebaixar o COU
  de origem em `NOT_EQUIVALENT`, `INSUFFICIENT_EVIDENCE` ou deriva acima do limite;
- `BIAS_AUDIT_RECORD` estruturado em 12 grupos (`F06`), obrigatório em `B3–B6`, com vocabulário
  de 5 estados (`DISPARITY_FOUND`, `NO_DISPARITY_DETECTED_WITHIN_POWER`,
  `INSUFFICIENT_EVIDENCE`, `NOT_ASSESSED`, `UNMITIGATED_DISPARITY`), distinguindo ausência de
  significância de ausência de diferença;
- preservação das travas `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`,
  `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`, `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`,
  `AI_REVIEWER_PROHIBITED=TRUE` e `AUTHOR_SELF_REVIEW_PROHIBITED=TRUE`.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json")
ARCHITECTURE_DOC_REL_PATH = Path("docs/contracts/ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md")
REVIEW_PACKAGES_REL_PATH = Path(
    "docs/contracts/ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1.md"
)
REGISTRY_MANIFEST_REL_PATH = Path(
    "docs/contracts/ARKHE-BIOMEDICAL-SCHEMA-REGISTRY-MANIFEST-v0.1.json"
)
POLICY_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json")
CLI_VERIFIER_REL_PATH = Path("scripts/verify_arkhe_biomedical_contracts.py")
EXPECTED_BIAS_DENOMINATOR_ERROR_CODES = (
    "DENOMINATOR_RECONCILIATION_FAILED",
    "DENOMINATOR_DEFINITION_AMBIGUOUS",
    "UNIT_OF_ANALYSIS_UNRESOLVED",
)
EXPECTED_DEP_INVARIANTS = tuple(f"DEP-I{i:02d}" for i in range(1, 9))
EXPECTED_DEP_THREATS = tuple(f"DEP-T{i:02d}" for i in range(1, 11))
EXPECTED_GATES = tuple(f"G{i}" for i in range(0, 8))
EXPECTED_DHT_PLANES = tuple(f"DB-P{i}" for i in range(1, 7))
ARCHITECTURE_DOC_BLOCK_MARKERS: dict[str, tuple[str, str]] = {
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
    "dht_groups": (
        "<!-- BEGIN: BIO-DB-DHT-ACQUISITION-GROUPS -->",
        "<!-- END: BIO-DB-DHT-ACQUISITION-GROUPS -->",
    ),
    "bridging_groups": (
        "<!-- BEGIN: BIO-DB-BRIDGING-GROUPS -->",
        "<!-- END: BIO-DB-BRIDGING-GROUPS -->",
    ),
    "bias_audit_groups": (
        "<!-- BEGIN: BIO-DB-BIAS-AUDIT-GROUPS -->",
        "<!-- END: BIO-DB-BIAS-AUDIT-GROUPS -->",
    ),
    "invariants": (
        "<!-- BEGIN: BIO-DB-INVARIANTS -->",
        "<!-- END: BIO-DB-INVARIANTS -->",
    ),
    "field_locks": (
        "<!-- BEGIN: BIO-DB-FIELD-LOCKS -->",
        "<!-- END: BIO-DB-FIELD-LOCKS -->",
    ),
}
ARCHITECTURE_DOC_REQUIRED_EPISTEMIC_LOCKS: tuple[str, ...] = (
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
    "CLINICAL_VALIDATION=NOT_ESTABLISHED",
    "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
    "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
    "INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION",
    "AI_REVIEWER_PROHIBITED=TRUE",
    "AUTHOR_SELF_REVIEW_PROHIBITED=TRUE",
    "FAIL_CLOSED_VERDICT=INDETERMINATE",
)
ARCHITECTURE_DOC_FORBIDDEN_TOKENS: tuple[str, ...] = (
    "ARCHITECTURE=FROZEN",
    "IMPLEMENTATION=AUTHORIZED",
    "DEPLOYMENT=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "CLINICAL_VALIDATION=ESTABLISHED",
    "REGULATORY_QUALIFICATION=ESTABLISHED",
    "REAL_PARTICIPANT_DATA=ACQUIRED",
    "SCHEMA_GENERATION_ALLOWED",
    "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
    "V3_PREGATE_NON_CLINICAL",
    "DIME_V3",
)
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/biomedical/v1/"
    "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json"
)
EXPECTED_INVARIANTS = tuple(f"DB-I{i:02d}" for i in range(1, 13))
EXPECTED_PACKAGE_A_QUESTIONS = tuple(f"PKG-A-Q{i:02d}" for i in range(1, 11))
EXPECTED_PACKAGE_B_QUESTIONS = tuple(f"PKG-B-Q{i:02d}" for i in range(1, 13))
EXPECTED_FOUR_OBJECTS = (
    "SENSOR_OBSERVATION",
    "DIGITAL_MEASURE",
    "CANDIDATE_DIGITAL_BIOMARKER",
    "QUALIFIED_BIOMARKER_FOR_COU",
)
EXPECTED_MATURITY_LEVELS = ("B0", "B1", "B2", "B3", "B4", "B5", "B6")
EXPECTED_B3_PLUS_LEVELS = ("B3", "B4", "B5", "B6")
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
EXPECTED_BRIDGING_GROUPS_13 = (
    "record_identity",
    "source_cou_ref",
    "destination_cou_ref",
    "profile_transition",
    "change_details",
    "preregistered_protocol",
    "bridging_scope",
    "comparator_and_reference",
    "results_and_uncertainty",
    "denominators_and_coverage",
    "protocol_deviations",
    "bridging_conclusion",
    "reviewer_decision",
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
EXPECTED_BIAS_AUDIT_GROUPS_12 = (
    "audit_identity",
    "audit_scope",
    "population_profile",
    "stratification_subgroups",
    "denominators",
    "coverage_assessment",
    "evaluation_metrics",
    "uncertainty_quantification",
    "performance_summary",
    "acquisition_quality_summary",
    "disparity_determination",
    "mitigation_governance",
)
EXPECTED_BIAS_DISPARITY_STATES = (
    "DISPARITY_FOUND",
    "NO_DISPARITY_DETECTED_WITHIN_POWER",
    "INSUFFICIENT_EVIDENCE",
    "NOT_ASSESSED",
    "UNMITIGATED_DISPARITY",
)
EXPECTED_TOP_LEVEL_RECORD_DEFS = (
    "DHT_ACQUISITION_RECORD",
    "BRIDGING_TEST_RECORD",
    "BIAS_AUDIT_RECORD",
)
EXPECTED_EXTERNAL_SEMANTIC_ERROR_CODES = (
    "DENOMINATOR_RECONCILIATION_FAILED",
    "DENOMINATOR_DEFINITION_AMBIGUOUS",
    "UNIT_OF_ANALYSIS_UNRESOLVED",
)
UNRESOLVED_UNITS_OF_ANALYSIS = frozenset(
    {
        "UNKNOWN",
        "UNRESOLVED",
        "UNSPECIFIED",
        "MIXED",
        "AMBIGUOUS",
        "TBD",
        "NONE",
        "N/A",
        "NA",
    }
)
UTC_9_DIGITS_RE = re.compile(
    r"\A(?P<year>[0-9]{4})-(?P<month>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12][0-9]|3[01])"
    r"T(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])"
    r"\.(?P<nanos>[0-9]{9})Z\Z",
    re.ASCII,
)


def validate_real_utc_nanoseconds(value: object) -> None:
    """F03 + EX-I03: exige UTC com exatamente 9 dígitos fracionários e data gregoriana real."""
    if not isinstance(value, str):
        raise ValueError("FAIL_CLOSED: timestamp UTC deve ser string com 9 dígitos fracionários")
    match = UTC_9_DIGITS_RE.fullmatch(value)
    if match is None:
        raise ValueError(
            f"FAIL_CLOSED: timestamp UTC fora do formato F03 (9 dígitos fracionários): {value!r}"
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
            f"FAIL_CLOSED: timestamp UTC viola calendário gregoriano real (EX-I03): {value!r}"
        ) from exc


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


def _assert_all_utc_fields_ex_i03(node: Any, path: str = "$") -> None:
    """Valida recursivamente campos *_utc contra F03 (9 dígitos) e EX-I03 (calendário real)."""
    if isinstance(node, dict):
        for key, value in node.items():
            child_path = f"{path}.{key}"
            if key.endswith("_utc"):
                validate_real_utc_nanoseconds(value)
            else:
                _assert_all_utc_fields_ex_i03(value, child_path)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_all_utc_fields_ex_i03(item, f"{path}[{idx}]")


def _build_validator(schema: dict[str, Any]) -> Any:
    """Instancia Draft202012Validator com FormatChecker UTC 9 dígitos + calendário real (EX-I03)."""
    from jsonschema import Draft202012Validator, FormatChecker

    Draft202012Validator.check_schema(schema)
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_strict_rfc3339_ex_i03(value: object) -> bool:
        if not isinstance(value, str):
            return True
        validate_real_utc_nanoseconds(value)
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
        "recorded_at_utc": "2026-12-31T01:00:00.123456789Z",
        "immutable_contract_refs": _immutable_core_refs(),
    }


def _valid_bridging_test_envelope(
    *,
    equivalence_verdict: str = "EQUIVALENT",
    protocol_outcome: str = "PASS",
    observed_drift_ppm: int = 4500,
    max_allowed_drift_ppm: int = 10000,
    drift_exceeds_threshold: bool = False,
    correlation_only: bool = False,
    agreement_metric_present: bool = True,
    source_maturity_level: str = "B4",
    target_maturity_level: str = "B4",
    destination_inheritance_blocked: bool = False,
    destination_cou_status: str | None = None,
    evidence_inheritance_status: str = "INHERITANCE_ALLOWED_FOR_DECLARED_SCOPE",
    reviewer_decision: str = "PENDING_INDEPENDENT_REVIEW",
    envelope_maturity_level: str = "B2",
) -> dict[str, Any]:
    if destination_cou_status is None:
        if (
            destination_inheritance_blocked
            or equivalence_verdict in ("NOT_EQUIVALENT", "INSUFFICIENT_EVIDENCE")
            or protocol_outcome in ("FAIL", "INCONCLUSIVE", "INSUFFICIENT_EVIDENCE", "NOT_RUN")
            or drift_exceeds_threshold
        ):
            destination_cou_status = "NOT_ESTABLISHED"
        else:
            destination_cou_status = "PENDING_INDEPENDENT_REVIEW"
    phase_digest = "sha256:" + "1" * 64
    source_cou_digest = "sha256:" + "2" * 64
    dest_cou_digest = "sha256:" + "3" * 64
    protocol_digest = "sha256:" + "4" * 64
    reference_digest = "sha256:" + "5" * 64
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
            "bridging_groups": {
                "record_identity": {
                    "bridging_test_id": "bridging-2026-0001",
                    "c14n_profile": "AOS-JSON-C14N-1",
                    "recorded_at_utc": "2026-12-31T01:00:00.123456789Z",
                },
                "source_cou_ref": {
                    "cou_id": "COU-ORIGIN-HRV-001",
                    "cou_version": "1.0.0",
                    "cou_digest": source_cou_digest,
                    "source_maturity_level": source_maturity_level,
                    "source_cou_status_preserved": True,
                    "source_cou_digest_immutable": True,
                },
                "destination_cou_ref": {
                    "cou_id": "COU-DEST-HRV-002",
                    "cou_version": "2.0.0",
                    "cou_digest": dest_cou_digest,
                    "target_maturity_level": target_maturity_level,
                    "evidence_inheritance_status": evidence_inheritance_status,
                },
                "profile_transition": {
                    "from_profile_ref": "profile-ppg-fw-1.2.0",
                    "to_profile_ref": "profile-ppg-fw-1.3.0",
                    "baseline_acquisition_ref": "dht-acq-2026-0001",
                    "candidate_acquisition_ref": "dht-acq-2026-0002",
                },
                "change_details": {
                    "change_class": "FIRMWARE_UPDATE",
                    "change_summary": (
                        "Atualização de firmware do filtro passa-banda PPG v1.2 -> v1.3"
                    ),
                    "phases": {
                        "phase_1_change_impact_assessment": dict(phase_entry),
                        "phase_2_bench_and_signal_verification": dict(phase_entry),
                        "phase_3_analytical_comparability": dict(phase_entry),
                        "phase_4_clinical_and_subgroup_sensitivity": dict(phase_entry),
                        "phase_5_disposition_and_maturity_decision": dict(phase_entry),
                    },
                },
                "preregistered_protocol": {
                    "protocol_id": "proto-bridging-ppg-001",
                    "protocol_version": "1.0.0",
                    "protocol_digest": protocol_digest,
                    "preregistered_at_utc": "2026-12-28T09:00:00.000000000Z",
                },
                "bridging_scope": {
                    "declared_scope_summary": (
                        "Comparabilidade analítica de HRV em repouso entre firmware v1.2 e v1.3."
                    ),
                    "in_scope_endpoints": ["hrv-rmssd-rest-ms"],
                    "out_of_scope_claims": [
                        "Diagnóstico clínico de arritmia ou extrapolação para coortes pediátricas."
                    ],
                },
                "comparator_and_reference": {
                    "comparator_id": "ecg-holter-bench-sim-v1",
                    "reference_standard_ref": "IEC-60601-BENCH-REF-SIM",
                    "reference_digest": reference_digest,
                },
                "results_and_uncertainty": {
                    "observed_drift_ppm": observed_drift_ppm,
                    "max_allowed_drift_ppm": max_allowed_drift_ppm,
                    "drift_exceeds_threshold": drift_exceeds_threshold,
                    "uncertainty_ci_lower_ppm": max(0, observed_drift_ppm - 1000),
                    "uncertainty_ci_upper_ppm": observed_drift_ppm + 1000,
                    "confidence_level_ppm": 950000,
                    "correlation_only": correlation_only,
                    "agreement_metric_present": agreement_metric_present,
                },
                "denominators_and_coverage": {
                    "total_evaluated_units": 120,
                    "paired_observations_count": 118,
                    "coverage_ratio_ppm": 983333,
                    "excluded_units_count": 2,
                },
                "protocol_deviations": {
                    "deviations_present": False,
                    "deviation_records": [],
                },
                "bridging_conclusion": {
                    "equivalence_verdict": equivalence_verdict,
                    "protocol_outcome": protocol_outcome,
                    "destination_inheritance_blocked": destination_inheritance_blocked,
                    "destination_cou_status": destination_cou_status,
                    "source_cou_downgraded": False,
                },
                "reviewer_decision": {
                    "reviewer_id": "ext-human-biostat-001",
                    "independent_human_reviewer": True,
                    "ai_reviewer_prohibited": True,
                    "author_self_review_prohibited": True,
                    "decision": reviewer_decision,
                    "decided_at_utc": "2026-12-31T00:30:00.000000000Z",
                },
            },
        },
        "recorded_at_utc": "2026-12-31T01:00:00.123456789Z",
        "immutable_contract_refs": _immutable_core_refs(),
    }
    if envelope_maturity_level in EXPECTED_B3_PLUS_LEVELS:
        envelope["bias_audit_record_ref"] = "bias-audit-2026-0001"
    return envelope


def _valid_bias_audit_envelope(
    *,
    target_maturity_level: str = "B3",
    coverage_status: str = "ADEQUATE",
    disparity_state: str = "DISPARITY_FOUND",
    disparity_flag: bool = True,
    mitigation_actions: list[dict[str, Any]] | None = None,
    promotion_blocked_until_mitigated: bool = True,
    eligible_count: int = 160,
    observed_count: int = 124,
    analyzed_count: int = 112,
    unit_of_analysis: str = "SYNTHETIC_PARTICIPANT",
) -> dict[str, Any]:
    if mitigation_actions is None:
        if disparity_state == "DISPARITY_FOUND":
            mitigation_actions = [
                {
                    "action_id": "mit-2026-0001",
                    "description": (
                        "Recalibrar ganho óptico verde/infravermelho para estratos de fototipo "
                        "mais escuro e reexecutar Bridging Fase 3-4."
                    ),
                    "target_subgroups": ["skin-tone-mst-08-10"],
                    "owner_role": "biomedical-signal-engineering",
                    "verification_criterion": (
                        "disparity_delta_ppm <= 15000 em replicação independente"
                    ),
                    "status": "PLANNED",
                }
            ]
        else:
            mitigation_actions = []

    cou_digest = "sha256:" + "6" * 64
    envelope: dict[str, Any] = {
        "schema_version": "arkhe.biomedical.digital_biomarkers.v0.1",
        "contract_id": "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001",
        "architecture_ref": "ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1",
        "record_id": "db-env-bias-2026-0001",
        "record_kind": "BIAS_AUDIT_RECORD",
        "biomarker_object_stage": "CANDIDATE_DIGITAL_BIOMARKER",
        "maturity_level": target_maturity_level,
        "epistemic_locks": _epistemic_locks(),
        "record": {
            "record_type": "BIAS_AUDIT_RECORD",
            "bias_audit_groups": {
                "audit_identity": {
                    "bias_audit_id": "bias-audit-2026-0001",
                    "c14n_profile": "AOS-JSON-C14N-1",
                    "recorded_at_utc": "2026-12-31T01:00:00.123456789Z",
                    "target_maturity_level": target_maturity_level,
                    "mandatory_for_b3_plus": target_maturity_level in EXPECTED_B3_PLUS_LEVELS,
                },
                "audit_scope": {
                    "cou_id": "COU-RESEARCH-SYNTHETIC-HRV-001",
                    "cou_version": "1.0.0",
                    "cou_digest": cou_digest,
                    "protocol_ref": "proto-bias-audit-001",
                },
                "population_profile": {
                    "target_population_summary": (
                        "Adultos 18-85+ estratificados por fototipo e faixa etária (bancada)."
                    ),
                    "observed_population_summary": (
                        "Coorte sintética de referência estratificada sem dados de participantes reais."
                    ),
                    "synthetic_or_reference_only": True,
                    "real_participant_data_status": "NOT_ACQUIRED",
                },
                "stratification_subgroups": {
                    "minimum_subgroup_size": 30,
                    "omitted_subgroups_count": 0,
                    "declared_axes": ["SKIN_TONE_SCALE", "AGE_BAND"],
                    "subgroup_results": [
                        {
                            "subgroup_id": "skin-tone-mst-01-04",
                            "stratification_axis": "SKIN_TONE_SCALE",
                            "sample_size": 64,
                            "below_minimum_subgroup_size": False,
                            "coverage_status": "ADEQUATE",
                            "disparity_state": "NO_DISPARITY_DETECTED_WITHIN_POWER",
                            "error_rate_ppm": 12000,
                            "disparity_delta_ppm": 0,
                        },
                        {
                            "subgroup_id": "skin-tone-mst-08-10",
                            "stratification_axis": "SKIN_TONE_SCALE",
                            "sample_size": 48,
                            "below_minimum_subgroup_size": False,
                            "coverage_status": "ADEQUATE",
                            "disparity_state": "DISPARITY_FOUND",
                            "error_rate_ppm": 41000,
                            "disparity_delta_ppm": 29000,
                        },
                        {
                            "subgroup_id": "age-band-85-plus",
                            "stratification_axis": "AGE_BAND",
                            "sample_size": 12,
                            "below_minimum_subgroup_size": True,
                            "coverage_status": "INSUFFICIENT_EVIDENCE",
                            "disparity_state": "INSUFFICIENT_EVIDENCE",
                            "error_rate_ppm": 0,
                            "disparity_delta_ppm": 0,
                        },
                        {
                            "subgroup_id": "age-band-pediatric-out-of-scope",
                            "stratification_axis": "AGE_BAND",
                            "sample_size": 0,
                            "below_minimum_subgroup_size": False,
                            "coverage_status": "NOT_ASSESSED",
                            "disparity_state": "NOT_ASSESSED",
                            "error_rate_ppm": 0,
                            "disparity_delta_ppm": 0,
                        },
                    ],
                },
                "denominators": {
                    "total_target_units": 160,
                    "total_observed_units": 124,
                    "eligible_count": eligible_count,
                    "observed_count": observed_count,
                    "analyzed_count": analyzed_count,
                    "unit_of_analysis": unit_of_analysis,
                    "evaluated_subgroups_count": 4,
                    "underpowered_subgroups_count": 1,
                },
                "coverage_assessment": {
                    "coverage_status": coverage_status,
                    "coverage_ratio_ppm": 775000,
                    "minimum_required_coverage_ppm": 750000,
                },
                "evaluation_metrics": {
                    "primary_metric_id": "hrv-rmssd-abs-error-ppm",
                    "disparity_threshold_ppm": 15000,
                    "max_observed_disparity_delta_ppm": 29000,
                },
                "uncertainty_quantification": {
                    "confidence_level_ppm": 950000,
                    "statistical_power_ppm": 800000,
                    "ci_lower_ppm": 22000,
                    "ci_upper_ppm": 36000,
                },
                "performance_summary": {
                    "overall_error_rate_ppm": 24000,
                    "worst_subgroup_error_rate_ppm": 41000,
                    "best_subgroup_error_rate_ppm": 12000,
                },
                "acquisition_quality_summary": {
                    "linked_dht_acquisition_refs": ["dht-acq-2026-0001"],
                    "differential_quality_fail_rate_ppm": 8000,
                    "differential_wear_time_delta_ppm": 15000,
                },
                "disparity_determination": {
                    "disparity_state": disparity_state,
                    "disparity_flag": disparity_flag,
                    "absence_of_significance_not_equivalence": True,
                    "universal_equivalence_claimed": False,
                },
                "mitigation_governance": {
                    "promotion_blocked_until_mitigated": promotion_blocked_until_mitigated,
                    "mitigation_actions": mitigation_actions,
                    "independent_review_required": True,
                },
            },
        },
        "recorded_at_utc": "2026-12-31T01:00:00.123456789Z",
        "immutable_contract_refs": _immutable_core_refs(),
    }
    if target_maturity_level in EXPECTED_B3_PLUS_LEVELS:
        envelope["bias_audit_record_ref"] = "bias-audit-2026-0001"
    return envelope


def _validate_bridging_semantics(rec: dict[str, Any]) -> None:
    """Validador semântico fail-closed de BRIDGING_TEST_RECORD (Camada 3)."""
    groups = rec["bridging_groups"]
    res = groups["results_and_uncertainty"]
    denom = groups["denominators_and_coverage"]
    concl = groups["bridging_conclusion"]
    src_cou = groups["source_cou_ref"]
    dst_cou = groups["destination_cou_ref"]
    rev = groups["reviewer_decision"]

    if res["uncertainty_ci_lower_ppm"] > res["uncertainty_ci_upper_ppm"]:
        raise ValueError(
            "FAIL_CLOSED: uncertainty_ci_lower_ppm > uncertainty_ci_upper_ppm em bridging"
        )
    if denom["paired_observations_count"] > denom["total_evaluated_units"]:
        raise ValueError(
            "FAIL_CLOSED: paired_observations_count > total_evaluated_units em bridging"
        )
    if res["correlation_only"] and res["agreement_metric_present"]:
        raise ValueError(
            "FAIL_CLOSED: correlation_only=true contradiz agreement_metric_present=true em bridging"
        )
    if concl["equivalence_verdict"] in (
        "EQUIVALENT",
        "EQUIVALENT_WITH_CALIBRATION_OFFSET",
    ) and (res["correlation_only"] or not res["agreement_metric_present"]):
        raise ValueError(
            "FAIL_CLOSED: correlação isolada não satisfaz concordância; "
            "EQUIVALENT exige agreement_metric_present=true e correlation_only=false"
        )
    drift_over = res["observed_drift_ppm"] > res["max_allowed_drift_ppm"]
    if drift_over and not res["drift_exceeds_threshold"]:
        raise ValueError(
            "FAIL_CLOSED: observed_drift_ppm > max_allowed_drift_ppm exige "
            "drift_exceeds_threshold=true"
        )
    blocked_trigger = (
        concl["equivalence_verdict"] in ("NOT_EQUIVALENT", "INSUFFICIENT_EVIDENCE")
        or concl["protocol_outcome"] in ("FAIL", "INCONCLUSIVE", "INSUFFICIENT_EVIDENCE", "NOT_RUN")
        or drift_over
    )
    if blocked_trigger:
        if not concl["destination_inheritance_blocked"]:
            raise ValueError(
                "FAIL_CLOSED: NOT_EQUIVALENT/INSUFFICIENT_EVIDENCE ou deriva exige "
                "destination_inheritance_blocked=true"
            )
        if concl["destination_cou_status"] != "NOT_ESTABLISHED":
            raise ValueError(
                "FAIL_CLOSED: destination_cou_status deve permanecer NOT_ESTABLISHED em "
                "NOT_EQUIVALENT/INSUFFICIENT_EVIDENCE ou deriva"
            )
        if dst_cou["evidence_inheritance_status"] == "INHERITANCE_ALLOWED_FOR_DECLARED_SCOPE":
            raise ValueError(
                "FAIL_CLOSED: herança ao COU de destino deve ser bloqueada em "
                "NOT_EQUIVALENT/INSUFFICIENT_EVIDENCE"
            )
        if rev["decision"] == "TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE":
            raise ValueError(
                "FAIL_CLOSED: decisão do revisor não pode aceitar transferência quando "
                "bridging falha ou tem evidência insuficiente"
            )
    if not src_cou["source_cou_status_preserved"] or not src_cou["source_cou_digest_immutable"]:
        raise ValueError("FAIL_CLOSED: COU de origem deve permanecer imutável e preservado")
    if concl["source_cou_downgraded"]:
        raise ValueError("FAIL_CLOSED: bridging jamais pode rebaixar o COU de origem")


def _validate_bias_audit_semantics(rec: dict[str, Any]) -> None:
    """Validador semântico fail-closed de BIAS_AUDIT_RECORD (Camada 3)."""
    groups = rec["bias_audit_groups"]
    strat = groups["stratification_subgroups"]
    denom = groups["denominators"]
    unc = groups["uncertainty_quantification"]
    perf = groups["performance_summary"]
    cov = groups["coverage_assessment"]
    disp = groups["disparity_determination"]
    mit = groups["mitigation_governance"]

    if str(disp.get("disparity_state", "")).strip().upper() == "EQUITABLE":
        raise ValueError(
            "FAIL_CLOSED: conclusão EQUITABLE é explicitamente proibida em BIAS_AUDIT_RECORD"
        )
    for entry in strat["subgroup_results"]:
        if str(entry.get("disparity_state", "")).strip().upper() == "EQUITABLE":
            raise ValueError(
                "FAIL_CLOSED: conclusão EQUITABLE é explicitamente proibida em subgrupos de "
                "BIAS_AUDIT_RECORD"
            )

    unit = denom.get("unit_of_analysis")
    if (
        not isinstance(unit, str)
        or not unit.strip()
        or unit.strip().upper() in UNRESOLVED_UNITS_OF_ANALYSIS
    ):
        raise ValueError(
            f"FAIL_CLOSED: UNIT_OF_ANALYSIS_UNRESOLVED: unit_of_analysis inválido ou não "
            f"resolvido ({unit!r})"
        )

    eligible_count = denom["eligible_count"]
    observed_count = denom["observed_count"]
    analyzed_count = denom["analyzed_count"]
    if (
        observed_count != denom["total_observed_units"]
        or eligible_count > denom["total_target_units"]
    ):
        raise ValueError(
            "FAIL_CLOSED: DENOMINATOR_DEFINITION_AMBIGUOUS: divergência entre "
            "eligible_count/observed_count e total_target_units/total_observed_units"
        )
    if not (eligible_count >= observed_count >= analyzed_count):
        raise ValueError(
            "FAIL_CLOSED: DENOMINATOR_RECONCILIATION_FAILED: exige "
            "eligible_count >= observed_count >= analyzed_count "
            f"(recebido eligible={eligible_count}, observed={observed_count}, "
            f"analyzed={analyzed_count})"
        )

    if unc["ci_lower_ppm"] > unc["ci_upper_ppm"]:
        raise ValueError("FAIL_CLOSED: ci_lower_ppm > ci_upper_ppm em BIAS_AUDIT_RECORD")
    if perf["best_subgroup_error_rate_ppm"] > perf["worst_subgroup_error_rate_ppm"]:
        raise ValueError(
            "FAIL_CLOSED: best_subgroup_error_rate_ppm > worst_subgroup_error_rate_ppm"
        )

    min_size = strat["minimum_subgroup_size"]
    for entry in strat["subgroup_results"]:
        if entry["coverage_status"] != "NOT_ASSESSED" and entry["sample_size"] < min_size:
            if not entry["below_minimum_subgroup_size"]:
                raise ValueError(
                    "FAIL_CLOSED: subgrupo abaixo de minimum_subgroup_size deve marcar "
                    "below_minimum_subgroup_size=true"
                )
            if entry["disparity_state"] != "INSUFFICIENT_EVIDENCE":
                raise ValueError(
                    "FAIL_CLOSED: subgrupo abaixo de minimum_subgroup_size deve receber "
                    "INSUFFICIENT_EVIDENCE"
                )

    if disp["disparity_state"] == "NO_DISPARITY_DETECTED_WITHIN_POWER" and (
        cov["coverage_status"] != "ADEQUATE"
    ):
        raise ValueError(
            "FAIL_CLOSED: NO_DISPARITY_DETECTED_WITHIN_POWER exige coverage_status=ADEQUATE"
        )
    if disp["disparity_state"] == "DISPARITY_FOUND" and len(mit["mitigation_actions"]) == 0:
        raise ValueError("FAIL_CLOSED: DISPARITY_FOUND exige mitigation_actions[] não vazio")
    if disp["disparity_state"] in (
        "UNMITIGATED_DISPARITY",
        "INSUFFICIENT_EVIDENCE",
        "NOT_ASSESSED",
    ) and (not mit["promotion_blocked_until_mitigated"]):
        raise ValueError(
            f"FAIL_CLOSED: {disp['disparity_state']} exige promotion_blocked_until_mitigated=true"
        )


def validate_record_semantics(envelope: dict[str, Any], validator: Any) -> None:
    """Valida envelope via JSON Schema Draft 2020-12 e aplica invariantes semânticos fail-closed."""
    _assert_no_python_floats(envelope)
    _assert_all_utc_fields_ex_i03(envelope)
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
        _validate_bridging_semantics(rec)
    elif kind == "BIAS_AUDIT_RECORD":
        _validate_bias_audit_semantics(rec)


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
    if schema.get("unevaluatedProperties") is not False:
        errors.append(
            "$: raiz do schema deve declarar unevaluatedProperties: false (DEP-I01..I08/G3)"
        )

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
        errors.append("x-arkhe-contract.maturity_levels deve cobrir exatamente B0..B6")
    if contract.get("bridging_groups_count") != 13:
        errors.append("x-arkhe-contract.bridging_groups_count deve ser 13 (F06)")
    if contract.get("bias_audit_groups_count") != 12:
        errors.append("x-arkhe-contract.bias_audit_groups_count deve ser 12 (F06)")
    if tuple(contract.get("bias_disparity_states", [])) != EXPECTED_BIAS_DISPARITY_STATES:
        errors.append("x-arkhe-contract.bias_disparity_states deve enumerar os 5 estados F06")
    if (
        tuple(contract.get("external_semantic_error_codes", []))
        != EXPECTED_EXTERNAL_SEMANTIC_ERROR_CODES
    ):
        errors.append(
            "x-arkhe-contract.external_semantic_error_codes deve registrar exatamente "
            f"{EXPECTED_EXTERNAL_SEMANTIC_ERROR_CODES}"
        )
    err_defs = contract.get("external_semantic_error_code_definitions")
    if not isinstance(err_defs, dict):
        errors.append(
            "x-arkhe-contract.external_semantic_error_code_definitions ausente ou inválido"
        )
    else:
        for code in EXPECTED_EXTERNAL_SEMANTIC_ERROR_CODES:
            desc = err_defs.get(code)
            if not isinstance(desc, str) or not desc.strip():
                errors.append(
                    f"x-arkhe-contract.external_semantic_error_code_definitions[{code!r}] "
                    "ausente ou vazio"
                )

    locks = contract.get("epistemic_locks", {})
    if locks.get("V3_SCOPE") != "DIGITAL_BIOMARKERS_ONLY":
        errors.append("trava V3_SCOPE=DIGITAL_BIOMARKERS_ONLY ausente")
    if locks.get("REAL_PARTICIPANT_DATA") != "NOT_ACQUIRED":
        errors.append("trava REAL_PARTICIPANT_DATA=NOT_ACQUIRED ausente")
    if locks.get("INDEPENDENT_SCIENTIFIC_REVIEW") != "PENDING_SUBMISSION":
        errors.append("trava INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION ausente")

    defs = schema.get("$defs", {})
    for req_def in EXPECTED_TOP_LEVEL_RECORD_DEFS:
        if req_def not in defs:
            errors.append(f"$defs.{req_def} ausente")
        elif defs[req_def].get("unevaluatedProperties") is not False:
            errors.append(
                f"$defs.{req_def}: sub-registro de topo deve declarar "
                "unevaluatedProperties: false (DEP-I01..I08/G3)"
            )

    if tuple(defs.get("MaturityLevel", {}).get("enum", [])) != EXPECTED_MATURITY_LEVELS:
        errors.append("$defs.MaturityLevel deve enumerar exatamente B0..B6")

    utc_pattern = defs.get("UtcTimestamp", {}).get("pattern", "")
    if not utc_pattern.endswith(r"\.[0-9]{9}Z$"):
        errors.append("$defs.UtcTimestamp deve exigir exatamente 9 dígitos fracionários UTC (F03)")

    dht_groups = tuple(defs.get("DhtMetadataGroups12", {}).get("required", []))
    if dht_groups != EXPECTED_DHT_METADATA_GROUPS:
        errors.append("DhtMetadataGroups12 deve exigir exatamente os 12 grupos de metadados")

    bridging_groups = tuple(defs.get("BridgingGroups13", {}).get("required", []))
    if bridging_groups != EXPECTED_BRIDGING_GROUPS_13:
        errors.append("BridgingGroups13 deve exigir exatamente os 13 grupos conceituais (F06)")

    change_classes = tuple(defs.get("BridgingChangeClass", {}).get("enum", []))
    if change_classes != EXPECTED_BRIDGING_CHANGE_CLASSES:
        errors.append("BridgingChangeClass deve enumerar exatamente 9 classes de mudança")

    phases = tuple(defs.get("BridgingPhases5", {}).get("required", []))
    if phases != EXPECTED_BRIDGING_PHASES:
        errors.append("BridgingPhases5 deve exigir exatamente 5 fases")

    bias_groups = tuple(defs.get("BiasAuditGroups12", {}).get("required", []))
    if bias_groups != EXPECTED_BIAS_AUDIT_GROUPS_12:
        errors.append("BiasAuditGroups12 deve exigir exatamente os 12 grupos conceituais (F06)")

    bias_denom = defs.get("BiasAuditGroups12", {}).get("properties", {}).get("denominators", {})
    bias_denom_req = set(bias_denom.get("required", []))
    bias_denom_props = bias_denom.get("properties", {})
    for field in ("eligible_count", "observed_count", "analyzed_count"):
        if field not in bias_denom_req:
            errors.append(f"BiasAuditGroups12.denominators deve exigir campo obrigatório {field}")
        if bias_denom_props.get(field, {}).get("$ref") != "#/$defs/SafeNonNegativeInt":
            errors.append(
                f"BiasAuditGroups12.denominators.{field} deve referenciar #/$defs/SafeNonNegativeInt"
            )

    disparity_def = defs.get("BiasDisparityState", {})
    disparity_states = tuple(disparity_def.get("enum", []))
    if disparity_states != EXPECTED_BIAS_DISPARITY_STATES:
        errors.append("BiasDisparityState deve enumerar exatamente os 5 estados (F06)")
    if "EQUITABLE" in disparity_states:
        errors.append("BiasDisparityState jamais pode aceitar o veredito universal EQUITABLE")
    if disparity_def.get("not") != {"const": "EQUITABLE"}:
        errors.append("BiasDisparityState deve declarar bloqueio explícito not: {const: EQUITABLE}")

    if errors:
        raise ValueError("FAIL_CLOSED: " + "; ".join(errors))

    return schema


def test_schema_structure_closed_objects_and_no_floats(tmp_path: Path) -> None:
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    validator = _build_validator(schema)
    validate_record_semantics(_valid_dht_acquisition_envelope(), validator)
    validate_record_semantics(_valid_bridging_test_envelope(), validator)
    validate_record_semantics(_valid_bias_audit_envelope(), validator)

    # Remover unevaluatedProperties: false da raiz ou de qualquer sub-registro de topo deve falhar closed
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    for removal_target in (None, *EXPECTED_TOP_LEVEL_RECORD_DEFS):
        tampered = copy.deepcopy(schema)
        if removal_target is None:
            tampered.pop("unevaluatedProperties", None)
        else:
            tampered["$defs"][removal_target].pop("unevaluatedProperties", None)
        target.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        with pytest.raises(ValueError, match="unevaluatedProperties: false"):
            validate_digital_biomarkers_schema_contract(tmp_path)

    # Remover campo do tripé de denominadores ou bloqueio explícito not:{const:EQUITABLE} falha closed
    missing_tripod = copy.deepcopy(schema)
    missing_tripod["$defs"]["BiasAuditGroups12"]["properties"]["denominators"]["required"].remove(
        "analyzed_count"
    )
    target.write_text(json.dumps(missing_tripod, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="analyzed_count"):
        validate_digital_biomarkers_schema_contract(tmp_path)

    no_equitable_lock = copy.deepcopy(schema)
    del no_equitable_lock["$defs"]["BiasDisparityState"]["not"]
    target.write_text(json.dumps(no_equitable_lock, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="EQUITABLE"):
        validate_digital_biomarkers_schema_contract(tmp_path)

    # Remover qualquer código de erro semântico externo de denominadores falha closed
    for removed_code in EXPECTED_EXTERNAL_SEMANTIC_ERROR_CODES:
        missing_err_code = copy.deepcopy(schema)
        missing_err_code["x-arkhe-contract"]["external_semantic_error_codes"].remove(removed_code)
        target.write_text(json.dumps(missing_err_code, indent=2), encoding="utf-8")
        with pytest.raises(ValueError, match="external_semantic_error_codes"):
            validate_digital_biomarkers_schema_contract(tmp_path)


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
    """F06/DB-I07: verifica 13 grupos de bridging e bloqueio de transferência ao COU destino
    preservando imutável o status/digest do COU de origem (sem rebaixar o COU de origem)."""
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    validator = _build_validator(schema)

    # NOT_EQUIVALENT bloqueia herança ao COU destino e preserva COU de origem em B4 (imutável)
    blocked_not_eq = _valid_bridging_test_envelope(
        equivalence_verdict="NOT_EQUIVALENT",
        protocol_outcome="FAIL",
        observed_drift_ppm=18000,
        max_allowed_drift_ppm=10000,
        drift_exceeds_threshold=True,
        source_maturity_level="B4",
        target_maturity_level="B4",
        destination_inheritance_blocked=True,
        evidence_inheritance_status="INHERITANCE_BLOCKED",
        reviewer_decision="TRANSFER_BLOCKED",
    )
    validate_record_semantics(blocked_not_eq, validator)
    src_cou = blocked_not_eq["record"]["bridging_groups"]["source_cou_ref"]
    assert src_cou["source_maturity_level"] == "B4"
    assert src_cou["source_cou_status_preserved"] is True
    assert src_cou["source_cou_digest_immutable"] is True
    assert (
        blocked_not_eq["record"]["bridging_groups"]["bridging_conclusion"]["source_cou_downgraded"]
        is False
    )

    # INSUFFICIENT_EVIDENCE também bloqueia herança ao COU destino preservando COU de origem (B5)
    blocked_insuff = _valid_bridging_test_envelope(
        equivalence_verdict="INSUFFICIENT_EVIDENCE",
        protocol_outcome="INSUFFICIENT_EVIDENCE",
        source_maturity_level="B5",
        target_maturity_level="B5",
        destination_inheritance_blocked=True,
        evidence_inheritance_status="REASSESSMENT_REQUIRED",
        reviewer_decision="REASSESSMENT_REQUIRED",
    )
    validate_record_semantics(blocked_insuff, validator)
    assert (
        blocked_insuff["record"]["bridging_groups"]["source_cou_ref"]["source_maturity_level"]
        == "B5"
    )

    # NOT_EQUIVALENT tentando permitir herança ao COU destino deve falhar closed
    bad_inherit_not_eq = copy.deepcopy(blocked_not_eq)
    bad_inherit_not_eq["record"]["bridging_groups"]["bridging_conclusion"][
        "destination_inheritance_blocked"
    ] = False
    bad_inherit_not_eq["record"]["bridging_groups"]["destination_cou_ref"][
        "evidence_inheritance_status"
    ] = "INHERITANCE_ALLOWED_FOR_DECLARED_SCOPE"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_inherit_not_eq, validator)

    # INSUFFICIENT_EVIDENCE tentando aceitar transferência no revisor deve falhar closed
    bad_rev_insuff = copy.deepcopy(blocked_insuff)
    bad_rev_insuff["record"]["bridging_groups"]["reviewer_decision"]["decision"] = (
        "TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_rev_insuff, validator)

    # Tentativa de rebaixar ou apagar o COU de origem deve falhar closed
    downgrade_source = copy.deepcopy(blocked_not_eq)
    downgrade_source["record"]["bridging_groups"]["bridging_conclusion"][
        "source_cou_downgraded"
    ] = True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(downgrade_source, validator)

    unpreserved_source = copy.deepcopy(blocked_not_eq)
    unpreserved_source["record"]["bridging_groups"]["source_cou_ref"][
        "source_cou_status_preserved"
    ] = False
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(unpreserved_source, validator)

    # Deriva acima do limite mesmo com EQUIVALENT tentando permitir herança deve falhar closed
    bad_drift_inherit = _valid_bridging_test_envelope(
        equivalence_verdict="EQUIVALENT",
        protocol_outcome="PASS",
        observed_drift_ppm=15000,
        max_allowed_drift_ppm=10000,
        drift_exceeds_threshold=True,
        destination_inheritance_blocked=False,
        evidence_inheritance_status="INHERITANCE_ALLOWED_FOR_DECLARED_SCOPE",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_drift_inherit, validator)

    # Mentir drift_exceeds_threshold=False quando observed > max_allowed deve falhar closed
    lying_drift = _valid_bridging_test_envelope(
        equivalence_verdict="EQUIVALENT",
        protocol_outcome="PASS",
        observed_drift_ppm=15000,
        max_allowed_drift_ppm=10000,
        drift_exceeds_threshold=False,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(lying_drift, validator)

    # Omissão de qualquer um dos 13 grupos conceituais deve falhar closed
    missing_group = _valid_bridging_test_envelope()
    del missing_group["record"]["bridging_groups"]["preregistered_protocol"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(missing_group, validator)

    # Classe de mudança inválida ou fase ausente deve falhar closed
    invalid_change_class = _valid_bridging_test_envelope()
    invalid_change_class["record"]["bridging_groups"]["change_details"]["change_class"] = (
        "UNKNOWN_CHANGE_CLASS"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(invalid_change_class, validator)

    missing_phase = _valid_bridging_test_envelope()
    del missing_phase["record"]["bridging_groups"]["change_details"]["phases"][
        "phase_4_clinical_and_subgroup_sensitivity"
    ]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(missing_phase, validator)

    # Correlação isolada não satisfaz concordância: EQUIVALENT exige agreement_metric_present=true
    corr_only_equivalent = _valid_bridging_test_envelope(
        equivalence_verdict="EQUIVALENT",
        protocol_outcome="PASS",
        correlation_only=True,
        agreement_metric_present=False,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(corr_only_equivalent, validator)
    with pytest.raises(ValueError, match="correlação isolada não satisfaz concordância"):
        _validate_bridging_semantics(corr_only_equivalent["record"])

    # Contraditório correlation_only=True com agreement_metric_present=True deve falhar closed
    contradictory_corr = _valid_bridging_test_envelope(
        equivalence_verdict="EQUIVALENT",
        protocol_outcome="PASS",
        correlation_only=True,
        agreement_metric_present=True,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(contradictory_corr, validator)

    # Correlação isolada em INSUFFICIENT_EVIDENCE com destination_cou_status=NOT_ESTABLISHED é aceita
    corr_only_insuff = _valid_bridging_test_envelope(
        equivalence_verdict="INSUFFICIENT_EVIDENCE",
        protocol_outcome="INSUFFICIENT_EVIDENCE",
        correlation_only=True,
        agreement_metric_present=False,
        destination_inheritance_blocked=True,
        destination_cou_status="NOT_ESTABLISHED",
        evidence_inheritance_status="REASSESSMENT_REQUIRED",
        reviewer_decision="REASSESSMENT_REQUIRED",
    )
    validate_record_semantics(corr_only_insuff, validator)

    # NOT_EQUIVALENT e INSUFFICIENT_EVIDENCE devem manter destination_cou_status=NOT_ESTABLISHED
    bad_dest_not_eq = copy.deepcopy(blocked_not_eq)
    bad_dest_not_eq["record"]["bridging_groups"]["bridging_conclusion"][
        "destination_cou_status"
    ] = "SCOPED_BRIDGING_CANDIDATE"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_dest_not_eq, validator)
    with pytest.raises(ValueError, match="NOT_ESTABLISHED"):
        _validate_bridging_semantics(bad_dest_not_eq["record"])

    bad_dest_insuff = copy.deepcopy(blocked_insuff)
    bad_dest_insuff["record"]["bridging_groups"]["bridging_conclusion"][
        "destination_cou_status"
    ] = "PENDING_INDEPENDENT_REVIEW"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(bad_dest_insuff, validator)

    # Propriedade extra sob unevaluatedProperties: false na raiz e em BRIDGING_TEST_RECORD falha closed
    extra_root_prop = _valid_bridging_test_envelope()
    extra_root_prop["unexpected_root_field"] = "forbidden"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(extra_root_prop, validator)

    extra_bridging_prop = _valid_bridging_test_envelope()
    extra_bridging_prop["record"]["unexpected_bridging_field"] = "forbidden"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(extra_bridging_prop, validator)


def test_bias_audit_mandatory_b3_plus_insufficient_data_and_mitigation() -> None:
    """F06/F03/EX-I03: valida obrigatoriedade em B3–B6, 12 grupos de auditoria de viés,
    vocabulário de 5 estados de disparidade e rejeição de timestamps inválidos."""
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    validator = _build_validator(schema)

    # Envelope B3, B4, B5 e B6 sem bias_audit_record_ref deve falhar closed
    for level in EXPECTED_B3_PLUS_LEVELS:
        bx_no_ref = _valid_bridging_test_envelope(envelope_maturity_level=level)
        del bx_no_ref["bias_audit_record_ref"]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_record_semantics(bx_no_ref, validator)

    # Casos positivos para todos os 5 estados de disparidade (F06)
    validate_record_semantics(
        _valid_bias_audit_envelope(
            target_maturity_level="B3",
            coverage_status="ADEQUATE",
            disparity_state="DISPARITY_FOUND",
            disparity_flag=True,
            promotion_blocked_until_mitigated=True,
        ),
        validator,
    )
    validate_record_semantics(
        _valid_bias_audit_envelope(
            target_maturity_level="B4",
            coverage_status="ADEQUATE",
            disparity_state="NO_DISPARITY_DETECTED_WITHIN_POWER",
            disparity_flag=False,
            mitigation_actions=[],
            promotion_blocked_until_mitigated=False,
        ),
        validator,
    )
    validate_record_semantics(
        _valid_bias_audit_envelope(
            target_maturity_level="B5",
            coverage_status="INSUFFICIENT_EVIDENCE",
            disparity_state="INSUFFICIENT_EVIDENCE",
            disparity_flag=False,
            mitigation_actions=[],
            promotion_blocked_until_mitigated=True,
        ),
        validator,
    )
    validate_record_semantics(
        _valid_bias_audit_envelope(
            target_maturity_level="B6",
            coverage_status="NOT_ASSESSED",
            disparity_state="NOT_ASSESSED",
            disparity_flag=False,
            mitigation_actions=[],
            promotion_blocked_until_mitigated=True,
        ),
        validator,
    )
    validate_record_semantics(
        _valid_bias_audit_envelope(
            target_maturity_level="B3",
            coverage_status="ADEQUATE",
            disparity_state="UNMITIGATED_DISPARITY",
            disparity_flag=True,
            mitigation_actions=[],
            promotion_blocked_until_mitigated=True,
        ),
        validator,
    )

    # Ausência de significância != ausência de diferença: NO_DISPARITY_DETECTED_WITHIN_POWER
    # sob cobertura INSUFFICIENT_EVIDENCE ou NOT_ASSESSED deve falhar closed
    false_no_disp_insuff = _valid_bias_audit_envelope(
        coverage_status="INSUFFICIENT_EVIDENCE",
        disparity_state="NO_DISPARITY_DETECTED_WITHIN_POWER",
        disparity_flag=False,
        mitigation_actions=[],
        promotion_blocked_until_mitigated=False,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(false_no_disp_insuff, validator)

    false_no_disp_not_assessed = _valid_bias_audit_envelope(
        coverage_status="NOT_ASSESSED",
        disparity_state="NO_DISPARITY_DETECTED_WITHIN_POWER",
        disparity_flag=False,
        mitigation_actions=[],
        promotion_blocked_until_mitigated=False,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(false_no_disp_not_assessed, validator)

    # DISPARITY_FOUND com mitigation_actions vazio deve falhar closed
    empty_mitigation = _valid_bias_audit_envelope(
        disparity_state="DISPARITY_FOUND",
        disparity_flag=True,
        mitigation_actions=[],
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(empty_mitigation, validator)

    # UNMITIGATED_DISPARITY tentando liberar promoção deve falhar closed
    unmitigated_unblocked = _valid_bias_audit_envelope(
        disparity_state="UNMITIGATED_DISPARITY",
        disparity_flag=True,
        mitigation_actions=[],
        promotion_blocked_until_mitigated=False,
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(unmitigated_unblocked, validator)

    # INSUFFICIENT_EVIDENCE e NOT_ASSESSED não equivalem a ausência de disparidade
    # e devem bloquear promoção fail-closed (promotion_blocked_until_mitigated=true)
    for blocked_state in ("INSUFFICIENT_EVIDENCE", "NOT_ASSESSED"):
        blocked_unblocked = _valid_bias_audit_envelope(
            coverage_status=blocked_state,
            disparity_state=blocked_state,
            disparity_flag=False,
            mitigation_actions=[],
            promotion_blocked_until_mitigated=False,
        )
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_record_semantics(blocked_unblocked, validator)

    # Omissão de qualquer um dos 12 grupos conceituais deve falhar closed
    missing_bias_group = _valid_bias_audit_envelope()
    del missing_bias_group["record"]["bias_audit_groups"]["uncertainty_quantification"]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(missing_bias_group, validator)

    # Subgrupo omitido (omitted_subgroups_count > 0) deve falhar closed
    omitted_subgroup = _valid_bias_audit_envelope()
    omitted_subgroup["record"]["bias_audit_groups"]["stratification_subgroups"][
        "omitted_subgroups_count"
    ] = 1
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(omitted_subgroup, validator)

    # Subgrupo abaixo de minimum_subgroup_size tentando declarar NO_DISPARITY_DETECTED_WITHIN_POWER
    small_not_marked = _valid_bias_audit_envelope()
    small_not_marked["record"]["bias_audit_groups"]["stratification_subgroups"]["subgroup_results"][
        2
    ]["disparity_state"] = "NO_DISPARITY_DETECTED_WITHIN_POWER"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(small_not_marked, validator)

    # Subgrupo abaixo de minimum_subgroup_size tentando mentir below_minimum_subgroup_size=False
    small_lying_flag = _valid_bias_audit_envelope()
    small_entry = small_lying_flag["record"]["bias_audit_groups"]["stratification_subgroups"][
        "subgroup_results"
    ][2]
    small_entry["below_minimum_subgroup_size"] = False
    small_entry["coverage_status"] = "ADEQUATE"
    small_entry["disparity_state"] = "NO_DISPARITY_DETECTED_WITHIN_POWER"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(small_lying_flag, validator)

    # Tripé de denominadores: eligible_count >= observed_count >= analyzed_count (fronteira igual passa)
    equal_tripod = _valid_bias_audit_envelope(
        eligible_count=124,
        observed_count=124,
        analyzed_count=124,
    )
    validate_record_semantics(equal_tripod, validator)

    # Omissão de qualquer campo do tripé de denominadores deve falhar closed
    for required_denom_field in ("eligible_count", "observed_count", "analyzed_count"):
        missing_denom = _valid_bias_audit_envelope()
        del missing_denom["record"]["bias_audit_groups"]["denominators"][required_denom_field]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_record_semantics(missing_denom, validator)

    # F03 + EX-I03: rejeitar timestamps sem 9 dígitos fracionários ou datas gregorianas impossíveis
    for bad_ts in (
        "2026-12-31T01:00:00Z",
        "2026-12-31T01:00:00.123Z",
        "2026-12-31T01:00:00.123456Z",
        "2026-02-31T00:00:00.000000000Z",
        "2026-04-31T12:00:00.000000000Z",
        "2025-02-29T00:00:00.000000000Z",
    ):
        bad_ts_env = _valid_bias_audit_envelope()
        bad_ts_env["recorded_at_utc"] = bad_ts
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_record_semantics(bad_ts_env, validator)

    # Paridade de contrato: os 3 códigos semânticos de denominadores devem estar registrados no schema
    registered_semantic_codes = tuple(
        schema["x-arkhe-contract"].get("external_semantic_error_codes", [])
    )
    if registered_semantic_codes != EXPECTED_EXTERNAL_SEMANTIC_ERROR_CODES:
        raise AssertionError(
            "Paridade violada: x-arkhe-contract.external_semantic_error_codes "
            f"{registered_semantic_codes!r} != {EXPECTED_EXTERNAL_SEMANTIC_ERROR_CODES!r}"
        )

    # Reconciliação de denominadores: eligible_count < observed_count < analyzed_count falha closed
    for eligible_c, observed_c, analyzed_c in (
        (100, 124, 130),
        (100, 124, 112),
        (160, 124, 130),
    ):
        bad_denom_recon = _valid_bias_audit_envelope(
            eligible_count=eligible_c,
            observed_count=observed_c,
            analyzed_count=analyzed_c,
        )
        with pytest.raises(ValueError, match="DENOMINATOR_RECONCILIATION_FAILED"):
            validate_record_semantics(bad_denom_recon, validator)
        if "DENOMINATOR_RECONCILIATION_FAILED" not in registered_semantic_codes:
            raise AssertionError("DENOMINATOR_RECONCILIATION_FAILED ausente no registro do schema")

    # Definição ambígua de denominadores (divergência entre total_* e eligible/observed) falha closed
    ambiguous_observed = _valid_bias_audit_envelope(
        eligible_count=160,
        observed_count=120,
        analyzed_count=112,
    )
    with pytest.raises(ValueError, match="DENOMINATOR_DEFINITION_AMBIGUOUS"):
        validate_record_semantics(ambiguous_observed, validator)

    ambiguous_eligible = _valid_bias_audit_envelope(
        eligible_count=200,
        observed_count=124,
        analyzed_count=112,
    )
    with pytest.raises(ValueError, match="DENOMINATOR_DEFINITION_AMBIGUOUS"):
        validate_record_semantics(ambiguous_eligible, validator)
    if "DENOMINATOR_DEFINITION_AMBIGUOUS" not in registered_semantic_codes:
        raise AssertionError("DENOMINATOR_DEFINITION_AMBIGUOUS ausente no registro do schema")

    # unit_of_analysis não resolvida falha closed com UNIT_OF_ANALYSIS_UNRESOLVED
    for unresolved_unit in ("UNKNOWN", "UNRESOLVED", "MIXED"):
        bad_unit_env = _valid_bias_audit_envelope(unit_of_analysis=unresolved_unit)
        with pytest.raises(ValueError, match="UNIT_OF_ANALYSIS_UNRESOLVED"):
            validate_record_semantics(bad_unit_env, validator)
    if "UNIT_OF_ANALYSIS_UNRESOLVED" not in registered_semantic_codes:
        raise AssertionError("UNIT_OF_ANALYSIS_UNRESOLVED ausente no registro do schema")

    # Conclusão EQUITABLE deve ser rejeitada explicitamente (Camada 1 e Camada 3)
    equitable_env = _valid_bias_audit_envelope()
    equitable_env["record"]["bias_audit_groups"]["disparity_determination"]["disparity_state"] = (
        "EQUITABLE"
    )
    if not list(validator.iter_errors(equitable_env)):
        raise AssertionError(
            "Draft202012Validator deve rejeitar veredito EQUITABLE na camada estrutural"
        )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(equitable_env, validator)
    with pytest.raises(ValueError, match="EQUITABLE"):
        _validate_bias_audit_semantics(equitable_env["record"])

    equitable_subgroup_env = _valid_bias_audit_envelope()
    equitable_subgroup_env["record"]["bias_audit_groups"]["stratification_subgroups"][
        "subgroup_results"
    ][0]["disparity_state"] = "EQUITABLE"
    if not list(validator.iter_errors(equitable_subgroup_env)):
        raise AssertionError(
            "Draft202012Validator deve rejeitar veredito EQUITABLE em subgrupo na camada estrutural"
        )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(equitable_subgroup_env, validator)
    with pytest.raises(ValueError, match="EQUITABLE"):
        _validate_bias_audit_semantics(equitable_subgroup_env["record"])

    # Propriedade extra sob unevaluatedProperties: false na raiz e em BIAS_AUDIT_RECORD falha closed
    extra_root_bias = _valid_bias_audit_envelope()
    extra_root_bias["unexpected_root_field"] = "forbidden"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(extra_root_bias, validator)

    extra_bias_rec = _valid_bias_audit_envelope()
    extra_bias_rec["record"]["unexpected_bias_field"] = "forbidden"
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_record_semantics(extra_bias_rec, validator)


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
        "INSUFFICIENT_EVIDENCE",
        "NO_DISPARITY_DETECTED_WITHIN_POWER",
        "NOT_ASSESSED",
        "UNMITIGATED_DISPARITY",
        "DISPARITY_FOUND",
        "source_cou_status_preserved: true",
        "destination_inheritance_blocked: true",
        "B0–B6",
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


def _load_biomedical_verifier_module() -> Any:
    script_path = REPO_ROOT / CLI_VERIFIER_REL_PATH
    spec = importlib.util.spec_from_file_location("verify_arkhe_biomedical_contracts", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_biomedical_registry_manifest_hashes_and_g7_lock_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor fail-closed para o manifesto imutável biomédico (DEP-I01..I08, DEP-T01..T10, G0..G7 e 3 códigos de denominadores)."""
    manifest_path = REPO_ROOT / REGISTRY_MANIFEST_REL_PATH
    assert manifest_path.is_file(), (
        f"FAIL_CLOSED: manifesto ausente: {REGISTRY_MANIFEST_REL_PATH.as_posix()}"
    )
    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))

    # 1. Valida contrato em disco via verificador oficial
    verifier = _load_biomedical_verifier_module()
    violations = verifier.validate_registry_manifest(manifest_doc, REPO_ROOT)
    assert violations == [], f"manifesto falhou na validação: {violations!r}"

    # 2. Valida invariantes DEP-I01..I08, ameaças DEP-T01..T10, portões G0..G7 e travas de aprovação
    assert tuple(item["id"] for item in manifest_doc["invariants"]) == EXPECTED_DEP_INVARIANTS
    assert tuple(item["id"] for item in manifest_doc["threats"]) == EXPECTED_DEP_THREATS

    approval = manifest_doc["approval"]
    assert approval["G7"] == "NOT_AUTHORIZED"
    assert approval["DEPLOYMENT"] == "NOT_AUTHORIZED"
    assert approval["IMPLEMENTATION"] == "NOT_AUTHORIZED"
    assert approval["FREEZE"] == "NOT_AUTHORIZED"
    assert approval["SCHEMA_GENERATION"] == "BLOCKED_PENDING_APPROVAL"
    assert tuple(approval["gates"].keys()) == EXPECTED_GATES
    assert approval["gates"]["G7"]["status"] == "NOT_AUTHORIZED"

    # 3. Confere independentemente cada hash SHA-256 em disco (cobertura exata 11/11)
    artifacts = manifest_doc["manifest"]["artifacts"]
    assert len(artifacts) == 11, (
        f"manifesto deve cobrir exatamente 11/11 artefatos biomédicos, obtido={len(artifacts)}"
    )
    artifact_paths = {entry["path"] for entry in artifacts}
    assert ARCHITECTURE_DOC_REL_PATH.as_posix() in artifact_paths, (
        f"manifesto omitiu {ARCHITECTURE_DOC_REL_PATH.as_posix()}"
    )
    for entry in artifacts:
        abs_file = REPO_ROOT / entry["path"]
        assert abs_file.is_file(), f"artefato ausente no disco: {entry['path']}"
        actual_sha = f"sha256:{hashlib.sha256(abs_file.read_bytes()).hexdigest()}"
        assert entry["sha256"] == actual_sha, (
            f"drift de hash em {entry['path']}: manifesto={entry['sha256']}, disco={actual_sha}"
        )

    # 3b. Fail-closed se ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md for omitido ou adulterado
    omitted_db_arch = copy.deepcopy(manifest_doc)
    omitted_db_arch["manifest"]["artifacts"] = [
        entry
        for entry in omitted_db_arch["manifest"]["artifacts"]
        if entry["path"] != ARCHITECTURE_DOC_REL_PATH.as_posix()
    ]
    assert "REGISTRY_MANIFEST_INVENTORY_DRIFT" in [
        v.code for v in verifier.validate_registry_manifest(omitted_db_arch, REPO_ROOT)
    ]

    tampered_db_arch_hash = copy.deepcopy(manifest_doc)
    for entry in tampered_db_arch_hash["manifest"]["artifacts"]:
        if entry["path"] == ARCHITECTURE_DOC_REL_PATH.as_posix():
            entry["sha256"] = "sha256:" + "0" * 64
    assert "REGISTRY_MANIFEST_HASH_DRIFT" in [
        v.code for v in verifier.validate_registry_manifest(tampered_db_arch_hash, REPO_ROOT)
    ]

    # 3c. Confere SSOT na política (registry_manifest_ref presente, sem invariant_definitions duplicado)
    policy_doc = json.loads((REPO_ROOT / POLICY_REL_PATH).read_text(encoding="utf-8"))
    dep_gov = policy_doc["deployment_governance"]
    assert dep_gov.get("registry_manifest_ref") == REGISTRY_MANIFEST_REL_PATH.as_posix()
    assert "invariant_definitions" not in dep_gov
    assert verifier.validate_evidence_policy(policy_doc, registry_manifest=manifest_doc) == []

    tampered_policy_dup = copy.deepcopy(policy_doc)
    tampered_policy_dup["deployment_governance"]["invariant_definitions"] = {
        "DEP-I03": "Redefinição divergente proibida."
    }
    assert "POLICY_DUPLICATE_INVARIANT_DEFINITIONS" in [
        v.code
        for v in verifier.validate_evidence_policy(
            tampered_policy_dup, registry_manifest=manifest_doc
        )
    ]

    # 4. Confere paridade dos 3 códigos semânticos no contrato JSON e no validador consumidor
    schema = validate_digital_biomarkers_schema_contract(REPO_ROOT)
    assert (
        tuple(schema["x-arkhe-contract"]["external_semantic_error_codes"])
        == EXPECTED_BIAS_DENOMINATOR_ERROR_CODES
    )
    validator = _build_validator(schema)
    with pytest.raises(ValueError, match="DENOMINATOR_RECONCILIATION_FAILED"):
        validate_record_semantics(
            _valid_bias_audit_envelope(eligible_count=100, observed_count=124, analyzed_count=112),
            validator,
        )
    with pytest.raises(ValueError, match="DENOMINATOR_DEFINITION_AMBIGUOUS"):
        validate_record_semantics(
            _valid_bias_audit_envelope(eligible_count=160, observed_count=120, analyzed_count=112),
            validator,
        )
    with pytest.raises(ValueError, match="UNIT_OF_ANALYSIS_UNRESOLVED"):
        validate_record_semantics(
            _valid_bias_audit_envelope(unit_of_analysis="UNRESOLVED"),
            validator,
        )

    # 5. Fail-closed em drift de hash no manifesto
    tampered_hash = copy.deepcopy(manifest_doc)
    tampered_hash["manifest"]["artifacts"][0]["sha256"] = "sha256:" + "f" * 64
    hash_codes = [v.code for v in verifier.validate_registry_manifest(tampered_hash, REPO_ROOT)]
    assert "REGISTRY_MANIFEST_HASH_DRIFT" in hash_codes

    # 6. Fail-closed em adulteração de bytes no disco (cópia isolada em tmp_path)
    tmp_contracts = tmp_path / "docs" / "contracts"
    tmp_contracts.mkdir(parents=True, exist_ok=True)
    for entry in artifacts:
        src = REPO_ROOT / entry["path"]
        dst = tmp_path / entry["path"]
        dst.write_bytes(src.read_bytes())
    assert verifier.validate_registry_manifest(manifest_doc, tmp_path) == []

    drifted_target = tmp_path / artifacts[0]["path"]
    drifted_target.write_bytes(drifted_target.read_bytes() + b"\n")
    disk_drift_codes = [v.code for v in verifier.validate_registry_manifest(manifest_doc, tmp_path)]
    assert "REGISTRY_MANIFEST_HASH_DRIFT" in disk_drift_codes

    # 7. Fail-closed em tentativa de promoção do portão G7 ou travas de approval
    for lock_key, bad_val, expected_err in (
        ("G7", "AUTHORIZED", "REGISTRY_MANIFEST_G7_LOCK_DRIFT"),
        ("DEPLOYMENT", "AUTHORIZED", "REGISTRY_MANIFEST_APPROVAL_LOCK_DRIFT"),
        ("IMPLEMENTATION", "AUTHORIZED", "REGISTRY_MANIFEST_APPROVAL_LOCK_DRIFT"),
        ("FREEZE", "AUTHORIZED", "REGISTRY_MANIFEST_APPROVAL_LOCK_DRIFT"),
        ("SCHEMA_GENERATION", "ALLOWED", "REGISTRY_MANIFEST_APPROVAL_LOCK_DRIFT"),
    ):
        tampered_lock = copy.deepcopy(manifest_doc)
        tampered_lock["approval"][lock_key] = bad_val
        lock_codes = [v.code for v in verifier.validate_registry_manifest(tampered_lock, REPO_ROOT)]
        assert expected_err in lock_codes

    tampered_gate_g7 = copy.deepcopy(manifest_doc)
    tampered_gate_g7["approval"]["gates"]["G7"]["status"] = "AUTHORIZED"
    gate_g7_codes = [
        v.code for v in verifier.validate_registry_manifest(tampered_gate_g7, REPO_ROOT)
    ]
    assert "REGISTRY_MANIFEST_G7_LOCK_DRIFT" in gate_g7_codes

    # 8. Fail-closed em omissão de invariante DEP-I*, ameaça DEP-T* ou ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md
    missing_inv = copy.deepcopy(manifest_doc)
    missing_inv["invariants"].pop()
    assert "REGISTRY_MANIFEST_INVARIANTS_DRIFT" in [
        v.code for v in verifier.validate_registry_manifest(missing_inv, REPO_ROOT)
    ]

    missing_threat = copy.deepcopy(manifest_doc)
    missing_threat["threats"].pop()
    assert "REGISTRY_MANIFEST_THREATS_DRIFT" in [
        v.code for v in verifier.validate_registry_manifest(missing_threat, REPO_ROOT)
    ]

    missing_db_arch = copy.deepcopy(manifest_doc)
    missing_db_arch["manifest"]["artifacts"] = [
        entry
        for entry in missing_db_arch["manifest"]["artifacts"]
        if entry["path"] != ARCHITECTURE_DOC_REL_PATH.as_posix()
    ]
    assert "REGISTRY_MANIFEST_INVENTORY_DRIFT" in [
        v.code for v in verifier.validate_registry_manifest(missing_db_arch, REPO_ROOT)
    ]


def _extract_delimited_block(content: str, begin_marker: str, end_marker: str) -> str:
    start_count = content.count(begin_marker)
    end_count = content.count(end_marker)
    if start_count != 1 or end_count != 1:
        raise ValueError(
            f"FAIL_CLOSED: bloco delimitado inválido ({begin_marker} .. {end_marker}): "
            f"begin={start_count}, end={end_count}"
        )
    start_idx = content.index(begin_marker) + len(begin_marker)
    end_idx = content.index(end_marker)
    if end_idx <= start_idx:
        raise ValueError(
            f"FAIL_CLOSED: ordem inválida de delimitadores ({begin_marker} .. {end_marker})"
        )
    return content[start_idx:end_idx].strip()


def _extract_markdown_table_first_column(block: str) -> tuple[str, ...]:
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
            or first in ("Objeto", "Plano", "Grupo", "Invariante", "Classe de Campo / Modalidade")
        ):
            continue
        codes.append(first)
    return tuple(codes)


def validate_digital_biomarkers_architecture_document(repo_root: Path) -> str:
    """Valida em modo fail-closed ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md e paridade com o schema."""
    doc_path = repo_root / ARCHITECTURE_DOC_REL_PATH
    if not doc_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: documento normativo de arquitetura ausente: "
            f"{ARCHITECTURE_DOC_REL_PATH.as_posix()}"
        )

    schema = validate_digital_biomarkers_schema_contract(repo_root)
    doc_text = doc_path.read_text(encoding="utf-8")
    errors: list[str] = []

    for forbidden in ARCHITECTURE_DOC_FORBIDDEN_TOKENS:
        if forbidden in doc_text:
            errors.append(f"token ou promoção proibida detectada no documento: {forbidden!r}")

    blocks: dict[str, str] = {}
    for name, (begin, end) in ARCHITECTURE_DOC_BLOCK_MARKERS.items():
        try:
            blocks[name] = _extract_delimited_block(doc_text, begin, end)
        except ValueError as exc:
            errors.append(str(exc))

    if errors:
        raise ValueError("FAIL_CLOSED: " + "; ".join(errors))

    epistemic_block = blocks["epistemic_state"]
    for lock in ARCHITECTURE_DOC_REQUIRED_EPISTEMIC_LOCKS:
        if lock not in epistemic_block:
            errors.append(f"trava epistêmica obrigatória ausente em BIO-DB-EPISTEMIC-STATE: {lock}")

    schema_contract = schema["x-arkhe-contract"]
    schema_defs = schema["$defs"]
    expected_four = tuple(schema_contract["four_object_separation"])
    expected_dht_groups = tuple(schema_defs["DhtMetadataGroups12"]["required"])
    expected_bridging_groups = tuple(schema_defs["BridgingGroups13"]["required"])
    expected_bias_groups = tuple(schema_defs["BiasAuditGroups12"]["required"])
    expected_invariants = tuple(schema_contract["invariants"])

    sequence_checks = (
        ("BIO-DB-FOUR-OBJECTS", blocks["four_objects"], expected_four),
        ("BIO-DB-DHT-PLANES", blocks["dht_planes"], EXPECTED_DHT_PLANES),
        ("BIO-DB-DHT-ACQUISITION-GROUPS", blocks["dht_groups"], expected_dht_groups),
        ("BIO-DB-BRIDGING-GROUPS", blocks["bridging_groups"], expected_bridging_groups),
        ("BIO-DB-BIAS-AUDIT-GROUPS", blocks["bias_audit_groups"], expected_bias_groups),
        ("BIO-DB-INVARIANTS", blocks["invariants"], expected_invariants),
    )
    for label, block, expected_seq in sequence_checks:
        actual_seq = _extract_markdown_table_first_column(block)
        if actual_seq != expected_seq:
            errors.append(
                f"{label}: paridade violada; esperado={expected_seq!r}, obtido={actual_seq!r}"
            )

    dht_block = blocks["dht_groups"]
    for token in (
        "wear_time_ratio != received_data_ratio",
        "quality_flag=FAIL",
        "primary_analysis_eligible=false",
        "excluded_from_primary_analysis=true",
    ):
        if token not in dht_block:
            errors.append(f"BIO-DB-DHT-ACQUISITION-GROUPS sem regra obrigatória: {token}")

    bridging_block = blocks["bridging_groups"]
    for token in (
        "correlação ≠ concordância",
        "destination_cou_status=NOT_ESTABLISHED",
        "source_cou_status_preserved=true",
        "source_cou_downgraded=false",
    ):
        if token not in bridging_block:
            errors.append(f"BIO-DB-BRIDGING-GROUPS sem regra obrigatória: {token}")

    for change_class in EXPECTED_BRIDGING_CHANGE_CLASSES:
        if change_class not in doc_text:
            errors.append(f"classe de mudança de bridging ausente no documento: {change_class}")
    for phase in EXPECTED_BRIDGING_PHASES:
        if phase not in doc_text:
            errors.append(f"fase de bridging ausente no documento: {phase}")

    bias_block = blocks["bias_audit_groups"]
    for token in (
        "eligible_count >= observed_count >= analyzed_count",
        "EQUITABLE",
        "70+",
        "omitted_subgroups_count=0",
        *EXPECTED_BIAS_DISPARITY_STATES,
    ):
        if token not in bias_block:
            errors.append(f"BIO-DB-BIAS-AUDIT-GROUPS sem regra obrigatória: {token}")

    field_locks_block = blocks["field_locks"]
    for token in (
        "AR/VR",
        "EPHPP",
        "wearables",
        "edge",
        "sem lavagem",
        "B0–B2",
        "DiMe_V3",
        "DiMe_V3_PLUS",
    ):
        if token not in field_locks_block:
            errors.append(f"BIO-DB-FIELD-LOCKS sem trava de campo obrigatória: {token}")

    if errors:
        raise ValueError("FAIL_CLOSED: " + "; ".join(errors))

    return doc_text


def test_digital_biomarkers_architecture_document_parity_fail_closed() -> None:
    """Teste consumidor: valida paridade executável entre ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md e o schema."""
    text = validate_digital_biomarkers_architecture_document(REPO_ROOT)
    if "ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1" not in text:
        raise AssertionError("identificador do documento ausente no retorno do validador")


def test_digital_biomarkers_architecture_document_rejects_missing_or_tampered(
    tmp_path: Path,
) -> None:
    """Ausência ou adulteração de blocos, invariantes ou travas epistêmicas falha fechado."""
    # Documento ausente falha fechado
    with pytest.raises(ValueError, match="FAIL_CLOSED: documento normativo de arquitetura ausente"):
        validate_digital_biomarkers_architecture_document(tmp_path)

    # Preparar ambiente isolado com schema + documento canônico
    schema_dst = tmp_path / SCHEMA_REL_PATH
    schema_dst.parent.mkdir(parents=True, exist_ok=True)
    schema_dst.write_text(
        (REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"), encoding="utf-8"
    )

    doc_dst = tmp_path / ARCHITECTURE_DOC_REL_PATH
    original = (REPO_ROOT / ARCHITECTURE_DOC_REL_PATH).read_text(encoding="utf-8")

    mutations = (
        ("deployment_authorized", "DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=AUTHORIZED"),
        (
            "schema_gen_unblocked",
            "SCHEMA_GENERATION_REMAINS_BLOCKED",
            "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
        ),
        ("missing_epistemic_block", "<!-- BEGIN: BIO-DB-EPISTEMIC-STATE -->", "<!-- REMOVED -->"),
        ("missing_db_i12", "| `DB-I12` |", "| `DB-I99` |"),
        ("missing_db_p6", "| `DB-P6` |", "| `DB-P9` |"),
        ("missing_four_object", "| `QUALIFIED_BIOMARKER_FOR_COU` |", "| `COLLAPSED_OBJECT` |"),
        ("missing_dht_group", "| `governance_and_consent_boundary` |", "| `removed_group` |"),
        ("missing_bridging_group", "| `reviewer_decision` |", "| `removed_bridging` |"),
        ("missing_bias_group", "| `mitigation_governance` |", "| `removed_bias` |"),
        ("missing_age_70_plus", "70+", "65-only"),
        ("missing_field_lock_ephpp", "EPHPP", "UNRATED"),
        ("wrong_dime_casing", "DiMe_V3", "DIME_V3"),
    )
    for label, target, replacement in mutations:
        mutated = original.replace(target, replacement)
        if mutated == original:
            pytest.fail(f"mutação de teste ({label}) não alterou o documento")
        doc_dst.write_text(mutated, encoding="utf-8")
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_digital_biomarkers_architecture_document(tmp_path)


@pytest.mark.parametrize("suffix", ["\n", "\r"])
def test_digital_biomarkers_utc_timestamp_rejects_trailing_line_breaks(suffix: str) -> None:
    """Falha se UTC_9_DIGITS_RE regredir de \\A...\\Z + fullmatch()."""
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_real_utc_nanoseconds(f"2026-12-31T01:00:00.123456789Z{suffix}")


def test_digital_biomarkers_l1_draft202012_validator_natively_rejects_trailing_newline() -> None:
    """Paridade nativa Gate G3: falha se minLength/maxLength for removido de UtcTimestamp ou PrefixedDigest."""
    from jsonschema import Draft202012Validator

    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    # Validador L1 puro (sem FormatChecker) prova paridade estrutural nativa com Ajv2020
    bare_validator = Draft202012Validator(schema)

    ts_payload = _valid_dht_acquisition_envelope()
    ts_payload["recorded_at_utc"] = f"{ts_payload['recorded_at_utc']}\n"
    ts_errors = list(bare_validator.iter_errors(ts_payload))
    assert ts_errors, (
        "Draft202012Validator deve rejeitar nativamente trailing \\n em $defs.UtcTimestamp"
    )

    digest_payload = _valid_dht_acquisition_envelope()
    provenance = digest_payload["record"]["metadata_groups"]["data_integrity_and_provenance"]
    provenance["raw_payload_digest"] = f"{provenance['raw_payload_digest']}\n"
    digest_errors = list(bare_validator.iter_errors(digest_payload))
    assert digest_errors, (
        "Draft202012Validator deve rejeitar nativamente trailing \\n em $defs.PrefixedDigest"
    )
