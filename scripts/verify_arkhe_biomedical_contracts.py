#!/usr/bin/env python3
"""Verificador CLI offline e fail-closed dos contratos biomédicos Arkhe.

Executa o pipeline ordenado do Deployment Guide (100% offline, sem chamadas de
rede e sem instruções `assert` nuas, garantindo execução idêntica sob
`python3 -O`):
1. Resolução de `$id` offline (`SCHEMA_RESOLUTION_FAILED` fail-closed) para
   `AOS-PROVENANCE-001`, `AOS-AUTH-001`, `ARKHE-BIOMEDICAL-COU-001` e
   `ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001`;
2. Validação estrutural Draft 2020-12 (`Draft202012Validator.check_schema`,
   fechamento recursivo de objetos e validação de payloads positivos/negativos
   cobrindo `unevaluatedProperties`, `$ref`, `if/then`, `contains` e `formats`);
3. Verificação das travas epistêmicas obrigatórias
   (`SCHEMA_GENERATION_REMAINS_BLOCKED`, `IMPLEMENTATION=NOT_AUTHORIZED`,
   `DEPLOYMENT=NOT_AUTHORIZED`, `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`);
4. Verificação de política (Camada 2), semântica/calendário `EX-I03` (Camada 3)
   e integridade criptográfica `F05` (Camada 4: `DIGEST_MATCH` exige recálculo
   real `JCS + SHA-256`, jamais confundindo `DIGEST_FORMAT_VALID` com
   `DIGEST_MATCH`).
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import hmac
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError
from referencing import Registry, Resource

CONTRACT_FAMILY_ID = "ARKHE-BIOMEDICAL-CONTRACTS-v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "arkhe.biomedical.contracts.verifier_report.v0.1"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

PROVENANCE_SCHEMA_REL = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
AUTH_SCHEMA_REL = Path("docs/contracts/AOS-AUTH-001.schema.json")
COU_SCHEMA_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json")
DB_SCHEMA_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json")
POLICY_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json")
C14N_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1.json")
UCD_TABLE_REL = Path("docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json")
EVIDENCE_DOC_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md")
THREAT_MATRIX_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json")
THREAT_FIXTURES_REL = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json")

EXPECTED_PROVENANCE_ID = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_AUTH_ID = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
EXPECTED_COU_ID = "https://arkhe.computer/schemas/context-of-use-record-v0.2.schema.json"
EXPECTED_DB_ID = (
    "https://arkhe.computer/schemas/biomedical/v1/"
    "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json"
)

EXPECTED_SCHEMA_REGISTRY_SPECS: tuple[tuple[str, Path, str], ...] = (
    ("AOS-PROVENANCE-001", PROVENANCE_SCHEMA_REL, EXPECTED_PROVENANCE_ID),
    ("AOS-AUTH-001", AUTH_SCHEMA_REL, EXPECTED_AUTH_ID),
    ("ARKHE-BIOMEDICAL-COU-001", COU_SCHEMA_REL, EXPECTED_COU_ID),
    ("ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001", DB_SCHEMA_REL, EXPECTED_DB_ID),
)

UCD_18_TABLE_SHA256 = "110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9"
COU_DIGEST_DOMAIN_SEPARATOR = "ARKHE:BIOMEDICAL:COU:V1"
COU_DIGEST_EXCLUDED_FIELDS: frozenset[str] = frozenset(
    {"cou_digest", "signature_refs", "signature_envelope"}
)
SAFE_UINT_MAX = 9_007_199_254_740_991

UTC_9_DIGITS_RE = re.compile(
    r"^(?P<year>[0-9]{4})-(?P<month>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12][0-9]|3[01])"
    r"T(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])"
    r"\.(?P<nanos>[0-9]{9})Z$"
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

SYNTHETIC_PROHIBITED_STAGES: frozenset[str] = frozenset({"B3", "B4", "B5", "B6"})

EXPECTED_THREAT_FIXTURE_L1_VALIDITY: dict[str, bool] = {
    "DD-POS-001": True,
    "DD-NEG-001": True,
    "DD-NEG-002": False,
    "CT-POS-001": True,
    "CT-NEG-001": False,
    "CT-NEG-002": False,
    "DB-POS-001": True,
    "DB-NEG-001": False,
    "DB-NEG-002": False,
}

# Códigos de erro fechados
ERR_SCHEMA_RESOLUTION_FAILED = "SCHEMA_RESOLUTION_FAILED"
ERR_STRUCTURAL_REJECTED = "STRUCTURAL_REJECTED"
ERR_EPISTEMIC_LOCK_VIOLATION = "EPISTEMIC_LOCK_VIOLATION"
ERR_POLICY_VIOLATION = "POLICY_VIOLATION"
ERR_SEMANTIC_VIOLATION = "SEMANTIC_VIOLATION"
ERR_F05_INTEGRITY_VIOLATION = "F05_INTEGRITY_VIOLATION"
ERR_SELF_TEST_FAILED = "SELF_TEST_FAILED"


class BiomedicalVerifierError(ValueError):
    """Erro fail-closed explícito emitido pelo verificador biomédico."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Violation:
    """Violação determinística fail-closed registrada pelo verificador."""

    stage: str
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"stage": self.stage, "code": self.code, "message": self.message}


def _require(condition: bool, message: str) -> None:
    """Substituto fail-closed de `assert` que permanece ativo sob `python3 -O`."""
    if not condition:
        raise AssertionError(message)


def _load_json_file(path: Path, stage: str, error_code: str) -> dict[str, Any]:
    if not path.is_file():
        raise BiomedicalVerifierError(error_code, f"arquivo obrigatório ausente em disco: {path}")
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BiomedicalVerifierError(
            error_code, f"falha ao decodificar JSON em {path}: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise BiomedicalVerifierError(error_code, f"raiz JSON deve ser objeto em {path} ({stage})")
    return parsed


# ---------------------------------------------------------------------------
# Estágio 1 — Resolução de `$id` offline (sem rede)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class OfflineSchemaBundle:
    """Coleção imutável dos 4 schemas resolvidos offline com Registry Draft 2020-12."""

    schemas: dict[str, dict[str, Any]]
    schema_sha256: dict[str, str]
    registry: Registry[Any]


def resolve_offline_schemas(repo_root: Path) -> OfflineSchemaBundle:
    """Estágio 1: carrega e valida `$schema` e `$id` dos 4 schemas estritamente offline."""
    schemas: dict[str, dict[str, Any]] = {}
    schema_sha256: dict[str, str] = {}
    registry: Registry[Any] = Registry()

    for name, rel_path, expected_id in EXPECTED_SCHEMA_REGISTRY_SPECS:
        abs_path = repo_root / rel_path
        if not abs_path.is_file():
            raise BiomedicalVerifierError(
                ERR_SCHEMA_RESOLUTION_FAILED,
                f"schema canônico ausente ({name}): {rel_path.as_posix()}",
            )
        raw_bytes = abs_path.read_bytes()
        schema_sha256[name] = hashlib.sha256(raw_bytes).hexdigest()
        try:
            doc = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BiomedicalVerifierError(
                ERR_SCHEMA_RESOLUTION_FAILED,
                f"JSON inválido em {rel_path.as_posix()}: {exc}",
            ) from exc

        if not isinstance(doc, dict):
            raise BiomedicalVerifierError(
                ERR_SCHEMA_RESOLUTION_FAILED,
                f"schema {name} deve ser um objeto JSON",
            )
        if doc.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
            raise BiomedicalVerifierError(
                ERR_SCHEMA_RESOLUTION_FAILED,
                f"{name}: $schema divergente ({doc.get('$schema')!r} != {JSON_SCHEMA_DRAFT_2020_12!r})",
            )
        if doc.get("$id") != expected_id:
            raise BiomedicalVerifierError(
                ERR_SCHEMA_RESOLUTION_FAILED,
                f"{name}: $id divergente ({doc.get('$id')!r} != {expected_id!r})",
            )

        schemas[name] = doc
        registry = registry.with_resource(uri=expected_id, resource=Resource.from_contents(doc))

    return OfflineSchemaBundle(schemas=schemas, schema_sha256=schema_sha256, registry=registry)


# ---------------------------------------------------------------------------
# Validador calendárico EX-I03 + FormatChecker Draft 2020-12
# ---------------------------------------------------------------------------


def validate_real_utc_nanoseconds(value: object) -> None:
    """Camada 3 (EX-I03): valida UTC com 9 dígitos fracionários e data gregoriana real."""
    if not isinstance(value, str):
        raise ValueError("EX-I03: timestamp UTC deve ser string com 9 dígitos fracionários")
    match = UTC_9_DIGITS_RE.match(value)
    if match is None:
        raise ValueError(f"EX-I03: timestamp fora do formato UTC com 9 dígitos: {value!r}")
    try:
        dt.datetime(
            int(match.group("year")),
            int(match.group("month")),
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
            tzinfo=dt.timezone.utc,
        )
    except ValueError as exc:
        raise ValueError(f"EX-I03: data calendárica gregoriana inexistente: {value!r}") from exc


def build_strict_format_checker() -> FormatChecker:
    """FormatChecker Draft 2020-12 para `date-time` com verificação calendárica real."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_date_time(val: object) -> bool:
        if isinstance(val, str):
            validate_real_utc_nanoseconds(val)
        return True

    return checker


def build_validator(
    bundle: OfflineSchemaBundle,
    schema_name: str,
    *,
    with_format_checker: bool = True,
) -> Draft202012Validator:
    """Instancia Draft202012Validator offline para o schema solicitado."""
    schema = bundle.schemas[schema_name]
    checker = build_strict_format_checker() if with_format_checker else None
    return Draft202012Validator(schema, registry=bundle.registry, format_checker=checker)


# ---------------------------------------------------------------------------
# Estágio 2 — Validação estrutural (Draft 2020-12 + payloads)
# ---------------------------------------------------------------------------


def _check_closed_objects_cou(node: Any, path: str, errors: list[str]) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object":
            if node.get("additionalProperties") is not False:
                errors.append(f"{path}: objeto COU sem additionalProperties: false")
            if node.get("unevaluatedProperties") is not False:
                errors.append(f"{path}: objeto COU sem unevaluatedProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects_cou(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects_cou(item, f"{path}[{idx}]", errors)


def _check_closed_objects_and_no_floats_db(node: Any, path: str, errors: list[str]) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            if path != "$.properties.record":
                errors.append(f"{path}: objeto Digital Biomarkers sem additionalProperties: false")
        node_type = node.get("type")
        if node_type == "number" or (isinstance(node_type, list) and "number" in node_type):
            errors.append(f"{path}: tipo float/number proibido sob AOS-JSON-C14N-1")
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _check_closed_objects_and_no_floats_db(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects_and_no_floats_db(item, f"{path}[{idx}]", errors)


def build_valid_dht_envelope() -> dict[str, Any]:
    """Constrói envelope positivo DHT_ACQUISITION_RECORD compatível com Python e Ajv2020."""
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
        "epistemic_locks": {
            "V3_SCOPE": "DIGITAL_BIOMARKERS_ONLY",
            "REAL_PARTICIPANT_DATA": "NOT_ACQUIRED",
            "INDEPENDENT_SCIENTIFIC_REVIEW": "PENDING_SUBMISSION",
        },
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
                    "quality_flag": "PASS",
                    "primary_analysis_eligible": True,
                    "excluded_from_primary_analysis": False,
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
        "immutable_contract_refs": {
            "auth_contract_id": EXPECTED_AUTH_ID,
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
            "provenance_contract_id": EXPECTED_PROVENANCE_ID,
        },
    }


def run_structural_validation(
    repo_root: Path,
    bundle: OfflineSchemaBundle,
) -> tuple[list[Violation], dict[str, Any]]:
    """Estágio 2: `check_schema`, fechamento de objetos e validação L1 dos fixtures."""
    violations: list[Violation] = []
    checked_schemas: list[str] = []

    for name, schema in bundle.schemas.items():
        try:
            Draft202012Validator.check_schema(schema)
            checked_schemas.append(name)
        except SchemaError as exc:
            violations.append(
                Violation(
                    stage="stage_2_structural",
                    code=ERR_STRUCTURAL_REJECTED,
                    message=f"Draft202012Validator.check_schema falhou em {name}: {exc.message}",
                )
            )

    closure_errors: list[str] = []
    _check_closed_objects_cou(bundle.schemas["ARKHE-BIOMEDICAL-COU-001"], "$", closure_errors)
    _check_closed_objects_and_no_floats_db(
        bundle.schemas["ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001"], "$", closure_errors
    )
    for err in closure_errors:
        violations.append(
            Violation(stage="stage_2_structural", code=ERR_STRUCTURAL_REJECTED, message=err)
        )

    cou_validator = build_validator(bundle, "ARKHE-BIOMEDICAL-COU-001", with_format_checker=False)
    db_validator = build_validator(
        bundle, "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001", with_format_checker=True
    )

    threat_fixtures = _load_json_file(
        repo_root / THREAT_FIXTURES_REL, "stage_2_structural", ERR_STRUCTURAL_REJECTED
    )
    fixtures_list = threat_fixtures.get("fixtures", [])
    if not isinstance(fixtures_list, list) or len(fixtures_list) != len(
        EXPECTED_THREAT_FIXTURE_L1_VALIDITY
    ):
        violations.append(
            Violation(
                stage="stage_2_structural",
                code=ERR_STRUCTURAL_REJECTED,
                message=(
                    f"inventário de threat fixtures divergente: esperado "
                    f"{len(EXPECTED_THREAT_FIXTURE_L1_VALIDITY)}, obtido {len(fixtures_list)}"
                ),
            )
        )

    fixture_results: dict[str, bool] = {}
    dd_pos_payload: dict[str, Any] | None = None
    for entry in fixtures_list:
        fid = entry.get("fixture_id")
        payload = entry.get("cou_payload")
        if fid == "DD-POS-001" and isinstance(payload, dict):
            dd_pos_payload = payload
        errs = list(cou_validator.iter_errors(payload))
        is_valid = len(errs) == 0
        fixture_results[str(fid)] = is_valid
        expected_valid = EXPECTED_THREAT_FIXTURE_L1_VALIDITY.get(str(fid))
        if expected_valid is None:
            violations.append(
                Violation(
                    stage="stage_2_structural",
                    code=ERR_STRUCTURAL_REJECTED,
                    message=f"fixture inesperado em THREAT-FIXTURES: {fid!r}",
                )
            )
        elif is_valid != expected_valid:
            violations.append(
                Violation(
                    stage="stage_2_structural",
                    code=ERR_STRUCTURAL_REJECTED,
                    message=(
                        f"fixture {fid}: esperado L1_valid={expected_valid}, "
                        f"obtido {is_valid} (erro={errs[0].message if errs else None})"
                    ),
                )
            )

    # Vetores de paridade Draft 2020-12 (unevaluatedProperties, $ref, if/then, contains, formats)
    parity_checks: dict[str, bool] = {}
    if dd_pos_payload is not None:
        # 1. unevaluatedProperties
        extra_prop_payload = copy.deepcopy(dd_pos_payload)
        extra_prop_payload["unexpected_shadow_field"] = "forbidden"
        parity_checks["unevaluatedProperties_rejected"] = (
            len(list(cou_validator.iter_errors(extra_prop_payload))) > 0
        )

        # 2. $ref offline (AOS-PROVENANCE-001#/$defs/PrefixedDigest)
        bad_ref_payload = copy.deepcopy(dd_pos_payload)
        bad_ref_payload["cou_digest"] = "md5:1234"
        parity_checks["ref_prefixed_digest_rejected"] = (
            len(list(cou_validator.iter_errors(bad_ref_payload))) > 0
        )

        # 3. if/then (DiMe_V3 proibido em DRUG_DISCOVERY)
        bad_if_then_payload = copy.deepcopy(dd_pos_payload)
        bad_if_then_payload["validation_profile"]["primary_framework"] = "DiMe_V3"
        parity_checks["if_then_v3_scope_rejected"] = (
            len(list(cou_validator.iter_errors(bad_if_then_payload))) > 0
        )

        # 4. contains (does_not_prove sem DNP-06 obrigatório)
        bad_contains_payload = copy.deepcopy(dd_pos_payload)
        bad_contains_payload["does_not_prove"] = [
            code for code in bad_contains_payload["does_not_prove"] if code != "DNP-06"
        ]
        parity_checks["contains_dnp06_rejected"] = (
            len(list(cou_validator.iter_errors(bad_contains_payload))) > 0
        )

    # 5. formats (date-time válido vs inválido e 2026-02-31 em Digital Biomarkers)
    dht_pos = build_valid_dht_envelope()
    parity_checks["db_dht_positive_valid"] = len(list(db_validator.iter_errors(dht_pos))) == 0

    dht_bad_fmt = copy.deepcopy(dht_pos)
    dht_bad_fmt["recorded_at_utc"] = "not-a-timestamp"
    parity_checks["formats_datetime_malformed_rejected"] = (
        len(list(db_validator.iter_errors(dht_bad_fmt))) > 0
    )

    dht_feb31 = copy.deepcopy(dht_pos)
    dht_feb31["recorded_at_utc"] = "2026-02-31T01:00:00.000000000Z"
    parity_checks["formats_datetime_feb31_rejected"] = (
        len(list(db_validator.iter_errors(dht_feb31))) > 0
    )

    for check_name, passed in parity_checks.items():
        if not passed:
            violations.append(
                Violation(
                    stage="stage_2_structural",
                    code=ERR_STRUCTURAL_REJECTED,
                    message=f"verificação estrutural Draft 2020-12 falhou: {check_name}",
                )
            )

    summary = {
        "checked_schemas": checked_schemas,
        "threat_fixtures_checked": len(fixture_results),
        "parity_checks": parity_checks,
    }
    return violations, summary


# ---------------------------------------------------------------------------
# Estágio 3 — Verificação de travas epistêmicas
# ---------------------------------------------------------------------------


def verify_epistemic_locks(
    repo_root: Path,
    bundle: OfflineSchemaBundle,
) -> tuple[list[Violation], dict[str, str]]:
    """Estágio 3: verifica travas epistêmicas obrigatórias em todos os contratos biomédicos."""
    violations: list[Violation] = []

    evidence_path = repo_root / EVIDENCE_DOC_REL
    if not evidence_path.is_file():
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message=f"documento ausente: {EVIDENCE_DOC_REL.as_posix()}",
            )
        )
        evidence_text = ""
    else:
        evidence_text = evidence_path.read_text(encoding="utf-8")

    # Extrai bloco delimitado BIO-EPISTEMIC-STATE (paridade com test_arkhe_biomedical_evidence_contract.py)
    begin_marker = "<!-- BEGIN: BIO-EPISTEMIC-STATE -->"
    end_marker = "<!-- END: BIO-EPISTEMIC-STATE -->"
    if evidence_text.count(begin_marker) != 1 or evidence_text.count(end_marker) != 1:
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message="bloco delimitado BIO-EPISTEMIC-STATE ausente ou duplicado no contrato de evidência",
            )
        )
        epistemic_block = ""
    else:
        start_idx = evidence_text.index(begin_marker) + len(begin_marker)
        end_idx = evidence_text.index(end_marker)
        epistemic_block = evidence_text[start_idx:end_idx] if end_idx > start_idx else ""

    # 1. SCHEMA_GENERATION_REMAINS_BLOCKED (origem auditável, nunca SCHEMA_GENERATION_ALLOWED)
    if "SCHEMA_GENERATION_REMAINS_BLOCKED" not in epistemic_block:
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message="referência normativa SCHEMA_GENERATION_REMAINS_BLOCKED ausente em BIO-EPISTEMIC-STATE",
            )
        )
    if "SCHEMA_GENERATION_ALLOWED" in epistemic_block:
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message="promoção proibida SCHEMA_GENERATION_ALLOWED detectada em BIO-EPISTEMIC-STATE",
            )
        )

    # 2. IMPLEMENTATION=NOT_AUTHORIZED, DEPLOYMENT=NOT_AUTHORIZED, V3_SCOPE=DIGITAL_BIOMARKERS_ONLY
    required_doc_tokens = (
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "DEPLOYMENT=NOT_AUTHORIZED",
        "BLOCKED_PENDING_APPROVAL",
        "CLINICAL_RELEASE=NOT_AUTHORIZED",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "ARCHITECTURE=NOT_FROZEN",
        "FREEZE=NOT_AUTHORIZED",
        "CLINICAL_VALIDATION=NOT_ESTABLISHED",
        "REGULATORY_QUALIFICATION=NOT_ESTABLISHED",
        "REAL_PARTICIPANT_DATA=NOT_ACQUIRED",
    )
    for token in required_doc_tokens:
        if token not in epistemic_block:
            violations.append(
                Violation(
                    stage="stage_3_epistemic_locks",
                    code=ERR_EPISTEMIC_LOCK_VIOLATION,
                    message=f"trava epistêmica ausente em BIO-EPISTEMIC-STATE: {token}",
                )
            )

    forbidden_doc_tokens = (
        "IMPLEMENTATION=AUTHORIZED",
        "DEPLOYMENT=AUTHORIZED",
        "CLINICAL_DEPLOYMENT=AUTHORIZED",
        "CLINICAL_RELEASE=AUTHORIZED",
        "FREEZE=AUTHORIZED",
        "ARCHITECTURE=FROZEN",
        "CLINICAL_VALIDATION=ESTABLISHED",
        "REAL_PARTICIPANT_DATA=ACQUIRED",
        "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
    )
    for token in forbidden_doc_tokens:
        if token in epistemic_block:
            violations.append(
                Violation(
                    stage="stage_3_epistemic_locks",
                    code=ERR_EPISTEMIC_LOCK_VIOLATION,
                    message=f"promoção proibida detectada em BIO-EPISTEMIC-STATE: {token}",
                )
            )

    # Verifica travas nos schemas COU e Digital Biomarkers
    cou_locks = (
        bundle.schemas["ARKHE-BIOMEDICAL-COU-001"]
        .get("x-arkhe-contract", {})
        .get("epistemic_locks", {})
    )
    for key, expected in (
        ("IMPLEMENTATION", "NOT_AUTHORIZED"),
        ("V3_SCOPE", "DIGITAL_BIOMARKERS_ONLY"),
        ("ARCHITECTURE", "NOT_FROZEN"),
        ("CLINICAL_VALIDATION", "NOT_ESTABLISHED"),
        ("REGULATORY_QUALIFICATION", "NOT_ESTABLISHED"),
        ("REAL_PARTICIPANT_DATA", "NOT_ACQUIRED"),
    ):
        if cou_locks.get(key) != expected:
            violations.append(
                Violation(
                    stage="stage_3_epistemic_locks",
                    code=ERR_EPISTEMIC_LOCK_VIOLATION,
                    message=f"COU x-arkhe-contract.epistemic_locks.{key} != {expected}",
                )
            )

    db_locks = (
        bundle.schemas["ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001"]
        .get("x-arkhe-contract", {})
        .get("epistemic_locks", {})
    )
    for key, expected in (
        ("IMPLEMENTATION", "NOT_AUTHORIZED"),
        ("V3_SCOPE", "DIGITAL_BIOMARKERS_ONLY"),
        ("REAL_PARTICIPANT_DATA", "NOT_ACQUIRED"),
        ("FREEZE", "NOT_AUTHORIZED"),
    ):
        if db_locks.get(key) != expected:
            violations.append(
                Violation(
                    stage="stage_3_epistemic_locks",
                    code=ERR_EPISTEMIC_LOCK_VIOLATION,
                    message=f"Digital Biomarkers x-arkhe-contract.epistemic_locks.{key} != {expected}",
                )
            )

    # Verifica travas em Policy, Canonicalization e Threat Matrix (incluindo DEPLOYMENT=NOT_AUTHORIZED)
    policy = _load_json_file(
        repo_root / POLICY_REL, "stage_3_epistemic_locks", ERR_EPISTEMIC_LOCK_VIOLATION
    )
    pol_locks = policy.get("epistemic_locks", {})
    if pol_locks.get("IMPLEMENTATION") != "NOT_AUTHORIZED":
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message="Policy epistemic_locks.IMPLEMENTATION != NOT_AUTHORIZED",
            )
        )
    if pol_locks.get("V3_SCOPE") != "DIGITAL_BIOMARKERS_ONLY":
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message="Policy epistemic_locks.V3_SCOPE != DIGITAL_BIOMARKERS_ONLY",
            )
        )

    c14n = _load_json_file(
        repo_root / C14N_REL, "stage_3_epistemic_locks", ERR_EPISTEMIC_LOCK_VIOLATION
    )
    c14n_state = c14n.get("epistemic_state", {})
    if c14n_state.get("IMPLEMENTATION") != "NOT_AUTHORIZED":
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message="Canonicalization epistemic_state.IMPLEMENTATION != NOT_AUTHORIZED",
            )
        )
    if c14n_state.get("FREEZE") != "NOT_AUTHORIZED":
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message="Canonicalization epistemic_state.FREEZE != NOT_AUTHORIZED",
            )
        )

    matrix = _load_json_file(
        repo_root / THREAT_MATRIX_REL, "stage_3_epistemic_locks", ERR_EPISTEMIC_LOCK_VIOLATION
    )
    matrix_locks = matrix.get("epistemic_locks", {})
    if matrix_locks.get("implementation") != "NOT_AUTHORIZED":
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message="Threat Matrix epistemic_locks.implementation != NOT_AUTHORIZED",
            )
        )
    if matrix_locks.get("clinical_deployment") != "NOT_AUTHORIZED":
        violations.append(
            Violation(
                stage="stage_3_epistemic_locks",
                code=ERR_EPISTEMIC_LOCK_VIOLATION,
                message="Threat Matrix epistemic_locks.clinical_deployment != NOT_AUTHORIZED",
            )
        )

    locks_snapshot = {
        "SCHEMA_GENERATION_GATE": "SCHEMA_GENERATION_REMAINS_BLOCKED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "DEPLOYMENT": "NOT_AUTHORIZED",
        "V3_SCOPE": "DIGITAL_BIOMARKERS_ONLY",
        "FREEZE": "NOT_AUTHORIZED",
        "CLINICAL_VALIDATION": "NOT_ESTABLISHED",
        "REAL_PARTICIPANT_DATA": "NOT_ACQUIRED",
    }
    return violations, locks_snapshot


# ---------------------------------------------------------------------------
# Estágio 4 — Política (L2), Semântica EX-I03 (L3) e Integridade F05 (L4)
# ---------------------------------------------------------------------------


def _utf16_code_unit_key(text: str) -> tuple[int, ...]:
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


def _encode_jcs_value(value: Any, path: str = "$") -> str:
    """Serializa valor JSON em JCS (RFC 8785) sem ponto flutuante e sem inteiros negativos."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        raise BiomedicalVerifierError(
            ERR_F05_INTEGRITY_VIOLATION, f"ponto flutuante proibido em JCS ({path}): {value!r}"
        )
    if isinstance(value, int):
        if value < 0 or value > SAFE_UINT_MAX:
            raise BiomedicalVerifierError(
                ERR_F05_INTEGRITY_VIOLATION,
                f"inteiro fora do domínio seguro [0, 2^53-1] em {path}: {value}",
            )
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        items = [_encode_jcs_value(item, f"{path}[{idx}]") for idx, item in enumerate(value)]
        return "[" + ",".join(items) + "]"
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=_utf16_code_unit_key)
        parts = [
            f"{json.dumps(k, ensure_ascii=False, separators=(',', ':'))}:{_encode_jcs_value(value[k], f'{path}.{k}')}"
            for k in sorted_keys
        ]
        return "{" + ",".join(parts) + "}"
    raise BiomedicalVerifierError(
        ERR_F05_INTEGRITY_VIOLATION,
        f"tipo não serializável em JCS ({path}): {type(value).__name__}",
    )


def compute_cou_digest_sha256(
    payload: dict[str, Any],
    *,
    domain_separator: str = COU_DIGEST_DOMAIN_SEPARATOR,
) -> tuple[bytes, str]:
    """Recalcula `SHA-256(domain_separator || 0x00 || JCS(COU_DIGEST_INPUT))`."""
    stripped = {k: v for k, v in payload.items() if k not in COU_DIGEST_EXCLUDED_FIELDS}
    canonical_bytes = _encode_jcs_value(stripped).encode("utf-8")
    preimage = domain_separator.encode("ascii") + b"\x00" + canonical_bytes
    digest_hex = hashlib.sha256(preimage).hexdigest()
    return canonical_bytes, digest_hex


def evaluate_f05_digest_state(
    declared_digest: str | None,
    payload: dict[str, Any] | None,
    *,
    declared_state: str | None = None,
) -> tuple[str, str | None]:
    """Avalia estado F05 real (`DIGEST_MATCH` exige recálculo criptográfico JCS/SHA-256).

    Retorna `(actual_state, recomputed_hex_or_none)`.
    """
    if not isinstance(declared_digest, str):
        return "DIGEST_NOT_VERIFIED", None

    hex_part = declared_digest.removeprefix("sha256:")
    if SHA256_HEX_RE.match(hex_part) is None:
        return "DIGEST_MISMATCH", None

    if payload is None:
        # Apenas formato verificado sem recálculo -> jamais pode ser DIGEST_MATCH
        return "DIGEST_FORMAT_VALID", None

    _, recomputed = compute_cou_digest_sha256(payload)
    if hmac.compare_digest(hex_part, recomputed):
        return "DIGEST_MATCH", recomputed
    return "DIGEST_MISMATCH", recomputed


def validate_l2_policy(policy: dict[str, Any], payload: dict[str, Any]) -> list[str]:
    """Camada 2: Policy Resolver (SR-01 + SR-02/F04)."""
    errors: list[str] = []
    decision_consequence = payload.get("decision_context", {}).get("decision_consequence")
    consequence_map = policy["evidence_level_policy"][
        "decision_consequence_to_required_evidence_level"
    ]
    if decision_consequence not in consequence_map:
        errors.append(f"SR-01: POLICY_UNDEFINED para decision_consequence={decision_consequence!r}")
        required_level = "POLICY_UNDEFINED"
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
        errors.append(f"SR-02: DNP_ASSESSMENT_INCOMPLETE (ausentes: {missing_predicates})")
        return errors

    required_dnp: set[str] = set(policy["dnp_derivation_policy"]["universal_dnp_codes"])
    if domain == "DIGITAL_BIOMARKERS" and predicates["claim_type"] == "DIAGNOSTIC":
        required_dnp.add("DNP-03")
    if predicates["evidence_origin"] in {"SYNTHETIC", "MIXED_SYNTHETIC_AND_REAL"} or any(
        src.get("is_synthetic") is True for src in payload.get("data_sources", [])
    ):
        required_dnp.add("DNP-05")
    if predicates["evidence_origin"] == "RETROSPECTIVE_REAL" or (
        payload.get("evidence_assessment", {}).get("achieved_evidence_level") == "B3"
    ):
        required_dnp.add("DNP-08")
    migration = payload.get("cou_migration_record")
    if predicates["output_type"] in {"EXTRAPOLATED_SCORE", "CROSS_COHORT_PREDICTION"} or (
        isinstance(migration, dict)
        and migration.get("evidence_transfer_disposition") != "TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE"
    ):
        required_dnp.add("DNP-11")
    if any(
        src.get("transformation", {}).get("semantic_loss_status")
        in {"NOT_ASSESSED", "ASSESSED_PRESENT"}
        for src in payload.get("data_sources", [])
    ):
        required_dnp.add("DNP-12")

    declared_required = payload.get("evidence_assessment", {}).get("required_evidence_level")
    if required_level != "POLICY_UNDEFINED" and declared_required != required_level:
        errors.append(
            f"SR-01: required_evidence_level={declared_required!r} diverge do derivado {required_level!r}"
        )

    declared_dnp = set(payload.get("does_not_prove", []))
    missing_dnp = sorted(required_dnp - declared_dnp)
    if missing_dnp:
        errors.append(f"SR-02: códigos does_not_prove[] ausentes: {missing_dnp}")
    return errors


def validate_l3_semantic(payload: dict[str, Any]) -> list[str]:
    """Camada 3: Semantic Validator (EX-I03, V3_SCOPE, SR-03, SR-04, SR-05)."""
    errors: list[str] = []
    try:
        validate_real_utc_nanoseconds(payload.get("created_at"))
    except ValueError as exc:
        errors.append(str(exc))

    domain = payload.get("domain")
    vp = payload.get("validation_profile", {})
    primary_fw = vp.get("primary_framework")
    if primary_fw in {"V3", "V3+", "DIME_V3"}:
        errors.append(f"V3_SCOPE: enum legado proibido {primary_fw!r}")
    if primary_fw in {"DiMe_V3", "DiMe_V3_PLUS"} and domain != "DIGITAL_BIOMARKERS":
        errors.append(f"V3_SCOPE: {primary_fw} proibido em {domain}")

    dnp_values = set(payload.get("does_not_prove", []))
    stage = payload.get("intended_use", {}).get("maturity_stage")
    for idx, src in enumerate(payload.get("data_sources", [])):
        if stage in SYNTHETIC_PROHIBITED_STAGES and (
            src.get("is_synthetic") is True or src.get("source_type") == "SYNTHETIC"
        ):
            errors.append(f"B0-B6: dados sintéticos proibidos em {stage} (data_sources[{idx}])")
        status = src.get("transformation", {}).get("semantic_loss_status")
        if status in {"NOT_ASSESSED", "ASSESSED_PRESENT"} and "DNP-12" not in dnp_values:
            errors.append(
                f"SR-03: semantic_loss_status={status} exige DNP-12 (data_sources[{idx}])"
            )

    oversight = payload.get("human_oversight", {})
    if oversight.get("required") is True and oversight.get("execution_status") == "NOT_APPLICABLE":
        errors.append("SR-04: required=true incompatível com execution_status=NOT_APPLICABLE")
    if oversight.get("execution_status") != "EXECUTED" and oversight.get("oversight_evidence_ref"):
        errors.append("SR-04: oversight_evidence_ref proibido sem execution_status=EXECUTED")

    return errors


def run_semantic_and_f05_verification(
    repo_root: Path,
) -> tuple[list[Violation], dict[str, Any]]:
    """Estágio 4: executa Camadas 2/3 sobre fixtures positivos e recálculo F05 JCS/SHA-256."""
    violations: list[Violation] = []
    policy = _load_json_file(repo_root / POLICY_REL, "stage_4_semantic_f05", ERR_POLICY_VIOLATION)
    c14n = _load_json_file(
        repo_root / C14N_REL, "stage_4_semantic_f05", ERR_F05_INTEGRITY_VIOLATION
    )
    threat_fixtures = _load_json_file(
        repo_root / THREAT_FIXTURES_REL, "stage_4_semantic_f05", ERR_SEMANTIC_VIOLATION
    )

    # Verifica integridade da tabela UCD 18.0.0 NFC pinada
    ucd_path = repo_root / UCD_TABLE_REL
    if not ucd_path.is_file():
        violations.append(
            Violation(
                stage="stage_4_semantic_f05",
                code=ERR_F05_INTEGRITY_VIOLATION,
                message=f"tabela UCD 18.0.0 ausente: {UCD_TABLE_REL.as_posix()}",
            )
        )
    else:
        actual_ucd_sha = hashlib.sha256(ucd_path.read_bytes()).hexdigest()
        if actual_ucd_sha != UCD_18_TABLE_SHA256:
            violations.append(
                Violation(
                    stage="stage_4_semantic_f05",
                    code=ERR_F05_INTEGRITY_VIOLATION,
                    message=f"SHA-256 da tabela UCD 18.0.0 divergente: {actual_ucd_sha}",
                )
            )

    # Valida L2 + L3 nos 3 fixtures positivos (DD-POS-001, CT-POS-001, DB-POS-001)
    positive_l2_l3_checked: list[str] = []
    for entry in threat_fixtures.get("fixtures", []):
        fid = entry.get("fixture_id")
        payload = entry.get("cou_payload")
        if entry.get("polarity") == "POSITIVE" and isinstance(payload, dict):
            l2_errs = validate_l2_policy(policy, payload)
            l3_errs = validate_l3_semantic(payload)
            if l2_errs:
                violations.append(
                    Violation(
                        stage="stage_4_semantic_f05",
                        code=ERR_POLICY_VIOLATION,
                        message=f"{fid} falhou L2 Policy Resolver: {l2_errs[0]}",
                    )
                )
            if l3_errs:
                violations.append(
                    Violation(
                        stage="stage_4_semantic_f05",
                        code=ERR_SEMANTIC_VIOLATION,
                        message=f"{fid} falhou L3 Semantic Validator: {l3_errs[0]}",
                    )
                )
            positive_l2_l3_checked.append(str(fid))

    # Recálculo criptográfico F05 (JCS + SHA-256) sobre vetores BIO-V01, BIO-V02 e BIO-V03
    f05_vectors_verified: list[str] = []
    pos_vectors = c14n.get("test_vectors", {}).get("positive_vectors", {})
    for vec_id in ("BIO-V01", "BIO-V02"):
        vec = pos_vectors.get(vec_id)
        if not isinstance(vec, dict):
            violations.append(
                Violation(
                    stage="stage_4_semantic_f05",
                    code=ERR_F05_INTEGRITY_VIOLATION,
                    message=f"vetor positivo canônico ausente: {vec_id}",
                )
            )
            continue
        raw_input = json.loads(vec["full_cou_input_json"])
        canonical_bytes, recomputed_hex = compute_cou_digest_sha256(raw_input)
        if canonical_bytes.decode("utf-8") != vec["canonical_jcs_utf8"]:
            violations.append(
                Violation(
                    stage="stage_4_semantic_f05",
                    code=ERR_F05_INTEGRITY_VIOLATION,
                    message=f"{vec_id}: JCS canônico divergente do especificado",
                )
            )
        state, checked_hex = evaluate_f05_digest_state(vec["cou_digest_sha256"], raw_input)
        if state != "DIGEST_MATCH" or checked_hex != vec["cou_digest_sha256"]:
            violations.append(
                Violation(
                    stage="stage_4_semantic_f05",
                    code=ERR_F05_INTEGRITY_VIOLATION,
                    message=(
                        f"{vec_id}: recálculo F05 JCS/SHA-256 falhou "
                        f"(estado={state}, obtido={recomputed_hex})"
                    ),
                )
            )
        else:
            f05_vectors_verified.append(vec_id)

    # BIO-V03: separação criptográfica dos 6 domínios biomédicos
    vec_v03 = pos_vectors.get("BIO-V03")
    domains_spec = c14n.get("digest_domain_separation", {}).get("domains", {})
    if isinstance(vec_v03, dict) and isinstance(domains_spec, dict):
        payload_bytes = vec_v03["canonical_payload_utf8"].encode("utf-8")
        expected_digests = vec_v03.get("expected_digests", {})
        all_v03_ok = True
        for digest_name, expected_hex in expected_digests.items():
            sep = domains_spec.get(digest_name, {}).get("domain_separator_ascii", "")
            actual_hex = hashlib.sha256(sep.encode("ascii") + b"\x00" + payload_bytes).hexdigest()
            if not hmac.compare_digest(actual_hex, expected_hex):
                all_v03_ok = False
                violations.append(
                    Violation(
                        stage="stage_4_semantic_f05",
                        code=ERR_F05_INTEGRITY_VIOLATION,
                        message=f"BIO-V03 {digest_name}: digest divergente ({actual_hex} != {expected_hex})",
                    )
                )
        if all_v03_ok and len(expected_digests) == 6:
            f05_vectors_verified.append("BIO-V03")
    else:
        violations.append(
            Violation(
                stage="stage_4_semantic_f05",
                code=ERR_F05_INTEGRITY_VIOLATION,
                message="vetor BIO-V03 ou digest_domain_separation ausente",
            )
        )

    summary = {
        "positive_l2_l3_checked": positive_l2_l3_checked,
        "f05_vectors_verified": f05_vectors_verified,
        "f05_format_implies_match": False,
        "f05_match_requires_jcs_sha256_recalculation": True,
    }
    return violations, summary


# ---------------------------------------------------------------------------
# Pipeline principal e `--self-test` (seguro sob `python3 -O`)
# ---------------------------------------------------------------------------


def run_verification_pipeline(repo_root: Path) -> dict[str, Any]:
    """Executa os 4 estágios ordenados do Deployment Guide em modo fail-closed."""
    violations: list[Violation] = []
    stages: dict[str, Any] = {}

    # Estágio 1: resolução de $id offline
    try:
        bundle = resolve_offline_schemas(repo_root)
        stages["stage_1_offline_id_resolution"] = {
            "passed": True,
            "schemas": sorted(bundle.schemas.keys()),
            "schema_sha256": bundle.schema_sha256,
        }
    except BiomedicalVerifierError as exc:
        violations.append(
            Violation(stage="stage_1_offline_id_resolution", code=exc.code, message=exc.message)
        )
        stages["stage_1_offline_id_resolution"] = {"passed": False, "error": str(exc)}
        return {
            "contract_id": CONTRACT_FAMILY_ID,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "passed": False,
            "status": "INDETERMINATE",
            "stages": stages,
            "violations": [v.to_dict() for v in violations],
        }

    # Estágio 2: validação estrutural
    s2_violations, s2_summary = run_structural_validation(repo_root, bundle)
    violations.extend(s2_violations)
    stages["stage_2_structural_validation"] = {
        "passed": len(s2_violations) == 0,
        **s2_summary,
    }

    # Estágio 3: travas epistêmicas
    s3_violations, locks_snapshot = verify_epistemic_locks(repo_root, bundle)
    violations.extend(s3_violations)
    stages["stage_3_epistemic_locks"] = {
        "passed": len(s3_violations) == 0,
        "epistemic_locks": locks_snapshot,
    }

    # Estágio 4: semântica + F05 JCS/SHA-256
    s4_violations, s4_summary = run_semantic_and_f05_verification(repo_root)
    violations.extend(s4_violations)
    stages["stage_4_semantic_and_f05_integrity"] = {
        "passed": len(s4_violations) == 0,
        **s4_summary,
    }

    passed = len(violations) == 0
    return {
        "contract_id": CONTRACT_FAMILY_ID,
        "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
        "passed": passed,
        "status": "PASS_PREGATE_OFFLINE_ONLY" if passed else "INDETERMINATE",
        "epistemic_locks": locks_snapshot,
        "stages": stages,
        "violations": [v.to_dict() for v in violations],
    }


def run_self_test(repo_root: Path) -> dict[str, Any]:
    """Executa o pipeline completo + suíte de autotestes negativos sem `assert` nu."""
    report = run_verification_pipeline(repo_root)
    _require(report["passed"] is True, f"pipeline base falhou no self-test: {report['violations']}")

    bundle = resolve_offline_schemas(repo_root)
    cou_validator = build_validator(bundle, "ARKHE-BIOMEDICAL-COU-001", with_format_checker=False)
    policy = _load_json_file(repo_root / POLICY_REL, "self_test", ERR_SELF_TEST_FAILED)
    c14n = _load_json_file(repo_root / C14N_REL, "self_test", ERR_SELF_TEST_FAILED)
    threat_fixtures = _load_json_file(
        repo_root / THREAT_FIXTURES_REL, "self_test", ERR_SELF_TEST_FAILED
    )
    dd_pos = next(
        fx["cou_payload"] for fx in threat_fixtures["fixtures"] if fx["fixture_id"] == "DD-POS-001"
    )

    checks_executed: list[str] = []

    # 1. Estágio 1 negativo: diretório sem schemas deve falhar com SCHEMA_RESOLUTION_FAILED
    missing_root = repo_root / "__nonexistent_biomedical_offline_root__"
    resolution_failed = False
    try:
        resolve_offline_schemas(missing_root)
    except BiomedicalVerifierError as exc:
        resolution_failed = exc.code == ERR_SCHEMA_RESOLUTION_FAILED
    _require(resolution_failed, "self-test: resolução offline não falhou em diretório ausente")
    checks_executed.append("neg_stage1_missing_schema_fail_closed")

    # 2. Estágio 2 negativo: unevaluatedProperties deve rejeitar campo extra
    mutated_extra = copy.deepcopy(dd_pos)
    mutated_extra["shadow_unregistered_prop"] = True
    _require(
        len(list(cou_validator.iter_errors(mutated_extra))) > 0,
        "self-test: unevaluatedProperties não bloqueou campo desconhecido",
    )
    checks_executed.append("neg_stage2_unevaluated_properties")

    # 3. Estágio 3 negativo: DD-NEG-002 (clinical_validation=ESTABLISHED) bloqueado na Camada 1
    db_neg_002 = next(
        fx["cou_payload"] for fx in threat_fixtures["fixtures"] if fx["fixture_id"] == "DB-NEG-002"
    )
    _require(
        len(list(cou_validator.iter_errors(db_neg_002))) > 0,
        "self-test: DB-NEG-002 (clinical_validation=ESTABLISHED) não foi rejeitado",
    )
    checks_executed.append("neg_stage3_epistemic_promotion_blocked")

    # 4. Estágio 4 L2 negativo: decision_consequence não listado retorna POLICY_UNDEFINED
    mutated_policy = copy.deepcopy(dd_pos)
    mutated_policy["decision_context"]["decision_consequence"] = "UNLISTED_CRITICAL"
    l2_errs = validate_l2_policy(policy, mutated_policy)
    _require(
        any("POLICY_UNDEFINED" in err for err in l2_errs),
        "self-test: decision_consequence não listado não retornou POLICY_UNDEFINED",
    )
    checks_executed.append("neg_stage4_l2_policy_undefined")

    # 5. Estágio 4 L3 negativo: data calendárica impossível (2026-02-31) rejeitada por EX-I03
    mutated_date = copy.deepcopy(dd_pos)
    mutated_date["created_at"] = "2026-02-31T10:00:00.000000000Z"
    l3_errs = validate_l3_semantic(mutated_date)
    _require(
        any("EX-I03" in err for err in l3_errs),
        "self-test: data calendárica impossível 2026-02-31 não foi rejeitada por EX-I03",
    )
    checks_executed.append("neg_stage4_l3_ex_i03_feb31_rejected")

    # 6. Estágio 4 F05 negativo: formato regex válido SEM recálculo NUNCA retorna DIGEST_MATCH
    fake_valid_hex = "a" * 64
    state_no_payload, _ = evaluate_f05_digest_state(fake_valid_hex, None)
    _require(
        state_no_payload == "DIGEST_FORMAT_VALID" and state_no_payload != "DIGEST_MATCH",
        f"self-test: F05 confundiu formato com DIGEST_MATCH ({state_no_payload})",
    )
    checks_executed.append("neg_stage4_f05_format_not_match")

    # 7. Estágio 4 F05 negativo: adulteração de 1 byte no payload BIO-V01 produz DIGEST_MISMATCH
    v01 = c14n["test_vectors"]["positive_vectors"]["BIO-V01"]
    tampered_v01 = json.loads(v01["full_cou_input_json"])
    tampered_v01["sample_count"] = int(tampered_v01["sample_count"]) + 1
    state_tampered, _ = evaluate_f05_digest_state(v01["cou_digest_sha256"], tampered_v01)
    _require(
        state_tampered == "DIGEST_MISMATCH",
        f"self-test: F05 não detectou DIGEST_MISMATCH após adulteração ({state_tampered})",
    )
    checks_executed.append("neg_stage4_f05_tampered_payload_mismatch")

    report["mode"] = "self-test"
    report["self_test_summary"] = {
        "passed": True,
        "python_optimize_flag": sys.flags.optimize,
        "checks_count": len(checks_executed),
        "checks_executed": checks_executed,
    }
    return report


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verificador CLI offline e fail-closed dos contratos biomédicos Arkhe."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Raiz do repositório rafael-arkhe/arkhe-os.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa o pipeline completo e a suíte de autotestes negativos fail-closed.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório determinístico em JSON para stdout.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    repo_root = args.repo_root.resolve()
    try:
        if args.self_test:
            report = run_self_test(repo_root)
        else:
            report = run_verification_pipeline(repo_root)
            report["mode"] = "verify"
    except (AssertionError, BiomedicalVerifierError) as exc:
        error_report = {
            "contract_id": CONTRACT_FAMILY_ID,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "mode": "self-test" if args.self_test else "verify",
            "passed": False,
            "status": "INDETERMINATE",
            "violations": [
                {
                    "stage": "self_test" if args.self_test else "pipeline",
                    "code": getattr(exc, "code", ERR_SELF_TEST_FAILED),
                    "message": str(exc),
                }
            ],
        }
        if args.json:
            print(json.dumps(error_report, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(f"FAIL_CLOSED (INDETERMINATE): {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        status = report["status"]
        print(f"ARKHE-BIOMEDICAL-CONTRACTS: {status} (passed={report['passed']})")
        if not report["passed"]:
            for v in report["violations"]:
                print(f"  - [{v['stage']}] {v['code']}: {v['message']}", file=sys.stderr)

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
