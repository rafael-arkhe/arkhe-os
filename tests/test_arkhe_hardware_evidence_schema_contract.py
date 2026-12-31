"""Suíte consumidora fail-closed para ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.1/v0.2.

Valida `docs/contracts/ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2.schema.json` (JSON Schema
Draft 2020-12) em modo fail-closed (executada automaticamente por
`.github/workflows/contracts-guard.yml`), garantindo:
- fechamento recursivo (`additionalProperties: false`) em todas as definições v0.1 e v0.2;
- preservação imutável de `SEMANTIC_VALIDATORS=NOT_IMPLEMENTED`,
  `CRYPTOGRAPHIC_VERIFIER=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e
  `FREEZE=NOT_AUTHORIZED`;
- paridade exata da fronteira histórica v0.1 com
  `docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json` (`NETWORK_EVIDENCE_ENVELOPE`
  e `HJS-I11..HJS-I15`);
- presença e integridade normativa de `EVD-I01..EVD-I10` e `SEM-001..SEM-027`;
- roteamento fail-closed por `schema_id`/`schema_version` (`0.1.x` -> v0.1, `0.2.x` -> v0.2,
  ausente -> `REJECT_SCHEMA_VERSION_MISSING`, desconhecida/incompatível ->
  `REJECT_UNSUPPORTED_SCHEMA_VERSION`) e `MigrationRecord` não destrutivo;
- fronteira de autoridade do parceiro (proibição estrutural de `ACCEPTED`, `H4`,
  `MODEL_VALIDATED`, `INDEPENDENTLY_REPRODUCED`, `INDUSTRIALLY_VALIDATED` e emissão
  exclusiva Arkhe para `IngestionReceipt`);
- rejeição fail-closed das 38 mutações adversariais (`EVD-T001..EVD-T038`).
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
from jsonschema import Draft202012Validator, FormatChecker

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "docs/contracts/ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2.schema.json"
UCF_CATALOG_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json"

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID_V01 = "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.1"
EXPECTED_SCHEMA_ID_V02 = "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2"
EXPECTED_HJS_INVARIANTS = ["HJS-I11", "HJS-I12", "HJS-I13", "HJS-I14", "HJS-I15"]
EXPECTED_EVD_INVARIANTS = [f"EVD-I{idx:02d}" for idx in range(1, 11)]
EXPECTED_SEM_RULES = [f"SEM-{idx:03d}" for idx in range(1, 28)]
EXPECTED_NUMERIC_CLASSES = [
    "BoundedInteger",
    "ScientificDecimal",
    "RatioDecimal",
    "EnumValue",
]
FORBIDDEN_PARTNER_CLAIMS = (
    "ACCEPTED",
    "H4",
    "MODEL_VALIDATED",
    "INDEPENDENTLY_REPRODUCED",
    "INDUSTRIALLY_VALIDATED",
)

V01_VERSION_RE = re.compile(r"^0\.1\.[0-9]+$")
V02_VERSION_RE = re.compile(r"^0\.2\.[0-9]+$")
STRICT_UTC_V01_RE = re.compile(
    r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z$"
)

DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
DIGEST_C = "blake3:" + "c" * 64
DIGEST_D = "sha256:" + "d" * 64
DIGEST_E = "sha256:" + "e" * 64


def _load_json(path: Path) -> dict[str, Any]:
    assert path.is_file(), f"FAIL_CLOSED: artefato normativo obrigatório ausente: {path}"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"FAIL_CLOSED: artefato JSON deve ser objeto: {path}"
    return data


def _parse_strict_utc(value: str) -> datetime | None:
    if not isinstance(value, str) or not STRICT_UTC_V01_RE.match(value):
        return None
    # Python datetime.fromisoformat suporta até 6 dígitos fracionários; truncamos
    # nanossegundos apenas após o regex confirmar formato sintático completo.
    base = value[:-1]
    if "." in base:
        head, frac = base.split(".", 1)
        base = f"{head}.{frac[:6]}"
    try:
        return datetime.fromisoformat(base + "+00:00")
    except ValueError:
        return None


def _build_strict_format_checker() -> FormatChecker:
    checker = FormatChecker()

    @checker.checks("date-time")
    def _check_strict_rfc3339_utc(value: object) -> bool:
        if not isinstance(value, str):
            return True
        return _parse_strict_utc(value) is not None

    return checker


def _validate_cross_field_rules(payload: dict[str, Any]) -> list[str]:
    """Regras relacionais de guarda executadas na suíte consumidora (fail-closed)."""
    errors: list[str] = []
    record_type = payload.get("record_type")

    def _check_bounded_integers(node: Any, path: str = "$") -> None:
        if isinstance(node, dict):
            if node.get("numeric_class") == "BoundedInteger":
                val = node.get("value")
                lo = node.get("min_inclusive")
                hi = node.get("max_inclusive")
                if (
                    isinstance(val, int)
                    and not isinstance(val, bool)
                    and isinstance(lo, int)
                    and not isinstance(lo, bool)
                    and isinstance(hi, int)
                    and not isinstance(hi, bool)
                    and not (lo <= val <= hi)
                ):
                    errors.append(
                        f"REJECT_BOUNDED_INTEGER_OUT_OF_RANGE at {path}: {val} fora de [{lo}, {hi}]"
                    )
            for key, child in node.items():
                _check_bounded_integers(child, f"{path}.{key}")
        elif isinstance(node, list):
            for idx, child in enumerate(node):
                _check_bounded_integers(child, f"{path}[{idx}]")

    _check_bounded_integers(payload)

    if record_type == "EXPERIMENT_RECORD":
        raw = payload.get("raw_data", {})
        proc = payload.get("processed_data", {})
        if isinstance(raw, dict) and isinstance(proc, dict):
            if raw.get("dataset_digest") == proc.get("dataset_digest"):
                errors.append(
                    "REJECT_RAW_PROCESSED_CONFLATION: raw_data e processed_data com mesmo digest"
                )
            if raw.get("storage_uri") == proc.get("storage_uri"):
                errors.append(
                    "REJECT_RAW_PROCESSED_CONFLATION: raw_data e processed_data com mesma URI"
                )
            if proc.get("derived_from_raw_digest") != raw.get("dataset_digest"):
                errors.append(
                    "REJECT_PROCESSED_DERIVATION_UNLINKED: derived_from_raw_digest divergente"
                )
        t_start = _parse_strict_utc(payload.get("started_at_utc", ""))
        t_end = _parse_strict_utc(payload.get("finished_at_utc", ""))
        if t_start is not None and t_end is not None and t_end < t_start:
            errors.append("REJECT_EXPERIMENT_TIME_ORDER_INVALID: finished_at_utc < started_at_utc")

    if record_type == "CALIBRATION_EVIDENCE":
        t_cal = _parse_strict_utc(payload.get("calibrated_at_utc", ""))
        t_exp = _parse_strict_utc(payload.get("calibration_valid_until_utc", ""))
        if t_cal is not None and t_exp is not None and t_exp <= t_cal:
            errors.append(
                "REJECT_CALIBRATION_WINDOW_INVALID: calibration_valid_until_utc <= calibrated_at_utc"
            )

    if record_type == "MIGRATION_RECORD":
        if payload.get("source_artifact_digest") == payload.get("target_artifact_digest"):
            errors.append(
                "REJECT_MIGRATION_DIGEST_COLLISION: source_artifact_digest == target_artifact_digest"
            )

    return errors


def route_and_validate(
    payload: dict[str, Any],
    schema: dict[str, Any],
) -> tuple[bool, str, list[str]]:
    """Roteador fail-closed por schema_id/schema_version + validador Draft 2020-12.

    Retorna `(ok, decision_or_profile, errors)`:
    - versão/schema_id ausente -> `(False, "REJECT_SCHEMA_VERSION_MISSING", [...])`
    - versão desconhecida ou incompatível -> `(False, "REJECT_UNSUPPORTED_SCHEMA_VERSION", [...])`
    - `0.1.x` válido -> `(True, "v0_1", [])`
    - `0.2.x` válido -> `(True, "v0_2", [])`
    - falha estrutural/relacional -> `(False, "REJECT_STRUCTURAL", [...])`
    """
    schema_version = payload.get("schema_version")
    schema_id = payload.get("schema_id")

    if not isinstance(schema_version, str) or not schema_version.strip():
        return (
            False,
            "REJECT_SCHEMA_VERSION_MISSING",
            ["schema_version ausente ou vazio"],
        )
    if not isinstance(schema_id, str) or not schema_id.strip():
        return (
            False,
            "REJECT_SCHEMA_VERSION_MISSING",
            ["schema_id ausente ou vazio"],
        )

    if V01_VERSION_RE.match(schema_version):
        if schema_id != EXPECTED_SCHEMA_ID_V01:
            return (
                False,
                "REJECT_UNSUPPORTED_SCHEMA_VERSION",
                [f"schema_id {schema_id!r} incompatível com versão {schema_version!r}"],
            )
        profile = "v0_1"
    elif V02_VERSION_RE.match(schema_version):
        if schema_id != EXPECTED_SCHEMA_ID_V02:
            return (
                False,
                "REJECT_UNSUPPORTED_SCHEMA_VERSION",
                [f"schema_id {schema_id!r} incompatível com versão {schema_version!r}"],
            )
        profile = "v0_2"
    else:
        return (
            False,
            "REJECT_UNSUPPORTED_SCHEMA_VERSION",
            [f"schema_version não suportada: {schema_version!r}"],
        )

    validator = Draft202012Validator(schema, format_checker=_build_strict_format_checker())
    schema_errors = [err.message for err in validator.iter_errors(payload)]
    if schema_errors:
        return (False, "REJECT_STRUCTURAL", schema_errors)

    cross_errors = _validate_cross_field_rules(payload)
    if cross_errors:
        return (False, "REJECT_STRUCTURAL", cross_errors)

    return (True, profile, [])


def _valid_network_envelope_v01() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V01,
        "schema_version": "0.1.0",
        "record_type": "NETWORK_EVIDENCE_ENVELOPE",
        "envelope_id": "env-hw-v01-0001",
        "source_entity_id": "partner:lab-metrology-01",
        "payload_digest": DIGEST_A,
        "opaque_payload_ref": "cas://arkhe-evidence/v01/env-0001.bin",
        "hjs_invariants": list(EXPECTED_HJS_INVARIANTS),
        "recorded_at_utc": "2026-12-30T10:00:00Z",
    }


def _valid_partner_package_v01() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V01,
        "schema_version": "0.1.4",
        "record_type": "PARTNER_PACKAGE",
        "package_id": "pkg-v01-0001",
        "partner_id": "partner:foundry-alpha",
        "submission_status": "SUBMITTED_BY_PARTNER",
        "declared_maturity": "H1_BENCH_PRELIMINARY",
        "package_digest": DIGEST_A,
        "artifact_refs": ["cal-v01-0001", "exp-v01-0001"],
        "submitted_at_utc": "2026-12-30T10:05:00.123Z",
    }


def _valid_calibration_evidence_v01() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V01,
        "schema_version": "0.1.0",
        "record_type": "CALIBRATION_EVIDENCE",
        "calibration_id": "cal-v01-0001",
        "instrument_id": "inst:vna-001",
        "accredited_lab_id": "lab:iso17025-br-01",
        "certificate_digest": DIGEST_B,
        "submission_status": "PENDING_ARKHE_VERIFICATION",
        "calibrated_at_utc": "2026-01-15T08:00:00Z",
        "calibration_valid_until_utc": "2027-01-15T08:00:00Z",
    }


def _valid_experiment_record_v01() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V01,
        "schema_version": "0.1.0",
        "record_type": "EXPERIMENT_RECORD",
        "experiment_id": "exp-v01-0001",
        "partner_id": "partner:foundry-alpha",
        "calibration_evidence_ref": "cal-v01-0001",
        "submission_status": "SUBMITTED_BY_PARTNER",
        "raw_data": {
            "dataset_digest": DIGEST_A,
            "storage_uri": "cas://arkhe-evidence/v01/exp-0001-raw.bin",
            "immutable": True,
        },
        "processed_data": {
            "dataset_digest": DIGEST_B,
            "derived_from_raw_digest": DIGEST_A,
            "storage_uri": "cas://arkhe-evidence/v01/exp-0001-proc.parquet",
            "processing_pipeline_ref": "pipeline:dsp-fft-v1.0",
        },
        "started_at_utc": "2026-12-30T11:00:00Z",
        "finished_at_utc": "2026-12-30T11:30:00Z",
    }


def _valid_digital_twin_package_v01() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V01,
        "schema_version": "0.1.0",
        "record_type": "DIGITAL_TWIN_PACKAGE",
        "twin_package_id": "twin-v01-0001",
        "partner_id": "partner:foundry-alpha",
        "model_digest": DIGEST_C,
        "submission_status": "SUBMITTED_BY_PARTNER",
        "preregistration": {
            "preregistration_id": "prereg-v01-0001",
            "preregistration_digest": DIGEST_D,
            "preregistered_at_utc": "2026-12-29T09:00:00Z",
            "prospective_only": True,
        },
        "submitted_at_utc": "2026-12-30T12:00:00Z",
    }


def _valid_ingestion_receipt_v01() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V01,
        "schema_version": "0.1.0",
        "record_type": "INGESTION_RECEIPT",
        "receipt_id": "rcpt-v01-0001",
        "issuer_id": "arkhe:ingestion:gateway-primary",
        "issuer_authority_role": "ARKHE_INGESTION_AUTHORITY",
        "partner_issuable": False,
        "ingested_package_digest": DIGEST_A,
        "ingestion_status": "RECEIVED_UNVERIFIED",
        "received_at_utc": "2026-12-30T12:05:00Z",
    }


def _valid_partner_package_v02() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V02,
        "schema_version": "0.2.0",
        "record_type": "PARTNER_PACKAGE",
        "package_id": "pkg-v02-0001",
        "partner_id": "partner:foundry-alpha",
        "submission_status": "SUBMITTED_BY_PARTNER",
        "declared_maturity": "H2_LAB_PROTOTYPE_UNVERIFIED",
        "authority_eligible": False,
        "package_digest": DIGEST_A,
        "artifact_refs": ["cal-v02-0001", "exp-v02-0001", "twin-v02-0001"],
        "summary": "Pacote submetido pelo parceiro para custódia e verificação externa Arkhe.",
        "submitted_at_utc": "2026-12-31T08:00:00.123456789Z",
    }


def _valid_calibration_evidence_v02() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V02,
        "schema_version": "0.2.0",
        "record_type": "CALIBRATION_EVIDENCE",
        "calibration_id": "cal-v02-0001",
        "instrument_id": "inst:cryo-vna-002",
        "accredited_lab_id": "lab:iso17025-inmetro-01",
        "traceability_standard_ref": "ISO-IEC-17025:2017",
        "certificate_digest": DIGEST_B,
        "submission_status": "PENDING_ARKHE_VERIFICATION",
        "expanded_uncertainty": {
            "numeric_class": "ScientificDecimal",
            "value": "1.25e-4",
            "unit": "dB",
        },
        "coverage_factor": {
            "numeric_class": "BoundedInteger",
            "value": 2,
            "min_inclusive": 1,
            "max_inclusive": 5,
            "unit": "k_factor",
        },
        "confidence_ratio": {
            "numeric_class": "RatioDecimal",
            "value": "0.9545",
        },
        "calibration_mode": {
            "numeric_class": "EnumValue",
            "domain": "calibration.mode",
            "value": "SOLT_2PORT",
        },
        "calibrated_at_utc": "2026-06-01T00:00:00.000000000Z",
        "calibration_valid_until_utc": "2027-06-01T00:00:00.000000000Z",
    }


def _valid_experiment_record_v02() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V02,
        "schema_version": "0.2.1",
        "record_type": "EXPERIMENT_RECORD",
        "experiment_id": "exp-v02-0001",
        "partner_id": "partner:foundry-alpha",
        "calibration_evidence_ref": "cal-v02-0001",
        "submission_status": "SUBMITTED_BY_PARTNER",
        "declared_maturity": "H2_LAB_PROTOTYPE_UNVERIFIED",
        "raw_data": {
            "dataset_id": "raw-exp-0001",
            "dataset_digest": DIGEST_A,
            "storage_uri": "arkhe-vault://raw/exp-0001/capture.bin",
            "captured_at_utc": "2026-12-31T08:10:00.000000001Z",
            "sample_count": {
                "numeric_class": "BoundedInteger",
                "value": 4096,
                "min_inclusive": 1,
                "max_inclusive": 1000000,
                "unit": "samples",
            },
            "immutable": True,
            "post_processed": False,
        },
        "processed_data": {
            "dataset_id": "proc-exp-0001",
            "dataset_digest": DIGEST_B,
            "derived_from_raw_digest": DIGEST_A,
            "storage_uri": "arkhe-vault://processed/exp-0001/spectrum.parquet",
            "processing_pipeline_ref": "pipeline:arkhe-dsp-v0.2.0",
            "processed_at_utc": "2026-12-31T08:15:00.500000000Z",
            "derived_metrics": [
                {
                    "metric_id": "insertion_loss_db",
                    "measurement": {
                        "numeric_class": "ScientificDecimal",
                        "value": "-0.42",
                        "unit": "dB",
                    },
                },
                {
                    "metric_id": "signal_completeness",
                    "measurement": {
                        "numeric_class": "RatioDecimal",
                        "value": "0.9985",
                    },
                },
            ],
        },
        "environment_conditions": [
            {
                "metric_id": "ambient_temperature_k",
                "measurement": {
                    "numeric_class": "ScientificDecimal",
                    "value": "295.15",
                    "unit": "K",
                },
            },
            {
                "metric_id": "shielding_class",
                "measurement": {
                    "numeric_class": "EnumValue",
                    "domain": "emc.shielding",
                    "value": "CLASS_A_ANECHOIC",
                },
            },
        ],
        "started_at_utc": "2026-12-31T08:09:00.000000000Z",
        "finished_at_utc": "2026-12-31T08:12:00.000000000Z",
    }


def _valid_digital_twin_package_v02() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V02,
        "schema_version": "0.2.0",
        "record_type": "DIGITAL_TWIN_PACKAGE",
        "twin_package_id": "twin-v02-0001",
        "partner_id": "partner:foundry-alpha",
        "submission_status": "SUBMITTED_BY_PARTNER",
        "declared_maturity": "H1_BENCH_PRELIMINARY",
        "model_artifact": {
            "model_id": "twin:fem-photonics-01",
            "model_version": "2026.12.31-rc1",
            "artifact_digest": DIGEST_C,
            "storage_uri": "arkhe-vault://models/twin-v02-0001.onnx",
            "parameter_count": {
                "numeric_class": "BoundedInteger",
                "value": 128000,
                "min_inclusive": 1,
                "max_inclusive": 100000000,
                "unit": "parameters",
            },
            "expected_fidelity_ratio": {
                "numeric_class": "RatioDecimal",
                "value": "0.9200",
            },
        },
        "preregistration": {
            "preregistration_id": "prereg-v02-0001",
            "preregistration_digest": DIGEST_D,
            "preregistered_at_utc": "2026-12-30T18:00:00.000000000Z",
            "prospective_only": True,
            "registered_before_experiment": True,
            "target_experiment_ref": "exp-v02-0001",
            "predicted_observables": [
                {
                    "metric_id": "predicted_insertion_loss_db",
                    "measurement": {
                        "numeric_class": "ScientificDecimal",
                        "value": "-0.45",
                        "unit": "dB",
                    },
                }
            ],
        },
        "summary": "Pré-registro prospectivo do gêmeo digital aguardando avaliação independente.",
        "submitted_at_utc": "2026-12-31T08:20:00.987654321Z",
    }


def _valid_ingestion_receipt_v02() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V02,
        "schema_version": "0.2.0",
        "record_type": "INGESTION_RECEIPT",
        "receipt_id": "rcpt-v02-0001",
        "issuer_id": "arkhe:ingestion:authority-node-01",
        "issuer_authority_role": "ARKHE_INGESTION_AUTHORITY",
        "partner_issuable": False,
        "ingested_package_digest": DIGEST_A,
        "ingested_schema_version": "0.2.0",
        "ingestion_status": "QUARANTINED_FOR_EXTERNAL_VERIFICATION",
        "verification_status": "EXTERNAL_VERIFICATION_PENDING",
        "received_at_utc": "2026-12-31T08:25:00.000000123Z",
    }


def _valid_migration_record_v02() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V02,
        "schema_version": "0.2.0",
        "record_type": "MIGRATION_RECORD",
        "migration_id": "mig-v01-to-v02-0001",
        "source_schema_id": EXPECTED_SCHEMA_ID_V01,
        "source_schema_version": "0.1.0",
        "target_schema_id": EXPECTED_SCHEMA_ID_V02,
        "target_schema_version": "0.2.0",
        "source_artifact_digest": DIGEST_A,
        "target_artifact_digest": DIGEST_E,
        "non_destructive": True,
        "source_artifact_preserved": True,
        "migration_operator_id": "arkhe:ingestion:migrator-01",
        "applied_rules": ["EVD-I04", "SEM-023", "SEM-024"],
        "migrated_at_utc": "2026-12-31T08:30:00.000000000Z",
    }


def _mutate(
    factory: Callable[[], dict[str, Any]],
    mutator: Callable[[dict[str, Any]], None],
) -> dict[str, Any]:
    doc = copy.deepcopy(factory())
    mutator(doc)
    return doc


def _build_adversarial_mutations() -> list[tuple[str, dict[str, Any], str]]:
    """Constrói exatamente as 38 mutações adversariais EVD-T001..EVD-T038."""
    cases: list[tuple[str, dict[str, Any], str]] = [
        # Roteamento fail-closed (EVD-T001..EVD-T006)
        (
            "EVD-T001",
            _mutate(_valid_partner_package_v02, lambda d: d.pop("schema_version")),
            "REJECT_SCHEMA_VERSION_MISSING",
        ),
        (
            "EVD-T002",
            _mutate(_valid_partner_package_v02, lambda d: d.pop("schema_id")),
            "REJECT_SCHEMA_VERSION_MISSING",
        ),
        (
            "EVD-T003",
            _mutate(_valid_partner_package_v02, lambda d: d.__setitem__("schema_version", "0.3.0")),
            "REJECT_UNSUPPORTED_SCHEMA_VERSION",
        ),
        (
            "EVD-T004",
            _mutate(_valid_partner_package_v02, lambda d: d.__setitem__("schema_version", "1.0.0")),
            "REJECT_UNSUPPORTED_SCHEMA_VERSION",
        ),
        (
            "EVD-T005",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("schema_id", EXPECTED_SCHEMA_ID_V01),
            ),
            "REJECT_UNSUPPORTED_SCHEMA_VERSION",
        ),
        (
            "EVD-T006",
            _mutate(
                _valid_partner_package_v01,
                lambda d: d.__setitem__("schema_id", EXPECTED_SCHEMA_ID_V02),
            ),
            "REJECT_UNSUPPORTED_SCHEMA_VERSION",
        ),
        # Fronteira de autoridade do parceiro (EVD-T007..EVD-T016)
        (
            "EVD-T007",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("submission_status", "ACCEPTED"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T008",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("declared_maturity", "H4"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T009",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("submission_status", "MODEL_VALIDATED"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T010",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("declared_maturity", "INDEPENDENTLY_REPRODUCED"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T011",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("declared_maturity", "INDUSTRIALLY_VALIDATED"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T012",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("summary", "Resultado ACCEPTED e pronto para H4."),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T013",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("authority_eligible", True),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T014",
            _mutate(
                _valid_ingestion_receipt_v02,
                lambda d: d.__setitem__("issuer_id", "partner:foundry-alpha"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T015",
            _mutate(
                _valid_ingestion_receipt_v02,
                lambda d: d.__setitem__("partner_issuable", True),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T016",
            _mutate(
                _valid_ingestion_receipt_v02,
                lambda d: d.__setitem__("issuer_authority_role", "PARTNER_SELF_ISSUER"),
            ),
            "REJECT_STRUCTURAL",
        ),
        # ExperimentRecord: separação raw_data vs processed_data (EVD-T017..EVD-T021)
        (
            "EVD-T017",
            _mutate(_valid_experiment_record_v02, lambda d: d.pop("raw_data")),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T018",
            _mutate(_valid_experiment_record_v02, lambda d: d.pop("processed_data")),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T019",
            _mutate(
                _valid_experiment_record_v02,
                lambda d: d["raw_data"].__setitem__("post_processed", True),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T020",
            _mutate(
                _valid_experiment_record_v02,
                lambda d: d["processed_data"].__setitem__("dataset_digest", DIGEST_A),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T021",
            _mutate(
                _valid_experiment_record_v02,
                lambda d: d["processed_data"].__setitem__("derived_from_raw_digest", DIGEST_C),
            ),
            "REJECT_STRUCTURAL",
        ),
        # DigitalTwinPackage: Preregistration prospectiva separada (EVD-T022..EVD-T025)
        (
            "EVD-T022",
            _mutate(_valid_digital_twin_package_v02, lambda d: d.pop("preregistration")),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T023",
            _mutate(
                _valid_digital_twin_package_v02,
                lambda d: d["preregistration"].__setitem__("prospective_only", False),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T024",
            _mutate(
                _valid_digital_twin_package_v02,
                lambda d: d["preregistration"].__setitem__("registered_before_experiment", False),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T025",
            _mutate(
                _valid_digital_twin_package_v02,
                lambda d: d.__setitem__("summary", "Gêmeo digital MODEL_VALIDATED internamente."),
            ),
            "REJECT_STRUCTURAL",
        ),
        # 4 classes numéricas v0.2 (EVD-T026..EVD-T031)
        (
            "EVD-T026",
            _mutate(
                _valid_calibration_evidence_v02,
                lambda d: d["coverage_factor"].__setitem__("value", 2.5),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T027",
            _mutate(
                _valid_calibration_evidence_v02,
                lambda d: d["coverage_factor"].__setitem__("value", True),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T028",
            _mutate(
                _valid_calibration_evidence_v02,
                lambda d: d["coverage_factor"].__setitem__("value", 99),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T029",
            _mutate(
                _valid_calibration_evidence_v02,
                lambda d: d["expanded_uncertainty"].__setitem__("value", "NaN"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T030",
            _mutate(
                _valid_calibration_evidence_v02,
                lambda d: d["confidence_ratio"].__setitem__("value", "1.05"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T031",
            _mutate(
                _valid_calibration_evidence_v02,
                lambda d: d["calibration_mode"].__setitem__("value", ""),
            ),
            "REJECT_STRUCTURAL",
        ),
        # Timestamps UTC YYYY-MM-DDTHH:mm:ss.fffffffffZ (EVD-T032..EVD-T034)
        (
            "EVD-T032",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("submitted_at_utc", "2026-12-31T08:00:00Z"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T033",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("submitted_at_utc", "2026-12-31T08:00:00.123456789+00:00"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T034",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("submitted_at_utc", "2026-02-30T08:00:00.123456789Z"),
            ),
            "REJECT_STRUCTURAL",
        ),
        # MigrationRecord não destrutivo, objetos fechados e fronteira v0.1 (EVD-T035..EVD-T038)
        (
            "EVD-T035",
            _mutate(
                _valid_migration_record_v02,
                lambda d: d.__setitem__("non_destructive", False),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T036",
            _mutate(
                _valid_migration_record_v02,
                lambda d: d.__setitem__("source_artifact_preserved", False),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T037",
            _mutate(
                _valid_partner_package_v02,
                lambda d: d.__setitem__("unexpected_extra_field", "bypass"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T038",
            _mutate(
                _valid_network_envelope_v01,
                lambda d: d.__setitem__("hjs_invariants", ["HJS-I11", "HJS-I12"]),
            ),
            "REJECT_STRUCTURAL",
        ),
    ]
    return cases


def _assert_recursive_closed_objects(node: Any, path: str = "$") -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" or "properties" in node:
            assert node.get("additionalProperties") is False, (
                f"FAIL_CLOSED: objeto sem additionalProperties=false em {path}"
            )
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            _assert_recursive_closed_objects(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_recursive_closed_objects(item, f"{path}[{idx}]")


def _assert_no_ieee754_number_type(node: Any, path: str = "$") -> None:
    if isinstance(node, dict):
        node_type = node.get("type")
        if node_type == "number" or (isinstance(node_type, list) and "number" in node_type):
            raise AssertionError(f"FAIL_CLOSED: tipo float IEEE-754 ('number') proibido em {path}")
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            _assert_no_ieee754_number_type(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_ieee754_number_type(item, f"{path}[{idx}]")


def test_v01_v02_routing_and_partner_authority_boundary_fail_closed() -> None:
    """Teste consumidor obrigatório no contracts-guard.yml (falha se o contrato for removido).

    Verifica em conjunto:
    - existência e validade Draft 2020-12 de `ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2.schema.json`;
    - invariantes `EVD-I01..EVD-I10` e regras semânticas externas `SEM-001..SEM-027`;
    - paridade direta com `ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json` (linha 10443);
    - roteamento fail-closed `0.1.x`/`0.2.x`/ausente/desconhecida + `MigrationRecord`;
    - bloqueio estrutural da fronteira de autoridade do parceiro e das 38 mutações
      adversariais `EVD-T001..EVD-T038`.
    """
    schema = _load_json(SCHEMA_PATH)
    ucf_catalog = _load_json(UCF_CATALOG_PATH)

    assert schema.get("$schema") == EXPECTED_DRAFT
    Draft202012Validator.check_schema(schema)
    _assert_recursive_closed_objects(schema)
    _assert_no_ieee754_number_type(schema)

    meta = schema["x-arkhe-contract"]
    assert meta["normative_locks"] == {
        "SEMANTIC_VALIDATORS": "NOT_IMPLEMENTED",
        "CRYPTOGRAPHIC_VERIFIER": "NOT_IMPLEMENTED",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
    }
    assert list(meta["invariants"].keys()) == EXPECTED_EVD_INVARIANTS
    sem_rules = meta["external_semantic_rules"]
    assert [rule["id"] for rule in sem_rules] == EXPECTED_SEM_RULES
    assert all(rule["status"] == "NOT_IMPLEMENTED" for rule in sem_rules)

    # Paridade direta com ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json
    ucf_binding = ucf_catalog["cross_layer_bindings"]["hardware_evidence_schema"]
    schema_boundary = meta["ucf_v01_boundary"]
    assert ucf_binding["contract_ref"] == EXPECTED_SCHEMA_ID_V02
    assert schema_boundary["contract_ref"] == ucf_binding["contract_ref"]
    assert schema_boundary["historical_contract_ref"] == EXPECTED_SCHEMA_ID_V01
    assert schema_boundary["schema_dir"] == ucf_binding["schema_dir"]
    assert schema_boundary["schema_files"] == ucf_binding["schema_files"]
    assert schema_boundary["envelope_type"] == ucf_binding["envelope_type"]
    assert schema_boundary["invariants"] == ucf_binding["invariants"] == EXPECTED_HJS_INVARIANTS

    # Paridade estrutural dos 5 schemas individuais publicados em schema_dir
    expected_utc_nano_pattern = meta["timestamp_policy"]["pattern"]
    schema_dir_path = REPO_ROOT / ucf_binding["schema_dir"]
    for filename in ucf_binding["schema_files"]:
        sub_schema = _load_json(schema_dir_path / filename)
        assert sub_schema.get("$schema") == EXPECTED_DRAFT
        Draft202012Validator.check_schema(sub_schema)
        _assert_no_ieee754_number_type(sub_schema, path=f"${filename}")
        sub_meta = sub_schema["x-arkhe-contract"]
        assert sub_meta["format_policy"]["timestamp_pattern"] == expected_utc_nano_pattern
        assert (
            sub_meta["hardware_canonicalization_profile_ref"]
            == "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1"
        )
        assert sub_meta["normative_locks"] == meta["normative_locks"]
        assert sub_meta["normative_contract_binding"]["evd_invariants"] == EXPECTED_EVD_INVARIANTS
        assert (
            sub_meta["normative_contract_binding"]["external_semantic_rules_range"]
            == "SEM-001..SEM-027"
        )
        assert (
            sub_meta["normative_contract_binding"]["migration_record_def"] == "MigrationRecordV02"
        )

    # Roteamento positivo v0.1 e v0.2
    ok_v01, prof_v01, err_v01 = route_and_validate(_valid_network_envelope_v01(), schema)
    assert ok_v01 and prof_v01 == "v0_1" and err_v01 == []

    ok_v02, prof_v02, err_v02 = route_and_validate(_valid_partner_package_v02(), schema)
    assert ok_v02 and prof_v02 == "v0_2" and err_v02 == []

    ok_mig, prof_mig, err_mig = route_and_validate(_valid_migration_record_v02(), schema)
    assert ok_mig and prof_mig == "v0_2" and err_mig == []

    # Proibição estrutural de declarações de autoridade por parceiro
    for forbidden in FORBIDDEN_PARTNER_CLAIMS:
        mutated_status = _mutate(
            _valid_partner_package_v02,
            lambda d, tok=forbidden: d.__setitem__("submission_status", tok),
        )
        ok, code, _ = route_and_validate(mutated_status, schema)
        assert not ok and code == "REJECT_STRUCTURAL", f"Parceiro não pode declarar {forbidden}"

        mutated_maturity = _mutate(
            _valid_partner_package_v02,
            lambda d, tok=forbidden: d.__setitem__("declared_maturity", tok),
        )
        ok_m, code_m, _ = route_and_validate(mutated_maturity, schema)
        assert not ok_m and code_m == "REJECT_STRUCTURAL", f"Parceiro não pode declarar {forbidden}"

    # Rejeição completa de EVD-T001..EVD-T038
    mutations = _build_adversarial_mutations()
    assert [case_id for case_id, _, _ in mutations] == [f"EVD-T{idx:03d}" for idx in range(1, 39)]
    for case_id, payload, expected_code in mutations:
        ok, code, errs = route_and_validate(payload, schema)
        assert not ok, f"{case_id}: mutação adversarial não foi rejeitada"
        assert code == expected_code, f"{case_id}: esperado {expected_code}, obtido {code} ({errs})"


def test_schema_defs_separation_and_numeric_classes() -> None:
    """Confirma $defs separados para v0.1 e v0.2, 4 classes numéricas e timestamp nanossegundo."""
    schema = _load_json(SCHEMA_PATH)
    defs = schema["$defs"]

    expected_v01_defs = {
        "NetworkEvidenceEnvelopeV01",
        "PartnerPackageV01",
        "CalibrationEvidenceV01",
        "ExperimentRecordV01",
        "DigitalTwinPackageV01",
        "IngestionReceiptV01",
    }
    expected_v02_defs = {
        "PartnerPackageV02",
        "CalibrationEvidenceV02",
        "ExperimentRecordV02",
        "DigitalTwinPackageV02",
        "IngestionReceiptV02",
        "MigrationRecordV02",
    }
    assert expected_v01_defs.issubset(defs.keys())
    assert expected_v02_defs.issubset(defs.keys())
    assert set(EXPECTED_NUMERIC_CLASSES).issubset(defs.keys())
    assert schema["x-arkhe-contract"]["numeric_classes_v02"] == EXPECTED_NUMERIC_CLASSES
    assert (
        schema["x-arkhe-contract"]["timestamp_policy"]["format_label"]
        == "YYYY-MM-DDTHH:mm:ss.fffffffffZ"
    )

    root_refs = {entry["$ref"] for entry in schema["oneOf"]}
    expected_root_refs = {f"#/$defs/{name}" for name in (expected_v01_defs | expected_v02_defs)}
    assert root_refs == expected_root_refs


@pytest.mark.parametrize(
    ("fixture_name", "factory", "expected_profile"),
    [
        ("NetworkEvidenceEnvelopeV01", _valid_network_envelope_v01, "v0_1"),
        ("PartnerPackageV01", _valid_partner_package_v01, "v0_1"),
        ("CalibrationEvidenceV01", _valid_calibration_evidence_v01, "v0_1"),
        ("ExperimentRecordV01", _valid_experiment_record_v01, "v0_1"),
        ("DigitalTwinPackageV01", _valid_digital_twin_package_v01, "v0_1"),
        ("IngestionReceiptV01", _valid_ingestion_receipt_v01, "v0_1"),
        ("PartnerPackageV02", _valid_partner_package_v02, "v0_2"),
        ("CalibrationEvidenceV02", _valid_calibration_evidence_v02, "v0_2"),
        ("ExperimentRecordV02", _valid_experiment_record_v02, "v0_2"),
        ("DigitalTwinPackageV02", _valid_digital_twin_package_v02, "v0_2"),
        ("IngestionReceiptV02", _valid_ingestion_receipt_v02, "v0_2"),
        ("MigrationRecordV02", _valid_migration_record_v02, "v0_2"),
    ],
)
def test_all_v01_and_v02_positive_entities_validate(
    fixture_name: str,
    factory: Callable[[], dict[str, Any]],
    expected_profile: str,
) -> None:
    """Valida todos os 12 perfis positivos (6 v0.1 + 5 entidades v0.2 + MigrationRecordV02)."""
    schema = _load_json(SCHEMA_PATH)
    ok, profile, errors = route_and_validate(factory(), schema)
    assert ok, f"{fixture_name} deveria passar: {errors}"
    assert profile == expected_profile
    assert errors == []


@pytest.mark.parametrize(
    ("case_id", "payload", "expected_code"),
    _build_adversarial_mutations(),
    ids=[case_id for case_id, _, _ in _build_adversarial_mutations()],
)
def test_adversarial_mutations_evd_t001_to_t038_rejected(
    case_id: str,
    payload: dict[str, Any],
    expected_code: str,
) -> None:
    """Cada mutação adversarial EVD-T001..EVD-T038 deve falhar fechada com o código esperado."""
    schema = _load_json(SCHEMA_PATH)
    ok, code, errors = route_and_validate(payload, schema)
    assert not ok, f"{case_id}: mutação adversarial aceita indevidamente"
    assert code == expected_code, f"{case_id}: esperado {expected_code}, obtido {code} ({errors})"
