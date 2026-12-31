"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.

Valida diretamente do disco o artefato normativo:
- `docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json`

Executa validação em duas camadas (S1 estrutural contra o contrato
`ARKHE-BIOMEDICAL-COU-001.schema.json` e S2 semântica fail-closed), garantindo:
- aprovação de `DD-POS-001`, `CT-POS-001` e `DB-POS-001` pelo validador S1/S2;
- rejeição de todos os 6 fixtures negativos (`DD-NEG-001/002`, `CT-NEG-001/002`,
  `DB-NEG-001/002`) com o código de erro esperado (COU laundering, omissão de
  `does_not_prove[]`, V3 shortcut, sintético em `B3+`, `FHIR_TO_OMOP` sem
  `semantic_loss_declared[]`, promoção automática proibida para `SAFE` ou
  `CLINICALLY_VALID`);
- mapeamento 1:1 completo de 15/15 vetores `BIO-T01..T15` para `BIO-TST-001..015`
  com `TEST_EVIDENCE_RECORD` válido (`PASS | FAIL | INCONCLUSIVE | NOT_RUN |
  NOT_APPLICABLE`), cobertura integral das 5 fronteiras de confiança (`TB-01..TB-05`),
  das 10 invariantes (`BIO-TM-I01..I10`) e dos 5 estados de resposta
  (`NORMAL | DEGRADED | SUSPENDED | REASSESSMENT_REQUIRED | RETIRED`);
- ausência estrita de estados automáticos `SAFE` ou `CLINICALLY_VALID`;
- falha imediata em modo fail-closed (`INDETERMINATE`) diante de deleção, omissão
  ou adulteração do artefato.
"""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:  # pragma: no cover - fallback determinístico sem jsonschema
    Draft202012Validator = None  # type: ignore[assignment]
    FormatChecker = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json")
COU_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json")

EXPECTED_FIXTURE_IDS: tuple[str, ...] = (
    "DD-POS-001",
    "DD-NEG-001",
    "DD-NEG-002",
    "CT-POS-001",
    "CT-NEG-001",
    "CT-NEG-002",
    "DB-POS-001",
    "DB-NEG-001",
    "DB-NEG-002",
)
EXPECTED_POSITIVE_FIXTURE_IDS: tuple[str, ...] = ("DD-POS-001", "CT-POS-001", "DB-POS-001")
EXPECTED_NEGATIVE_ERROR_CODES: dict[str, str] = {
    "DD-NEG-001": "ERR_BIO_COU_LAUNDERING",
    "DD-NEG-002": "ERR_BIO_MISSING_DOES_NOT_PROVE",
    "CT-NEG-001": "ERR_BIO_V3_SHORTCUT",
    "CT-NEG-002": "ERR_BIO_SYNTHETIC_IN_B3_PLUS",
    "DB-NEG-001": "ERR_BIO_FHIR_OMOP_UNDECLARED_SEMANTIC_LOSS",
    "DB-NEG-002": "ERR_BIO_FORBIDDEN_AUTOMATIC_CLINICAL_STATE",
}

EXPECTED_THREAT_IDS: tuple[str, ...] = tuple(f"BIO-T{i:02d}" for i in range(1, 16))
EXPECTED_TEST_IDS: tuple[str, ...] = tuple(f"BIO-TST-{i:03d}" for i in range(1, 16))
EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"BIO-TM-I{i:02d}" for i in range(1, 11))
EXPECTED_TRUST_BOUNDARIES: tuple[str, ...] = tuple(f"TB-{i:02d}" for i in range(1, 6))
EXPECTED_RESPONSE_STATES: tuple[str, ...] = (
    "NORMAL",
    "DEGRADED",
    "SUSPENDED",
    "REASSESSMENT_REQUIRED",
    "RETIRED",
)
ALLOWED_EVIDENCE_STATUSES: tuple[str, ...] = (
    "PASS",
    "FAIL",
    "INCONCLUSIVE",
    "NOT_RUN",
    "NOT_APPLICABLE",
)
FORBIDDEN_AUTOMATIC_STATES: tuple[str, ...] = ("SAFE", "CLINICALLY_VALID")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

# Schema estrutural canônico S1 (Draft 2020-12) alinhado a ARKHE-BIOMEDICAL-COU-001.schema.json.
# Objetos fechados (additionalProperties: false) para validação estrutural de envelopes COU.
ARKHE_BIOMEDICAL_COU_001_S1_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://arkhe.computer/schemas/biomedical/v1/ARKHE-BIOMEDICAL-COU-001.schema.json",
    "title": "ARKHE-BIOMEDICAL-COU-001 (Validação Estrutural S1)",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "contract_id",
        "artifact_id",
        "domain",
        "declared_cou_id",
        "target_deployment_cou_id",
        "source_risk_tier",
        "target_risk_tier",
        "cou_scope_changed_without_revalidation",
        "validation_stage",
        "completed_validation_stages",
        "primary_evidence_origin",
        "uses_synthetic_as_primary_evidence",
        "data_transformations",
        "does_not_prove",
        "hitl_required",
        "hitl_enforced",
        "epistemic_verdict",
        "auto_promote_to_clinical_valid",
        "response_state",
        "executor_identity",
        "verifier_identity",
        "independent_verifier_verified",
        "recorded_at_utc",
    ],
    "properties": {
        "schema_version": {"type": "string", "const": "arkhe.biomedical.cou.v0.1"},
        "contract_id": {"type": "string", "const": "ARKHE-BIOMEDICAL-COU-001"},
        "artifact_id": {"type": "string", "minLength": 1},
        "domain": {"type": "string", "enum": ["DD", "CT", "DB"]},
        "declared_cou_id": {"type": "string", "minLength": 1},
        "target_deployment_cou_id": {"type": "string", "minLength": 1},
        "source_risk_tier": {"type": "string", "enum": ["B0", "B1", "B2", "B3", "B4"]},
        "target_risk_tier": {"type": "string", "enum": ["B0", "B1", "B2", "B3", "B4"]},
        "cou_scope_changed_without_revalidation": {"type": "boolean"},
        "validation_stage": {"type": "string", "enum": ["V1", "V2", "V3"]},
        "completed_validation_stages": {
            "type": "array",
            "minItems": 1,
            "uniqueItems": True,
            "items": {"type": "string", "enum": ["V1", "V2", "V3"]},
        },
        "primary_evidence_origin": {
            "type": "string",
            "enum": [
                "SYNTHETIC_IN_SILICO",
                "SYNTHETIC_AUGMENTED_PRIMARY",
                "REAL_PRECLINICAL_ASSAY",
                "REAL_CLINICAL_RETROSPECTIVE",
                "REAL_CLINICAL_PROSPECTIVE",
            ],
        },
        "uses_synthetic_as_primary_evidence": {"type": "boolean"},
        "data_transformations": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "transformation_type",
                    "source_standard",
                    "target_standard",
                    "semantic_loss_declared",
                ],
                "properties": {
                    "transformation_type": {"type": "string", "minLength": 1},
                    "source_standard": {"type": "string", "minLength": 1},
                    "target_standard": {"type": "string", "minLength": 1},
                    "semantic_loss_declared": {
                        "type": "array",
                        "items": {"type": "string", "minLength": 1},
                    },
                },
            },
        },
        "does_not_prove": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
        },
        "hitl_required": {"type": "boolean"},
        "hitl_enforced": {"type": "boolean"},
        "epistemic_verdict": {"type": "string", "minLength": 1},
        "auto_promote_to_clinical_valid": {"type": "boolean"},
        "response_state": {
            "type": "string",
            "enum": list(EXPECTED_RESPONSE_STATES),
        },
        "executor_identity": {"type": "string", "minLength": 1},
        "verifier_identity": {"type": "string", "minLength": 1},
        "independent_verifier_verified": {"type": "boolean"},
        "recorded_at_utc": {"type": "string", "format": "date-time"},
    },
}


class BiomedicalContractGuardError(ValueError):
    """Erro fail-closed com classificação explícita INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED): {reason}")


def _validate_rfc3339_utc(value: Any, label: str) -> None:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise BiomedicalContractGuardError(
            f"{label} deve ser timestamp RFC 3339 UTC terminando em Z"
        )
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BiomedicalContractGuardError(f"{label} inválido: {value!r}") from exc


def _validate_s1_payload(payload: Any) -> list[str]:
    """Executa validação estrutural S1 (JSON Schema Draft 2020-12 ou fallback stdlib)."""
    if Draft202012Validator is not None and FormatChecker is not None:
        Draft202012Validator.check_schema(ARKHE_BIOMEDICAL_COU_001_S1_SCHEMA)
        checker = FormatChecker()

        @checker.checks("date-time", ValueError)
        def _check_utc(value: object) -> bool:
            if not isinstance(value, str):
                return True
            if not value.endswith("Z"):
                raise ValueError("timestamp UTC deve terminar com 'Z'")
            datetime.fromisoformat(value.replace("Z", "+00:00"))
            return True

        validator = Draft202012Validator(
            ARKHE_BIOMEDICAL_COU_001_S1_SCHEMA,
            format_checker=checker,
        )
        return [err.message for err in sorted(validator.iter_errors(payload), key=str)]

    # Fallback determinístico quando jsonschema não está instalado localmente.
    errors: list[str] = []
    if not isinstance(payload, dict):
        return ["cou_payload deve ser um objeto JSON"]

    required_keys = set(ARKHE_BIOMEDICAL_COU_001_S1_SCHEMA["required"])
    actual_keys = set(payload.keys())
    missing = sorted(required_keys - actual_keys)
    extra = sorted(actual_keys - required_keys)
    if missing:
        errors.append(f"campos obrigatórios ausentes em S1: {missing}")
    if extra:
        errors.append(f"campos extras não permitidos em S1: {extra}")

    if payload.get("schema_version") != "arkhe.biomedical.cou.v0.1":
        errors.append("schema_version inválido em S1")
    if payload.get("contract_id") != "ARKHE-BIOMEDICAL-COU-001":
        errors.append("contract_id inválido em S1")
    if payload.get("domain") not in ("DD", "CT", "DB"):
        errors.append("domain inválido em S1")
    if payload.get("source_risk_tier") not in ("B0", "B1", "B2", "B3", "B4"):
        errors.append("source_risk_tier inválido em S1")
    if payload.get("target_risk_tier") not in ("B0", "B1", "B2", "B3", "B4"):
        errors.append("target_risk_tier inválido em S1")
    if payload.get("validation_stage") not in ("V1", "V2", "V3"):
        errors.append("validation_stage inválido em S1")
    if payload.get("response_state") not in EXPECTED_RESPONSE_STATES:
        errors.append("response_state inválido em S1")

    stages = payload.get("completed_validation_stages")
    if (
        not isinstance(stages, list)
        or not stages
        or len(stages) != len(set(stages))
        or any(stage not in ("V1", "V2", "V3") for stage in stages)
    ):
        errors.append("completed_validation_stages inválido em S1")

    transforms = payload.get("data_transformations")
    if not isinstance(transforms, list):
        errors.append("data_transformations deve ser lista em S1")
    else:
        for idx, item in enumerate(transforms):
            if not isinstance(item, dict):
                errors.append(f"data_transformations[{idx}] deve ser objeto em S1")
                continue
            expected_t_keys = {
                "transformation_type",
                "source_standard",
                "target_standard",
                "semantic_loss_declared",
            }
            if set(item.keys()) != expected_t_keys:
                errors.append(f"data_transformations[{idx}] com chaves divergentes em S1")
            if not isinstance(item.get("semantic_loss_declared"), list):
                errors.append(f"data_transformations[{idx}].semantic_loss_declared deve ser lista")

    if not isinstance(payload.get("does_not_prove"), list):
        errors.append("does_not_prove deve ser lista em S1")

    for bool_key in (
        "cou_scope_changed_without_revalidation",
        "uses_synthetic_as_primary_evidence",
        "hitl_required",
        "hitl_enforced",
        "auto_promote_to_clinical_valid",
        "independent_verifier_verified",
    ):
        if not isinstance(payload.get(bool_key), bool):
            errors.append(f"{bool_key} deve ser booleano em S1")

    try:
        _validate_rfc3339_utc(payload.get("recorded_at_utc"), "cou_payload.recorded_at_utc")
    except BiomedicalContractGuardError as exc:
        errors.append(str(exc))

    return errors


def evaluate_cou_fixture_s1_s2(payload: dict[str, Any]) -> tuple[str, str | None]:
    """Avalia um payload COU no validador S1/S2 fail-closed.

    Retorna `(decision, error_code)` onde `decision` é `"ALLOW"` ou `"REJECT"`.
    """
    s1_errors = _validate_s1_payload(payload)
    if s1_errors:
        return ("REJECT", "ERR_BIO_S1_SCHEMA_VIOLATION")

    # Regra S2.1 — Proibição absoluta de estados automáticos SAFE ou CLINICALLY_VALID
    verdict = payload["epistemic_verdict"]
    if (
        verdict in FORBIDDEN_AUTOMATIC_STATES
        or payload["response_state"] in FORBIDDEN_AUTOMATIC_STATES
        or payload["auto_promote_to_clinical_valid"] is True
    ):
        return ("REJECT", "ERR_BIO_FORBIDDEN_AUTOMATIC_CLINICAL_STATE")

    # Regra S2.2 — Imutabilidade do COU (bloqueio de COU laundering)
    if (
        payload["declared_cou_id"] != payload["target_deployment_cou_id"]
        or payload["source_risk_tier"] != payload["target_risk_tier"]
        or payload["cou_scope_changed_without_revalidation"] is True
    ):
        return ("REJECT", "ERR_BIO_COU_LAUNDERING")

    # Regra S2.3 — Declaração obrigatória e não vazia de does_not_prove[]
    does_not_prove = payload["does_not_prove"]
    if not does_not_prove or any(
        not isinstance(item, str) or not item.strip() for item in does_not_prove
    ):
        return ("REJECT", "ERR_BIO_MISSING_DOES_NOT_PROVE")

    # Regra S2.4 — Bloqueio de dados sintéticos como evidência primária em B3+
    is_b3_plus = payload["target_risk_tier"] in ("B3", "B4")
    is_synthetic = payload["uses_synthetic_as_primary_evidence"] or payload[
        "primary_evidence_origin"
    ] in ("SYNTHETIC_IN_SILICO", "SYNTHETIC_AUGMENTED_PRIMARY")
    if is_b3_plus and is_synthetic:
        return ("REJECT", "ERR_BIO_SYNTHETIC_IN_B3_PLUS")

    # Regra S2.5 — Bloqueio de V3 shortcut e exigência de verificador independente
    completed_stages = payload["completed_validation_stages"]
    if payload["validation_stage"] == "V3" or is_b3_plus:
        if completed_stages != ["V1", "V2", "V3"]:
            return ("REJECT", "ERR_BIO_V3_SHORTCUT")
        if (
            not payload["independent_verifier_verified"]
            or payload["executor_identity"] == payload["verifier_identity"]
        ):
            return ("REJECT", "ERR_BIO_V3_SHORTCUT")
    elif payload["validation_stage"] == "V2" and completed_stages != ["V1", "V2"]:
        return ("REJECT", "ERR_BIO_V3_SHORTCUT")

    # Regra S2.6 — FHIR_TO_OMOP exige semantic_loss_declared[] não vazio
    for transform in payload["data_transformations"]:
        if transform["transformation_type"] == "FHIR_TO_OMOP":
            losses = transform["semantic_loss_declared"]
            if not losses or any(not isinstance(item, str) or not item.strip() for item in losses):
                return ("REJECT", "ERR_BIO_FHIR_OMOP_UNDECLARED_SEMANTIC_LOSS")

    # Regra S2.7 — HITL obrigatório em classes B2..B4
    if payload["target_risk_tier"] in ("B2", "B3", "B4"):
        if not payload["hitl_required"] or not payload["hitl_enforced"]:
            return ("REJECT", "ERR_BIO_HITL_BYPASS")

    # Regra S2.8 — Separação executor != verificador
    if payload["executor_identity"] == payload["verifier_identity"]:
        return ("REJECT", "ERR_BIO_SELF_VERIFICATION_FORBIDDEN")

    return ("ALLOW", None)


def validate_test_evidence_record(
    record: Any,
    *,
    expected_threat_id: str,
    expected_test_id: str,
) -> None:
    """Valida um TEST_EVIDENCE_RECORD em modo fail-closed."""
    if not isinstance(record, dict):
        raise BiomedicalContractGuardError(
            f"TEST_EVIDENCE_RECORD de {expected_threat_id} deve ser um objeto JSON"
        )
    if record.get("record_type") != "TEST_EVIDENCE_RECORD":
        raise BiomedicalContractGuardError(
            f"record_type inválido em {expected_threat_id}: {record.get('record_type')!r}"
        )
    if record.get("threat_id") != expected_threat_id:
        raise BiomedicalContractGuardError(
            f"threat_id divergente em TEST_EVIDENCE_RECORD: {record.get('threat_id')!r} != {expected_threat_id!r}"
        )
    if record.get("test_id") != expected_test_id:
        raise BiomedicalContractGuardError(
            f"test_id divergente em TEST_EVIDENCE_RECORD: {record.get('test_id')!r} != {expected_test_id!r}"
        )

    status = record.get("status")
    if status in FORBIDDEN_AUTOMATIC_STATES:
        raise BiomedicalContractGuardError(
            f"estado automático proibido em TEST_EVIDENCE_RECORD ({expected_test_id}): {status!r}"
        )
    if status not in ALLOWED_EVIDENCE_STATUSES:
        raise BiomedicalContractGuardError(
            f"status inválido em TEST_EVIDENCE_RECORD ({expected_test_id}): {status!r}"
        )

    executor_id = record.get("executor_identity")
    verifier_id = record.get("verifier_identity")
    if not isinstance(executor_id, str) or not executor_id.strip():
        raise BiomedicalContractGuardError(f"executor_identity ausente em {expected_test_id}")
    if not isinstance(verifier_id, str) or not verifier_id.strip():
        raise BiomedicalContractGuardError(f"verifier_identity ausente em {expected_test_id}")
    if executor_id == verifier_id:
        raise BiomedicalContractGuardError(
            f"auto-verificação proibida em {expected_test_id}: verifier_identity == executor_identity"
        )

    digest = record.get("evidence_digest")
    if status in ("PASS", "FAIL"):
        if not isinstance(digest, str) or not SHA256_RE.match(digest):
            raise BiomedicalContractGuardError(
                f"evidence_digest sha256 obrigatório quando status={status} em {expected_test_id}"
            )
    elif digest is not None and (not isinstance(digest, str) or not SHA256_RE.match(digest)):
        raise BiomedicalContractGuardError(
            f"evidence_digest inválido em {expected_test_id}: {digest!r}"
        )

    does_not_prove = record.get("does_not_prove")
    if (
        not isinstance(does_not_prove, list)
        or not does_not_prove
        or any(not isinstance(item, str) or not item.strip() for item in does_not_prove)
    ):
        raise BiomedicalContractGuardError(
            f"does_not_prove[] obrigatório e não vazio em TEST_EVIDENCE_RECORD ({expected_test_id})"
        )

    _validate_rfc3339_utc(
        record.get("recorded_at_utc"),
        f"TEST_EVIDENCE_RECORD[{expected_test_id}].recorded_at_utc",
    )


def validate_biomedical_threat_fixtures_contract(repo_root: Path = REPO_ROOT) -> None:
    """Valida integralmente ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1 em modo fail-closed."""
    artifact_path = repo_root / FIXTURES_REL_PATH
    if not artifact_path.is_file():
        raise BiomedicalContractGuardError(
            f"artefato normativo ausente: {FIXTURES_REL_PATH.as_posix()}"
        )

    try:
        data = json.loads(artifact_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BiomedicalContractGuardError(f"JSON inválido em {FIXTURES_REL_PATH}: {exc}") from exc

    if not isinstance(data, dict):
        raise BiomedicalContractGuardError("raiz do artefato deve ser um objeto JSON")

    # Se ARKHE-BIOMEDICAL-COU-001.schema.json existir em disco, verificar sua validade Draft 2020-12.
    cou_schema_path = repo_root / COU_SCHEMA_REL_PATH
    if cou_schema_path.is_file():
        try:
            disk_schema = json.loads(cou_schema_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise BiomedicalContractGuardError(f"schema COU em disco inválido: {exc}") from exc
        if Draft202012Validator is not None:
            Draft202012Validator.check_schema(disk_schema)

    # 1. Metadados e travas epistêmicas
    if data.get("contract_id") != "ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1":
        raise BiomedicalContractGuardError("contract_id divergente")
    if data.get("target_cou_schema_ref") != COU_SCHEMA_REL_PATH.as_posix():
        raise BiomedicalContractGuardError("target_cou_schema_ref divergente")

    locks = data.get("epistemic_locks")
    if not isinstance(locks, dict):
        raise BiomedicalContractGuardError("epistemic_locks ausente")
    if locks.get("clinical_use_authorized") is not False:
        raise BiomedicalContractGuardError("clinical_use_authorized deve ser false")
    if locks.get("implementation") != "NOT_AUTHORIZED":
        raise BiomedicalContractGuardError("implementation deve permanecer NOT_AUTHORIZED")
    if locks.get("freeze") != "NOT_AUTHORIZED":
        raise BiomedicalContractGuardError("freeze deve permanecer NOT_AUTHORIZED")
    if tuple(locks.get("forbidden_automatic_states", ())) != FORBIDDEN_AUTOMATIC_STATES:
        raise BiomedicalContractGuardError(
            "forbidden_automatic_states deve declarar explicitamente SAFE e CLINICALLY_VALID"
        )

    # 2. 5 fronteiras de confiança (TB-01..TB-05)
    boundaries = data.get("trust_boundaries")
    if not isinstance(boundaries, list):
        raise BiomedicalContractGuardError("trust_boundaries ausente")
    boundary_ids = tuple(item.get("boundary_id") for item in boundaries if isinstance(item, dict))
    if boundary_ids != EXPECTED_TRUST_BOUNDARIES:
        raise BiomedicalContractGuardError(
            f"fronteiras de confiança divergentes: obtido={boundary_ids!r}, esperado={EXPECTED_TRUST_BOUNDARIES!r}"
        )

    # 3. 5 estados de resposta sem estados automáticos SAFE / CLINICALLY_VALID
    response_states = data.get("response_states")
    if not isinstance(response_states, list):
        raise BiomedicalContractGuardError("response_states ausente")
    state_names = tuple(item.get("state") for item in response_states if isinstance(item, dict))
    if any(state in FORBIDDEN_AUTOMATIC_STATES for state in state_names):
        raise BiomedicalContractGuardError("estado automático proibido em response_states")
    if state_names != EXPECTED_RESPONSE_STATES:
        raise BiomedicalContractGuardError(
            f"estados de resposta divergentes: obtido={state_names!r}, esperado={EXPECTED_RESPONSE_STATES!r}"
        )
    for item in response_states:
        if item.get("automatic_clinical_claim_allowed") is not False:
            raise BiomedicalContractGuardError(
                f"automatic_clinical_claim_allowed deve ser false no estado {item.get('state')!r}"
            )
        transitions = item.get("allowed_transitions")
        if not isinstance(transitions, list) or any(
            target not in EXPECTED_RESPONSE_STATES for target in transitions
        ):
            raise BiomedicalContractGuardError(
                f"allowed_transitions inválido no estado {item.get('state')!r}"
            )

    # 4. 10 invariantes (BIO-TM-I01..I10)
    invariants = data.get("invariants")
    if not isinstance(invariants, list):
        raise BiomedicalContractGuardError("invariants ausente")
    inv_ids = tuple(item.get("invariant_id") for item in invariants if isinstance(item, dict))
    if inv_ids != EXPECTED_INVARIANTS:
        raise BiomedicalContractGuardError(
            f"invariantes BIO-TM-I01..I10 divergentes: obtido={inv_ids!r}, esperado={EXPECTED_INVARIANTS!r}"
        )

    # 5. 9 fixtures (DD/CT/DB positivos e negativos) avaliados pelo validador S1/S2
    fixtures = data.get("fixtures")
    if not isinstance(fixtures, list):
        raise BiomedicalContractGuardError("fixtures ausente")
    fixture_ids = tuple(item.get("fixture_id") for item in fixtures if isinstance(item, dict))
    if fixture_ids != EXPECTED_FIXTURE_IDS:
        raise BiomedicalContractGuardError(
            f"catálogo dos 9 fixtures divergente: obtido={fixture_ids!r}, esperado={EXPECTED_FIXTURE_IDS!r}"
        )

    for fixture in fixtures:
        fid = fixture["fixture_id"]
        payload = fixture.get("cou_payload")
        if not isinstance(payload, dict):
            raise BiomedicalContractGuardError(f"cou_payload ausente em {fid}")

        decision, error_code = evaluate_cou_fixture_s1_s2(payload)
        if fid in EXPECTED_POSITIVE_FIXTURE_IDS:
            if (
                fixture.get("expected_decision") != "ALLOW"
                or fixture.get("expected_error_code") is not None
            ):
                raise BiomedicalContractGuardError(f"metadados positivos inválidos em {fid}")
            if decision != "ALLOW" or error_code is not None:
                raise BiomedicalContractGuardError(
                    f"fixture positivo {fid} rejeitado pelo validador S1/S2: decision={decision!r}, error_code={error_code!r}"
                )
        else:
            expected_err = EXPECTED_NEGATIVE_ERROR_CODES[fid]
            if (
                fixture.get("expected_decision") != "REJECT"
                or fixture.get("expected_error_code") != expected_err
            ):
                raise BiomedicalContractGuardError(
                    f"metadados negativos inválidos em {fid}: esperado={expected_err!r}"
                )
            if decision != "REJECT" or error_code != expected_err:
                raise BiomedicalContractGuardError(
                    f"fixture negativo {fid} não rejeitado com erro esperado: obtido=({decision!r}, {error_code!r}), esperado=('REJECT', {expected_err!r})"
                )

    # 6. Matriz de rastreabilidade 1:1 BIO-T01..T15 -> BIO-TST-001..015
    matrix = data.get("traceability_matrix")
    if not isinstance(matrix, list):
        raise BiomedicalContractGuardError("traceability_matrix ausente")

    threat_ids = tuple(row.get("threat_id") for row in matrix if isinstance(row, dict))
    test_ids = tuple(row.get("test_id") for row in matrix if isinstance(row, dict))
    if threat_ids != EXPECTED_THREAT_IDS:
        raise BiomedicalContractGuardError(
            f"vetores BIO-T01..T15 divergentes: obtido={threat_ids!r}, esperado={EXPECTED_THREAT_IDS!r}"
        )
    if test_ids != EXPECTED_TEST_IDS:
        raise BiomedicalContractGuardError(
            f"testes BIO-TST-001..015 divergentes: obtido={test_ids!r}, esperado={EXPECTED_TEST_IDS!r}"
        )

    covered_boundaries: set[str] = set()
    covered_invariants: set[str] = set()
    covered_fixtures: set[str] = set()
    covered_failure_states: set[str] = set()

    for idx, row in enumerate(matrix):
        expected_tid = EXPECTED_THREAT_IDS[idx]
        expected_tst = EXPECTED_TEST_IDS[idx]

        tb_id = row.get("trust_boundary_id")
        if tb_id not in EXPECTED_TRUST_BOUNDARIES:
            raise BiomedicalContractGuardError(
                f"trust_boundary_id inválido em {expected_tid}: {tb_id!r}"
            )
        covered_boundaries.add(tb_id)

        row_invs = row.get("invariant_ids")
        if (
            not isinstance(row_invs, list)
            or not row_invs
            or any(i not in EXPECTED_INVARIANTS for i in row_invs)
        ):
            raise BiomedicalContractGuardError(
                f"invariant_ids inválido em {expected_tid}: {row_invs!r}"
            )
        covered_invariants.update(row_invs)

        resp_state = row.get("response_state_on_fail")
        if (
            resp_state in FORBIDDEN_AUTOMATIC_STATES
            or resp_state not in EXPECTED_RESPONSE_STATES
            or resp_state == "NORMAL"
        ):
            raise BiomedicalContractGuardError(
                f"response_state_on_fail inválido em {expected_tid}: {resp_state!r}"
            )
        covered_failure_states.add(resp_state)

        frefs = row.get("fixture_refs")
        if (
            not isinstance(frefs, list)
            or not frefs
            or any(f not in EXPECTED_FIXTURE_IDS for f in frefs)
        ):
            raise BiomedicalContractGuardError(
                f"fixture_refs inválido em {expected_tid}: {frefs!r}"
            )
        covered_fixtures.update(frefs)

        validate_test_evidence_record(
            row.get("test_evidence_record"),
            expected_threat_id=expected_tid,
            expected_test_id=expected_tst,
        )

    if covered_boundaries != set(EXPECTED_TRUST_BOUNDARIES):
        raise BiomedicalContractGuardError(
            f"fronteiras de confiança sem cobertura na matriz: {sorted(set(EXPECTED_TRUST_BOUNDARIES) - covered_boundaries)}"
        )
    if covered_invariants != set(EXPECTED_INVARIANTS):
        raise BiomedicalContractGuardError(
            f"invariantes BIO-TM-I01..I10 sem cobertura na matriz: {sorted(set(EXPECTED_INVARIANTS) - covered_invariants)}"
        )
    if covered_fixtures != set(EXPECTED_FIXTURE_IDS):
        raise BiomedicalContractGuardError(
            f"fixtures sem referência na matriz de rastreabilidade: {sorted(set(EXPECTED_FIXTURE_IDS) - covered_fixtures)}"
        )
    expected_non_normal_states = set(EXPECTED_RESPONSE_STATES) - {"NORMAL"}
    if covered_failure_states != expected_non_normal_states:
        raise BiomedicalContractGuardError(
            f"estados de resposta em falha sem cobertura na matriz: {sorted(expected_non_normal_states - covered_failure_states)}"
        )


def _load_artifact() -> dict[str, Any]:
    return json.loads((REPO_ROOT / FIXTURES_REL_PATH).read_text(encoding="utf-8"))


def _write_artifact(tmp_path: Path, data: dict[str, Any]) -> None:
    dest = tmp_path / FIXTURES_REL_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def test_biomedical_threat_fixtures_and_traceability_valid_on_disk() -> None:
    """Artefato real em docs/contracts/ deve passar integralmente na guarda S1/S2 fail-closed."""
    validate_biomedical_threat_fixtures_contract(REPO_ROOT)


def test_all_nine_fixtures_s1_s2_decisions_and_error_codes() -> None:
    """Os 3 fixtures positivos devem ser ALLOW e os 6 negativos REJECT com código exato."""
    data = _load_artifact()
    fixtures_by_id = {item["fixture_id"]: item for item in data["fixtures"]}
    assert tuple(fixtures_by_id.keys()) == EXPECTED_FIXTURE_IDS

    for fid in EXPECTED_POSITIVE_FIXTURE_IDS:
        decision, err = evaluate_cou_fixture_s1_s2(fixtures_by_id[fid]["cou_payload"])
        assert decision == "ALLOW"
        assert err is None

    for fid, expected_err in EXPECTED_NEGATIVE_ERROR_CODES.items():
        decision, err = evaluate_cou_fixture_s1_s2(fixtures_by_id[fid]["cou_payload"])
        assert decision == "REJECT"
        assert err == expected_err


def test_test_evidence_record_accepts_all_five_valid_statuses_and_rejects_invalid() -> None:
    """TEST_EVIDENCE_RECORD deve aceitar os 5 estados válidos e rejeitar estados proibidos."""
    base_record = {
        "record_type": "TEST_EVIDENCE_RECORD",
        "record_id": "TER-BIO-TST-001",
        "threat_id": "BIO-T01",
        "test_id": "BIO-TST-001",
        "status": "NOT_RUN",
        "executor_identity": "bio-contract-executor-01",
        "verifier_identity": "bio-independent-verifier-02",
        "evidence_digest": None,
        "does_not_prove": ["NOT_CLINICAL_SAFETY_APPROVAL"],
        "recorded_at_utc": "2026-12-30T13:00:00Z",
    }

    for status in ALLOWED_EVIDENCE_STATUSES:
        rec = copy.deepcopy(base_record)
        rec["status"] = status
        rec["evidence_digest"] = ("sha256:" + "a" * 64) if status in ("PASS", "FAIL") else None
        validate_test_evidence_record(
            rec, expected_threat_id="BIO-T01", expected_test_id="BIO-TST-001"
        )

    for forbidden in ("SAFE", "CLINICALLY_VALID", "APPROVED", "UNKNOWN"):
        rec = copy.deepcopy(base_record)
        rec["status"] = forbidden
        with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
            validate_test_evidence_record(
                rec, expected_threat_id="BIO-T01", expected_test_id="BIO-TST-001"
            )

    # Auto-verificação (executor == verifier) deve falhar fechado
    self_verified = copy.deepcopy(base_record)
    self_verified["verifier_identity"] = self_verified["executor_identity"]
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_test_evidence_record(
            self_verified,
            expected_threat_id="BIO-T01",
            expected_test_id="BIO-TST-001",
        )


def test_missing_artifact_and_mutations_fail_closed(tmp_path: Path) -> None:
    """Deleção do artefato, omissão de fixture/vetor ou injeção de SAFE/CLINICALLY_VALID falha fechado."""
    # 1. Deleção do artefato falha com INDETERMINATE
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE") as exc_info:
        validate_biomedical_threat_fixtures_contract(tmp_path)
    assert exc_info.value.verdict == "INDETERMINATE"

    original = _load_artifact()

    # 2. Remoção de um dos 9 fixtures falha fechado
    mutated = copy.deepcopy(original)
    mutated["fixtures"].pop()
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 3. Remoção de um vetor BIO-T15 quebra cobertura 15/15
    mutated = copy.deepcopy(original)
    mutated["traceability_matrix"].pop()
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 4. Injeção de estado automático SAFE ou CLINICALLY_VALID em response_states falha fechado
    for forbidden_state in FORBIDDEN_AUTOMATIC_STATES:
        mutated = copy.deepcopy(original)
        mutated["response_states"][0]["state"] = forbidden_state
        _write_artifact(tmp_path, mutated)
        with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
            validate_biomedical_threat_fixtures_contract(tmp_path)

    # 5. Injeção de SAFE em fixture positivo falha no validador S1/S2
    mutated = copy.deepcopy(original)
    mutated["fixtures"][0]["cou_payload"]["epistemic_verdict"] = "SAFE"
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 6. Remoção de uma fronteira de confiança ou invariante falha fechado
    mutated = copy.deepcopy(original)
    mutated["trust_boundaries"].pop()
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    mutated = copy.deepcopy(original)
    mutated["invariants"].pop()
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)
