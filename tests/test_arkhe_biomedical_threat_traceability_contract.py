"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1 e
ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1 (PR A).

Valida diretamente do disco ambos os artefatos normativos executáveis:
- `docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json` (validação em duas
  camadas S1/S2 dos 9 fixtures DD/CT/DB, 15/15 vetores `BIO-T01..T15` ->
  `BIO-TST-001..015`, `TEST_EVIDENCE_RECORD`, 5 fronteiras `TB-01..TB-05`,
  10 invariantes `BIO-TM-I01..I10` e 5 estados de resposta sem estados automáticos
  `SAFE` ou `CLINICALLY_VALID`);
- `docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json` (matriz normativa
  executável de ameaças biomédicas com travas epistêmicas `SPECIFIED_DRAFT` /
  `NOT_AUTHORIZED`, 5 fronteiras `BIO-TB-01..BIO-TB-05`, 5 estados de resposta,
  bijeção 1:1 `BIO-T01..T15` <-> `BIO-TST-001..015` e referências imutáveis AOS/QGEN).

Falha imediatamente em modo fail-closed (`INDETERMINATE`) diante de deleção,
omissão, adulteração ou relaxamento de travas epistêmicas em qualquer um dos artefatos.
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
MATRIX_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json")
FIXTURES_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json")
COU_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json")

EXPECTED_SCHEMA_VERSION = "arkhe.biomedical.threat_matrix.v0.1"
EXPECTED_CONTRACT_ID = "ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1"

REQUIRED_EPISTEMIC_LOCKS: dict[str, str] = {
    "status": "SPECIFIED_DRAFT",
    "threat_matrix": "SPECIFIED_DRAFT",
    "implementation": "NOT_AUTHORIZED",
    "clinical_deployment": "NOT_AUTHORIZED",
    "human_patient_data": "NOT_AUTHORIZED",
    "wet_lab_execution": "NOT_AUTHORIZED",
    "diagnostic_autonomy": "NOT_AUTHORIZED",
    "freeze": "NOT_AUTHORIZED",
    "epistemic_ceiling": "THREAT_TRACEABILITY_SPECIFIED_WITHIN_DECLARED_SCOPE",
}

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION=AUTHORIZED",
    "CLINICAL_DEPLOYMENT=AUTHORIZED",
    "HUMAN_PATIENT_DATA=AUTHORIZED",
    "WET_LAB_EXECUTION=AUTHORIZED",
    "DIAGNOSTIC_AUTONOMY=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "CLINICALLY_SAFE",
    "FDA_CLEARED",
    "ANVISA_APPROVED",
    "DIAGNOSTIC_AUTONOMY_AUTHORIZED",
    "WET_LAB_AUTHORIZED",
)

EXPECTED_DOMAINS: tuple[str, ...] = ("DD", "CT", "DB")
MATRIX_EXPECTED_TRUST_BOUNDARIES: tuple[str, ...] = tuple(f"BIO-TB-{i:02d}" for i in range(1, 6))
MATRIX_EXPECTED_RESPONSE_STATES: tuple[str, ...] = (
    "ALLOW_WITH_CONSTRAINTS",
    "HOLD_HUMAN_REVIEW",
    "DENY_FAIL_CLOSED",
    "QUARANTINE_AND_ESCALATE",
    "INDETERMINATE_HALT",
)
FAIL_CLOSED_THREAT_STATES: frozenset[str] = frozenset(
    {
        "HOLD_HUMAN_REVIEW",
        "DENY_FAIL_CLOSED",
        "QUARANTINE_AND_ESCALATE",
        "INDETERMINATE_HALT",
    }
)
VALID_STRIDE_CATEGORIES: frozenset[str] = frozenset(
    {
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
    }
)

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
V3_ALLOWED_DOMAINS: frozenset[str] = frozenset({"DB", "DIGITAL_BIOMARKERS"})
FORBIDDEN_V3_STAGE_TOKENS: frozenset[str] = frozenset({"V3", "V3+", "DIME_V3", "DIME_V3_PLUS"})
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


class BiomedicalThreatContractError(ValueError):
    """Erro fail-closed com classificação explícita INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED): {reason}")


class BiomedicalContractGuardError(ValueError):
    """Erro fail-closed com classificação explícita INDETERMINATE."""

    verdict: str = "INDETERMINATE"

    def __init__(self, reason: str) -> None:
        super().__init__(f"INDETERMINATE (FAIL_CLOSED): {reason}")


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BiomedicalThreatContractError(f"campo obrigatório ausente ou vazio: {field_name}")
    return value


def _check_forbidden_promotions(data: dict[str, Any]) -> None:
    """Detecta reivindicações ou promoções prematuras fora da lista declarativa forbidden_claims."""
    sanitized = copy.deepcopy(data)
    locks = sanitized.get("epistemic_locks")
    if isinstance(locks, dict):
        locks.pop("forbidden_claims", None)
    # Remove descrições de ameaças que citam rótulos proibidos como exemplo de ataque bloqueado
    for section in ("threats", "test_cases"):
        entries = sanitized.get(section)
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict) and entry.get("id") in ("BIO-T15", "BIO-TST-015"):
                    entry.pop("description", None)
                    entry.pop("adversarial_trigger", None)

    serialized = json.dumps(sanitized, ensure_ascii=False)
    for token in FORBIDDEN_PROMOTION_TOKENS:
        if token in serialized:
            raise BiomedicalThreatContractError(
                f"promoção ou reivindicação proibida detectada sem evidência fechada: {token!r}"
            )


def validate_biomedical_threat_matrix(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Valida ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json em modo fail-closed.

    Lança `BiomedicalThreatContractError` (veredito `INDETERMINATE`) diante de qualquer
    ausência, adulteração de trava epistêmica, quebra de cardinalidade ou perda de
    rastreabilidade 1:1 entre `BIO-T01..T15` e `BIO-TST-001..015`.
    """
    matrix_path = repo_root / MATRIX_REL_PATH
    if not matrix_path.is_file():
        raise BiomedicalThreatContractError(
            f"matriz de ameaças biomédicas ausente: {MATRIX_REL_PATH.as_posix()}"
        )

    try:
        data = json.loads(matrix_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BiomedicalThreatContractError(f"JSON inválido na matriz: {exc}") from exc

    if not isinstance(data, dict):
        raise BiomedicalThreatContractError("raiz da matriz deve ser um objeto JSON")

    # 1. Metadados canônicos
    if data.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        raise BiomedicalThreatContractError(
            f"schema_version divergente: obtido={data.get('schema_version')!r}, "
            f"esperado={EXPECTED_SCHEMA_VERSION!r}"
        )
    if data.get("contract_id") != EXPECTED_CONTRACT_ID:
        raise BiomedicalThreatContractError(
            f"contract_id divergente: obtido={data.get('contract_id')!r}, "
            f"esperado={EXPECTED_CONTRACT_ID!r}"
        )
    _require_non_empty_str(data.get("version"), "version")
    _require_non_empty_str(data.get("title"), "title")
    _require_non_empty_str(data.get("baseline_audit_ref"), "baseline_audit_ref")

    # 2. Travas epistêmicas obrigatórias e bloqueio de promoções prematuras
    locks = data.get("epistemic_locks")
    if not isinstance(locks, dict):
        raise BiomedicalThreatContractError("bloco epistemic_locks ausente ou inválido")

    for lock_key, expected_value in REQUIRED_EPISTEMIC_LOCKS.items():
        actual_value = locks.get(lock_key)
        if actual_value != expected_value:
            raise BiomedicalThreatContractError(
                f"trava epistêmica violada em epistemic_locks.{lock_key}: "
                f"obtido={actual_value!r}, esperado={expected_value!r}"
            )

    forbidden_claims = locks.get("forbidden_claims")
    if not isinstance(forbidden_claims, list) or not forbidden_claims:
        raise BiomedicalThreatContractError("epistemic_locks.forbidden_claims deve ser não vazio")

    _check_forbidden_promotions(data)

    # 3. Referências imutáveis a contratos existentes em disco
    contract_refs = data.get("immutable_contract_refs")
    if not isinstance(contract_refs, dict) or not contract_refs:
        raise BiomedicalThreatContractError("immutable_contract_refs ausente ou vazio")

    for ref_name, rel_path_str in contract_refs.items():
        rel_path = _require_non_empty_str(rel_path_str, f"immutable_contract_refs.{ref_name}")
        if not (repo_root / rel_path).is_file():
            raise BiomedicalThreatContractError(
                f"contrato imutável referenciado ausente em disco: {rel_path}"
            )

    # 4. Domínios biomédicos (DD, CT, DB)
    domains = data.get("domains")
    if not isinstance(domains, list):
        raise BiomedicalThreatContractError("lista domains ausente ou inválida")
    domain_codes = tuple(
        d.get("code") for d in domains if isinstance(d, dict) and isinstance(d.get("code"), str)
    )
    if domain_codes != EXPECTED_DOMAINS:
        raise BiomedicalThreatContractError(
            f"domínios biomédicos divergentes: obtido={domain_codes!r}, "
            f"esperado={EXPECTED_DOMAINS!r}"
        )

    # 5. 5 Fronteiras de Confiança (BIO-TB-01..BIO-TB-05)
    trust_boundaries = data.get("trust_boundaries")
    if not isinstance(trust_boundaries, list):
        raise BiomedicalThreatContractError("lista trust_boundaries ausente ou inválida")
    tb_ids = tuple(
        tb.get("id")
        for tb in trust_boundaries
        if isinstance(tb, dict) and isinstance(tb.get("id"), str)
    )
    if tb_ids != MATRIX_EXPECTED_TRUST_BOUNDARIES:
        raise BiomedicalThreatContractError(
            f"5 fronteiras de confiança divergentes: obtido={tb_ids!r}, "
            f"esperado={MATRIX_EXPECTED_TRUST_BOUNDARIES!r}"
        )
    for tb in trust_boundaries:
        _require_non_empty_str(tb.get("name"), f"{tb['id']}.name")
        _require_non_empty_str(tb.get("description"), f"{tb['id']}.description")

    # 6. 5 Estados de Resposta (com ALLOW_WITH_CONSTRAINTS proibido para ameaça ativa)
    response_states = data.get("response_states")
    if not isinstance(response_states, list):
        raise BiomedicalThreatContractError("lista response_states ausente ou inválida")
    rs_names = tuple(
        rs.get("state")
        for rs in response_states
        if isinstance(rs, dict) and isinstance(rs.get("state"), str)
    )
    if rs_names != MATRIX_EXPECTED_RESPONSE_STATES:
        raise BiomedicalThreatContractError(
            f"5 estados de resposta divergentes: obtido={rs_names!r}, "
            f"esperado={MATRIX_EXPECTED_RESPONSE_STATES!r}"
        )

    rs_by_name = {rs["state"]: rs for rs in response_states}
    allow_state = rs_by_name["ALLOW_WITH_CONSTRAINTS"]
    if allow_state.get("allowed_on_active_threat") is not False:
        raise BiomedicalThreatContractError(
            "ALLOW_WITH_CONSTRAINTS deve declarar allowed_on_active_threat=false"
        )
    for fc_state in FAIL_CLOSED_THREAT_STATES:
        if rs_by_name[fc_state].get("permits_execution") is not False:
            raise BiomedicalThreatContractError(
                f"estado fail-closed {fc_state} deve declarar permits_execution=false"
            )

    # 7. 15 Ameaças (BIO-T01..BIO-T15) -> BIO-TST-001..BIO-TST-015
    threats = data.get("threats")
    if not isinstance(threats, list):
        raise BiomedicalThreatContractError("lista threats ausente ou inválida")
    threat_ids = tuple(
        t.get("id") for t in threats if isinstance(t, dict) and isinstance(t.get("id"), str)
    )
    if threat_ids != EXPECTED_THREAT_IDS:
        raise BiomedicalThreatContractError(
            f"catálogo BIO-T01..T15 divergente: obtido={threat_ids!r}, "
            f"esperado={EXPECTED_THREAT_IDS!r}"
        )

    covered_domains: set[str] = set()
    covered_boundaries: set[str] = set()
    covered_fail_closed_states: set[str] = set()
    threat_by_id: dict[str, dict[str, Any]] = {}

    for idx, threat in enumerate(threats, start=1):
        tid = threat["id"]
        expected_test_id = f"BIO-TST-{idx:03d}"
        if threat.get("test_id") != expected_test_id:
            raise BiomedicalThreatContractError(
                f"bijeção quebrada em {tid}: test_id={threat.get('test_id')!r}, "
                f"esperado={expected_test_id!r}"
            )

        domain = threat.get("domain")
        if domain not in EXPECTED_DOMAINS:
            raise BiomedicalThreatContractError(f"domínio inválido em {tid}: {domain!r}")
        covered_domains.add(domain)

        tb_id = threat.get("trust_boundary_id")
        if tb_id not in MATRIX_EXPECTED_TRUST_BOUNDARIES:
            raise BiomedicalThreatContractError(
                f"fronteira de confiança inválida em {tid}: {tb_id!r}"
            )
        covered_boundaries.add(tb_id)

        stride = threat.get("stride_category")
        if stride not in VALID_STRIDE_CATEGORIES:
            raise BiomedicalThreatContractError(f"categoria STRIDE inválida em {tid}: {stride!r}")

        resp_state = threat.get("expected_response_state")
        if resp_state not in FAIL_CLOSED_THREAT_STATES:
            raise BiomedicalThreatContractError(
                f"estado de resposta inválido ou não fail-closed em {tid}: {resp_state!r}"
            )
        covered_fail_closed_states.add(resp_state)

        _require_non_empty_str(threat.get("title"), f"{tid}.title")
        _require_non_empty_str(threat.get("description"), f"{tid}.description")
        threat_by_id[tid] = threat

    if covered_domains != set(EXPECTED_DOMAINS):
        raise BiomedicalThreatContractError(
            f"domínios sem cobertura em BIO-T01..T15: "
            f"{sorted(set(EXPECTED_DOMAINS) - covered_domains)}"
        )
    if covered_boundaries != set(MATRIX_EXPECTED_TRUST_BOUNDARIES):
        raise BiomedicalThreatContractError(
            f"fronteiras de confiança sem cobertura em BIO-T01..T15: "
            f"{sorted(set(MATRIX_EXPECTED_TRUST_BOUNDARIES) - covered_boundaries)}"
        )
    if covered_fail_closed_states != FAIL_CLOSED_THREAT_STATES:
        raise BiomedicalThreatContractError(
            f"estados de resposta fail-closed sem cobertura em BIO-T01..T15: "
            f"{sorted(FAIL_CLOSED_THREAT_STATES - covered_fail_closed_states)}"
        )

    # 8. 15 Casos de Teste de Rastreabilidade (BIO-TST-001..BIO-TST-015)
    test_cases = data.get("test_cases")
    if not isinstance(test_cases, list):
        raise BiomedicalThreatContractError("lista test_cases ausente ou inválida")
    test_ids = tuple(
        tc.get("id") for tc in test_cases if isinstance(tc, dict) and isinstance(tc.get("id"), str)
    )
    if test_ids != EXPECTED_TEST_IDS:
        raise BiomedicalThreatContractError(
            f"catálogo BIO-TST-001..015 divergente: obtido={test_ids!r}, "
            f"esperado={EXPECTED_TEST_IDS!r}"
        )

    for idx, tc in enumerate(test_cases, start=1):
        tc_id = tc["id"]
        expected_threat_id = f"BIO-T{idx:02d}"
        if tc.get("threat_id") != expected_threat_id:
            raise BiomedicalThreatContractError(
                f"bijeção inversa quebrada em {tc_id}: threat_id={tc.get('threat_id')!r}, "
                f"esperado={expected_threat_id!r}"
            )
        linked_threat = threat_by_id[expected_threat_id]
        for shared_field in ("domain", "trust_boundary_id", "expected_response_state"):
            if tc.get(shared_field) != linked_threat.get(shared_field):
                raise BiomedicalThreatContractError(
                    f"divergência de {shared_field} entre {expected_threat_id} e {tc_id}: "
                    f"threat={linked_threat.get(shared_field)!r}, test={tc.get(shared_field)!r}"
                )
        if tc.get("fail_closed_verdict_on_violation") != "INDETERMINATE":
            raise BiomedicalThreatContractError(
                f"{tc_id} deve declarar fail_closed_verdict_on_violation='INDETERMINATE'"
            )
        _require_non_empty_str(tc.get("adversarial_trigger"), f"{tc_id}.adversarial_trigger")
        _require_non_empty_str(tc.get("verification_oracle"), f"{tc_id}.verification_oracle")

    return data


def _copy_matrix_env_to_tmp(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    """Copia a matriz e stubs dos contratos imutáveis referenciados para um diretório temporário."""
    raw = (REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8")
    data = json.loads(raw)
    dest = tmp_path / MATRIX_REL_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(raw, encoding="utf-8")

    for rel_path in data["immutable_contract_refs"].values():
        ref_dest = tmp_path / rel_path
        ref_dest.parent.mkdir(parents=True, exist_ok=True)
        ref_dest.write_text("{}", encoding="utf-8")

    return dest, data


def test_arkhe_biomedical_threat_matrix_valid_on_disk() -> None:
    """Matriz real em docs/contracts/ deve satisfazer integralmente a guarda fail-closed."""
    matrix = validate_biomedical_threat_matrix(REPO_ROOT)
    assert len(matrix["trust_boundaries"]) == 5
    assert len(matrix["response_states"]) == 5
    assert len(matrix["threats"]) == 15
    assert len(matrix["test_cases"]) == 15


def test_missing_matrix_file_fails_closed(tmp_path: Path) -> None:
    """Ausência da matriz de ameaças biomédicas falha imediatamente com INDETERMINATE."""
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE") as exc_info:
        validate_biomedical_threat_matrix(tmp_path)
    assert exc_info.value.verdict == "INDETERMINATE"


def test_epistemic_locks_and_forbidden_promotions_fail_closed(tmp_path: Path) -> None:
    """Relaxamento de qualquer trava epistêmica ou promoção prematura falha com INDETERMINATE."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    for lock_key in REQUIRED_EPISTEMIC_LOCKS:
        mutated = copy.deepcopy(original)
        mutated["epistemic_locks"][lock_key] = "AUTHORIZED"
        dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
        with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE") as exc_info:
            validate_biomedical_threat_matrix(tmp_path)
        assert exc_info.value.verdict == "INDETERMINATE"

    # Injeção de reivindicação proibida em campo narrativo
    mutated = copy.deepcopy(original)
    mutated["title"] = "Matriz Biomédica FDA_CLEARED"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


def test_trust_boundaries_and_response_states_cardinality_fail_closed(tmp_path: Path) -> None:
    """Quebra das 5 fronteiras, dos 5 estados ou uso de ALLOW_WITH_CONSTRAINTS em ameaça falha."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    # 1. Remoção de uma fronteira de confiança
    mutated = copy.deepcopy(original)
    mutated["trust_boundaries"].pop()
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 2. Remoção de um estado de resposta
    mutated = copy.deepcopy(original)
    mutated["response_states"].pop()
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 3. Mapeamento indevido de ameaça ativa para ALLOW_WITH_CONSTRAINTS
    mutated = copy.deepcopy(original)
    mutated["threats"][0]["expected_response_state"] = "ALLOW_WITH_CONSTRAINTS"
    mutated["test_cases"][0]["expected_response_state"] = "ALLOW_WITH_CONSTRAINTS"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


def test_threat_to_test_bijection_breaks_fail_closed(tmp_path: Path) -> None:
    """Remoção, permutação ou divergência entre BIO-T01..T15 e BIO-TST-001..015 falha fechado."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    # 1. Quebra da bijeção BIO-T03 -> BIO-TST-004
    mutated = copy.deepcopy(original)
    mutated["threats"][2]["test_id"] = "BIO-TST-004"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 2. Remoção da última ameaça (BIO-T15)
    mutated = copy.deepcopy(original)
    mutated["threats"].pop()
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 3. Divergência de estado de resposta entre BIO-T07 e BIO-TST-007
    mutated = copy.deepcopy(original)
    mutated["test_cases"][6]["expected_response_state"] = "DENY_FAIL_CLOSED"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


def test_domain_coverage_and_immutable_contract_refs_fail_closed(tmp_path: Path) -> None:
    """Domínio inválido ou contrato imutável referenciado ausente em disco falha com INDETERMINATE."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    # 1. Domínio inválido em ameaça
    mutated = copy.deepcopy(original)
    mutated["threats"][0]["domain"] = "UNKNOWN"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    # 2. Restauração da matriz válida + remoção de contrato imutável referenciado
    dest.write_text(json.dumps(original, ensure_ascii=False, indent=2), encoding="utf-8")
    first_ref = next(iter(original["immutable_contract_refs"].values()))
    (tmp_path / first_ref).unlink()
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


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


def _has_v3_outside_digital_biomarkers(payload: Any) -> bool:
    """Retorna True se o payload aplicar V3 ou DiMe_V3 fora de DIGITAL_BIOMARKERS (DB)."""
    if not isinstance(payload, dict):
        return False
    if payload.get("domain") in V3_ALLOWED_DOMAINS:
        return False
    stage = payload.get("validation_stage")
    if isinstance(stage, str) and (
        stage.strip().upper() in FORBIDDEN_V3_STAGE_TOKENS or "dime_v3" in stage.lower()
    ):
        return True
    completed = payload.get("completed_validation_stages")
    if isinstance(completed, list) and any(
        isinstance(item, str)
        and (item.strip().upper() in FORBIDDEN_V3_STAGE_TOKENS or "dime_v3" in item.lower())
        for item in completed
    ):
        return True
    serialized = json.dumps(payload, ensure_ascii=False).lower()
    return "dime_v3" in serialized


def evaluate_cou_fixture_s1_s2(payload: dict[str, Any]) -> tuple[str, str | None]:
    """Avalia um payload COU no validador S1/S2 fail-closed.

    Retorna `(decision, error_code)` onde `decision` é `"ALLOW"` ou `"REJECT"`.
    """
    # Regra S2.0 (V3_SCOPE) — Bloqueio fail-closed de V3/DiMe_V3 fora de DIGITAL_BIOMARKERS (DB)
    if _has_v3_outside_digital_biomarkers(payload):
        return ("REJECT", "ERR_BIO_V3_OUT_OF_SCOPE")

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

    # Regra S2.5 — Bloqueio de atalho de validação (V3 apenas em DB; V1->V2 em DD/CT) e verificador independente
    completed_stages = payload["completed_validation_stages"]
    if payload["validation_stage"] == "V3" or (
        is_b3_plus and payload["domain"] in V3_ALLOWED_DOMAINS
    ):
        if completed_stages != ["V1", "V2", "V3"]:
            return ("REJECT", "ERR_BIO_V3_SHORTCUT")
        if (
            not payload["independent_verifier_verified"]
            or payload["executor_identity"] == payload["verifier_identity"]
        ):
            return ("REJECT", "ERR_BIO_V3_SHORTCUT")
    elif payload["validation_stage"] == "V2" or is_b3_plus:
        if completed_stages != ["V1", "V2"]:
            return ("REJECT", "ERR_BIO_V3_SHORTCUT")
        if is_b3_plus and (
            not payload["independent_verifier_verified"]
            or payload["executor_identity"] == payload["verifier_identity"]
        ):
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
        if _has_v3_outside_digital_biomarkers(payload):
            raise BiomedicalContractGuardError(
                f"violação de V3_SCOPE em {fid}: V3/DiMe_V3 é proibido fora de DIGITAL_BIOMARKERS "
                f"(domínio={payload.get('domain')!r})"
            )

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
    """Os 3 fixtures positivos devem ser ALLOW, os 6 negativos REJECT e nenhum DD/CT pode usar V3."""
    data = _load_artifact()
    fixtures_by_id = {item["fixture_id"]: item for item in data["fixtures"]}
    assert tuple(fixtures_by_id.keys()) == EXPECTED_FIXTURE_IDS

    for fid, fixture in fixtures_by_id.items():
        payload = fixture["cou_payload"]
        if fid.startswith(("DD-", "CT-")) or payload.get("domain") not in V3_ALLOWED_DOMAINS:
            assert not _has_v3_outside_digital_biomarkers(payload), (
                f"V3/DiMe_V3 proibido em fixture {fid} fora de DIGITAL_BIOMARKERS"
            )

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


def test_v3_and_dime_v3_outside_digital_biomarkers_fail_closed(tmp_path: Path) -> None:
    """V3 e DiMe_V3 fora de DIGITAL_BIOMARKERS (DD/CT) devem falhar fechado; DB mantém V3 permitido."""
    original = _load_artifact()
    fixtures_by_id = {item["fixture_id"]: idx for idx, item in enumerate(original["fixtures"])}

    # 1. V3 em CT-POS-001 (validation_stage e completed_validation_stages) falha fechado
    mutated = copy.deepcopy(original)
    ct_pos_payload = mutated["fixtures"][fixtures_by_id["CT-POS-001"]]["cou_payload"]
    ct_pos_payload["validation_stage"] = "V3"
    ct_pos_payload["completed_validation_stages"] = ["V1", "V2", "V3"]
    assert evaluate_cou_fixture_s1_s2(ct_pos_payload) == ("REJECT", "ERR_BIO_V3_OUT_OF_SCOPE")
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="V3_SCOPE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 2. V3 em CT-NEG-001 (completed_validation_stages) falha fechado na guarda V3_SCOPE
    mutated = copy.deepcopy(original)
    ct_neg_payload = mutated["fixtures"][fixtures_by_id["CT-NEG-001"]]["cou_payload"]
    ct_neg_payload["completed_validation_stages"] = ["V1", "V3"]
    assert evaluate_cou_fixture_s1_s2(ct_neg_payload) == ("REJECT", "ERR_BIO_V3_OUT_OF_SCOPE")
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="V3_SCOPE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 3. V3 e DiMe_V3/DiMe_V3_PLUS em DD-POS-001 falham fechado
    for token in ("V3", "DiMe_V3", "DiMe_V3_PLUS"):
        mutated = copy.deepcopy(original)
        dd_pos_payload = mutated["fixtures"][fixtures_by_id["DD-POS-001"]]["cou_payload"]
        if token == "V3":
            dd_pos_payload["validation_stage"] = "V3"
            dd_pos_payload["completed_validation_stages"] = ["V1", "V2", "V3"]
        else:
            dd_pos_payload["epistemic_verdict"] = token
        assert evaluate_cou_fixture_s1_s2(dd_pos_payload) == ("REJECT", "ERR_BIO_V3_OUT_OF_SCOPE")
        _write_artifact(tmp_path, mutated)
        with pytest.raises(BiomedicalContractGuardError, match="V3_SCOPE"):
            validate_biomedical_threat_fixtures_contract(tmp_path)

    # 4. Domínio DB (DIGITAL_BIOMARKERS) continua permitindo V3 quando a cadeia V1->V2->V3 é válida
    db_pos_payload = copy.deepcopy(
        original["fixtures"][fixtures_by_id["DB-POS-001"]]["cou_payload"]
    )
    db_pos_payload["validation_stage"] = "V3"
    db_pos_payload["completed_validation_stages"] = ["V1", "V2", "V3"]
    assert evaluate_cou_fixture_s1_s2(db_pos_payload) == ("ALLOW", None)
