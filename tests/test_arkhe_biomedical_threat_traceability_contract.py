"""Suíte consumidora fail-closed para ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1 e
ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.

Valida diretamente do disco os artefatos normativos executáveis contra o schema
canônico `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` (sem schema sombra):
- `docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json` (taxonomia unificada
  `TB-01..TB-05`, 5 estados `NORMAL | DEGRADED | SUSPENDED | REASSESSMENT_REQUIRED | RETIRED`,
  bijeção 1:1 `BIO-T01..T15` <-> `BIO-TST-001..015`, travas epistêmicas e
  `cou_schema_status=PRESENT_AND_VALIDATED_ON_DISK`);
- `docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json` (validação S1/S2 dos
  9 fixtures DD/CT/DB diretamente contra `ARKHE-BIOMEDICAL-COU-001.schema.json` em disco,
  isolamento F01/F02, guarda de escopo V3/DiMe_V3 proibindo V3 em CT/DD, 15/15 vetores
  `BIO-T01..T15` -> `BIO-TST-001..015` e `TEST_EVIDENCE_RECORD`).

Falha imediatamente em modo fail-closed (`INDETERMINATE`) diante de deleção,
omissão, adulteração, drift de `$id` ou relaxamento de travas epistêmicas.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parents[1]
MATRIX_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json")
FIXTURES_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json")
THREAT_MODEL_DOC_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md")
COU_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json")
POLICY_REL_PATH = Path("docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
AUTH_SCHEMA_REL_PATH = Path("docs/contracts/AOS-AUTH-001.schema.json")

EXPECTED_SCHEMA_VERSION = "arkhe.biomedical.threat_matrix.v0.1"
EXPECTED_CONTRACT_ID = "ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1"
EXPECTED_COU_SCHEMA_ID = "https://arkhe.computer/schemas/context-of-use-record-v0.2.schema.json"
EXPECTED_COU_SCHEMA_STATUS = "PRESENT_AND_VALIDATED_ON_DISK"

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
EXPECTED_TRUST_BOUNDARIES: tuple[str, ...] = tuple(f"TB-{i:02d}" for i in range(1, 6))
EXPECTED_RESPONSE_STATES: tuple[str, ...] = (
    "NORMAL",
    "DEGRADED",
    "SUSPENDED",
    "REASSESSMENT_REQUIRED",
    "RETIRED",
)
FAIL_CLOSED_THREAT_STATES: frozenset[str] = frozenset(
    {
        "DEGRADED",
        "SUSPENDED",
        "REASSESSMENT_REQUIRED",
        "RETIRED",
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
    "DD-NEG-001": "ERR_BIO_MISSING_DNP_06",
    "DD-NEG-002": "ERR_BIO_MISSING_DOES_NOT_PROVE",
    "CT-NEG-001": "ERR_BIO_SELF_VALIDATION_FORBIDDEN",
    "CT-NEG-002": "ERR_BIO_SYNTHETIC_IN_B3_PLUS",
    "DB-NEG-001": "ERR_BIO_FHIR_OMOP_UNDECLARED_SEMANTIC_LOSS",
    "DB-NEG-002": "ERR_BIO_FORBIDDEN_AUTOMATIC_CLINICAL_STATE",
}

EXPECTED_THREAT_IDS: tuple[str, ...] = tuple(f"BIO-T{i:02d}" for i in range(1, 16))
EXPECTED_TEST_IDS: tuple[str, ...] = tuple(f"BIO-TST-{i:03d}" for i in range(1, 16))
EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"BIO-TM-I{i:02d}" for i in range(1, 11))
ALLOWED_EVIDENCE_STATUSES: tuple[str, ...] = (
    "PASS",
    "FAIL",
    "INCONCLUSIVE",
    "NOT_RUN",
    "NOT_APPLICABLE",
)
FORBIDDEN_AUTOMATIC_STATES: tuple[str, ...] = ("SAFE", "CLINICALLY_VALID")
V3_ALLOWED_DOMAINS: frozenset[str] = frozenset({"DB", "DIGITAL_BIOMARKERS"})
FORBIDDEN_NON_DB_V3_TOKENS: frozenset[str] = frozenset({"V3", "V3+", "DiMe_V3", "DiMe_V3_PLUS"})
FORBIDDEN_NON_DB_V3_TOKENS_UPPER: frozenset[str] = frozenset(
    token.upper() for token in FORBIDDEN_NON_DB_V3_TOKENS
)
SYNTHETIC_PROHIBITED_STAGES: frozenset[str] = frozenset({"B3", "B4", "B5", "B6"})
SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)
SAFE_UINT_MAX = 9_007_199_254_740_991
COU_DIGEST_DOMAIN_SEPARATOR = "ARKHE:BIOMEDICAL:COU:V1"
COU_DIGEST_EXCLUDED_FIELDS: frozenset[str] = frozenset(
    {"cou_digest", "signature_refs", "signature_envelope"}
)
UTC_9_DIGITS_RE = re.compile(
    r"\A(?P<year>[0-9]{4})-(?P<month>0[1-9]|1[0-2])-(?P<day>0[1-9]|[12][0-9]|3[01])"
    r"T(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9])"
    r"\.(?P<nanos>[0-9]{9})Z\Z",
    re.ASCII,
)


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


def _validate_real_utc_nanoseconds(value: object) -> None:
    """Valida timestamp UTC com 9 dígitos fracionários e data calendárica gregoriana real."""
    if not isinstance(value, str):
        raise ValueError("created_at deve ser string UTC com 9 dígitos fracionários")
    match = UTC_9_DIGITS_RE.fullmatch(value)
    if match is None:
        raise ValueError(f"created_at fora do formato UTC com 9 dígitos fracionários: {value!r}")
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
        raise ValueError(f"created_at contém data calendárica inexistente: {value!r}") from exc


def _load_cou_s1_validator(
    repo_root: Path = REPO_ROOT,
) -> tuple[dict[str, Any], Draft202012Validator]:
    """Carrega docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json real do disco com $ref offline."""
    cou_path = repo_root / COU_SCHEMA_REL_PATH
    prov_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    auth_path = repo_root / AUTH_SCHEMA_REL_PATH

    for label, path in (
        ("schema COU", cou_path),
        ("schema AOS-PROVENANCE-001", prov_path),
        ("schema AOS-AUTH-001", auth_path),
    ):
        if not path.is_file():
            raise BiomedicalContractGuardError(
                f"{label} ausente em disco: {path.relative_to(repo_root).as_posix()}"
            )

    try:
        cou_schema = json.loads(cou_path.read_text(encoding="utf-8"))
        prov_schema = json.loads(prov_path.read_text(encoding="utf-8"))
        auth_schema = json.loads(auth_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BiomedicalContractGuardError(f"schema em disco com JSON inválido: {exc}") from exc

    Draft202012Validator.check_schema(cou_schema)
    Draft202012Validator.check_schema(prov_schema)
    Draft202012Validator.check_schema(auth_schema)

    registry = (
        Registry()
        .with_resource(uri=prov_schema["$id"], resource=Resource.from_contents(prov_schema))
        .with_resource(uri=auth_schema["$id"], resource=Resource.from_contents(auth_schema))
    )
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_date_time(val: object) -> bool:
        if isinstance(val, str):
            _validate_real_utc_nanoseconds(val)
        return True

    return cou_schema, Draft202012Validator(cou_schema, registry=registry, format_checker=checker)


def _load_evidence_policy(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Carrega docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json do disco (SSOT)."""
    policy_path = repo_root / POLICY_REL_PATH
    if not policy_path.is_file():
        raise BiomedicalContractGuardError(
            f"política de evidência biomédica ausente em disco: {POLICY_REL_PATH.as_posix()}"
        )
    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise BiomedicalContractGuardError(
            f"política de evidência com JSON inválido: {exc}"
        ) from exc
    if not isinstance(policy, dict) or not isinstance(policy.get("dnp_derivation_policy"), dict):
        raise BiomedicalContractGuardError("política de evidência sem bloco dnp_derivation_policy")
    return policy


def derive_required_dnp_codes(
    policy: dict[str, Any],
    payload: dict[str, Any],
) -> tuple[set[str], list[str]]:
    """Deriva does_not_prove[] dinamicamente de ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json."""
    dnp_policy = policy["dnp_derivation_policy"]
    domain = payload.get("domain")
    inputs = payload.get("dnp_derivation_inputs")
    if not isinstance(inputs, dict):
        inputs = {}
    decision_ctx = payload.get("decision_context")
    decision_consequence = (
        decision_ctx.get("decision_consequence") if isinstance(decision_ctx, dict) else None
    )

    predicates = {
        "domain": domain,
        "claim_type": inputs.get("claim_type"),
        "output_type": inputs.get("output_type"),
        "evidence_origin": inputs.get("evidence_origin"),
        "decision_consequence": decision_consequence,
    }
    missing_predicates = [
        name for name in dnp_policy.get("minimum_predicate_inputs", ()) if not predicates.get(name)
    ]
    if missing_predicates:
        return set(), missing_predicates

    required_dnp: set[str] = set(dnp_policy["universal_dnp_codes"])
    conditional_rules = dnp_policy.get("conditional_rules", {})
    data_sources = payload.get("data_sources", [])
    if not isinstance(data_sources, list):
        data_sources = []

    dnp_03_rule = conditional_rules.get("DNP-03", {})
    if domain == dnp_03_rule.get("when_domain") and predicates["claim_type"] == dnp_03_rule.get(
        "when_claim_type"
    ):
        required_dnp.add("DNP-03")

    dnp_05_rule = conditional_rules.get("DNP-05", {})
    if predicates["evidence_origin"] in set(dnp_05_rule.get("when_evidence_origin_in", ())) or (
        dnp_05_rule.get("or_any_data_source_is_synthetic")
        and any(isinstance(src, dict) and src.get("is_synthetic") is True for src in data_sources)
    ):
        required_dnp.add("DNP-05")

    dnp_08_rule = conditional_rules.get("DNP-08", {})
    evidence_assessment = payload.get("evidence_assessment")
    achieved_level = (
        evidence_assessment.get("achieved_evidence_level")
        if isinstance(evidence_assessment, dict)
        else None
    )
    if predicates["evidence_origin"] in set(dnp_08_rule.get("when_evidence_origin_in", ())) or (
        achieved_level in set(dnp_08_rule.get("or_achieved_level_in", ()))
    ):
        required_dnp.add("DNP-08")

    dnp_11_rule = conditional_rules.get("DNP-11", {})
    migration = payload.get("cou_migration_record")
    if predicates["output_type"] in set(dnp_11_rule.get("when_output_type_in", ())) or (
        dnp_11_rule.get("or_cou_migration_without_accepted_transfer")
        and isinstance(migration, dict)
        and migration.get("evidence_transfer_disposition") != "TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE"
    ):
        required_dnp.add("DNP-11")

    dnp_12_rule = conditional_rules.get("DNP-12", {})
    loss_triggers = set(dnp_12_rule.get("when_any_transformation_semantic_loss_status_in", ()))
    if any(
        isinstance(src, dict)
        and isinstance(src.get("transformation"), dict)
        and src["transformation"].get("semantic_loss_status") in loss_triggers
        for src in data_sources
    ):
        required_dnp.add("DNP-12")

    return required_dnp, []


def _check_forbidden_promotions(data: dict[str, Any]) -> None:
    """Detecta reivindicações ou promoções prematuras fora da lista declarativa forbidden_claims."""
    sanitized = copy.deepcopy(data)
    locks = sanitized.get("epistemic_locks")
    if isinstance(locks, dict):
        locks.pop("forbidden_claims", None)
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

    Exige taxonomia unificada (`TB-01..TB-05`, 5 estados canônicos), vínculo real com
    `ARKHE-BIOMEDICAL-COU-001.schema.json` em disco e bijeção 1:1 `BIO-T01..T15` <-> `BIO-TST-001..015`.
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

    # 1. Metadados canônicos e alinhamento com COU Schema em disco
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

    deps = data.get("deferred_pr_b_dependencies")
    if not isinstance(deps, dict):
        raise BiomedicalThreatContractError("bloco deferred_pr_b_dependencies ausente ou inválido")
    if deps.get("cou_schema_ref") != COU_SCHEMA_REL_PATH.as_posix():
        raise BiomedicalThreatContractError("cou_schema_ref divergente na matriz")
    if deps.get("cou_schema_status") != EXPECTED_COU_SCHEMA_STATUS:
        raise BiomedicalThreatContractError(
            f"cou_schema_status divergente: obtido={deps.get('cou_schema_status')!r}, "
            f"esperado={EXPECTED_COU_SCHEMA_STATUS!r}"
        )
    if deps.get("cou_schema_id") != EXPECTED_COU_SCHEMA_ID:
        raise BiomedicalThreatContractError(
            f"cou_schema_id divergente: obtido={deps.get('cou_schema_id')!r}, "
            f"esperado={EXPECTED_COU_SCHEMA_ID!r}"
        )
    if deps.get("domain_fixtures_ref") != FIXTURES_REL_PATH.as_posix():
        raise BiomedicalThreatContractError("domain_fixtures_ref divergente na matriz")

    cou_path = repo_root / COU_SCHEMA_REL_PATH
    if not cou_path.is_file():
        raise BiomedicalThreatContractError(
            f"schema COU referenciado ausente em disco: {COU_SCHEMA_REL_PATH.as_posix()}"
        )
    cou_schema = json.loads(cou_path.read_text(encoding="utf-8"))
    if cou_schema.get("$id") != deps.get("cou_schema_id"):
        raise BiomedicalThreatContractError(
            f"drift de $id entre matriz ({deps.get('cou_schema_id')!r}) e COU Schema ({cou_schema.get('$id')!r})"
        )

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

    # 5. 5 Fronteiras de Confiança canônicas (TB-01..TB-05)
    trust_boundaries = data.get("trust_boundaries")
    if not isinstance(trust_boundaries, list):
        raise BiomedicalThreatContractError("lista trust_boundaries ausente ou inválida")
    tb_ids = tuple(
        tb.get("id")
        for tb in trust_boundaries
        if isinstance(tb, dict) and isinstance(tb.get("id"), str)
    )
    if tb_ids != EXPECTED_TRUST_BOUNDARIES:
        raise BiomedicalThreatContractError(
            f"5 fronteiras de confiança divergentes: obtido={tb_ids!r}, "
            f"esperado={EXPECTED_TRUST_BOUNDARIES!r}"
        )
    for tb in trust_boundaries:
        _require_non_empty_str(tb.get("name"), f"{tb['id']}.name")
        _require_non_empty_str(tb.get("description"), f"{tb['id']}.description")

    # 6. 5 Estados de Resposta canônicos (NORMAL proibido para ameaça ativa)
    response_states = data.get("response_states")
    if not isinstance(response_states, list):
        raise BiomedicalThreatContractError("lista response_states ausente ou inválida")
    rs_names = tuple(
        rs.get("state")
        for rs in response_states
        if isinstance(rs, dict) and isinstance(rs.get("state"), str)
    )
    if rs_names != EXPECTED_RESPONSE_STATES:
        raise BiomedicalThreatContractError(
            f"5 estados de resposta divergentes: obtido={rs_names!r}, "
            f"esperado={EXPECTED_RESPONSE_STATES!r}"
        )

    rs_by_name = {rs["state"]: rs for rs in response_states}
    normal_state = rs_by_name["NORMAL"]
    if normal_state.get("allowed_on_active_threat") is not False:
        raise BiomedicalThreatContractError("NORMAL deve declarar allowed_on_active_threat=false")
    for rs in response_states:
        if rs.get("automatic_clinical_claim_allowed") is not False:
            raise BiomedicalThreatContractError(
                f"estado {rs['state']} deve declarar automatic_clinical_claim_allowed=false"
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
        if tb_id not in EXPECTED_TRUST_BOUNDARIES:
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
    if covered_boundaries != set(EXPECTED_TRUST_BOUNDARIES):
        raise BiomedicalThreatContractError(
            f"fronteiras de confiança sem cobertura em BIO-T01..T15: "
            f"{sorted(set(EXPECTED_TRUST_BOUNDARIES) - covered_boundaries)}"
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
    """Copia a matriz e os contratos imutáveis referenciados reais para um diretório temporário."""
    raw = (REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8")
    data = json.loads(raw)
    dest = tmp_path / MATRIX_REL_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(raw, encoding="utf-8")

    for rel_path in data["immutable_contract_refs"].values():
        ref_dest = tmp_path / rel_path
        ref_dest.parent.mkdir(parents=True, exist_ok=True)
        ref_dest.write_text((REPO_ROOT / rel_path).read_text(encoding="utf-8"), encoding="utf-8")

    return dest, data


def test_arkhe_biomedical_threat_matrix_valid_on_disk() -> None:
    """Matriz real em docs/contracts/ deve satisfazer integralmente a guarda fail-closed."""
    matrix = validate_biomedical_threat_matrix(REPO_ROOT)
    assert len(matrix["trust_boundaries"]) == 5
    assert tuple(tb["id"] for tb in matrix["trust_boundaries"]) == EXPECTED_TRUST_BOUNDARIES
    assert tuple(rs["state"] for rs in matrix["response_states"]) == EXPECTED_RESPONSE_STATES
    assert len(matrix["threats"]) == 15
    assert len(matrix["test_cases"]) == 15
    assert matrix["deferred_pr_b_dependencies"]["cou_schema_status"] == EXPECTED_COU_SCHEMA_STATUS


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

    mutated = copy.deepcopy(original)
    mutated["title"] = "Matriz Biomédica FDA_CLEARED"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


def test_trust_boundaries_and_response_states_cardinality_fail_closed(tmp_path: Path) -> None:
    """Quebra das 5 fronteiras TB-01..05, dos 5 estados ou uso de NORMAL em ameaça falha."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    mutated = copy.deepcopy(original)
    mutated["trust_boundaries"].pop()
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    mutated = copy.deepcopy(original)
    mutated["response_states"].pop()
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    mutated = copy.deepcopy(original)
    mutated["threats"][0]["expected_response_state"] = "NORMAL"
    mutated["test_cases"][0]["expected_response_state"] = "NORMAL"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


def test_threat_to_test_bijection_breaks_fail_closed(tmp_path: Path) -> None:
    """Remoção, permutação ou divergência entre BIO-T01..T15 e BIO-TST-001..015 falha fechado."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    mutated = copy.deepcopy(original)
    mutated["threats"][2]["test_id"] = "BIO-TST-004"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    mutated = copy.deepcopy(original)
    mutated["threats"].pop()
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

    mutated = copy.deepcopy(original)
    mutated["test_cases"][6]["expected_response_state"] = "SUSPENDED"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)


def test_domain_coverage_and_immutable_contract_refs_fail_closed(tmp_path: Path) -> None:
    """Domínio inválido ou contrato imutável referenciado ausente em disco falha com INDETERMINATE."""
    dest, original = _copy_matrix_env_to_tmp(tmp_path)

    mutated = copy.deepcopy(original)
    mutated["threats"][0]["domain"] = "UNKNOWN"
    dest.write_text(json.dumps(mutated, ensure_ascii=False, indent=2), encoding="utf-8")
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_matrix(tmp_path)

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


def _is_forbidden_v3_token(value: Any) -> bool:
    """Retorna True se o valor representar V3, V3+, DiMe_V3 ou DiMe_V3_PLUS (case-insensitive)."""
    if not isinstance(value, str):
        return False
    normalized = value.strip()
    return normalized.upper() in FORBIDDEN_NON_DB_V3_TOKENS_UPPER or "dime_v3" in normalized.lower()


def _has_v3_outside_digital_biomarkers(payload: Any) -> bool:
    """Retorna True se o payload aplicar V3/V3+/DiMe_V3 fora de DIGITAL_BIOMARKERS (DB)."""
    if not isinstance(payload, dict):
        return False
    if payload.get("domain") in V3_ALLOWED_DOMAINS:
        return False
    if _is_forbidden_v3_token(payload.get("validation_stage")):
        return True
    completed = payload.get("completed_validation_stages")
    if isinstance(completed, list) and any(_is_forbidden_v3_token(item) for item in completed):
        return True
    vp = payload.get("validation_profile")
    if isinstance(vp, dict):
        if _is_forbidden_v3_token(vp.get("primary_framework")):
            return True
        secondary = vp.get("secondary_frameworks", [])
        if isinstance(secondary, list) and any(_is_forbidden_v3_token(fw) for fw in secondary):
            return True

    def _contains_dime_v3_value(node: Any) -> bool:
        if isinstance(node, str):
            return "dime_v3" in node.lower()
        if isinstance(node, dict):
            return any(_contains_dime_v3_value(val) for val in node.values())
        if isinstance(node, list):
            return any(_contains_dime_v3_value(item) for item in node)
        return False

    return _contains_dime_v3_value(payload)


def _utf16_code_unit_key(text: str) -> tuple[int, ...]:
    """Chave de ordenação RFC 8785 §3.2.3 por unidades UTF-16 unsigned (big-endian)."""
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


def _serialize_jcs_string(value: str) -> str:
    """Serializa string JSON conforme RFC 8785 (JCS)."""
    out: list[str] = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _serialize_jcs(value: Any) -> str:
    """Serializa recursivamente para RFC 8785 JCS no domínio sem ponto flutuante."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if value < 0 or value > SAFE_UINT_MAX:
            raise BiomedicalContractGuardError(
                f"inteiro fora do domínio seguro [0..2^53-1] na canonicalização JCS: {value}"
            )
        return str(value)
    if isinstance(value, str):
        return _serialize_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_serialize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=_utf16_code_unit_key)
        parts = [f"{_serialize_jcs_string(k)}:{_serialize_jcs(value[k])}" for k in sorted_keys]
        return "{" + ",".join(parts) + "}"
    raise BiomedicalContractGuardError(
        f"tipo não permitido na canonicalização JCS biomédica (DEP-I05): {type(value).__name__}"
    )


def compute_cou_payload_jcs_sha256(payload: dict[str, Any]) -> str:
    """Recalcula `sha256:` + `SHA-256("ARKHE:BIOMEDICAL:COU:V1" || 0x00 || JCS(COU_DIGEST_INPUT))`."""
    digest_input = {k: v for k, v in payload.items() if k not in COU_DIGEST_EXCLUDED_FIELDS}
    canon_bytes = _serialize_jcs(digest_input).encode("utf-8")
    digest_hex = hashlib.sha256(
        COU_DIGEST_DOMAIN_SEPARATOR.encode("ascii") + b"\x00" + canon_bytes
    ).hexdigest()
    return f"sha256:{digest_hex}"


def _check_cou_digest_verification_state(payload: dict[str, Any], *, label: str) -> None:
    """Bloqueia fail-closed (DEP-I05/F05) `DIGEST_MATCH` sem correspondência JCS/SHA-256 real ou `DIGEST_MISMATCH`."""
    state = payload.get("digest_verification_state")
    declared_digest = payload.get("cou_digest")
    if state == "DIGEST_MISMATCH":
        raise BiomedicalContractGuardError(
            f"violação DEP-I05/F05 (ERR_BIO_DIGEST_MISMATCH) em {label}: "
            f"digest_verification_state='DIGEST_MISMATCH' rejeitado fail-closed"
        )
    if state == "DIGEST_FORMAT_VALID":
        if not isinstance(declared_digest, str) or not SHA256_RE.fullmatch(declared_digest):
            raise BiomedicalContractGuardError(
                f"violação DEP-I05/F05 em {label}: DIGEST_FORMAT_VALID exige cou_digest no formato "
                f"sha256:<64-hex> (obtido={declared_digest!r})"
            )
        return
    if state != "DIGEST_MATCH":
        return

    if not isinstance(declared_digest, str) or not SHA256_RE.fullmatch(declared_digest):
        raise BiomedicalContractGuardError(
            f"violação DEP-I05/F05 (ERR_BIO_DIGEST_LAUNDERING) em {label}: DIGEST_MATCH com cou_digest inválido "
            f"(obtido={declared_digest!r})"
        )

    recomputed = compute_cou_payload_jcs_sha256(payload)
    if not hmac.compare_digest(recomputed, declared_digest):
        raise BiomedicalContractGuardError(
            f"violação DEP-I05/F05 (ERR_BIO_DIGEST_LAUNDERING / digest laundering) em {label}: "
            f"digest_verification_state='DIGEST_MATCH' declarado com cou_digest divergente do recálculo "
            f"JCS/SHA-256 (declarado={declared_digest!r}, recalculado={recomputed!r})"
        )


def _check_fixture_v3_scope(fixture: dict[str, Any]) -> None:
    """Falha fechado se qualquer fixture CT-* ou DD-* declarar V3, V3+, DiMe_V3 ou DiMe_V3_PLUS."""
    fid = fixture.get("fixture_id", "")
    fixture_domain = fixture.get("domain")
    payload = fixture.get("cou_payload")
    if not isinstance(payload, dict):
        return
    payload_domain = payload.get("domain")
    is_ct_or_dd = (
        fid.startswith(("CT-", "DD-"))
        or fixture_domain in ("CT", "DD")
        or payload_domain in ("CLINICAL_TRIALS", "DRUG_DISCOVERY")
    )
    if not is_ct_or_dd:
        return

    if _is_forbidden_v3_token(payload.get("validation_stage")):
        raise BiomedicalContractGuardError(
            f"violação V3_SCOPE em {fid}: validation_stage={payload.get('validation_stage')!r} proibido em CT/DD"
        )
    vp = payload.get("validation_profile")
    if isinstance(vp, dict):
        primary_fw = vp.get("primary_framework")
        if _is_forbidden_v3_token(primary_fw):
            raise BiomedicalContractGuardError(
                f"violação V3_SCOPE em {fid}: primary_framework={primary_fw!r} proibido em CT/DD"
            )
        secondary = vp.get("secondary_frameworks", [])
        if isinstance(secondary, list):
            for fw in secondary:
                if _is_forbidden_v3_token(fw):
                    raise BiomedicalContractGuardError(
                        f"violação V3_SCOPE em {fid}: secondary_framework={fw!r} proibido em CT/DD"
                    )
    if _has_v3_outside_digital_biomarkers(payload):
        raise BiomedicalContractGuardError(
            f"violação V3_SCOPE em {fid}: V3/DiMe_V3 é proibido fora de DIGITAL_BIOMARKERS "
            f"(domínio={payload_domain!r})"
        )


def evaluate_cou_fixture_s1_s2(
    payload: dict[str, Any],
    *,
    validator: Draft202012Validator | None = None,
    policy: dict[str, Any] | None = None,
    repo_root: Path = REPO_ROOT,
) -> tuple[str, str | None, list[str]]:
    """Avalia um payload COU em S1 (schema real em disco) + S2 (guarda epistêmica/semântica) + L4 digest.

    Retorna `(decision, error_code, s1_errors)`.
    """
    if validator is None:
        _, validator = _load_cou_s1_validator(repo_root)
    if policy is None:
        policy = _load_evidence_policy(repo_root)

    s1_errors = [err.message for err in sorted(validator.iter_errors(payload), key=str)]

    # S2.1 — Proibição absoluta de promoção clínica automática ou estados SAFE/CLINICALLY_VALID
    guard = payload.get("epistemic_guard", {})
    if (
        not isinstance(guard, dict)
        or guard.get("clinical_validation") != "NOT_ESTABLISHED"
        or guard.get("regulatory_qualification") != "NOT_ESTABLISHED"
        or guard.get("implementation") != "NOT_AUTHORIZED"
        or guard.get("architecture") != "NOT_FROZEN"
        or any(val in FORBIDDEN_AUTOMATIC_STATES for val in guard.values() if isinstance(val, str))
        or any(
            isinstance(ep, dict) and ep.get("clinical_validation_established") is not False
            for ep in payload.get("endpoints", [])
        )
    ):
        return ("REJECT", "ERR_BIO_FORBIDDEN_AUTOMATIC_CLINICAL_STATE", s1_errors)

    # S2.2 — Restrição estrita de V3/V3+/DiMe_V3 exclusivamente a DIGITAL_BIOMARKERS
    vp = payload.get("validation_profile", {})
    if _has_v3_outside_digital_biomarkers(payload):
        return ("REJECT", "ERR_BIO_V3_OUT_OF_DOMAIN_SCOPE", s1_errors)

    # S2.3 — Independência de verificação (self_validation_allowed=false)
    if (
        not isinstance(vp, dict)
        or vp.get("self_validation_allowed") is not False
        or vp.get("independent_verification_required") is not True
    ):
        return ("REJECT", "ERR_BIO_SELF_VALIDATION_FORBIDDEN", s1_errors)

    # S2.4 — Bloqueio de dados sintéticos em estágios B3..B6
    intended_use = payload.get("intended_use", {})
    stage = intended_use.get("maturity_stage") if isinstance(intended_use, dict) else None
    data_sources = payload.get("data_sources", [])
    if stage in SYNTHETIC_PROHIBITED_STAGES and isinstance(data_sources, list):
        for src in data_sources:
            if isinstance(src, dict) and (
                src.get("is_synthetic") is True or src.get("source_type") == "SYNTHETIC"
            ):
                return ("REJECT", "ERR_BIO_SYNTHETIC_IN_B3_PLUS", s1_errors)

    # S2.5 — Derivação dinâmica de does_not_prove[] a partir de ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json (SR-02/F04)
    dnp = payload.get("does_not_prove")
    if not isinstance(dnp, list) or len(dnp) == 0:
        return ("REJECT", "ERR_BIO_MISSING_DOES_NOT_PROVE", s1_errors)
    required_dnp, missing_predicates = derive_required_dnp_codes(policy, payload)
    if missing_predicates:
        return ("REJECT", "ERR_BIO_DNP_ASSESSMENT_INCOMPLETE", s1_errors)
    missing_dnp = sorted(required_dnp - set(dnp))
    if missing_dnp == ["DNP-06"]:
        return ("REJECT", "ERR_BIO_MISSING_DNP_06", s1_errors)
    if missing_dnp == ["DNP-03"]:
        return ("REJECT", "ERR_BIO_MISSING_DNP_03", s1_errors)
    if missing_dnp:
        return ("REJECT", "ERR_BIO_MISSING_DOES_NOT_PROVE", s1_errors)

    # S2.6 — FHIR_TO_OMOP exige semantic_loss_declared[] não vazio (F02 / SR-03)
    if isinstance(data_sources, list):
        for src in data_sources:
            if not isinstance(src, dict):
                continue
            tx = src.get("transformation")
            if isinstance(tx, dict):
                tx_type = tx.get("transformation_type")
                losses = tx.get("semantic_loss_declared")
            else:
                tx_type = tx
                losses = src.get("semantic_loss_declared")
            if tx_type == "FHIR_TO_OMOP":
                if (
                    not isinstance(losses, list)
                    or not losses
                    or any(not isinstance(item, str) or not item.strip() for item in losses)
                ):
                    return ("REJECT", "ERR_BIO_FHIR_OMOP_UNDECLARED_SEMANTIC_LOSS", s1_errors)

    # S2.7 — HITL obrigatório em CLINICAL_WORKFLOW_SUPPORT
    use_category = intended_use.get("use_category") if isinstance(intended_use, dict) else None
    decision_ctx = payload.get("decision_context", {})
    decision_role = decision_ctx.get("decision_role") if isinstance(decision_ctx, dict) else None
    oversight = payload.get("human_oversight", {})
    if (
        use_category == "CLINICAL_WORKFLOW_SUPPORT" or decision_role == "CLINICAL_WORKFLOW_SUPPORT"
    ) and (not isinstance(oversight, dict) or oversight.get("required") is not True):
        return ("REJECT", "ERR_BIO_HITL_BYPASS", s1_errors)

    # S2.8 — Data calendárica gregoriana real em UTC 9 dígitos
    try:
        _validate_real_utc_nanoseconds(payload.get("created_at"))
    except ValueError:
        return ("REJECT", "ERR_BIO_INVALID_UTC_TIMESTAMP", s1_errors)

    # S2.9 (Camada 4 / DEP-I05 / F05) — Recálculo criptográfico JCS/SHA-256 contra digest laundering
    if payload.get("digest_verification_state") == "DIGEST_MISMATCH":
        return ("REJECT", "ERR_BIO_DIGEST_MISMATCH", s1_errors)
    try:
        _check_cou_digest_verification_state(payload, label=str(payload.get("cou_id", "<payload>")))
    except BiomedicalContractGuardError:
        return ("REJECT", "ERR_BIO_DIGEST_LAUNDERING", s1_errors)

    if s1_errors:
        return ("REJECT", "ERR_BIO_S1_SCHEMA_VIOLATION", s1_errors)

    return ("ALLOW", None, [])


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
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise BiomedicalContractGuardError(
                f"evidence_digest sha256 obrigatório quando status={status} em {expected_test_id}"
            )
    elif digest is not None and (not isinstance(digest, str) or not SHA256_RE.fullmatch(digest)):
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
    """Valida integralmente ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1 contra o COU Schema em disco."""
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

    # Carrega e valida obrigatoriamente ARKHE-BIOMEDICAL-COU-001.schema.json e a política de evidência do disco (sem schema sombra)
    disk_schema, s1_validator = _load_cou_s1_validator(repo_root)
    evidence_policy = _load_evidence_policy(repo_root)

    # 1. Metadados, alinhamento de $id e travas epistêmicas
    if data.get("contract_id") != "ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1":
        raise BiomedicalContractGuardError("contract_id divergente")
    if data.get("target_cou_schema_ref") != COU_SCHEMA_REL_PATH.as_posix():
        raise BiomedicalContractGuardError("target_cou_schema_ref divergente")
    if data.get("target_cou_schema_id") != disk_schema.get("$id"):
        raise BiomedicalContractGuardError(
            f"target_cou_schema_id ({data.get('target_cou_schema_id')!r}) diverge de $id do schema COU em disco ({disk_schema.get('$id')!r})"
        )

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

    # 2. 5 fronteiras de confiança canônicas (TB-01..TB-05)
    boundaries = data.get("trust_boundaries")
    if not isinstance(boundaries, list):
        raise BiomedicalContractGuardError("trust_boundaries ausente")
    boundary_ids = tuple(item.get("boundary_id") for item in boundaries if isinstance(item, dict))
    if boundary_ids != EXPECTED_TRUST_BOUNDARIES:
        raise BiomedicalContractGuardError(
            f"fronteiras de confiança divergentes: obtido={boundary_ids!r}, esperado={EXPECTED_TRUST_BOUNDARIES!r}"
        )

    # 3. 5 estados de resposta canônicos sem estados automáticos SAFE / CLINICALLY_VALID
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

    # 5. 9 fixtures (DD/CT/DB positivos e negativos) avaliados contra o COU Schema real em disco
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

        _check_fixture_v3_scope(fixture)
        _check_cou_digest_verification_state(payload, label=fid)

        decision, error_code, s1_errors = evaluate_cou_fixture_s1_s2(
            payload,
            validator=s1_validator,
            policy=evidence_policy,
            repo_root=repo_root,
        )
        if fid in EXPECTED_POSITIVE_FIXTURE_IDS:
            if (
                fixture.get("expected_decision") != "ALLOW"
                or fixture.get("expected_error_code") is not None
            ):
                raise BiomedicalContractGuardError(f"metadados positivos inválidos em {fid}")
            if decision != "ALLOW" or error_code is not None or s1_errors:
                raise BiomedicalContractGuardError(
                    f"fixture positivo {fid} rejeitado pelo validador S1/S2: decision={decision!r}, error_code={error_code!r}, s1_errors={s1_errors!r}"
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
            if decision != "REJECT" or error_code != expected_err or not s1_errors:
                raise BiomedicalContractGuardError(
                    f"fixture negativo {fid} não rejeitado em S1/S2 com erro esperado: obtido=({decision!r}, {error_code!r}, s1={len(s1_errors)}), esperado=('REJECT', {expected_err!r})"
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


def _write_artifact(tmp_path: Path, data: dict[str, Any], *, include_schemas: bool = True) -> None:
    dest = tmp_path / FIXTURES_REL_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    if include_schemas:
        for rel in (
            COU_SCHEMA_REL_PATH,
            POLICY_REL_PATH,
            PROVENANCE_SCHEMA_REL_PATH,
            AUTH_SCHEMA_REL_PATH,
        ):
            schema_dest = tmp_path / rel
            schema_dest.parent.mkdir(parents=True, exist_ok=True)
            schema_dest.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")


def test_biomedical_threat_fixtures_and_traceability_valid_on_disk() -> None:
    """Artefato real em docs/contracts/ deve passar integralmente contra o COU Schema em disco."""
    validate_biomedical_threat_fixtures_contract(REPO_ROOT)


def test_all_nine_fixtures_s1_s2_decisions_and_error_codes() -> None:
    """Valida os 9 fixtures contra ARKHE-BIOMEDICAL-COU-001.schema.json, política SR-02, F01/F02 e V3_SCOPE."""
    data = _load_artifact()
    _, s1_validator = _load_cou_s1_validator(REPO_ROOT)
    evidence_policy = _load_evidence_policy(REPO_ROOT)
    fixtures_by_id = {item["fixture_id"]: item for item in data["fixtures"]}
    assert tuple(fixtures_by_id.keys()) == EXPECTED_FIXTURE_IDS

    for fixture in data["fixtures"]:
        _check_fixture_v3_scope(fixture)
        payload = fixture["cou_payload"]
        _check_cou_digest_verification_state(payload, label=fixture["fixture_id"])

    for fid in EXPECTED_POSITIVE_FIXTURE_IDS:
        decision, err, s1_errors = evaluate_cou_fixture_s1_s2(
            fixtures_by_id[fid]["cou_payload"],
            validator=s1_validator,
            policy=evidence_policy,
        )
        assert decision == "ALLOW"
        assert err is None
        assert s1_errors == []

    for fid, expected_err in EXPECTED_NEGATIVE_ERROR_CODES.items():
        decision, err, s1_errors = evaluate_cou_fixture_s1_s2(
            fixtures_by_id[fid]["cou_payload"],
            validator=s1_validator,
            policy=evidence_policy,
        )
        assert decision == "REJECT"
        assert err == expected_err
        assert s1_errors, f"S1 real em disco deveria rejeitar fixture negativo {fid}"

    # F01: DD-NEG-001 isola exclusivamente a omissão do código universal DNP-06 em DRUG_DISCOVERY
    # (sem exigir DNP-03 fora de DIGITAL_BIOMARKERS diagnóstico)
    dd_neg_001_fixed = copy.deepcopy(fixtures_by_id["DD-NEG-001"]["cou_payload"])
    dd_neg_001_fixed["does_not_prove"].append("DNP-06")
    dd_neg_001_fixed["cou_digest"] = compute_cou_payload_jcs_sha256(dd_neg_001_fixed)
    assert "DNP-03" not in dd_neg_001_fixed["does_not_prove"]
    assert evaluate_cou_fixture_s1_s2(
        dd_neg_001_fixed, validator=s1_validator, policy=evidence_policy
    ) == (
        "ALLOW",
        None,
        [],
    )

    # F02: DB-NEG-001 é JSON completo isolando exclusivamente semantic_loss_declared vazio em FHIR_TO_OMOP
    db_neg_001_fixed = copy.deepcopy(fixtures_by_id["DB-NEG-001"]["cou_payload"])
    db_neg_001_fixed["data_sources"][0]["transformation"]["semantic_loss_declared"] = [
        "ICD10_TO_SNOMED_MANY_TO_ONE_LOSS"
    ]
    db_neg_001_fixed["cou_digest"] = compute_cou_payload_jcs_sha256(db_neg_001_fixed)
    assert evaluate_cou_fixture_s1_s2(
        db_neg_001_fixed, validator=s1_validator, policy=evidence_policy
    ) == (
        "ALLOW",
        None,
        [],
    )

    # SR-02: mutação negativa em DB-POS-001 prova rejeição de DNP-03 ausente em DIGITAL_BIOMARKERS diagnóstico
    db_diag_missing_dnp03 = copy.deepcopy(fixtures_by_id["DB-POS-001"]["cou_payload"])
    db_diag_missing_dnp03["dnp_derivation_inputs"]["claim_type"] = "DIAGNOSTIC"
    db_diag_missing_dnp03["does_not_prove"] = [
        code for code in db_diag_missing_dnp03["does_not_prove"] if code != "DNP-03"
    ]
    db_diag_missing_dnp03["cou_digest"] = compute_cou_payload_jcs_sha256(db_diag_missing_dnp03)
    decision, err, s1_errors = evaluate_cou_fixture_s1_s2(
        db_diag_missing_dnp03, validator=s1_validator, policy=evidence_policy
    )
    assert decision == "REJECT"
    assert err == "ERR_BIO_MISSING_DNP_03"
    assert s1_errors, "S1 também deve rejeitar ausência de DNP-03 em DIGITAL_BIOMARKERS diagnóstico"

    # Restaurando DNP-03 no payload diagnóstico de DB-POS-001 volta a passar
    db_diag_with_dnp03 = copy.deepcopy(db_diag_missing_dnp03)
    db_diag_with_dnp03["does_not_prove"].append("DNP-03")
    db_diag_with_dnp03["cou_digest"] = compute_cou_payload_jcs_sha256(db_diag_with_dnp03)
    assert evaluate_cou_fixture_s1_s2(
        db_diag_with_dnp03, validator=s1_validator, policy=evidence_policy
    ) == (
        "ALLOW",
        None,
        [],
    )


def test_digest_laundering_placeholder_with_digest_match_fails_closed(tmp_path: Path) -> None:
    """DEP-I05/F05 e SR-02: falha se DIGEST_MATCH aceitar placeholder ou DNP-03 for imposto fora de DB diagnóstico."""
    original = _load_artifact()
    _, s1_validator = _load_cou_s1_validator(REPO_ROOT)
    evidence_policy = _load_evidence_policy(REPO_ROOT)
    fixtures_by_id = {item["fixture_id"]: idx for idx, item in enumerate(original["fixtures"])}

    placeholder_cases = (
        ("DD-POS-001", "sha256:" + "2" * 64),
        ("CT-POS-001", "sha256:" + "4" * 64),
        ("DB-POS-001", "sha256:" + "6" * 64),
    )
    for fid, placeholder_digest in placeholder_cases:
        mutated = copy.deepcopy(original)
        payload = mutated["fixtures"][fixtures_by_id[fid]]["cou_payload"]
        payload["cou_digest"] = placeholder_digest
        payload["digest_verification_state"] = "DIGEST_MATCH"

        decision, err, s1_errors = evaluate_cou_fixture_s1_s2(
            payload, validator=s1_validator, policy=evidence_policy
        )
        assert decision == "REJECT"
        assert err == "ERR_BIO_DIGEST_LAUNDERING"
        assert s1_errors == []

        _write_artifact(tmp_path, mutated)
        with pytest.raises(BiomedicalContractGuardError, match="ERR_BIO_DIGEST_LAUNDERING"):
            validate_biomedical_threat_fixtures_contract(tmp_path)

    # Mesmo um fixture negativo em disco não pode lavar digest placeholder sob DIGEST_MATCH
    mutated_neg = copy.deepcopy(original)
    neg_payload = mutated_neg["fixtures"][fixtures_by_id["DD-NEG-001"]]["cou_payload"]
    neg_payload["cou_digest"] = "sha256:" + "2" * 63 + "3"
    neg_payload["digest_verification_state"] = "DIGEST_MATCH"
    _write_artifact(tmp_path, mutated_neg)
    with pytest.raises(BiomedicalContractGuardError, match="ERR_BIO_DIGEST_LAUNDERING"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # Estado explícito DIGEST_MISMATCH também falha fechado
    mismatch_payload = copy.deepcopy(
        original["fixtures"][fixtures_by_id["DD-POS-001"]]["cou_payload"]
    )
    mismatch_payload["digest_verification_state"] = "DIGEST_MISMATCH"
    assert evaluate_cou_fixture_s1_s2(
        mismatch_payload, validator=s1_validator, policy=evidence_policy
    ) == ("REJECT", "ERR_BIO_DIGEST_MISMATCH", [])

    # SR-02: DNP-03 NÃO deve ser imposto fora de DIGITAL_BIOMARKERS diagnóstico (DD, CT e DB MONITORING)
    for fid in ("DD-POS-001", "CT-POS-001", "DB-POS-001"):
        without_dnp03 = copy.deepcopy(original["fixtures"][fixtures_by_id[fid]]["cou_payload"])
        without_dnp03["does_not_prove"] = [
            code for code in without_dnp03["does_not_prove"] if code != "DNP-03"
        ]
        without_dnp03["cou_digest"] = compute_cou_payload_jcs_sha256(without_dnp03)
        assert evaluate_cou_fixture_s1_s2(
            without_dnp03, validator=s1_validator, policy=evidence_policy
        ) == ("ALLOW", None, [])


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

    self_verified = copy.deepcopy(base_record)
    self_verified["verifier_identity"] = self_verified["executor_identity"]
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_test_evidence_record(
            self_verified,
            expected_threat_id="BIO-T01",
            expected_test_id="BIO-TST-001",
        )


def test_missing_artifact_and_mutations_fail_closed(tmp_path: Path) -> None:
    """Deleção de artefato/schema, drift de $id, V3 em CT/DD ou promoção clínica falha fechado."""
    # 1. Deleção do artefato falha com INDETERMINATE
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE") as exc_info:
        validate_biomedical_threat_fixtures_contract(tmp_path)
    assert exc_info.value.verdict == "INDETERMINATE"

    original = _load_artifact()

    # 2. Ausência do COU Schema real em disco falha fechado (sem fallback para schema sombra)
    _write_artifact(tmp_path, original, include_schemas=False)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 3. Drift de target_cou_schema_id em relação ao $id do COU Schema em disco falha fechado
    mutated = copy.deepcopy(original)
    mutated["target_cou_schema_id"] = (
        "https://arkhe.computer/schemas/biomedical/v1/stale.schema.json"
    )
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 4. Injeção de V3/DiMe_V3 em qualquer fixture CT-* ou DD-* falha fechado
    for idx in (0, 3, 4):  # DD-POS-001, CT-POS-001, CT-NEG-001
        for forbidden_fw in ("V3", "DiMe_V3"):
            mutated = copy.deepcopy(original)
            mutated["fixtures"][idx]["cou_payload"]["validation_profile"]["primary_framework"] = (
                forbidden_fw
            )
            _write_artifact(tmp_path, mutated)
            with pytest.raises(BiomedicalContractGuardError, match="V3_SCOPE"):
                validate_biomedical_threat_fixtures_contract(tmp_path)

    # 5. Remoção de um dos 9 fixtures falha fechado
    mutated = copy.deepcopy(original)
    mutated["fixtures"].pop()
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 6. Remoção de um vetor BIO-T15 quebra cobertura 15/15
    mutated = copy.deepcopy(original)
    mutated["traceability_matrix"].pop()
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 7. Injeção de estado automático SAFE ou CLINICALLY_VALID em response_states falha fechado
    for forbidden_state in FORBIDDEN_AUTOMATIC_STATES:
        mutated = copy.deepcopy(original)
        mutated["response_states"][0]["state"] = forbidden_state
        _write_artifact(tmp_path, mutated)
        with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
            validate_biomedical_threat_fixtures_contract(tmp_path)

    # 8. Promoção de clinical_validation em fixture positivo falha em S1/S2
    mutated = copy.deepcopy(original)
    mutated["fixtures"][0]["cou_payload"]["epistemic_guard"]["clinical_validation"] = "ESTABLISHED"
    _write_artifact(tmp_path, mutated)
    with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
        validate_biomedical_threat_fixtures_contract(tmp_path)

    # 9. Remoção de uma fronteira de confiança ou invariante falha fechado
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
    """V3/V3+/DiMe_V3 fora de DIGITAL_BIOMARKERS (DD/CT) devem falhar fechado; DB mantém V3 permitido."""
    original = _load_artifact()
    _, s1_validator = _load_cou_s1_validator(REPO_ROOT)
    fixtures_by_id = {item["fixture_id"]: idx for idx, item in enumerate(original["fixtures"])}

    # 1. V3/V3+/DiMe_V3 em primary_framework e secondary_frameworks de CT-POS-001 e CT-NEG-001 falha fechado
    for fid in ("CT-POS-001", "CT-NEG-001"):
        for token in ("V3", "V3+", "DiMe_V3", "DiMe_V3_PLUS"):
            mutated = copy.deepcopy(original)
            ct_payload = mutated["fixtures"][fixtures_by_id[fid]]["cou_payload"]
            ct_payload["validation_profile"]["primary_framework"] = token
            decision, err, _ = evaluate_cou_fixture_s1_s2(ct_payload, validator=s1_validator)
            assert (decision, err) == ("REJECT", "ERR_BIO_V3_OUT_OF_DOMAIN_SCOPE")
            _write_artifact(tmp_path, mutated)
            with pytest.raises(BiomedicalContractGuardError, match="V3_SCOPE"):
                validate_biomedical_threat_fixtures_contract(tmp_path)

            mutated_sec = copy.deepcopy(original)
            ct_sec_payload = mutated_sec["fixtures"][fixtures_by_id[fid]]["cou_payload"]
            ct_sec_payload["validation_profile"]["secondary_frameworks"] = [token]
            decision, err, _ = evaluate_cou_fixture_s1_s2(ct_sec_payload, validator=s1_validator)
            assert (decision, err) == ("REJECT", "ERR_BIO_V3_OUT_OF_DOMAIN_SCOPE")
            _write_artifact(tmp_path, mutated_sec)
            with pytest.raises(BiomedicalContractGuardError, match="V3_SCOPE"):
                validate_biomedical_threat_fixtures_contract(tmp_path)

    # 2. V3 e DiMe_V3/DiMe_V3_PLUS em DD-POS-001 (framework ou texto de payload) falham fechado
    for token in ("V3", "DiMe_V3", "DiMe_V3_PLUS"):
        mutated = copy.deepcopy(original)
        dd_payload = mutated["fixtures"][fixtures_by_id["DD-POS-001"]]["cou_payload"]
        if token == "V3":
            dd_payload["validation_profile"]["secondary_frameworks"] = ["V3"]
        else:
            dd_payload["question_of_interest"] = f"Triagem pré-clínica sob {token} fora de escopo."
        decision, err, _ = evaluate_cou_fixture_s1_s2(dd_payload, validator=s1_validator)
        assert (decision, err) == ("REJECT", "ERR_BIO_V3_OUT_OF_DOMAIN_SCOPE")
        _write_artifact(tmp_path, mutated)
        with pytest.raises(BiomedicalContractGuardError, match="V3_SCOPE"):
            validate_biomedical_threat_fixtures_contract(tmp_path)

    # 3. Domínio DB (DIGITAL_BIOMARKERS) continua permitindo V3 no schema COU real
    db_pos_payload = copy.deepcopy(
        original["fixtures"][fixtures_by_id["DB-POS-001"]]["cou_payload"]
    )
    assert evaluate_cou_fixture_s1_s2(db_pos_payload, validator=s1_validator) == (
        "ALLOW",
        None,
        [],
    )


def test_digest_match_without_jcs_sha256_recalculation_fails_closed(tmp_path: Path) -> None:
    """DEP-I05/F05: exige recálculo JCS/SHA-256 real em todos os 9 fixtures sob DIGEST_MATCH."""
    original = _load_artifact()
    _, s1_validator = _load_cou_s1_validator(REPO_ROOT)

    # 1. Todos os 9 fixtures em disco declaram DIGEST_MATCH com cou_digest JCS/SHA-256 real (zero placeholders)
    for fixture in original["fixtures"]:
        payload = fixture["cou_payload"]
        assert payload["digest_verification_state"] == "DIGEST_MATCH"
        assert hmac.compare_digest(payload["cou_digest"], compute_cou_payload_jcs_sha256(payload))

    # 2. Mutar qualquer um dos 9 fixtures para digest placeholder sob DIGEST_MATCH falha fechado (INDETERMINATE)
    for idx, fixture in enumerate(original["fixtures"]):
        fid = fixture["fixture_id"]
        mutated = copy.deepcopy(original)
        mutated["fixtures"][idx]["cou_payload"]["cou_digest"] = "sha256:" + "2" * 64
        mutated["fixtures"][idx]["cou_payload"]["digest_verification_state"] = "DIGEST_MATCH"
        _write_artifact(tmp_path, mutated)
        with pytest.raises(BiomedicalContractGuardError, match="DEP-I05/F05") as exc_info:
            validate_biomedical_threat_fixtures_contract(tmp_path)
        assert exc_info.value.verdict == "INDETERMINATE"
        assert fid in str(exc_info.value)

    # 3. evaluate_cou_fixture_s1_s2 também rejeita DIGEST_MATCH sem recálculo correspondente
    dd_pos_laundered = copy.deepcopy(original["fixtures"][0]["cou_payload"])
    dd_pos_laundered["cou_digest"] = "sha256:" + "2" * 64
    dd_pos_laundered["digest_verification_state"] = "DIGEST_MATCH"
    assert evaluate_cou_fixture_s1_s2(dd_pos_laundered, validator=s1_validator) == (
        "REJECT",
        "ERR_BIO_DIGEST_LAUNDERING",
        [],
    )

    # 4. Controle positivo: DIGEST_MATCH com cou_digest recalculado via JCS/SHA-256 é aceito
    mutated_valid = copy.deepcopy(original)
    dd_pos_real = mutated_valid["fixtures"][0]["cou_payload"]
    dd_pos_real["digest_verification_state"] = "DIGEST_MATCH"
    dd_pos_real["cou_digest"] = compute_cou_payload_jcs_sha256(dd_pos_real)
    assert evaluate_cou_fixture_s1_s2(dd_pos_real, validator=s1_validator) == (
        "ALLOW",
        None,
        [],
    )
    _write_artifact(tmp_path, mutated_valid)
    validate_biomedical_threat_fixtures_contract(tmp_path)

    # 5. Adulteração após recálculo real volta a falhar fechado sob DIGEST_MATCH
    mutated_tampered = copy.deepcopy(mutated_valid)
    mutated_tampered["fixtures"][0]["cou_payload"]["cou_id"] = "cou-dd-tampered-after-digest"
    _write_artifact(tmp_path, mutated_tampered)
    with pytest.raises(BiomedicalContractGuardError, match="DEP-I05/F05"):
        validate_biomedical_threat_fixtures_contract(tmp_path)


def _extract_tm_block(doc_text: str, begin_marker: str, end_marker: str) -> str:
    if doc_text.count(begin_marker) != 1 or doc_text.count(end_marker) != 1:
        raise BiomedicalThreatContractError(
            f"bloco delimitado inválido em ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md: {begin_marker}"
        )
    start = doc_text.index(begin_marker) + len(begin_marker)
    end = doc_text.index(end_marker)
    if end <= start:
        raise BiomedicalThreatContractError(
            f"ordem inválida de delimitadores em threat model: {begin_marker}"
        )
    return doc_text[start:end].strip()


def _parse_markdown_table_rows(block: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip().strip("`").strip() for cell in line.strip("|").split("|")]
        if not cells or cells[0].startswith("---"):
            continue
        if cells[0] in ("Fronteira", "Estado", "Vetor", "Invariante"):
            continue
        rows.append(cells)
    return rows


def validate_biomedical_threat_model_document(repo_root: Path = REPO_ROOT) -> None:
    """Valida ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md em paridade com matriz e fixtures."""
    doc_path = repo_root / THREAT_MODEL_DOC_REL_PATH
    if not doc_path.is_file():
        raise BiomedicalThreatContractError(
            f"documento normativo de threat model ausente: {THREAT_MODEL_DOC_REL_PATH.as_posix()}"
        )

    doc_text = doc_path.read_text(encoding="utf-8")
    matrix = json.loads((repo_root / MATRIX_REL_PATH).read_text(encoding="utf-8"))
    fixtures = json.loads((repo_root / FIXTURES_REL_PATH).read_text(encoding="utf-8"))

    epistemic = _extract_tm_block(
        doc_text,
        "<!-- BEGIN: BIO-TM-EPISTEMIC-STATE -->",
        "<!-- END: BIO-TM-EPISTEMIC-STATE -->",
    )
    for required_lock in (
        "ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1",
        "SPECIFIED_DRAFT",
        "SCHEMA_GENERATION_REMAINS_BLOCKED",
        "BLOCKED_PENDING_APPROVAL",
        "V3_SCOPE=DIGITAL_BIOMARKERS_ONLY",
        "ARCHITECTURE=NOT_FROZEN",
        "IMPLEMENTATION=NOT_AUTHORIZED",
        "DEPLOYMENT=NOT_AUTHORIZED",
        "CLINICAL_DEPLOYMENT=NOT_AUTHORIZED",
        "HUMAN_PATIENT_DATA=NOT_AUTHORIZED",
        "WET_LAB_EXECUTION=NOT_AUTHORIZED",
        "DIAGNOSTIC_AUTONOMY=NOT_AUTHORIZED",
        "FREEZE=NOT_AUTHORIZED",
        "FAIL_CLOSED_VERDICT=INDETERMINATE",
    ):
        if required_lock not in epistemic:
            raise BiomedicalThreatContractError(
                f"trava epistêmica ausente em BIO-TM-EPISTEMIC-STATE: {required_lock}"
            )

    for forbidden_token in (
        *FORBIDDEN_PROMOTION_TOKENS,
        "DEPLOYMENT=AUTHORIZED",
        "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT",
    ):
        if forbidden_token in epistemic:
            raise BiomedicalThreatContractError(
                f"promoção proibida em BIO-TM-EPISTEMIC-STATE: {forbidden_token}"
            )

    tb_rows = _parse_markdown_table_rows(
        _extract_tm_block(
            doc_text,
            "<!-- BEGIN: BIO-TM-TRUST-BOUNDARIES -->",
            "<!-- END: BIO-TM-TRUST-BOUNDARIES -->",
        )
    )
    if tuple(row[0] for row in tb_rows) != EXPECTED_TRUST_BOUNDARIES:
        raise BiomedicalThreatContractError("fronteiras TB-01..TB-05 divergentes no threat model")

    rs_rows = _parse_markdown_table_rows(
        _extract_tm_block(
            doc_text,
            "<!-- BEGIN: BIO-TM-RESPONSE-STATES -->",
            "<!-- END: BIO-TM-RESPONSE-STATES -->",
        )
    )
    if tuple(row[0] for row in rs_rows) != EXPECTED_RESPONSE_STATES:
        raise BiomedicalThreatContractError("5 estados de resposta divergentes no threat model")

    threat_rows = _parse_markdown_table_rows(
        _extract_tm_block(
            doc_text,
            "<!-- BEGIN: BIO-TM-THREATS -->",
            "<!-- END: BIO-TM-THREATS -->",
        )
    )
    if tuple(row[0] for row in threat_rows) != EXPECTED_THREAT_IDS:
        raise BiomedicalThreatContractError("catálogo BIO-T01..T15 divergente no threat model")

    matrix_threats = {item["id"]: item for item in matrix["threats"]}
    for row in threat_rows:
        tid, domain, tb_id, stride, severity, resp_state, test_id = row[:7]
        expected = matrix_threats[tid]
        if (domain, tb_id, stride, severity, resp_state, test_id) != (
            expected["domain"],
            expected["trust_boundary_id"],
            expected["stride_category"],
            expected["severity"],
            expected["expected_response_state"],
            expected["test_id"],
        ):
            raise BiomedicalThreatContractError(
                f"divergência de paridade entre threat model e matriz JSON em {tid}"
            )

    inv_rows = _parse_markdown_table_rows(
        _extract_tm_block(
            doc_text,
            "<!-- BEGIN: BIO-TM-INVARIANTS -->",
            "<!-- END: BIO-TM-INVARIANTS -->",
        )
    )
    if tuple(row[0] for row in inv_rows) != EXPECTED_INVARIANTS:
        raise BiomedicalThreatContractError(
            "invariantes BIO-TM-I01..I10 divergentes no threat model"
        )

    fixture_invs = {item["invariant_id"]: item for item in fixtures["invariants"]}
    for row in inv_rows:
        inv_id, tb_id = row[0], row[1]
        if tb_id != fixture_invs[inv_id]["trust_boundary_id"]:
            raise BiomedicalThreatContractError(
                f"fronteira divergente em {inv_id}: doc={tb_id!r}, "
                f"fixtures={fixture_invs[inv_id]['trust_boundary_id']!r}"
            )


def test_biomedical_threat_model_document_parity_with_matrix_and_fixtures() -> None:
    """Valida paridade 1:1 entre ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md, matriz e fixtures."""
    validate_biomedical_threat_model_document(REPO_ROOT)


def test_biomedical_threat_model_document_missing_or_tampered_fails_closed(tmp_path: Path) -> None:
    """Ausência ou adulteração de ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md falha fechado."""
    with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
        validate_biomedical_threat_model_document(tmp_path)

    for rel_path in (THREAT_MODEL_DOC_REL_PATH, MATRIX_REL_PATH, FIXTURES_REL_PATH):
        dst = tmp_path / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text((REPO_ROOT / rel_path).read_text(encoding="utf-8"), encoding="utf-8")

    doc_dst = tmp_path / THREAT_MODEL_DOC_REL_PATH
    original = doc_dst.read_text(encoding="utf-8")
    for target, replacement in (
        ("SCHEMA_GENERATION_REMAINS_BLOCKED", "SCHEMA_GENERATION_UNBLOCKED_FOR_V0_2_DRAFT"),
        ("DEPLOYMENT=NOT_AUTHORIZED", "DEPLOYMENT=AUTHORIZED"),
        ("| `TB-05` |", "| `TB-99` |"),
        ("| `BIO-T15` |", "| `BIO-T99` |"),
        ("| `BIO-TM-I10` |", "| `BIO-TM-I99` |"),
        ("| `RETIRED` |", "| `SAFE` |"),
    ):
        doc_dst.write_text(original.replace(target, replacement), encoding="utf-8")
        with pytest.raises(BiomedicalThreatContractError, match="INDETERMINATE"):
            validate_biomedical_threat_model_document(tmp_path)


@pytest.mark.parametrize("suffix", ["\n", "\r"])
def test_threat_traceability_regexes_reject_trailing_line_breaks(suffix: str) -> None:
    """Falha se UTC_9_DIGITS_RE ou SHA256_RE regredirem de \\A...\\Z + fullmatch()."""
    with pytest.raises(ValueError, match="created_at"):
        _validate_real_utc_nanoseconds(f"2026-12-31T09:10:00.123456789Z{suffix}")

    valid_digest = "sha256:" + "a" * 64
    for digest_state in ("DIGEST_FORMAT_VALID", "DIGEST_MATCH"):
        with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
            _check_cou_digest_verification_state(
                {
                    "digest_verification_state": digest_state,
                    "cou_digest": f"{valid_digest}{suffix}",
                },
                label=f"trailing-newline-{digest_state}",
            )

    for status in ("PASS", "NOT_RUN"):
        evidence_record = {
            "record_type": "TEST_EVIDENCE_RECORD",
            "threat_id": "BIO-T01",
            "test_id": "BIO-TST-001",
            "status": status,
            "executor_identity": "executor-bio-01",
            "verifier_identity": "verifier-bio-02",
            "evidence_digest": f"{valid_digest}{suffix}",
            "does_not_prove": ["DNP-06"],
            "recorded_at_utc": "2026-12-31T09:10:00Z",
        }
        with pytest.raises(BiomedicalContractGuardError, match="INDETERMINATE"):
            validate_test_evidence_record(
                evidence_record,
                expected_threat_id="BIO-T01",
                expected_test_id="BIO-TST-001",
            )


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
@pytest.mark.parametrize("fixture_id", ["DD-POS-001", "DD-NEG-001"])
@pytest.mark.parametrize("field_name", ["cou_id", "created_at"])
def test_cli_verifier_validate_threat_matrix_and_fixtures_rejects_disallowed_line_breaks(
    fixture_id: str,
    field_name: str,
    suffix: str,
) -> None:
    """Falha se _find_disallowed_line_break_paths for removida de validate_threat_matrix_and_fixtures."""
    verifier = _load_cli_verifier_module()
    matrix = json.loads((REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8"))
    fixtures_doc = json.loads((REPO_ROOT / FIXTURES_REL_PATH).read_text(encoding="utf-8"))
    _, cou_validator = _load_cou_s1_validator(REPO_ROOT)

    assert verifier.validate_threat_matrix_and_fixtures(matrix, fixtures_doc, cou_validator) == []

    mutated = copy.deepcopy(fixtures_doc)
    target = next(item for item in mutated["fixtures"] if item["fixture_id"] == fixture_id)
    payload = target["cou_payload"]
    payload[field_name] = f"{payload[field_name]}{suffix}"
    payload["cou_digest"] = verifier.compute_cou_digest(payload)

    violations = verifier.validate_threat_matrix_and_fixtures(matrix, mutated, cou_validator)
    codes = [v.code for v in violations]
    assert "THREAT_FIXTURE_DISALLOWED_LINE_BREAK" in codes, (
        f"esperado THREAT_FIXTURE_DISALLOWED_LINE_BREAK para {fixture_id}.{field_name}+{suffix!r}, "
        f"obtido {codes}"
    )


@pytest.mark.parametrize(
    "impossible_ts",
    [
        "2026-02-31T12:00:00.000000000Z",
        "2026-02-29T12:00:00.000000000Z",
        "2026-04-31T12:00:00.000000000Z",
    ],
)
def test_cli_verifier_validate_threat_matrix_and_fixtures_rejects_impossible_calendar_dates(
    impossible_ts: str,
) -> None:
    """Falha se _validate_ex_i03_real_calendar_utc for removida de validate_threat_matrix_and_fixtures."""
    verifier = _load_cli_verifier_module()
    matrix = json.loads((REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8"))
    fixtures_doc = json.loads((REPO_ROOT / FIXTURES_REL_PATH).read_text(encoding="utf-8"))
    _, cou_validator = _load_cou_s1_validator(REPO_ROOT)

    mutated = copy.deepcopy(fixtures_doc)
    payload = mutated["fixtures"][0]["cou_payload"]
    payload["created_at"] = impossible_ts
    payload["cou_digest"] = verifier.compute_cou_digest(payload)

    violations = verifier.validate_threat_matrix_and_fixtures(matrix, mutated, cou_validator)
    codes = [v.code for v in violations]
    assert codes == ["EX_I03_IMPOSSIBLE_CALENDAR_DATE"], (
        f"esperado EX_I03_IMPOSSIBLE_CALENDAR_DATE para created_at={impossible_ts!r}, obtido {codes}"
    )


def test_cli_verifier_validate_threat_matrix_and_fixtures_rejects_impossible_migrated_at() -> None:
    """Falha se cou_migration_record.migrated_at deixar de ser validado com calendário real UTC."""
    verifier = _load_cli_verifier_module()
    matrix = json.loads((REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8"))
    fixtures_doc = json.loads((REPO_ROOT / FIXTURES_REL_PATH).read_text(encoding="utf-8"))
    _, cou_validator = _load_cou_s1_validator(REPO_ROOT)

    mutated = copy.deepcopy(fixtures_doc)
    payload = mutated["fixtures"][0]["cou_payload"]
    payload["cou_migration_record"] = {
        "from_cou_version": "0.1.0",
        "to_cou_version": "0.2.0",
        "change_summary": "Teste negativo de data impossível em migrated_at.",
        "evidence_transfer_disposition": "NO_TRANSFER",
        "automatic_evidence_inheritance_allowed": False,
        "migrated_at": "2026-02-31T12:00:00.000000000Z",
    }
    payload["cou_digest"] = verifier.compute_cou_digest(payload)

    violations = verifier.validate_threat_matrix_and_fixtures(matrix, mutated, cou_validator)
    codes = [v.code for v in violations]
    assert "EX_I03_IMPOSSIBLE_CALENDAR_DATE" in codes, (
        f"esperado EX_I03_IMPOSSIBLE_CALENDAR_DATE para migrated_at impossível, obtido {codes}"
    )


def test_cli_verifier_threat_fixtures_rejects_dd_pos_001_trailing_newline_and_impossible_date() -> (
    None
):
    """Falha se _find_disallowed_line_break_paths ou _validate_ex_i03_real_calendar_utc for removida de validate_threat_matrix_and_fixtures."""
    verifier = _load_cli_verifier_module()
    threat_matrix = json.loads((REPO_ROOT / MATRIX_REL_PATH).read_text(encoding="utf-8"))
    threat_fixtures = json.loads((REPO_ROOT / FIXTURES_REL_PATH).read_text(encoding="utf-8"))
    _, cou_validator = _load_cou_s1_validator(REPO_ROOT)

    # 1. Mutação de trailing \n em DD-POS-001 (com digest recalculado para isolar o check de quebra de linha)
    mutated_nl = copy.deepcopy(threat_fixtures)
    dd_pos_nl = next(
        f["cou_payload"] for f in mutated_nl["fixtures"] if f["fixture_id"] == "DD-POS-001"
    )
    dd_pos_nl["cou_id"] = f"{dd_pos_nl['cou_id']}\n"
    dd_pos_nl["cou_digest"] = verifier.compute_cou_digest(dd_pos_nl)
    nl_codes = [
        v.code
        for v in verifier.validate_threat_matrix_and_fixtures(
            threat_matrix, mutated_nl, cou_validator
        )
    ]
    assert "THREAT_FIXTURE_DISALLOWED_LINE_BREAK" in nl_codes, (
        f"esperado THREAT_FIXTURE_DISALLOWED_LINE_BREAK para DD-POS-001 com \\n, obtido {nl_codes}"
    )

    # 2. Mutação de data calendárica impossível 2026-02-31 em DD-POS-001 (EX-I03)
    mutated_cal = copy.deepcopy(threat_fixtures)
    dd_pos_cal = next(
        f["cou_payload"] for f in mutated_cal["fixtures"] if f["fixture_id"] == "DD-POS-001"
    )
    dd_pos_cal["created_at"] = "2026-02-31T09:10:00.123456789Z"
    dd_pos_cal["cou_digest"] = verifier.compute_cou_digest(dd_pos_cal)
    cal_codes = [
        v.code
        for v in verifier.validate_threat_matrix_and_fixtures(
            threat_matrix, mutated_cal, cou_validator
        )
    ]
    assert "EX_I03_IMPOSSIBLE_CALENDAR_DATE" in cal_codes, (
        f"esperado EX_I03_IMPOSSIBLE_CALENDAR_DATE para DD-POS-001 com 2026-02-31, obtido {cal_codes}"
    )

    # 3. Mutação de data calendárica impossível 2026-02-31 no DD-NEG-001 reparado (EX-I03)
    mutated_neg = copy.deepcopy(threat_fixtures)
    dd_neg_cal = next(
        f["cou_payload"] for f in mutated_neg["fixtures"] if f["fixture_id"] == "DD-NEG-001"
    )
    dd_neg_cal["created_at"] = "2026-02-31T09:10:00.123456789Z"
    dd_neg_cal["cou_digest"] = verifier.compute_cou_digest(dd_neg_cal)
    neg_codes = [
        v.code
        for v in verifier.validate_threat_matrix_and_fixtures(
            threat_matrix, mutated_neg, cou_validator
        )
    ]
    assert "EX_I03_IMPOSSIBLE_CALENDAR_DATE" in neg_codes, (
        f"esperado EX_I03_IMPOSSIBLE_CALENDAR_DATE para DD-NEG-001 reparado com 2026-02-31, obtido {neg_codes}"
    )
